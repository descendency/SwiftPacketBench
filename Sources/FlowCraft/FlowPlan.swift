import Foundation
import PacketCraft

/// Flows in start order, produced one at a time from a profile and a seed.
struct FlowPlan: Sequence, IteratorProtocol {
  struct Planned {
    let service: Int
    let flow: ReadyFlow
    /// Connections that start after this one, with their services.
    let followUps: [(service: Int, flow: ReadyFlow)]
  }

  private struct Service {
    let profile: FlowProfile.Service
    let model: any ProtocolModel
    let weights: [UInt64]
    let totalWeight: UInt64
    /// Case positions with a positive weight, for sweeps.
    let active: [Int]
    let shapes: [Shape]
    let popularity: Shares?
    let fitter: Fitter?
    let links: [Link]
    var isLinked: Bool { !links.isEmpty || profile.visit != nil }
    var isDNS: Bool { model is DNSModel }

    func pickShape(_ rng: inout FixtureRandom) -> Shape { shapes[FlowPlan.pick(shapes.map(\.profile.weight), &rng)] }
    func pickServer(_ rng: inout FixtureRandom) -> Int {
      popularity?.pick(&rng) ?? Int(rng.next() % UInt64(profile.servers))
    }
  }

  private struct Shape {
    let profile: FlowProfile.Shape
    let endings: [(Conversation.Ending, UInt64)]
  }

  private struct Link {
    let service: Int
    let percent: UInt64
    let wait: Quantiles?
    let shapes: [Shape]
    func pickShape(_ rng: inout FixtureRandom) -> Shape { shapes[FlowPlan.pick(shapes.map(\.profile.weight), &rng)] }
  }

  private let profile: FlowProfile
  private let seed: UInt64
  private let services: [Service]
  private let serviceWeights: [UInt64]
  private let population: Population?
  private var id: UInt64 = 0
  private var clock: UInt64 = 0
  /// The next case of each service in a sweep.
  private var sweeps: [Int]
  /// Flows so far from clients that take turns, by the port of the service.
  private var turns: [UInt16: Int] = [:]

  init(_ profile: FlowProfile, seed: UInt64) throws {
    try profile.validate()
    self.profile = profile
    var mixer = FixtureRandom(seed: seed)
    self.seed = mixer.next()
    services = try profile.services.map { service in
      let model = try ProtocolCatalog.model(service.protocol)
      let weights = model.cases.map { service.cases?[$0.name] ?? $0.weight }
      let active = weights.indices.filter { weights[$0] > 0 }
      return Service(
        profile: service, model: model, weights: weights, totalWeight: weights.reduce(0, +),
        active: active,
        shapes: Self.shapes(service.shapes, service),
        popularity: service.popularity.flatMap { Shares($0, count: service.servers) },
        fitter: service.shapes.contains { $0.clientBytes != nil } ? Fitter(model, weights: weights) : nil,
        links: (service.before ?? []).map { link in
          let place = profile.services.firstIndex { $0.name == link.service }!
          let other = profile.services[place]
          return Link(
            service: place, percent: link.percent, wait: link.waitMicroseconds,
            shapes: Self.shapes(link.shapes ?? other.shapes, other))
        })
    }
    population = Population(profile)
    serviceWeights = profile.services.map(\.weight)
    sweeps = Array(repeating: 0, count: services.count)
  }

  private static func shapes(_ list: [FlowProfile.Shape], _ service: FlowProfile.Service) -> [Shape] {
    list.map { shape in
      let endings = shape.endings ?? service.endings ?? ["closed": 1]
      // Dictionary order varies between runs, so follow the declaration.
      return Shape(
        profile: shape,
        endings: Conversation.Ending.allCases.compactMap { ending in
          endings[ending.rawValue].map { (ending, $0) }
        })
    }
  }

  mutating func next() -> Planned? {
    // Each flow has its own generator, so a change to one flow cannot disturb the others.
    var rng = FixtureRandom(seed: seed ^ (id &* 0xd6e8_feb8_6659_fd93))
    let gap = profile.gapMicroseconds?.sample(&rng) ?? rng.next() % (2 * profile.meanGapMicroseconds)
    var chosen: (group: Int, client: Int, service: Int)?
    if let population {
      population.advance(&clock, by: gap)
      chosen = population.pick(at: clock, &rng)
    } else {
      clock += gap
    }
    let index = chosen?.service ?? Self.pick(serviceWeights, &rng)
    let service = services[index]
    let shape = service.pickShape(&rng)
    let ending = Self.pick(shape.endings, &rng)
    var v6 = rng.next() % 100 < profile.ipv6Percent ?? 0
    var clientIndex = Int(rng.next() % UInt64(profile.clients))
    if let chosen { clientIndex = chosen.client }
    if service.model.hasFixedClientPort {
      v6 = false
      let turn = turns[service.model.port, default: 0]
      clientIndex = chosen.map { population!.client(turn, in: $0.group) } ?? turn % profile.clients
      turns[service.model.port] = turn + 1
    }
    let origin = Origin(
      client: Self.client(clientIndex, v6: v6), index: clientIndex, v6: v6,
      role: chosen.flatMap { profile.roles?[$0.group].name })
    let server = service.pickServer(&rng)
    defer { id += 1 }
    guard service.isLinked else {
      let (flow, links) = make(index, shape, ending, origin, server, at: clock, &rng)
      return Planned(service: index, flow: flow, followUps: links.map { (index, $0) })
    }
    return visit(index, shape, ending, origin, server, &rng)
  }

  /// The client of a flow.
  private struct Origin {
    let client: HostAddress
    let index: Int
    let v6: Bool
    let role: String?
  }

  /// One connection and those that it causes itself.
  private mutating func make(
    _ index: Int, _ shape: Shape, _ ending: Conversation.Ending, _ origin: Origin, _ number: Int, at start: UInt64,
    _ rng: inout FixtureRandom
  ) -> (ReadyFlow, [ReadyFlow]) {
    let service = services[index]
    let server = Self.server(
      number, service: index, external: service.profile.external ?? false, v6: origin.v6)
    var roundTrip = profile.roundTripMicroseconds.sample(&rng)
    let clientSequence = UInt32(truncatingIfNeeded: rng.next())
    let serverSequence = UInt32(truncatingIfNeeded: rng.next())

    var builder = ConversationBuilder(
      service.model, rng: rng, client: origin.client.text, server: server.text, shape: shape.profile,
      roundTrip: roundTrip)
    if service.isLinked { builder.site = site(number, service: index) }
    if ending.connects {
      let count = Int(shape.profile.exchanges.sample(&builder.rng))
      if let up = shape.profile.clientBytes, let down = shape.profile.serverBytes, let fitter = service.fitter,
        count > 0
      {
        let goal = (Int(up.sample(&builder.rng)), Int(down.sample(&builder.rng)))
        do { builder = try fitter.build(builder, exchanges: count, up: goal.0, down: goal.1) } catch {
          preconditionFailure("\(service.model.name): \(error)")
        }
      } else {
        for _ in 0..<count where !builder.isFinished {
          let choice: Int
          if service.profile.variety == .sweep {
            choice = service.active[sweeps[index] % service.active.count]
            sweeps[index] += 1
          } else {
            choice = Self.pick(service.weights, &builder.rng, total: service.totalWeight)
          }
          do { try builder.add(choice) } catch {
            preconditionFailure("\(service.model.name) case \(service.model.cases[choice].name): \(error)")
          }
        }
      }
    }
    // A case that must close in its own way wins over the drawn ending.
    if !builder.isFinished || builder.conversation.ending == .closed {
      builder.conversation.ending = ending
    }
    builder.conversation.serverPort = service.profile.port ?? service.model.port
    if let duration = shape.profile.durationMicroseconds {
      let goal = duration.sample(&builder.rng)
      let natural = builder.duration(builder.conversation)
      roundTrip = builder.conversation.stretch(to: goal, from: natural, roundTrip: roundTrip, &builder.rng)
    }
    var flow = ReadyFlow(
      name: service.profile.name, start: start, client: origin.client, server: server, clientPort: 0,
      roundTrip: roundTrip, conversation: builder.conversation, clientSequence: clientSequence,
      serverSequence: serverSequence, clientIndex: origin.index)
    flow.role = origin.role
    if let paths = profile.paths, flow.conversation.transport == .tcp, builder.followUps.isEmpty {
      flow.path = paths[Self.pick(paths.map { $0.weight ?? 1 }, &builder.rng)]
      flow.pathSeed = builder.rng.next()
    }
    rng = builder.rng
    return (flow, flow.followUps(builder.followUps, port: builder.conversation.serverPort))
  }

  /// A name that belongs to one server.
  private func site(_ number: Int, service: Int) -> String {
    let name = "w\(number + 1).s\(service + 1)"
    guard let link = services[service].links.first(where: { services[$0.service].isDNS }),
      case let shapes = link.shapes.map(\.profile), shapes.contains(where: { $0.clientBytes != nil })
    else { return name + ".example.test" }
    // A site keeps its name, so its place in the measured distribution follows from its number.
    var rng = FixtureRandom(seed: seed ^ UInt64(service << 16 | number))
    let shape = shapes[Self.pick(shapes.map(\.weight), &rng)]
    let size = Int(shape.clientBytes?.sample(&rng) ?? 0)
    // The common name of a certificate has at most 64 bytes.
    return DNSModel.lengthen(name, by: Swift.min(size - name.utf8.count - 23, 58 - name.utf8.count))
  }

  // MARK: Linked flows

  /// The flows that prepare a connection, the connection, and further ones.
  private mutating func visit(
    _ index: Int, _ shape: Shape, _ ending: Conversation.Ending, _ origin: Origin, _ server: Int,
    _ rng: inout FixtureRandom
  ) -> Planned {
    let service = services[index]
    var result = [(service: Int, flow: ReadyFlow)]()
    /// Adds what must come first and returns the start of the connection.
    func prepare(_ server: Int, at start: UInt64, lookupsOnly: Bool) -> UInt64 {
      var time = start
      for link in service.links where rng.next() % 100 < link.percent {
        let other = services[link.service]
        let isLookup = other.isDNS
        guard isLookup || !lookupsOnly else { continue }
        var flow: ReadyFlow
        var extra = [ReadyFlow]()
        if isLookup {
          flow = lookup(link, for: index, server, origin, at: time, &rng)
        } else {
          let shape = link.pickShape(&rng)
          (flow, extra) = make(link.service, shape, .closed, origin, other.pickServer(&rng), at: time, &rng)
        }
        flow.part = isLookup ? .lookup : .before
        let end = flow.lastTime
        result.append((link.service, flow))
        result += extra.map { (link.service, $0) }
        time = end + (link.wait?.sample(&rng) ?? 200 + rng.next() % 1000)
      }
      return time
    }
    let begin = prepare(server, at: clock, lookupsOnly: false)
    var (flow, extra) = make(index, shape, ending, origin, server, at: begin, &rng)
    flow.part = .first
    result.append((index, flow))
    result += extra.map { (index, $0) }
    if let visit = service.profile.visit {
      var time = begin
      for _ in 1..<Swift.max(1, visit.connections.sample(&rng)) {
        time += visit.gapMicroseconds.sample(&rng)
        let same = rng.next() % 100 < visit.sameServerPercent ?? 100
        let place = same ? server : service.pickServer(&rng)
        let start = same ? time : prepare(place, at: time, lookupsOnly: true)
        let shape = service.pickShape(&rng)
        let ending = Self.pick(shape.endings, &rng)
        (flow, extra) = make(index, shape, ending, origin, place, at: start, &rng)
        flow.part = .further
        result.append((index, flow))
        result += extra.map { (index, $0) }
      }
    }
    for place in result.indices { result[place].flow.visit = id }
    // The earliest flow leads, and everything else waits for its time.
    let first = result.indices.min { (result[$0].flow.start, $0) < (result[$1].flow.start, $1) }!
    let leader = result.remove(at: first)
    return Planned(
      service: leader.service, flow: leader.flow, followUps: result.map { ($0.service, $0.flow) })
  }

  /// Asks a DNS service for the address of the server.
  private func lookup(
    _ link: Link, for service: Int, _ number: Int, _ origin: Origin, at start: UInt64, _ rng: inout FixtureRandom
  ) -> ReadyFlow {
    let index = link.service
    let resolver = services[index]
    let roundTrip = profile.roundTripMicroseconds.sample(&rng)
    let address = Self.server(
      resolver.pickServer(&rng), service: index, external: resolver.profile.external ?? false, v6: origin.v6)
    let sequences = (UInt32(truncatingIfNeeded: rng.next()), UInt32(truncatingIfNeeded: rng.next()))
    let shape = link.pickShape(&rng)
    // An address that never came would start no connection, so ask for an answered size.
    var size: UInt64 = 0
    if let sizes = shape.profile.serverBytes { for _ in 0..<8 where size == 0 { size = sizes.sample(&rng) } }
    var builder = ConversationBuilder(
      resolver.model, rng: rng, client: origin.client.text, server: address.text, shape: shape.profile,
      roundTrip: roundTrip)
    if shape.profile.clientBytes != nil { builder.fit = Fit(up: 0, down: 0) }
    DNSModel.lookup(
      site(number, service: service),
      Self.server(number, service: service, external: services[service].profile.external ?? false, v6: origin.v6),
      size: Int(size), &builder)
    builder.fit = nil
    builder.conversation.serverPort = resolver.profile.port ?? resolver.model.port
    rng = builder.rng
    var flow = ReadyFlow(
      name: resolver.profile.name, start: start, client: origin.client, server: address, clientPort: 0,
      roundTrip: roundTrip, conversation: builder.conversation, clientSequence: sequences.0,
      serverSequence: sequences.1, clientIndex: origin.index)
    flow.role = origin.role
    if let duration = shape.profile.durationMicroseconds {
      flow.roundTrip = flow.conversation.stretch(
        to: Swift.max(200, duration.sample(&rng)), from: builder.duration(flow.conversation), roundTrip: roundTrip, &rng
      )
    }
    return flow
  }

  private static func pick(_ endings: [(Conversation.Ending, UInt64)], _ rng: inout FixtureRandom)
    -> Conversation.Ending
  { endings[pick(endings.map(\.1), &rng)].0 }

  private static func pick(_ weights: [UInt64], _ rng: inout FixtureRandom, total: UInt64? = nil) -> Int {
    var left = rng.next() % (total ?? weights.reduce(0, +))
    for (index, weight) in weights.enumerated() {
      if left < weight { return index }
      left -= weight
    }
    preconditionFailure("Validation requires a positive weight")
  }

  static func client(_ index: Int, v6: Bool) -> HostAddress {
    let mac: [UInt8] = [2, 1, 0, 0, UInt8(index >> 8), UInt8(index & 255)]
    if v6 { return HostAddress(v6: 1, 1, host: UInt16(index + 1), mac: mac) }
    return HostAddress(v4: [10, 1, UInt8(index / 250), UInt8(index % 250 + 1)], mac: mac)
  }

  static func server(_ index: Int, service: Int, external: Bool, v6: Bool) -> HostAddress {
    let host = UInt8(index + 1)
    let group = UInt8(service + 1)
    let mac: [UInt8] = [2, 2, 0, 0, group, host]
    if v6 {
      return HostAddress(v6: external ? 0xe : 2, UInt16(group), host: UInt16(host), mac: mac)
    }
    // 198.18.0.0/15 is reserved for benchmarks and lies outside the private ranges.
    return HostAddress(v4: external ? [198, 18, group, host] : [10, 2, group, host], mac: mac)
  }
}
