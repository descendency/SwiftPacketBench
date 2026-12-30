import Foundation
import PacketCraft

/// Flows in start order, produced one at a time from a profile and a seed.
struct FlowPlan: Sequence, IteratorProtocol {
  struct Planned {
    let service: Int
    let flow: ReadyFlow
    /// Connections that start after this one.
    let followUps: [ReadyFlow]
  }

  private struct Service {
    let profile: FlowProfile.Service
    let model: any ProtocolModel
    let weights: [UInt64]
    let totalWeight: UInt64
    /// Case positions with a positive weight, for sweeps.
    let active: [Int]
    let endings: [(Conversation.Ending, UInt64)]
  }

  private let profile: FlowProfile
  private let seed: UInt64
  private let services: [Service]
  private let serviceWeights: [UInt64]
  private var id: UInt64 = 0
  private var clock: UInt64 = 0
  /// The next case of each service in a sweep.
  private var sweeps: [Int]

  init(_ profile: FlowProfile, seed: UInt64) throws {
    try profile.validate()
    self.profile = profile
    var mixer = FixtureRandom(seed: seed)
    self.seed = mixer.next()
    services = try profile.services.map { service in
      let model = try ProtocolCatalog.model(service.protocol)
      let weights = model.cases.map { service.cases?[$0.name] ?? $0.weight }
      let endings = service.endings ?? ["closed": 1]
      return Service(
        profile: service, model: model, weights: weights, totalWeight: weights.reduce(0, +),
        active: weights.indices.filter { weights[$0] > 0 },
        // Dictionary order varies between runs, so follow the declaration.
        endings: Conversation.Ending.allCases.compactMap { ending in
          endings[ending.rawValue].map { (ending, $0) }
        })
    }
    serviceWeights = profile.services.map(\.weight)
    sweeps = Array(repeating: 0, count: services.count)
  }

  mutating func next() -> Planned? {
    // Each flow has its own generator, so a change to one flow cannot disturb the others.
    var rng = FixtureRandom(seed: seed ^ (id &* 0xd6e8_feb8_6659_fd93))
    clock += rng.next() % (2 * profile.meanGapMicroseconds)
    let index = Self.pick(serviceWeights, &rng)
    let service = services[index]
    let shape = service.profile.shapes[Self.pick(service.profile.shapes.map(\.weight), &rng)]
    let ending = service.endings[Self.pick(service.endings.map(\.1), &rng)].0
    let v6 = rng.next() % 100 < profile.ipv6Percent ?? 0
    let clientIndex = Int(rng.next() % UInt64(profile.clients))
    let client = Self.client(clientIndex, v6: v6)
    let server = Self.server(
      Int(rng.next() % UInt64(service.profile.servers)), service: index,
      external: service.profile.external ?? false, v6: v6)
    let roundTrip = profile.roundTripMicroseconds.sample(&rng)
    let clientSequence = UInt32(truncatingIfNeeded: rng.next())
    let serverSequence = UInt32(truncatingIfNeeded: rng.next())

    var builder = ConversationBuilder(
      service.model, rng: rng, client: client.text, server: server.text, shape: shape)
    if ending.connects {
      for _ in 0..<shape.exchanges.sample(&builder.rng) where !builder.isFinished {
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
    // A case that must close in its own way wins over the drawn ending.
    if !builder.isFinished || builder.conversation.ending == .closed {
      builder.conversation.ending = ending
    }
    builder.conversation.serverPort = service.profile.port ?? service.model.port
    func ready(_ conversation: Conversation, delay: UInt64) -> ReadyFlow {
      ReadyFlow(
        name: service.profile.name, start: clock + delay, client: client, server: server,
        clientPort: 0, roundTrip: roundTrip, conversation: conversation,
        clientSequence: clientSequence &+ UInt32(truncatingIfNeeded: delay),
        serverSequence: serverSequence &+ UInt32(truncatingIfNeeded: delay),
        clientIndex: clientIndex)
    }
    defer { id += 1 }
    return Planned(
      service: index, flow: ready(builder.conversation, delay: 0),
      followUps: builder.followUps.map { follow in
        var conversation = follow.conversation
        conversation.serverPort = service.profile.port ?? service.model.port
        // Each answer costs one round trip. The client then needs a moment to react.
        var delay: UInt64 = 200
        var fromServer = true
        for message in builder.conversation.messages[...follow.message] {
          delay += message.pauseMicroseconds
          if message.fromServer && !fromServer { delay += roundTrip }
          fromServer = message.fromServer
        }
        return ready(conversation, delay: delay)
      })
  }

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
