import Foundation
import PacketCraft

/// Labelled attack patterns, and harmless traffic that resembles them.
public struct IncidentPlan: Codable, Sendable {
  public struct Incident: Codable, Sendable {
    /// A name from `IncidentPlan.kinds`.
    public var kind: String
    public var startMicrosecond: UInt64?
    /// Connections or datagram exchanges in total. They take turns over the sources and targets.
    public var count: Int?
    public var everyMicroseconds: UInt64?
    /// Random delay of each start, as a share of `everyMicroseconds`.
    public var jitterPercent: UInt64?
    public var sources, targets: Int?
    /// Total size for incidents that move data.
    public var bytes: Int?
    public var port: UInt16?
    /// The attacked protocol, for incidents that offer a choice.
    public var `protocol`: String?
    /// Position of a profile client, from zero, that causes the incident among its other traffic.
    public var client: Int?
    /// A profile service whose servers are the targets.
    public var service: String?

    public init(_ kind: String, start: UInt64 = 0) {
      self.kind = kind
      startMicrosecond = start
    }
  }

  public var incidents: [Incident]
  public init(_ incidents: [Incident]) { self.incidents = incidents }

  /// Names with the ATT&CK techniques that each shows. Harmless kinds have none.
  public static var kinds: [(name: String, techniques: [String], summary: String)] {
    IncidentKind.all.map { ($0.name, $0.techniques, $0.summary) }
  }
}

/// The truth about one incident.
public struct IncidentLabel: Codable, Equatable, Sendable {
  /// Counted from one, in the order of the file.
  public let incident: Int
  public let kind: String
  public let isAttack: Bool
  /// Numbers of MITRE ATT&CK for enterprises.
  public let techniques: [String]
  public internal(set) var firstMicrosecond = UInt64.max
  public internal(set) var lastMicrosecond: UInt64 = 0
  public internal(set) var sources: [String] = []
  public internal(set) var targets: [String] = []
  public internal(set) var flows = 0
  /// What a detector could count, such as different ports or failed logins.
  public let measures: [String: Int]

  private var sourceSet = Set<String>()
  private var targetSet = Set<String>()
  private enum CodingKeys: String, CodingKey {
    case incident, kind, isAttack, techniques, firstMicrosecond, lastMicrosecond, sources, targets, flows, measures
  }

  init(_ number: Int, _ kind: IncidentKind, measures: [String: Int]) {
    incident = number
    self.kind = kind.name
    isAttack = !kind.techniques.isEmpty
    techniques = kind.techniques
    self.measures = measures
  }

  mutating func note(_ flow: ExpectedFlow) {
    firstMicrosecond = min(firstMicrosecond, flow.firstMicrosecond)
    lastMicrosecond = max(lastMicrosecond, flow.lastMicrosecond)
    flows += 1
    sourceSet.insert(flow.client)
    targetSet.insert(flow.server)
  }

  /// The label with sorted addresses.
  var complete: Self {
    var result = self
    result.sources = sourceSet.sorted()
    result.targets = targetSet.sorted()
    return result
  }
}

/// Packets that no conversation describes, for scans and floods.
enum Probe: Equatable {
  /// SYN, SYN with ACK, and RST in place of the last step.
  case halfOpen
  /// One SYN without a retry, and perhaps its answer.
  case syn(answered: Bool)
  /// One segment with any flags. A closed port refuses it (RFC 9293 section 3.10.7.1).
  case flags(UInt8, refused: Bool)

  func steps(_ flow: ReadyFlow) -> [PacketStep] {
    let (client, server) = (flow.clientSequence, flow.serverSequence)
    let first = PacketStep(time: flow.start, fromServer: false, seq: client, flags: .syn)
    let answer = PacketStep(
      time: flow.start + flow.roundTrip, fromServer: true, seq: server, ack: client &+ 1, flags: [.syn, .ack])
    switch self {
    case .halfOpen:
      return [
        first, answer, PacketStep(time: answer.time + 20, fromServer: false, seq: client &+ 1, flags: .rst),
      ]
    case .syn(let answered): return answered ? [first, answer] : [first]
    case .flags(let value, let refused):
      let flags = Flags(rawValue: value)
      let probe = PacketStep(time: flow.start, fromServer: false, seq: client, flags: flags)
      let used: UInt32 = flags.contains(.fin) || flags.contains(.syn) ? 1 : 0
      return refused
        ? [probe, PacketStep(time: answer.time, fromServer: true, ack: client &+ used, flags: [.rst, .ack])] : [probe]
    }
  }
}

/// Addresses of incidents, which never belong to a profile.
struct IncidentHosts {
  private var inside = 0
  private var outside = 0

  mutating func take(_ count: Int, outside isOutside: Bool) throws -> [HostAddress] {
    let first = isOutside ? outside : inside
    guard first + count <= 60_000 else { throw FlowError("Incidents are limited to 60,000 hosts on each side") }
    if isOutside { outside += count } else { inside += count }
    return (first..<first + count).map { index in
      let (group, host) = (UInt8(index / 250 + 4), UInt8(index % 250 + 1))
      return HostAddress(
        v4: isOutside ? [198, 19, group, host] : [10, 3, group, host], mac: [2, isOutside ? 5 : 4, 0, 0, group, host])
    }
  }
}

/// Collects the flows of one incident.
struct IncidentStage {
  let settings: IncidentPlan.Incident
  let kind: IncidentKind
  let count: Int
  let bytes: Int
  let sources, targets: [HostAddress]
  /// The port of the attacked profile service.
  var servicePort: UInt16?
  var rng: FixtureRandom
  private(set) var flows: [ReadyFlow] = []
  private var ports: [Int]
  private var seen: [String: Set<String>] = [:]
  private var sums: [String: Int] = [:]
  private let every, jitter: UInt64
  /// Scans walk through this list for every target.
  private var scanned: [UInt16] = []

  init(
    _ settings: IncidentPlan.Incident, _ kind: IncidentKind, sources: [HostAddress], targets: [HostAddress],
    rng: FixtureRandom
  ) {
    self.settings = settings
    self.kind = kind
    self.sources = sources
    self.targets = targets
    self.rng = rng
    count = settings.count ?? kind.count
    bytes = settings.bytes ?? kind.bytes
    every = settings.everyMicroseconds ?? kind.every
    jitter = settings.jitterPercent ?? kind.jitter
    ports = Array(repeating: 40_000, count: sources.count)
  }

  /// Counts different values.
  mutating func note(_ name: String, _ value: some CustomStringConvertible) {
    seen[name, default: []].insert(String(describing: value))
  }
  mutating func sum(_ name: String, _ value: Int = 1) { sums[name, default: 0] += value }
  var measures: [String: Int] { sums.merging(seen.mapValues(\.count)) { $1 } }

  /// The port of one scan step. Well-known services come first.
  mutating func scanPort(_ index: Int) -> UInt16 {
    let wanted = index / targets.count
    if scanned.isEmpty {
      let first: [UInt16] = [
        80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900,
      ]
      // Decoders give UDP port 51820 to WireGuard.
      let rest = (1...UInt16.max).filter { !first.contains($0) && $0 != 51820 }
      scanned = first + rest
    }
    return scanned[wanted % scanned.count]
  }

  func letters(_ range: ClosedRange<UInt64>, _ rng: inout FixtureRandom, digits: Bool = false) -> String {
    let letters = Array(digits ? "abcdefghijklmnopqrstuvwxyz234567" : "abcdefghijklmnopqrstuvwxyz")
    let size = range.lowerBound + rng.next() % UInt64(range.count)
    return String((0..<size).map { _ in letters[Int(rng.next() % UInt64(letters.count))] })
  }

  /// Adds a connection that a protocol model or `body` writes.
  mutating func add(
    _ index: Int, _ name: String, case wanted: String? = nil, port: UInt16? = nil, up: Int = 100, down: Int = 1000,
    site: String? = nil, ending: Conversation.Ending? = nil,
    _ body: (inout ConversationBuilder) throws -> Void = { _ in }
  ) throws {
    let model = try ProtocolCatalog.model(name)
    let shape = FlowProfile.Shape(
      weight: 1, exchanges: .fixed(1), up: .fixed(UInt64(up)), down: .fixed(UInt64(down)),
      thinkMicroseconds: .fixed(1000))
    let roundTrip = pickRoundTrip()
    var builder = ConversationBuilder(
      model, rng: rng, client: sources[index % sources.count].text, server: targets[index % targets.count].text,
      shape: shape, roundTrip: roundTrip)
    builder.site = site
    if let wanted {
      guard let place = model.cases.firstIndex(where: { $0.name == wanted }) else {
        preconditionFailure("\(name) has no case \(wanted)")
      }
      try builder.add(place)
    }
    try body(&builder)
    rng = builder.rng
    var conversation = builder.conversation
    conversation.serverPort = settings.port ?? servicePort ?? port ?? model.port
    if let ending { conversation.ending = ending }
    append(index, conversation, roundTrip: roundTrip, links: builder.followUps)
  }

  /// Adds a connection without a model. A monitor should report no transaction for it.
  mutating func add(
    _ index: Int, _ transport: Conversation.Transport = .tcp, port: UInt16, ending: Conversation.Ending = .closed,
    probe: Probe? = nil, fixedPort: Bool = false, messages: [Message] = []
  ) {
    var conversation = Conversation(transport, serverPort: fixedPort ? port : settings.port ?? servicePort ?? port)
    conversation.messages = messages
    conversation.ending = ending
    append(index, conversation, probe: probe, roundTrip: pickRoundTrip(), links: [])
  }

  private mutating func pickRoundTrip() -> UInt64 {
    kind.crossesBorder ? 10_000 + rng.next() % 30_000 : 200 + rng.next() % 800
  }

  private mutating func append(
    _ index: Int, _ conversation: Conversation, probe: Probe? = nil, roundTrip: UInt64,
    links: [ConversationBuilder.FollowUp]
  ) {
    let source = index % sources.count
    // The product stays far below the limit of 64 bits after validation.
    let delay = every * jitter / 100
    let start = (settings.startMicrosecond ?? 0) + UInt64(index) * every + (delay > 0 ? rng.next() % (delay + 1) : 0)
    var flow = ReadyFlow(
      name: kind.name, start: start, client: sources[source], server: targets[index % targets.count],
      clientPort: UInt16(ports[source]), roundTrip: roundTrip, conversation: conversation,
      clientSequence: UInt32(truncatingIfNeeded: rng.next()), serverSequence: UInt32(truncatingIfNeeded: rng.next()),
      clientIndex: settings.client)
    flow.probe = probe
    // Decoders give UDP port 51820 to WireGuard. A port returns only after 25,000 others.
    let next = ports[source] + 1 + links.count
    ports[source] = next > 65_000 ? 40_000 : next
    if ports[source] == 51820 { ports[source] += 1 }
    if case .flags = probe { flow.edited = true }
    flows.append(flow)
    for (offset, var next) in flow.followUps(links, port: conversation.serverPort).enumerated() {
      if next.client == flow.client, flow.clientIndex == nil { next.clientPort = flow.clientPort + UInt16(offset) + 1 }
      flows.append(next)
    }
  }
}

extension IncidentPlan {
  static let largestCount = 200_000

  /// Every flow in start order, and the labels without their times.
  func flows(seed: UInt64, profile: FlowProfile?) throws -> ([ReadyFlow], [IncidentLabel]) {
    guard (1...10_000).contains(incidents.count) else { throw FlowError("Give 1 to 10,000 incidents") }
    var hosts = IncidentHosts()
    var flows = [ReadyFlow]()
    var labels = [IncidentLabel]()
    for (place, item) in incidents.enumerated() {
      func fail(_ reason: String) -> FlowError { FlowError("Incident \(place + 1) (\(item.kind)): \(reason)") }
      guard let kind = IncidentKind.all.first(where: { $0.name == item.kind }) else {
        throw fail("unknown kind. See flows --incident-kinds")
      }
      let count = item.count ?? kind.count
      guard (kind.least...Self.largestCount).contains(count) else {
        throw fail("count must be \(kind.least) to \(Self.largestCount)")
      }
      guard item.startMicrosecond ?? 0 <= 1_000_000_000_000_000, item.everyMicroseconds ?? 0 <= FlowScript.longestWait,
        item.jitterPercent ?? 0 <= 100
      else { throw fail("starts are limited to 10^15 microseconds, waits to a day and jitter to 100 percent") }
      guard (1...1 << 30).contains(item.bytes ?? 1) else { throw fail("bytes must be 1 to 2^30") }
      guard item.bytes == nil || kind.bytes > 0 else { throw fail("this kind has no bytes") }
      guard item.port == nil || kind.portIsFree else { throw fail("this kind chooses its own ports") }
      if let named = item.protocol {
        guard kind.protocols.contains(named) else {
          throw fail(
            kind.protocols.isEmpty
              ? "this kind has no protocol to choose"
              : "protocol must be one of \(kind.protocols.joined(separator: ", "))")
        }
      }
      guard (1...count).contains(item.sources ?? 1), (1...count).contains(item.targets ?? 1) else {
        throw fail("sources and targets must be 1 to count")
      }
      let sources: [HostAddress]
      if let client = item.client {
        guard let profile, (0..<profile.clients).contains(client) else {
          throw fail("client must be the position of a client in the profile, from 0")
        }
        guard item.sources ?? 1 == 1 else { throw fail("a client is the only source") }
        sources = [FlowPlan.client(client, v6: false)]
      } else {
        sources = try hosts.take(item.sources ?? min(kind.sources, count), outside: kind.sourceIsOutside)
      }
      var targets: [HostAddress]
      var servicePort: UInt16?
      if let name = item.service {
        guard let profile, let index = profile.services.firstIndex(where: { $0.name == name }) else {
          throw fail("the profile has no service \(name)")
        }
        let service = profile.services[index]
        let wanted = item.targets ?? min(kind.targets, count, service.servers)
        guard wanted <= service.servers else { throw fail("\(name) has only \(service.servers) servers") }
        targets = (0..<wanted).map {
          FlowPlan.server($0, service: index, external: service.external ?? false, v6: false)
        }
        if kind.portIsFree { servicePort = try service.port ?? ProtocolCatalog.model(service.protocol).port }
      } else {
        targets = try hosts.take(item.targets ?? min(kind.targets, count), outside: kind.targetIsOutside)
      }
      // Each incident has its own generator, so a change to one cannot disturb the others.
      var mixer = FixtureRandom(seed: seed)
      let rng = FixtureRandom(seed: mixer.next() ^ UInt64(place + 1) &* 0x9e6c_63d0_876a_3f6b)
      var stage = IncidentStage(item, kind, sources: sources, targets: targets, rng: rng)
      stage.servicePort = servicePort
      for index in 0..<count { try kind.build(&stage, index) }
      for var flow in stage.flows {
        flow.incident = place + 1
        stage.sum("uploadBytes", flow.conversation.messages.reduce(0) { $0 + ($1.fromServer ? 0 : $1.content.count) })
        stage.sum("downloadBytes", flow.conversation.messages.reduce(0) { $0 + ($1.fromServer ? $1.content.count : 0) })
        flows.append(flow)
      }
      labels.append(IncidentLabel(place + 1, kind, measures: stage.measures))
      guard flows.count <= 1_000_000 else { throw FlowError("Incidents are limited to 1,000,000 flows") }
    }
    flows = flows.enumerated().sorted { ($0.element.start, $0.offset) < ($1.element.start, $1.offset) }.map(\.element)
    return (flows, labels)
  }
}
