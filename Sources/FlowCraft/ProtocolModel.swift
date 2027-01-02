import Foundation
import PacketCraft

/// Something that a protocol can do, whether or not this package generates it.
public struct Behaviour: Hashable, Sendable {
  public let name: String
  /// The document that defines it.
  public let source: String
}

/// One kind of request with its answer.
public struct ProtocolCase: Sendable {
  public let name: String
  /// Relative frequency in weighted profiles. These are estimates, not measurements.
  public let weight: UInt64
  /// Nothing can follow on the same connection.
  public let endsConnection: Bool

  init(_ name: String, _ weight: UInt64, ends: Bool = false) {
    self.name = name
    self.weight = weight
    endsConnection = ends
  }
}

/// The exchanges and known behaviours of one protocol.
public protocol ProtocolModel: Sendable {
  var name: String { get }
  var port: UInt16 { get }
  var transport: Conversation.Transport { get }
  var cases: [ProtocolCase] { get }
  /// Empty while the protocol has only a basic sample exchange.
  var behaviours: [Behaviour] { get }
  /// The clients of a profile take turns, since each has only one of its ports, and use IPv4.
  var hasFixedClientPort: Bool { get }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws
}

extension ProtocolModel {
  public var hasFixedClientPort: Bool { false }
}

/// Collects the exchanges of one connection.
public struct ConversationBuilder {
  let model: any ProtocolModel
  public internal(set) var conversation: Conversation
  /// A connection that this one causes, such as DNS over TCP after a truncated answer.
  struct FollowUp {
    /// The connection starts when this message has arrived.
    var message: Int
    var conversation: Conversation
    /// Keep the server port of the conversation instead of the port of the service.
    var ownPort = false
    /// The server connects from this port to the client, at the port of the conversation.
    var fromServerPort: UInt16?
  }
  var followUps: [FollowUp] = []
  /// Messages that will travel inside TLS.
  private var secured: [Message]?
  public private(set) var isFinished = false
  var rng: FixtureRandom
  let client, server: String
  let shape: FlowProfile.Shape
  /// The host name of the server, if a lookup or a certificate must agree with it.
  var site: String?
  /// Set while a connection is fitted to measured totals.
  var fit: Fit?
  let roundTrip: UInt64
  /// Exchanges so far, for names that must differ.
  private(set) var turn = 0
  private var think: UInt64 = 0

  init(
    _ model: any ProtocolModel, rng: FixtureRandom, client: String, server: String,
    shape: FlowProfile.Shape, roundTrip: UInt64 = 500
  ) {
    self.model = model
    self.rng = rng
    self.client = client
    self.server = server
    self.shape = shape
    self.roundTrip = roundTrip
    conversation = Conversation(model.transport, serverPort: model.port)
    conversation.protocol = model.name
  }

  mutating func add(_ index: Int) throws {
    precondition(!isFinished)
    think = turn == 0 ? 0 : shape.thinkMicroseconds.sample(&rng)
    let before = conversation.messages.count
    try model.build(index, &self)
    if before < conversation.messages.count {
      conversation.messages[before].pauseMicroseconds += think
    }
    isFinished = model.cases[index].endsConnection
    turn += 1
  }

  mutating func send(_ message: Message) {
    if secured != nil { secured!.append(message) } else { conversation.messages.append(message) }
  }
  mutating func client(_ content: Content, pause: UInt64 = 0) {
    send(Message(fromServer: false, content, pause: pause))
  }
  mutating func server(_ content: Content, pause: UInt64 = 0) {
    send(Message(fromServer: true, content, pause: pause))
  }
  /// Without the secrets, a monitor sees no transactions inside TLS. With them, a handshake can
  /// tell more, as `opened` says.
  mutating func expect(_ transaction: ExpectedTransaction, opened: ExpectedTransaction? = nil) {
    if secured == nil { conversation.transactions.append(transaction) }
    conversation.decrypted.append(opened ?? transaction)
  }
  /// A transaction that only the secrets show.
  mutating func expectInside(_ transaction: ExpectedTransaction) { conversation.decrypted.append(transaction) }
  var isSecured: Bool { secured != nil }
  /// Position of the latest message, for follow-up connections.
  var lastMessage: Int { (secured ?? conversation.messages).count - 1 }

  /// Continues the connection inside TLS, with the messages that `body` sends.
  mutating func secure(_ options: TLSOptions, _ body: (inout Self) throws -> Void) throws {
    let earlier = followUps.count
    secured = []
    try body(&self)
    var options = options
    options.script = secured
    secured = nil
    let behaviours = conversation.behaviours
    let places = try TLSSession.write(options, &self)
    conversation.behaviours = behaviours
    for index in earlier..<followUps.count { followUps[index].message = places[followUps[index].message] }
  }

  /// A separate connection between the same hosts, with its own messages.
  mutating func other(
    _ name: String, port: UInt16, _ body: (inout Self) throws -> Void
  ) rethrows -> Conversation {
    var other = ConversationBuilder(
      model, rng: rng, client: client, server: server, shape: shape, roundTrip: roundTrip)
    other.conversation = Conversation(.tcp, serverPort: port)
    other.conversation.protocol = name
    try body(&other)
    rng = other.rng
    return other.conversation
  }

  /// How long a connection takes from its first packet to its last.
  func duration(_ conversation: Conversation, roundTrip: UInt64? = nil) -> UInt64 {
    var packets = FlowPackets(
      conversation, start: 0, roundTrip: roundTrip ?? self.roundTrip, segmentSize: client.contains(":") ? 1440 : 1460,
      clientSequence: 0, serverSequence: 0)
    var last: UInt64 = 0
    while let step = packets.next() { last = step.time }
    return last
  }
  mutating func cover(_ names: String...) { conversation.behaviours.formUnion(names) }
  mutating func cover(_ names: [String]) { conversation.behaviours.formUnion(names) }
  mutating func logKey(_ line: String) { conversation.keyLog.append(line) }

  /// For models whose cases hold a whole connection.
  mutating func exchanges() -> Int { Int(shape.exchanges.sample(&rng)) }
  mutating func pause() -> UInt64 { shape.thinkMicroseconds.sample(&rng) }
  mutating func upSize() -> Int { fit?.nextUp() ?? Int(shape.up.sample(&rng)) }
  mutating func downSize() -> Int { fit?.nextDown() ?? Int(shape.down.sample(&rng)) }
  mutating func pick<T>(_ items: [T]) -> T { items[Int(rng.next() % UInt64(items.count))] }
  mutating func number(_ range: Range<UInt64>) -> UInt64 {
    range.lowerBound + rng.next() % UInt64(range.count)
  }
}

/// Every protocol that a profile or script can name.
public enum ProtocolCatalog {
  public static let models: [any ProtocolModel] =
    [HTTPModel(), DNSModel(), DNSModel(transport: .tcp), TLSModel(), SSHModel(),
      SMTPModel(), IMAPModel(), POP3Model(), FTPModel(), SMBModel(), LDAPModel(),
      KerberosModel(), KerberosModel(transport: .udp), TACACSModel(),
      HTTP2Model(), HTTP2Model(secure: true), QUICModel(),
      RedisModel(), MySQLModel(), PostgresModel(),
      NTPModel(), SyslogModel(), SyslogModel(transport: .tcp), SIPModel(), SIPModel(transport: .tcp), DHCPModel(),
      TelnetModel(), RloginModel(), RSHModel(),
      PortMapperModel(), PortMapperModel(transport: .tcp), MountModel(), NFSModel(), NFSModel(transport: .udp),
      NetBIOSNameModel(), NetBIOSDatagramModel(), NetBIOSSessionModel(), IdentModel(), FingerModel(),
      BitTorrentModel(), BitTorrentDHTModel(), BitTorrentTrackerModel(), GnutellaModel(), NCPModel(),
      RDPModel(), RDPEUDPModel(),
      MQTTModel(), RFBModel(), IRCModel(), XMPPModel(), XMPPModel(betweenServers: true),
      OCSPModel(), ProgramModel(),
      RADIUSModel(), RADIUSModel(accounting: true), SNMPModel(), SNMPModel(traps: true),
      BGPModel(), ModbusModel(), CoAPModel(),
      DNP3Model(), DNP3Model(transport: .udp),
      OpaqueModel(), OpaqueModel(transport: .udp)]

  private static let byName = Dictionary(uniqueKeysWithValues: models.map { ($0.name, $0) })

  public static func model(_ name: String) throws -> any ProtocolModel {
    guard let model = byName[name] else {
      throw FlowError(
        "Unknown protocol \(name). Choose \(byName.keys.sorted().joined(separator: ", "))")
    }
    return model
  }
}

/// The share of known protocol behaviours in a set of flows.
public struct BehaviourCoverage: Sendable {
  private var seen: [String: [String: Int]] = [:]
  private var flows: [String: Int] = [:]

  public init() {}

  mutating func note(_ protocolName: String, _ behaviours: Set<String>) {
    flows[protocolName, default: 0] += 1
    for name in behaviours { seen[protocolName, default: [:]][name, default: 0] += 1 }
  }

  public struct Row: Codable, Equatable, Sendable {
    public let `protocol`: String
    public let flows: Int
    public let known, covered: Int
    /// Nil until the protocol has a behaviour list.
    public let percent: Double?
    public let missing: [String]
  }

  public var rows: [Row] {
    flows.keys.sorted().map { name in
      let known =
        name == NetworkPath.coverageName
        ? NetworkPath.behaviours.map(\.name)
        : name == ExportSettings.coverageName
        ? ExportSettings.behaviours.map(\.name)
        : (try? ProtocolCatalog.model(name).behaviours.map(\.name)) ?? []
      let missing = known.filter { seen[name]?[$0] == nil }
      let covered = known.count - missing.count
      return Row(
        protocol: name, flows: flows[name] ?? 0, known: known.count, covered: covered,
        percent: known.isEmpty
          ? nil : (Double(covered) * 1000 / Double(known.count)).rounded() / 10,
        missing: missing)
    }
  }
}
