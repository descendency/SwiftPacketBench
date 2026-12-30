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
  func build(_ index: Int, _ out: inout ConversationBuilder) throws
}

/// Collects the exchanges of one connection.
public struct ConversationBuilder {
  let model: any ProtocolModel
  public internal(set) var conversation: Conversation
  /// Connections that this one causes, such as DNS over TCP after a truncated answer.
  /// Each starts when the client has received the numbered message.
  var followUps: [(message: Int, conversation: Conversation)] = []
  public private(set) var isFinished = false
  var rng: FixtureRandom
  let client, server: String
  let shape: FlowProfile.Shape
  /// Exchanges so far, for names that must differ.
  private(set) var turn = 0
  private var think: UInt64 = 0

  init(
    _ model: any ProtocolModel, rng: FixtureRandom, client: String, server: String,
    shape: FlowProfile.Shape
  ) {
    self.model = model
    self.rng = rng
    self.client = client
    self.server = server
    self.shape = shape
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

  mutating func client(_ content: Content, pause: UInt64 = 0) {
    conversation.messages.append(Message(fromServer: false, content, pause: pause))
  }
  mutating func server(_ content: Content, pause: UInt64 = 0) {
    conversation.messages.append(Message(fromServer: true, content, pause: pause))
  }
  mutating func expect(_ transaction: ExpectedTransaction) {
    conversation.transactions.append(transaction)
  }
  mutating func cover(_ names: String...) { conversation.behaviours.formUnion(names) }
  mutating func cover(_ names: [String]) { conversation.behaviours.formUnion(names) }
  mutating func logKey(_ line: String) { conversation.keyLog.append(line) }

  /// For models whose cases hold a whole connection.
  mutating func exchanges() -> Int { Int(shape.exchanges.sample(&rng)) }
  mutating func pause() -> UInt64 { shape.thinkMicroseconds.sample(&rng) }
  mutating func upSize() -> Int { Int(shape.up.sample(&rng)) }
  mutating func downSize() -> Int { Int(shape.down.sample(&rng)) }
  mutating func pick<T>(_ items: [T]) -> T { items[Int(rng.next() % UInt64(items.count))] }
  mutating func number(_ range: Range<UInt64>) -> UInt64 {
    range.lowerBound + rng.next() % UInt64(range.count)
  }
}

/// Every protocol that a profile or script can name.
public enum ProtocolCatalog {
  public static let models: [any ProtocolModel] =
    [HTTPModel(), DNSModel(), DNSModel(transport: .tcp), TLSModel(), SSHModel(), OpaqueModel(), OpaqueModel(transport: .udp)]
    + SampleModel.all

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
      let known = (try? ProtocolCatalog.model(name).behaviours.map(\.name)) ?? []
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
