import Foundation

/// Message bytes in which long runs stay a count until a packet needs them.
public struct Content: Equatable, Sendable {
  public enum Part: Equatable, Sendable {
    case bytes([UInt8])
    case fill(UInt8, Int)

    var count: Int {
      switch self {
      case .bytes(let bytes): bytes.count
      case .fill(_, let count): count
      }
    }
  }

  public private(set) var parts: [Part] = []
  public private(set) var count = 0

  public init() {}
  public init(_ bytes: some Sequence<UInt8>) { append(bytes) }
  public init(_ text: String) { append(text.utf8) }
  public init(fill byte: UInt8, count: Int) { append(fill: byte, count: count) }

  public mutating func append(_ bytes: some Sequence<UInt8>) {
    let bytes = Array(bytes)
    guard !bytes.isEmpty else { return }
    parts.append(.bytes(bytes))
    count += bytes.count
  }
  public mutating func append(_ text: String) { append(text.utf8) }
  public mutating func append(fill byte: UInt8, count: Int) {
    guard count > 0 else { return }
    parts.append(.fill(byte, count))
    self.count += count
  }
  public mutating func append(_ other: Content) {
    parts += other.parts
    count += other.count
  }
  public static func + (a: Content, b: Content) -> Content {
    var result = a
    result.append(b)
    return result
  }

  /// Adds one range of this content to `output`.
  func copy(from start: Int, count: Int, to output: inout [UInt8]) {
    var skip = start
    var left = count
    for part in parts where left > 0 {
      guard skip < part.count else {
        skip -= part.count
        continue
      }
      let size = min(left, part.count - skip)
      switch part {
      case .bytes(let bytes): output += bytes[skip..<skip + size]
      case .fill(let byte, _): output += repeatElement(byte, count: size)
      }
      skip = 0
      left -= size
    }
  }

  /// Part of this content, with long runs kept as counts.
  func slice(_ start: Int, _ size: Int) -> Content {
    var result = Content()
    var skip = start
    var left = size
    for part in parts where left > 0 {
      guard skip < part.count else {
        skip -= part.count
        continue
      }
      let taken = min(left, part.count - skip)
      switch part {
      case .bytes(let bytes): result.append(bytes[skip..<skip + taken])
      case .fill(let byte, _): result.append(fill: byte, count: taken)
      }
      skip = 0
      left -= taken
    }
    return result
  }

  public var bytes: [UInt8] {
    var result = [UInt8]()
    result.reserveCapacity(count)
    copy(from: 0, count: count, to: &result)
    return result
  }
}

/// Bytes that one side sends before waiting for the other.
public struct Message: Equatable, Sendable {
  public var fromServer: Bool
  public var content: Content
  /// Delay before sending, in addition to the network delay.
  public var pauseMicroseconds: UInt64
  /// Sizes of the first TCP segments. The rest uses full segments.
  public var segments: [Int]

  public init(fromServer: Bool, _ content: Content, pause: UInt64 = 0, segments: [Int] = []) {
    self.fromServer = fromServer
    self.content = content
    pauseMicroseconds = pause
    self.segments = segments
  }
}

/// What an analyzer should report for one request.
public struct ExpectedTransaction: Codable, Equatable, Sendable {
  public enum Outcome: String, Codable, Sendable { case ok, error, unanswered }
  /// The analyzer name, such as `http` or `dns`.
  public var kind: String
  public var request: String?
  public var response: String?
  public var outcome: Outcome
  /// Further values that a log should show, such as `cipher` or `ja3`.
  public var fields: [String: String]?

  public init(
    _ kind: String, request: String? = nil, response: String? = nil, _ outcome: Outcome,
    fields: [String: String]? = nil
  ) {
    self.kind = kind
    self.request = request
    self.response = response
    self.outcome = outcome
    self.fields = fields
  }
}

/// The application side of one connection, before addresses and packets exist.
public struct Conversation: Equatable, Sendable {
  public enum Transport: String, Codable, Sendable { case tcp, udp }
  public enum Ending: String, Codable, CaseIterable, Sendable {
    /// The client closes first.
    case closed
    case closedByServer
    case reset
    case resetByServer
    /// The server answers the first SYN with RST.
    case refused
    /// Nothing answers the SYN.
    case unanswered
    /// The connection stays open and goes quiet.
    case abandoned

    /// Whether the connection carries application data.
    public var connects: Bool { self != .refused && self != .unanswered }
  }

  public var transport: Transport
  public var serverPort: UInt16
  /// A port that the protocol fixes, such as 68 for DHCP. Otherwise the client uses any free port.
  public var clientPort: UInt16?
  public var messages: [Message] = []
  /// The client has another port from this message on, as QUIC allows.
  public var movesAt: Int?
  public var ending: Ending = .closed
  /// Quiet time with keep-alive probes, before this message or, after the last one, before the close.
  public var idle: UInt64 = 0
  public var idleBefore = 0
  public var transactions: [ExpectedTransaction] = []
  /// What an analyzer with the secrets of `keyLog` should report instead.
  public var decrypted: [ExpectedTransaction] = []
  /// Names from the protocol's behaviour list.
  public var behaviours: Set<String> = []
  /// The model that wrote the messages.
  public var `protocol`: String?
  /// Session secrets, as an endpoint would write them to a key log file.
  public var keyLog: [String] = []

  public init(_ transport: Transport, serverPort: UInt16) {
    self.transport = transport
    self.serverPort = serverPort
  }
}

/// Invalid input, with the reason to show to the user.
public struct FlowError: Error, Equatable, CustomStringConvertible {
  public let description: String
  public init(_ description: String) { self.description = description }
}
