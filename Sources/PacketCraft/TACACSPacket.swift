import Foundation

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// A TACACS+ packet, written from RFC 8907 sections 4 to 7.
public struct TACACSPacket: Codable, Sendable, Equatable {
  public enum Kind: String, Codable, Sendable, CaseIterable {
    case authenticationStart, authenticationReply, authenticationContinue
    case authorizationRequest, authorizationReply, accountingRequest, accountingReply
    /// A body whose shared secret was not supplied.
    case obfuscated
  }

  public var version: UInt8
  public var sequence: UInt8
  public var flags: UInt8
  public var session: UInt32
  public var kind: Kind
  /// The packet type, needed when the body is obfuscated.
  public var type: UInt8
  /// Integers other than lengths and counts, which are derived.
  public var values: [String: UInt8]
  /// Named byte strings. Text encoding depends on the field.
  public var texts: [String: Data]
  /// Attribute and value pairs, such as `service=shell`.
  public var arguments: [Data]

  public init(
    _ kind: Kind, sequence: UInt8, session: UInt32, version: UInt8 = 0xc0, flags: UInt8 = 0,
    values: [String: UInt8] = [:], texts: [String: Data] = [:], arguments: [Data] = []
  ) {
    self.kind = kind
    self.sequence = sequence
    self.session = session
    self.version = version
    self.flags = flags
    self.values = values
    self.texts = texts
    self.arguments = arguments
    type = Self.layouts[kind]?.type ?? 1
  }

  private enum Item {
    case value(String), length(String), wideLength(String), count
  }
  private struct Layout {
    let type: UInt8
    let fixed: [Item]
    let texts: [String]
  }

  private static let layouts: [Kind: Layout] = {
    let who: [Item] = [.length("user"), .length("port"), .length("rem_addr")]
    let how: [Item] = ["authen_method", "priv_lvl", "authen_type", "authen_service"].map(Item.value)
    let message: [Item] = [.wideLength("server_msg"), .wideLength("data")]
    let origin = ["user", "port", "rem_addr"]
    return [
      .authenticationStart: Layout(
        type: 1, fixed: [.value("action")] + how.dropFirst() + who + [.length("data")],
        texts: origin + ["data"]),
      .authenticationReply: Layout(
        type: 1, fixed: [.value("status"), .value("flags")] + message, texts: ["server_msg", "data"]),
      .authenticationContinue: Layout(
        type: 1, fixed: [.wideLength("user_msg"), .wideLength("data"), .value("flags")],
        texts: ["user_msg", "data"]),
      .authorizationRequest: Layout(type: 2, fixed: how + who + [.count], texts: origin),
      .authorizationReply: Layout(
        type: 2, fixed: [.value("status"), .count] + message, texts: ["server_msg", "data"]),
      .accountingRequest: Layout(
        type: 3, fixed: [.value("flags")] + how + who + [.count], texts: origin),
      .accountingReply: Layout(
        type: 3, fixed: message + [.value("status")], texts: ["server_msg", "data"]),
    ]
  }()

  /// Servers send even sequence numbers. A session starts with sequence number 1.
  private static func kind(type: UInt8, sequence: UInt8) throws -> Kind {
    let reply = sequence % 2 == 0
    switch type {
    case 1: return reply ? .authenticationReply : sequence == 1 ? .authenticationStart : .authenticationContinue
    case 2: return reply ? .authorizationReply : .authorizationRequest
    case 3: return reply ? .accountingReply : .accountingRequest
    default: throw CraftError.invalidFixture
    }
  }

  private var isClear: Bool { flags & 1 != 0 }

  /// Section 4.5. The same operation hides and reveals a body.
  private func masked(_ body: Data, secret: Data) -> Data {
    let seed = Data(be(session)) + secret + Data([version, sequence])
    var pad = Data()
    var last = Data()
    while pad.count < body.count {
      last = Data(Insecure.MD5.hash(data: seed + last))
      pad += last
    }
    return Data(zip(body, pad).map { $0 ^ $1 })
  }

  /// Read one packet from the start of a stream. A wrong secret fails the length check.
  public static func decode(_ data: Data, secret: Data? = nil) throws -> (packet: Self, byteCount: Int) {
    var header = ByteReader(data)
    let version: UInt8 = try header.integer()
    let type: UInt8 = try header.integer()
    let sequence: UInt8 = try header.integer()
    let flags: UInt8 = try header.integer()
    let session: UInt32 = try header.integer()
    let length: UInt32 = try header.integer()
    guard version >> 4 == 0xc, sequence > 0 else { throw CraftError.invalidFixture }
    let body = try header.take(Int(length))
    let kind = try kind(type: type, sequence: sequence)
    var packet = Self(kind, sequence: sequence, session: session, version: version, flags: flags)
    if packet.isClear {
      try packet.read(body)
    } else if let secret {
      try packet.read(packet.masked(body, secret: secret))
    } else {
      packet.kind = .obfuscated
      packet.type = type
      packet.texts["body"] = body
    }
    return (packet, header.position)
  }

  private mutating func read(_ body: Data) throws {
    guard let layout = Self.layouts[kind] else { throw CraftError.invalidFixture }
    var input = ByteReader(body)
    var lengths = [String: Int]()
    var count = 0
    for item in layout.fixed {
      switch item {
      case .value(let name): values[name] = try input.integer()
      case .length(let name): lengths[name] = Int(try input.integer(UInt8.self))
      case .wideLength(let name): lengths[name] = Int(try input.integer(UInt16.self))
      case .count: count = Int(try input.integer(UInt8.self))
      }
    }
    let sizes = try input.take(count)
    for name in layout.texts { texts[name] = try input.take(lengths[name] ?? 0) }
    arguments = try sizes.map { try input.take(Int($0)) }
    // Packets whose parts do not fill the body must be discarded.
    guard input.remaining == 0 else { throw CraftError.invalidFixture }
  }

  public func encode(secret: Data? = nil) throws -> Data {
    var body = Data()
    if kind == .obfuscated {
      guard let hidden = texts["body"], !isClear else { throw CraftError.invalidFixture }
      body = hidden
    } else {
      guard let layout = Self.layouts[kind], type == layout.type,
        try Self.kind(type: type, sequence: sequence) == kind,
        Set(texts.keys).isSubset(of: layout.texts)
      else { throw CraftError.invalidFixture }
      var known = Set<String>()
      var counted = false
      for item in layout.fixed {
        switch item {
        case .value(let name):
          known.insert(name)
          body.append(values[name] ?? 0)
        case .length(let name):
          guard let size = UInt8(exactly: texts[name]?.count ?? 0) else { throw CraftError.invalidFixture }
          body.append(size)
        case .wideLength(let name):
          guard let size = UInt16(exactly: texts[name]?.count ?? 0) else { throw CraftError.invalidFixture }
          body += be(size)
        case .count:
          guard let count = UInt8(exactly: arguments.count) else { throw CraftError.invalidFixture }
          counted = true
          body.append(count)
        }
      }
      guard Set(values.keys).isSubset(of: known), counted || arguments.isEmpty else {
        throw CraftError.invalidFixture
      }
      for argument in arguments {
        guard let size = UInt8(exactly: argument.count) else { throw CraftError.invalidFixture }
        body.append(size)
      }
      for name in layout.texts { body += texts[name] ?? Data() }
      for argument in arguments { body += argument }
      if !isClear {
        guard let secret else { throw CraftError.invalidFixture }
        body = masked(body, secret: secret)
      }
    }
    return Data([version, type, sequence, flags] + be(session) + be(UInt32(body.count))) + body
  }
}
