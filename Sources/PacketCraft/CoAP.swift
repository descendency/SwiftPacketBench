import Foundation

/// CoAP GET with a two-byte token, one short Uri-Path and a piggybacked Content response.
public struct CoAPRead: DatagramFixture {
  public let port: UInt16 = 5683
  public var id: UInt16
  public var path: String
  public var content: Data

  public init(id: UInt16, path: String = "temperature", content: Data = Data("21.5".utf8)) {
    self.id = id
    self.path = path
    self.content = content
  }

  public static func header() throws -> MessageLayout {
    try MessageLayout([
      .bits([("version", 2), ("type", 2), ("tokenLength", 4)]),
      .integer("code", bytes: 1), .integer("messageID", bytes: 2), .bytes("body"),
    ])
  }

  private func message(reply: Bool) throws -> Data {
    guard (1...12).contains(path.utf8.count), !path.contains("/"), !content.isEmpty else {
      throw CraftError.invalidFixture
    }
    var body = Data(be(id))
    if reply {
      body.append(0xc0)  // Content-Format 0 (text/plain), encoded as a zero-length integer.
      body.append(0xff)
      body.append(content)
    } else {
      body.append(0xb0 | UInt8(path.utf8.count))
      body.append(contentsOf: path.utf8)
    }
    return try Self.header().encode([
      "version": .integer(1), "type": .integer(reply ? 2 : 0),
      "tokenLength": .integer(2), "code": .integer(reply ? 69 : 1),
      "messageID": .integer(UInt64(id)), "body": .bytes(body),
    ])
  }

  public func request(clientPort: UInt16?) throws -> Data { try message(reply: false) }
  public func response(clientPort: UInt16?) throws -> Data? { try message(reply: true) }
}
