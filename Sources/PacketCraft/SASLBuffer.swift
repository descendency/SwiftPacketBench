import Foundation

/// One protected LDAP buffer. RFC 4422 section 3.7 defines the length prefix, RFC 4121 section 4.2.6.2
/// the Kerberos wrap token and MS-NLMP section 2.2.2.9.1 the NTLM signature.
public struct SASLBuffer: Codable, Sendable, Equatable {
  public enum Token: Codable, Sendable, Equatable {
    case kerberos(KerberosWrap)
    case ntlm(checksum: Data, sequence: UInt32, message: Data)
    case other(Data)
  }

  public struct KerberosWrap: Codable, Sendable, Equatable {
    public var flags: UInt8
    public var sequence: UInt64
    /// How far the body was rotated right after it was protected.
    public var rotation: UInt16
    /// The checksum size, or the filler size inside a sealed body.
    public var extraCount: UInt16
    /// Encrypted bytes in wire order. Present only when the message is sealed.
    public var ciphertext: Data?
    public var plaintext: Data?
    public var checksum: Data?

    public var isSealed: Bool { flags & 2 != 0 }

    public init(plaintext: Data, checksum: Data, sequence: UInt64, flags: UInt8 = 0, rotation: UInt16 = 0) {
      self.plaintext = plaintext
      self.checksum = checksum
      self.sequence = sequence
      self.flags = flags
      self.rotation = rotation
      extraCount = UInt16(truncatingIfNeeded: checksum.count)
    }

    fileprivate init(_ input: inout ByteReader) throws {
      flags = try input.integer()
      guard try input.integer(UInt8.self) == 0xff else { throw CraftError.invalidFixture }
      extraCount = try input.integer()
      rotation = try input.integer()
      sequence = try input.integer()
      let body = try input.take(input.remaining)
      if isSealed {
        ciphertext = body
        return
      }
      guard Int(extraCount) <= body.count else { throw CraftError.invalidFixture }
      let original = Self.rotate(body, by: body.isEmpty ? 0 : body.count - Int(rotation) % body.count)
      plaintext = Data(original.dropLast(Int(extraCount)))
      checksum = Data(original.suffix(Int(extraCount)))
    }

    /// Move the last bytes to the front.
    private static func rotate(_ data: Data, by count: Int) -> Data {
      guard !data.isEmpty else { return data }
      let shift = count % data.count
      return Data(data.suffix(shift)) + Data(data.dropLast(shift))
    }

    fileprivate func encoded() throws -> Data {
      let body: Data
      if isSealed {
        guard let ciphertext, plaintext == nil, checksum == nil else { throw CraftError.invalidFixture }
        body = ciphertext
      } else {
        guard let plaintext, let checksum, ciphertext == nil, checksum.count == Int(extraCount) else {
          throw CraftError.invalidFixture
        }
        body = Self.rotate(plaintext + checksum, by: Int(rotation))
      }
      return Data([5, 4, flags, 0xff] + be(extraCount) + be(rotation) + be(sequence)) + body
    }
  }

  public var token: Token

  public init(_ token: Token) { self.token = token }

  public static func decode(_ data: Data) throws -> (buffer: Self, byteCount: Int) {
    var outer = ByteReader(data)
    let length: UInt32 = try outer.integer()
    let token = try outer.take(Int(length))
    if token.starts(with: [5, 4]) {
      var input = ByteReader(token)
      _ = try input.take(2)
      return (Self(.kerberos(try KerberosWrap(&input))), outer.position)
    }
    if token.starts(with: [1, 0, 0, 0]) && token.count >= 16 {
      var input = ByteReader(token, littleEndian: true)
      _ = try input.take(4)
      let checksum = try input.take(8)
      let sequence: UInt32 = try input.integer()
      let message = try input.take(input.remaining)
      return (Self(.ntlm(checksum: checksum, sequence: sequence, message: message)), outer.position)
    }
    return (Self(.other(token)), outer.position)
  }

  public func encode() throws -> Data {
    let bytes: Data
    switch token {
    case .kerberos(let wrap): bytes = try wrap.encoded()
    case .ntlm(let checksum, let sequence, let message):
      guard checksum.count == 8 else { throw CraftError.invalidFixture }
      bytes = Data([1, 0, 0, 0]) + checksum + le(sequence) + message
    case .other(let data): bytes = data
    }
    guard let length = UInt32(exactly: bytes.count) else { throw CraftError.invalidFixture }
    return Data(be(length)) + bytes
  }
}
