import Foundation
import PacketCraft
import SwiftPacket

/// A message decoded with a layout written from its published specification.
public struct SpecificationMessage: Encodable, Sendable {
  public let reverse: Bool
  public let offset: Int
  public let length: Int
  public var tacacs: TACACSPacket?
  public var sasl: SASLBuffer?
  /// An LDAP message sent before or outside the security layer.
  public var ldap: Data?
  public var referral: DFSReferral?
}

extension PacketList {
  /// Both complete half-streams of the indexed connection. The first direction is the indexed one.
  func halves(at index: Int) throws -> [Data] {
    guard let chunks = follow(index) else { throw CraftError.invalidFixture }
    return try [false, true].map { direction in
      var stream = Data()
      var ended = false
      for chunk in chunks where chunk.reverse == direction {
        guard !ended, chunk.gap == 0 else { throw CraftError.invalidFixture }
        stream.append(chunk.data)
        ended = chunk.end
      }
      return stream
    }
  }

  private func split(
    _ index: Int, _ next: (Data) throws -> (Int, (inout SpecificationMessage) -> Void)
  ) throws -> [SpecificationMessage] {
    var result = [SpecificationMessage]()
    for (stream, reverse) in zip(try halves(at: index), [false, true]) {
      var offset = 0
      while offset < stream.count {
        let (length, fill) = try next(Data(stream.dropFirst(offset)))
        guard length > 0 else { throw CraftError.invalidFixture }
        var message = SpecificationMessage(reverse: reverse, offset: offset, length: length)
        fill(&message)
        result.append(message)
        offset += length
      }
    }
    return result
  }

  /// RFC 8907. Bodies stay obfuscated without the shared secret.
  public func tacacs(at index: Int, secret: Data?) throws -> [SpecificationMessage] {
    try split(index) { bytes in
      let (packet, length) = try TACACSPacket.decode(bytes, secret: secret)
      return (length, { $0.tacacs = packet })
    }
  }

  /// LDAP with a SASL security layer. A buffer of 768 MB or more would be needed to look like BER.
  public func protectedLDAP(at index: Int) throws -> [SpecificationMessage] {
    try split(index) { bytes in
      if bytes.first == 0x30 {
        guard let message = LDAPMessage.parse(bytes) else { throw CraftError.invalidFixture }
        let wire = Data(bytes.prefix(message.bytesConsumed))
        return (wire.count, { $0.ldap = wire })
      }
      let (buffer, length) = try SASLBuffer.decode(bytes)
      return (length, { $0.sasl = buffer })
    }
  }

  /// MS-DFSC referral responses inside SMB2. Other SMB messages are skipped.
  public func referrals(at index: Int) throws -> [SpecificationMessage] {
    try split(index) { bytes in
      guard bytes.count >= 4, bytes[0] == 0 else { throw CraftError.invalidFixture }
      let length = 4 + bytes[1..<4].reduce(0) { $0 << 8 | Int($1) }
      guard length <= bytes.count else { throw CraftError.invalidFixture }
      let referral = try Self.referral(in: Data(bytes[4..<length]))
      return (length, { $0.referral = referral })
    }.filter { $0.referral != nil }
  }

  private static func referral(in message: Data) throws -> DFSReferral? {
    func number(_ place: Int, _ size: Int) -> Int {
      message[place..<place + size].reversed().reduce(0) { $0 << 8 | Int($1) }
    }
    var start = 0
    while message.count - start >= 64, message[start..<start + 4].elementsEqual([0xfe, 83, 77, 66]) {
      let isResponse = message[start + 16] & 1 != 0
      if isResponse, number(start + 12, 2) == 11, number(start + 8, 4) == 0, message.count - start >= 112,
        number(start + 68, 4) == Int(DFSReferral.controlCode)
      {
        let place = start + number(start + 96, 4)
        let size = number(start + 100, 4)
        guard place >= start + 112, size <= message.count - place else { throw CraftError.invalidFixture }
        return try DFSReferral.decode(Data(message[place..<place + size]))
      }
      let next = number(start + 20, 4)
      guard next >= 64, next <= message.count - start else { break }
      start += next
    }
    return nil
  }

  /// RFC 8446 records of the indexed connection, decrypted with a key log.
  public func tls13(at index: Int, keyLog: SSLKeyLog) throws -> [TLS13Stream.Record] {
    let streams = try halves(at: index)
    return try TLS13Stream.decrypt(client: streams[0], server: streams[1], keyLog: keyLog)
  }
}
