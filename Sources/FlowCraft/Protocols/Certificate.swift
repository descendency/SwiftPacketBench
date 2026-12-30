import Foundation
import PacketCraft

/// An X.509 version 3 certificate with a valid layout. Its signature proves nothing.
struct Certificate {
  enum Key: Sendable { case rsa(Int), p256, p384, ed25519 }
  enum Name { case dns(String), address([UInt8]) }

  var subject: String
  var issuer: String
  var key = Key.p256
  var names: [Name] = []
  /// Years after 2000.
  var years = 23...33
  var authority = false

  private static func tlv(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
    switch body.count {
    case ..<128: [tag, UInt8(body.count)] + body
    case ..<256: [tag, 0x81, UInt8(body.count)] + body
    default: [tag, 0x82] + be(UInt16(body.count)) + body
    }
  }
  private static func sequence(_ parts: [UInt8]...) -> [UInt8] { tlv(0x30, parts.flatMap { $0 }) }
  private static func integer(_ bytes: [UInt8]) -> [UInt8] {
    let bytes = Array(bytes.drop { $0 == 0 })
    return tlv(2, (bytes.first ?? 0x80) & 0x80 != 0 ? [0] + bytes : bytes)
  }
  private static func bits(_ bytes: [UInt8]) -> [UInt8] { tlv(3, [0] + bytes) }
  private static func object(_ bytes: [UInt8]) -> [UInt8] { tlv(6, bytes) }
  private static func common(_ name: String) -> [UInt8] {
    sequence(tlv(0x31, sequence(object([0x55, 4, 3]), tlv(0x0c, Array(name.utf8)))))
  }
  private static func date(_ year: Int) -> [UInt8] {
    tlv(0x17, Array("\(year < 10 ? "0" : "")\(year)0101000000Z".utf8))
  }

  static let rsa: [UInt8] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1]

  /// Signatures of the size and layout that the algorithm gives.
  static func signature(_ key: Key, _ rng: inout FixtureRandom) -> [UInt8] {
    switch key {
    case .rsa(let bits): rng.bytes(bits / 8)
    case .p256: sequence(integer(rng.bytes(32)), integer(rng.bytes(32)))
    case .p384: sequence(integer(rng.bytes(48)), integer(rng.bytes(48)))
    case .ed25519: rng.bytes(64)
    }
  }

  func encoded(_ rng: inout FixtureRandom) -> [UInt8] {
    let public_: [UInt8]
    let algorithm: [UInt8]
    switch key {
    case .rsa(let size):
      public_ = Self.sequence(
        Self.sequence(Self.object(Self.rsa + [1]), [5, 0]),
        Self.bits(Self.sequence(Self.integer(PublicKey.integer(bits: size, &rng)), Self.integer([1, 0, 1]))))
      algorithm = Self.sequence(Self.object(Self.rsa + [11]), [5, 0])
    case .p256, .p384:
      let small = if case .p256 = key { true } else { false }
      public_ = Self.sequence(
        Self.sequence(
          Self.object([0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]),
          Self.object(small ? [0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7] : [0x2b, 0x81, 4, 0, 0x22])),
        Self.bits(small ? PublicKey.p256(&rng) : PublicKey.p384(&rng)))
      algorithm = Self.sequence(Self.object([0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, small ? 2 : 3]))
    case .ed25519:
      algorithm = Self.sequence(Self.object([0x2b, 0x65, 0x70]))
      public_ = Self.sequence(algorithm, Self.bits(rng.bytes(32)))
    }
    func ext(_ id: UInt8, critical: Bool = false, _ body: [UInt8]) -> [UInt8] {
      Self.sequence(Self.object([0x55, 0x1d, id]), critical ? [1, 1, 0xff] : [], Self.tlv(4, body))
    }
    var extensions = ext(0x13, critical: true, Self.sequence(authority ? [1, 1, 0xff] : []))
    extensions += ext(0x0f, critical: true, authority ? [3, 2, 1, 6] : [3, 2, 7, 0x80])
    if !names.isEmpty {
      let list = names.flatMap { name in
        switch name {
        case .dns(let text): Self.tlv(0x82, Array(text.utf8))
        case .address(let bytes): Self.tlv(0x87, bytes)
        }
      }
      extensions += ext(0x11, Self.sequence(list))
    }
    if !authority {
      // TLS server authentication.
      extensions += ext(0x25, Self.sequence(Self.object([0x2b, 6, 1, 5, 5, 7, 3, 1])))
    }
    let body = Self.sequence(
      [0xa0, 3, 2, 1, 2], Self.integer([0x4d] + rng.bytes(15)), algorithm, Self.common(issuer),
      Self.sequence(Self.date(years.lowerBound), Self.date(years.upperBound)), Self.common(subject),
      public_, Self.tlv(0xa3, Self.sequence(extensions)))
    return Self.sequence(body, algorithm, Self.bits(Self.signature(key, &rng)))
  }
}
