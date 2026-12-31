import Foundation
import PacketCraft

/// Little-endian bytes.
func le<T: FixedWidthInteger>(_ value: T) -> [UInt8] { withUnsafeBytes(of: value.littleEndian, Array.init) }

/// UTF-16, as Windows protocols write text.
func wide(_ text: String) -> [UInt8] { text.utf16.flatMap { le($0) } }

/// Values in the distinguished encoding of ASN.1.
enum DER {
  static func tlv(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
    switch body.count {
    case ..<128: [tag, UInt8(body.count)] + body
    case ..<256: [tag, 0x81, UInt8(body.count)] + body
    case ..<65536: [tag, 0x82] + be(UInt16(body.count)) + body
    default: [tag, 0x84] + be(UInt32(body.count)) + body
    }
  }
  static func sequence(_ parts: [UInt8]...) -> [UInt8] { tlv(0x30, parts.flatMap { $0 }) }
  /// An unsigned number, given by its bytes.
  static func integer(_ bytes: [UInt8]) -> [UInt8] {
    let bytes = Array(bytes.drop { $0 == 0 })
    return tlv(2, (bytes.first ?? 0x80) & 0x80 != 0 ? [0] + bytes : bytes)
  }
  static func integer(_ value: Int) -> [UInt8] {
    guard value < 0 else { return integer(be(UInt64(value))) }
    var bytes = be(Int64(value))[...]
    while bytes.count > 1, bytes.first == 0xff, bytes[bytes.startIndex + 1] & 0x80 != 0 { bytes.removeFirst() }
    return tlv(2, Array(bytes))
  }
  static func enumerated(_ value: Int) -> [UInt8] { [10] + integer(value).dropFirst() }
  static func text(_ text: String, _ tag: UInt8 = 4) -> [UInt8] { tlv(tag, Array(text.utf8)) }
  static func object(_ arcs: [UInt64]) -> [UInt8] {
    var body = [UInt8(arcs[0] * 40 + arcs[1])]
    for arc in arcs.dropFirst(2) {
      var groups = [UInt8(arc & 127)]
      var rest = arc >> 7
      while rest > 0 {
        groups.append(UInt8(rest & 127) | 128)
        rest >>= 7
      }
      body += groups.reversed()
    }
    return tlv(6, body)
  }
  /// An explicit context tag.
  static func context(_ number: UInt8, _ body: [UInt8]) -> [UInt8] { tlv(0xa0 | number, body) }
}
