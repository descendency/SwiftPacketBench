import Foundation

/// Reads bounded integers and byte strings, and rejects anything past the end.
struct ByteReader {
  private let bytes: [UInt8]
  private(set) var position = 0
  let littleEndian: Bool

  init(_ data: Data, littleEndian: Bool = false) {
    bytes = [UInt8](data)
    self.littleEndian = littleEndian
  }

  var remaining: Int { bytes.count - position }

  mutating func integer<T: FixedWidthInteger & UnsignedInteger>(_: T.Type = T.self) throws -> T {
    let size = T.bitWidth / 8
    let part = [UInt8](try take(size))
    return (littleEndian ? part.reversed() : part).reduce(T(0)) { ($0 << 8 as T) | T($1) }
  }

  mutating func take(_ count: Int) throws -> Data {
    guard count >= 0, count <= remaining else { throw CraftError.invalidFixture }
    defer { position += count }
    return Data(bytes[position..<position + count])
  }
}

/// The bytes of an integer in little-endian order.
func le<T: FixedWidthInteger>(_ value: T) -> Data {
  withUnsafeBytes(of: value.littleEndian) { Data($0) }
}
