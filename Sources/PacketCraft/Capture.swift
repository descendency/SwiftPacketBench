import Foundation

/// Classic little-endian Ethernet pcap with microsecond timestamps.
public struct Capture: Sendable {
  public static let snapshotLength: UInt32 = 65593
  public private(set) var data = Data()
  public private(set) var count = 0
  public private(set) var frameBytes = 0

  public init() {
    data.appendLE(UInt32(0xa1b2_c3d4))
    data.appendLE(UInt16(2))
    data.appendLE(UInt16(4))
    data.appendLE(UInt32(0))
    data.appendLE(UInt32(0))
    data.appendLE(Self.snapshotLength)
    data.appendLE(UInt32(1))
  }

  public mutating func append(_ frame: Frame6) throws { try append(raw: frame.bytes()) }

  public mutating func append(_ frame: Frame) throws {
    try append(raw: frame.bytes())
  }

  /// Supply an original length larger than the captured bytes to simulate truncation.
  public mutating func append(raw: Data, originalLength: Int? = nil, microseconds: UInt64? = nil)
    throws
  {
    guard raw.count <= Self.snapshotLength,
      let length = UInt32(exactly: originalLength ?? raw.count),
      length >= raw.count
    else { throw CraftError.invalidCaptureLength }
    let time = microseconds ?? UInt64(count)
    guard let seconds = UInt32(exactly: time / 1_000_000) else {
      throw CraftError.timestampOverflow
    }
    data.appendLE(seconds)
    data.appendLE(UInt32(time % 1_000_000))
    data.appendLE(UInt32(raw.count))
    data.appendLE(length)
    data.append(raw)
    count += 1
    frameBytes += raw.count
  }
}

extension Data {
  fileprivate mutating func appendLE<T: FixedWidthInteger>(_ value: T) {
    Swift.withUnsafeBytes(of: value.littleEndian) { append(contentsOf: $0) }
  }
}
