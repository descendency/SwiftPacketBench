import Foundation

/// Writes a generated stream to a PCAP file and its expected flows to JSON lines.
public enum FlowCapture {
  public struct Summary: Codable, Equatable, Sendable {
    public let flows, packets, frameBytes, peakOpenFlows: Int
    public let coverage: [BehaviourCoverage.Row]
  }

  /// The first timestamp of every capture, 14 November 2023 at 22:13:20 UTC.
  public static let epochSeconds: UInt64 = 1_700_000_000

  /// Files must be new. Without a capture, the packets are only generated and counted.
  public static func write(_ stream: FlowStream, to capture: URL?, truth: URL?) throws -> Summary {
    var stream = stream
    var packets = try capture.map { try NewFile($0) }
    var flows = try truth.map { try NewFile($0) }
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    func little(_ value: UInt32) -> [UInt8] {
      [UInt8(value & 255), UInt8(value >> 8 & 255), UInt8(value >> 16 & 255), UInt8(value >> 24)]
    }
    // PCAP 2.4 with microseconds and Ethernet frames.
    try packets?.append(
      little(0xa1b2_c3d4) + [2, 0, 4, 0] + little(0) + little(0) + little(262_144) + little(1))
    var flowCount = 0
    var bytes = 0
    func drain() throws {
      for flow in stream.finished {
        flowCount += 1
        if flows != nil { try flows?.append(Array(encoder.encode(flow)) + [10]) }
      }
      stream.finished.removeAll(keepingCapacity: true)
    }
    while let packet = try stream.next() {
      let seconds = epochSeconds + packet.microsecond / 1_000_000
      guard let seconds = UInt32(exactly: seconds) else {
        throw FlowError("The capture passes the end of PCAP time in 2106")
      }
      try packets?.append(
        little(seconds) + little(UInt32(packet.microsecond % 1_000_000))
          + little(UInt32(packet.bytes.count)) + little(UInt32(packet.originalLength)))
      try packets?.append(packet.bytes)
      bytes += packet.originalLength
      if !stream.finished.isEmpty { try drain() }
    }
    try drain()
    try packets?.close()
    try flows?.close()
    return Summary(
      flows: flowCount, packets: stream.packetCount, frameBytes: bytes,
      peakOpenFlows: stream.peakOpenFlows, coverage: stream.coverage.rows)
  }

  private struct NewFile {
    private let handle: FileHandle
    private var buffer = [UInt8]()

    init(_ url: URL) throws {
      do { try Data().write(to: url, options: .withoutOverwriting) } catch {
        throw FlowError("Cannot create \(url.path). Choose a new file in an existing folder")
      }
      handle = try FileHandle(forWritingTo: url)
      buffer.reserveCapacity(1 << 20)
    }
    mutating func append(_ bytes: [UInt8]) throws {
      buffer += bytes
      if buffer.count >= 1 << 20 { try flush() }
    }
    private mutating func flush() throws {
      try handle.write(contentsOf: buffer)
      buffer.removeAll(keepingCapacity: true)
    }
    mutating func close() throws {
      try flush()
      try handle.close()
    }
  }
}
