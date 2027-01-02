import Foundation

/// Writes a generated stream to a PCAP file and its expected flows to JSON lines.
public enum FlowCapture {
  public struct Summary: Codable, Equatable, Sendable {
    public let flows, packets, frameBytes, peakOpenFlows: Int
    public let coverage: [BehaviourCoverage.Row]
    public var export: FlowExporter.Summary?
    public var attacks, harmlessIncidents: Int?
  }

  /// The first timestamp of every capture, 14 November 2023 at 22:13:20 UTC.
  public static let epochSeconds: UInt64 = 1_700_000_000

  /// Files must be new. Without a capture, the packets are only generated and counted.
  /// An exporter sees every packet and writes its messages and records to files of its own.
  public static func write(
    _ stream: FlowStream, to capture: URL?, truth: URL?, exporter: FlowExporter? = nil,
    export: URL? = nil, exportTruth: URL? = nil, labels: URL? = nil
  ) throws -> Summary {
    var stream = stream
    var exporter = exporter
    var messages = try export.map { try NewFile($0) }
    var records = try exportTruth.map { try NewFile($0) }
    var incidents = try labels.map { try NewFile($0) }
    var packets = try capture.map { try NewFile($0) }
    var flows = try truth.map { try NewFile($0) }
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    func little(_ value: UInt32) -> [UInt8] {
      [UInt8(value & 255), UInt8(value >> 8 & 255), UInt8(value >> 16 & 255), UInt8(value >> 24)]
    }
    // PCAP 2.4 with microseconds and Ethernet frames.
    let header = little(0xa1b2_c3d4) + [2, 0, 4, 0] + little(0) + little(0) + little(262_144) + little(1)
    try packets?.append(header)
    let isPlain = exporter?.settings.container == .messages
    if !isPlain { try messages?.append(header) }
    var flowCount = 0
    var bytes = 0
    func drain() throws {
      for flow in stream.finished {
        flowCount += 1
        if flows != nil { try flows?.append(Array(encoder.encode(flow)) + [10]) }
      }
      stream.finished.removeAll(keepingCapacity: true)
    }
    func write(_ packet: GeneratedPacket, to file: inout NewFile?) throws {
      let seconds = epochSeconds + packet.microsecond / 1_000_000
      guard let seconds = UInt32(exactly: seconds) else {
        throw FlowError("The capture passes the end of PCAP time in 2106")
      }
      try file?.append(
        little(seconds) + little(UInt32(packet.microsecond % 1_000_000))
          + little(UInt32(packet.bytes.count)) + little(UInt32(packet.originalLength)))
      try file?.append(packet.bytes)
    }
    func drainExport() throws {
      guard exporter != nil else { return }
      for packet in exporter!.output {
        if isPlain { try messages?.append(packet.bytes) } else { try write(packet, to: &messages) }
      }
      for record in exporter!.exported where records != nil {
        try records?.append(Array(encoder.encode(record)) + [10])
      }
      for record in exporter!.sampled where records != nil {
        try records?.append(Array(encoder.encode(record)) + [10])
      }
      exporter!.sampled.removeAll(keepingCapacity: true)
      exporter!.output.removeAll(keepingCapacity: true)
      exporter!.exported.removeAll(keepingCapacity: true)
    }
    while let packet = try stream.next() {
      try write(packet, to: &packets)
      bytes += packet.originalLength
      exporter?.observe(packet)
      try drainExport()
      if !stream.finished.isEmpty { try drain() }
    }
    try drain()
    try exporter?.finish()
    try drainExport()
    let found = stream.incidents
    for label in found where incidents != nil { try incidents?.append(Array(encoder.encode(label)) + [10]) }
    try incidents?.close()
    try messages?.close()
    try records?.close()
    try packets?.close()
    try flows?.close()
    var summary = Summary(
      flows: flowCount, packets: stream.packetCount, frameBytes: bytes,
      peakOpenFlows: stream.peakOpenFlows, coverage: stream.coverage.rows, export: exporter?.summary)
    if !found.isEmpty {
      summary.attacks = found.count { $0.isAttack }
      summary.harmlessIncidents = found.count { !$0.isAttack }
    }
    return summary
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
