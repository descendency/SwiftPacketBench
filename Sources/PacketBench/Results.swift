import BenchScenarios
import Foundation
import SwiftPacket

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

struct Sample: Codable {
  let nanoseconds: UInt64
  let batches: Int
  let packetsByWorker: [Int]
  let peakQueuedBytes: Int
  let peakInFlight: Int
  let archiveStallNanoseconds: UInt64
  let admissionNanoseconds: UInt64
  let retireNanoseconds: UInt64
  let finalizeNanoseconds: UInt64

  init(_ report: ParallelPipeline.Report, elapsed: UInt64) {
    nanoseconds = elapsed
    batches = report.batches
    packetsByWorker = report.workers.map(\.packets)
    peakQueuedBytes = report.peakQueuedBytes
    peakInFlight = report.peakInFlight
    archiveStallNanoseconds = report.archiveStallNs
    admissionNanoseconds = report.admissionNs
    retireNanoseconds = report.retireNs
    finalizeNanoseconds = report.finalizeNs
  }
}

struct Distribution: Codable {
  let medianNanoseconds: Double
  let p95Nanoseconds: UInt64
  let packetsPerSecond: Double
  let nanosecondsPerPacket: Double

  init(times: [UInt64], packets: Int) {
    precondition(!times.isEmpty && packets > 0)
    let sorted = times.sorted()
    let n = sorted.count
    medianNanoseconds = (Double(sorted[(n - 1) / 2]) + Double(sorted[n / 2])) / 2
    p95Nanoseconds = sorted[(95 * n - 1) / 100]
    nanosecondsPerPacket = medianNanoseconds / Double(packets)
    packetsPerSecond = Double(packets) * 1e9 / max(1, medianNanoseconds)
  }
}

struct Series: Codable {
  let workers: Int
  /// Batches in flight, which follow the workers by default. Reports from before 0.35 lack it.
  let inFlight: Int?
  let samples: [Sample]
  let summary: Distribution
}

struct Results: Codable {
  let schemaVersion: Int
  let swiftPacketVersion: String
  let build: String
  let preset: String
  let reader: String
  let archive: Bool
  let sessions: Int
  let seed: UInt64?
  let profile: EnterpriseProfile?
  let captureSHA256: String
  let packets: Int
  let frameBytes: Int
  let flows: Int
  let datagrams: Int
  let httpMessages: Int
  let tlsEvents: Int
  let certificateEvents: Int
  let sshEvents: Int
  let batchSize: Int
  /// The largest number of any series.
  let inFlight: Int
  let fused: Bool
  let warmups: Int
  let series: [Series]

  static func run(_ args: Arguments) async throws -> Self {
    let workload = try args.preset.workload(args.sessions, seed: args.seed, profile: args.profile)
    let temporary = try args.reader != .memory && args.destination == nil ? TemporaryCapture() : nil
    defer { temporary?.remove() }
    let destination = args.destination ?? temporary?.url
    if let destination {
      try workload.capture.data.write(to: destination, options: .withoutOverwriting)
    }
    let digest = SHA256.hash(data: workload.capture.data).map { String(format: "%02x", $0) }
      .joined()
    var samples = Array(repeating: [Sample](), count: args.workers.count)
    var flowCount = 0
    var datagrams = 0
    for pass in 0..<(args.warmups + args.repeats) {
      // Rotate which configuration runs first so a fixed worker count does
      // not always see the coldest caches or the same position in each round.
      for position in args.workers.indices {
        try Task.checkCancellation()
        let index = (pass + position) % args.workers.count
        var config = args.pipeline
        config.workers = args.workers[index]
        let report: ParallelPipeline.Report
        let elapsed: UInt64
        if args.reader == .memory {
          (report, elapsed) = try await workload.measure(
            configuration: config, archive: args.archive)
        } else {
          guard let destination else { throw BenchError.usage }
          config.nativeDispatch = args.reader == .dispatch
          (report, elapsed) = try await workload.measure(
            replayingFile: destination,
            libpcap: args.reader != .file, configuration: config, archive: args.archive)
        }
        flowCount = report.flows.count
        datagrams = report.workers.reduce(0) { $0 + $1.datagrams }
        if pass >= args.warmups {
          samples[index].append(Sample(report, elapsed: elapsed))
        }
      }
    }
    if let url = args.truth {
      struct Manifest: Encodable {
        let schemaVersion: Int
        let seed: UInt64
        let profile: EnterpriseProfile
        let captureSHA256: String
        let flows: [ExpectedFlow]
      }
      let encoder = JSONEncoder()
      encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
      let manifest = Manifest(
        schemaVersion: 1, seed: args.seed, profile: args.profile, captureSHA256: digest,
        flows: workload.expectedFlows)
      try encoder.encode(manifest).write(to: url, options: .withoutOverwriting)
    }
    let series = args.workers.indices.map { index in
      Series(
        workers: args.workers[index], inFlight: args.inFlight(workers: args.workers[index]),
        samples: samples[index],
        summary: Distribution(
          times: samples[index].map(\.nanoseconds), packets: workload.capture.count))
    }
    #if DEBUG
      let build = "debug"
    #else
      let build = "release"
    #endif
    return Self(
      schemaVersion: 1, swiftPacketVersion: SwiftPacket.version, build: build,
      preset: args.preset.rawValue, reader: args.reader.rawValue, archive: args.archive,
      sessions: args.sessions, seed: args.preset == .enterprise ? args.seed : nil,
      profile: args.preset == .enterprise ? args.profile : nil,
      captureSHA256: digest,
      packets: workload.capture.count, frameBytes: workload.capture.frameBytes,
      flows: flowCount, datagrams: datagrams, httpMessages: workload.events.count,
      tlsEvents: workload.tlsEvents, certificateEvents: workload.certificateEvents,
      sshEvents: workload.sshEvents, batchSize: args.pipeline.batchSize,
      inFlight: series.compactMap(\.inFlight).max() ?? 0, fused: args.pipeline.fused, warmups: args.warmups,
      series: series)
  }

  func render(json: Bool) throws -> String {
    if json {
      return try jsonString(self)
    }
    var lines = [
      "SwiftPacket \(swiftPacketVersion) | \(build) | \(reader) | archive \(archive) | \(preset) | \(sessions) sessions",
      "Verified \(packets) frames, \(frameBytes) bytes, \(flows) flows, \(datagrams) reassembled datagrams",
      "\(httpMessages) HTTP messages, \(tlsEvents) TLS events (\(certificateEvents) chains), \(sshEvents) SSH events",
      "Batch size \(batchSize) | fused \(fused) | warmups \(warmups)",
    ]
    for run in series {
      let summary = run.summary
      let median = String(format: "%.3f", summary.medianNanoseconds / 1e6)
      let p95 = String(format: "%.3f", Double(summary.p95Nanoseconds) / 1e6)
      lines.append(
        "Workers \(run.workers) | in flight \(run.inFlight ?? inFlight) | runs \(run.samples.count) | median \(median) ms | p95 \(p95) ms | \(Int(summary.packetsPerSecond)) packets/s"
      )
    }
    return lines.joined(separator: "\n")
  }
}

func jsonString(_ value: some Encodable) throws -> String {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .prettyPrinted]
  return String(decoding: try encoder.encode(value), as: UTF8.self)
}
