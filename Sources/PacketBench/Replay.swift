import BenchScenarios
import Foundation
import SwiftPacket

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// Benchmark an external PCAP against an untimed single-worker reference.
struct Replay: Encodable {
  struct Counts: Encodable, Equatable {
    let packets, frameBytes, flows, validNetwork, validTransport, datagrams, events: Int
    init(_ report: ParallelPipeline.Report) {
      packets = report.packets
      frameBytes = report.bytes
      flows = report.flows.count
      validNetwork = report.workers.reduce(0) { $0 + $1.validNetwork }
      validTransport = report.workers.reduce(0) { $0 + $1.validTransport }
      datagrams = report.workers.reduce(0) { $0 + $1.datagrams }
      events = report.workers.reduce(0) { $0 + $1.events }
    }
  }
  let captureSHA256: String
  let swiftPacketVersion: String
  let counts: Counts
  let batchSize, inFlight, warmups: Int
  let fused: Bool
  let series: [Series]

  static func run(_ values: [String]) async throws -> Self {
    guard let path = values.first else { throw UsageError("Expected a capture path") }
    let options = Array(values.dropFirst())
    var iter = options.makeIterator()
    while let flag = iter.next() {
      switch flag {
      case "--workers", "--batch-size", "--in-flight", "--repeat", "--warmup": _ = iter.next()
      case "--unfused", "--json": break
      default: throw UsageError("Unsupported replay argument \(flag)")
      }
    }
    let args = try Arguments(options)
    let data = try Data(contentsOf: URL(fileURLWithPath: path))
    let reader = try CaptureFileReader(data: data)
    var packets = 0
    var bytes = 0
    defer { reader.close() }
    for try await entry in reader.packets() {
      packets += 1
      bytes += entry.data.count
    }
    guard packets > 0 else { throw UsageError("Capture contains no packets") }
    func pass(_ config: ParallelPipeline.Configuration) async throws -> (
      ParallelPipeline.Report, UInt64
    ) {
      let pipeline = try ParallelPipeline(configuration: config)
      let start = DispatchTime.now().uptimeNanoseconds
      let input = try CaptureFileReader(data: data)
      defer { input.close() }
      let report = try await pipeline.run(source: input, transform: { $0 }, consume: { _, _ in })
      let elapsed = DispatchTime.now().uptimeNanoseconds - start
      guard report.packets == packets, report.bytes == bytes else { throw BenchError.totals }
      let evictions = report.workers.reduce(0) { $0 + $1.flowEvictions }
      guard evictions == 0 else { throw BenchError.flowEvictions(evictions) }
      return (report, elapsed)
    }
    var reference = ParallelPipeline.Configuration()
    reference.workers = 1
    let (baseline, _) = try await pass(reference)
    let counts = Counts(baseline)
    var samples = Array(repeating: [Sample](), count: args.workers.count)
    for round in 0..<(args.warmups + args.repeats) {
      for i in args.workers.indices {
        try Task.checkCancellation()
        let slot = (round + i) % args.workers.count
        var config = args.pipeline
        config.workers = args.workers[slot]
        let (report, elapsed) = try await pass(config)
        guard report.flows == baseline.flows else { throw BenchError.flows }
        guard Counts(report) == counts else { throw BenchError.totals }
        if round >= args.warmups { samples[slot].append(Sample(report, elapsed: elapsed)) }
      }
    }
    let series = args.workers.indices.map { i in
      Series(
        workers: args.workers[i], inFlight: args.inFlight(workers: args.workers[i]), samples: samples[i],
        summary: Distribution(times: samples[i].map(\.nanoseconds), packets: packets))
    }
    return Self(
      captureSHA256: SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined(),
      swiftPacketVersion: SwiftPacket.version, counts: counts, batchSize: args.pipeline.batchSize,
      inFlight: series.compactMap(\.inFlight).max() ?? 0, warmups: args.warmups, fused: args.pipeline.fused,
      series: series)
  }
}
