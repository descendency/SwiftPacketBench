import Foundation
import SwiftPacket

/// Bounded capture stage. Finish writing before starting any benchmark.
struct Recording {
  let interface: String
  let filter: String
  let limit: Int
  let seconds: Int
  let destination: URL

  init(_ args: [String]) throws {
    guard args.count == 5, !args[0].isEmpty,
      !args[1].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
      let limit = Int(args[2]), (1...1_000_000).contains(limit),
      let duration = Int(args[3]), (1...3600).contains(duration), !args[4].isEmpty
    else {
      throw UsageError("Expected interface, quoted BPF, packet limit, seconds and new PCAP path")
    }
    interface = args[0]
    filter = args[1]
    self.limit = limit
    seconds = duration
    destination = URL(fileURLWithPath: args[4])
  }

  func run() async throws -> Int {
    let source = try LiveCapture(interface: interface, config: CaptureConfig(promiscuous: false))
    defer { source.close() }
    try source.setFilter(filter)
    return try await copy(source)
  }

  func copy(_ source: any ClosablePacketSource) async throws -> Int {
    let output = try CaptureFileWriter(
      url: destination, linkType: source.linkType,
      timestampPrecision: .nanosecond, exclusive: true)
    defer { output.close() }
    let deadline = ContinuousClock.now.advanced(by: .seconds(seconds))
    let timer = Task {
      try await Task.sleep(until: deadline, clock: .continuous)
      source.close()
    }
    defer { timer.cancel() }
    var count = 0
    for try await record in source.packets() {
      guard ContinuousClock.now < deadline else { break }
      try output.write(record)
      count += 1
      if count == limit { break }
    }
    try output.flush()
    try Task.checkCancellation()
    return count
  }
}
