import BenchScenarios
import Foundation
import SwiftPacket

enum Preset: String, CaseIterable {
  case baseline, stress, mixed, conversations, encrypted, lan

  func workload(_ sessions: Int) throws -> Workload {
    let scenario: Scenario
    switch self {
    case .lan: return try Workload(leases: sessions, vlan: 37)
    case .baseline: scenario = Scenario()
    case .stress: scenario = .stress
    case .mixed: scenario = .mixed
    case .conversations: scenario = .conversations
    case .encrypted: scenario = .encrypted
    }
    return try Workload(sessions: sessions, scenario: scenario)
  }
}

struct UsageError: Error, CustomStringConvertible {
  var description: String
  init(_ message: String) { description = message }
}

enum Reader: String {
  case memory, file, dispatch, next
}

struct Arguments {
  var archive = false
  var reader: Reader = .memory
  var preset: Preset = .baseline
  var sessions = 4096
  var destination: URL?
  var json = false
  var repeats = 1
  var warmups = 0
  var workers = [ParallelPipeline.Configuration().workers]
  var pipeline = ParallelPipeline.Configuration()

  static let usage = """
    Usage: swift-packet-bench [preset] [options] [sessions] [new.pcap]

           swift-packet-bench compare before.json after.json [--max-slowdown PERCENT] [--json]

    Presets: \(Preset.allCases.map { "--" + $0.rawValue }.joined(separator: " "))
    Default: baseline with 4096 sessions (1...16000).

    --archive           Time writing and syncing a verified temporary pcap.
    --reader MODE       memory (default), file, dispatch or next. File modes
                        use a temporary pcap when no output path is given.
    --workers 1,2,4     Compare distinct worker counts (1...64, default 4).
    --batch-size N      Packets per batch (1...65536, default 2048).
    --in-flight N       Maximum outstanding batches (1...64, default 4).
    --unfused           Use separate decoding and monitoring.
    --warmup N          Verified passes to discard per configuration (0...100).
    --repeat N          Verified measured passes per configuration (1...1000).
    --json              Emit one JSON document on stdout, diagnostics on stderr.
    --help, -h          Show this help.

    Comparison checks the change in median duration for each worker count.
    Exit 3 if any increase exceeds the optional percentage limit.

    Generate once and verify every pass. An optional capture path must be new.
    """

  init(_ values: [String]) throws {
    var arguments = values.makeIterator()
    var positional: [String] = []
    var seen = Set<String>()
    var options = true
    func number(_ text: String?, _ range: ClosedRange<Int>, _ name: String) throws -> Int {
      guard let text, let value = Int(text), range.contains(value) else {
        throw UsageError("\(name) requires an integer in \(range)")
      }
      return value
    }
    while let argument = arguments.next() {
      if options && argument == "--" {
        options = false
        continue
      }
      guard options && argument.hasPrefix("-") else {
        positional.append(argument)
        continue
      }
      guard seen.insert(argument).inserted else { throw UsageError("Duplicate option \(argument)") }
      if argument.hasPrefix("--"), let choice = Preset(rawValue: String(argument.dropFirst(2))) {
        guard seen.insert("preset").inserted else { throw UsageError("Choose one preset") }
        preset = choice
        continue
      }
      switch argument {
      case "--archive": archive = true
      case "--reader":
        guard let value = arguments.next(), let mode = Reader(rawValue: value) else {
          throw UsageError("--reader requires memory, file, dispatch or next")
        }
        reader = mode
      case "--json": json = true
      case "--unfused": pipeline.fused = false
      case "--repeat": repeats = try number(arguments.next(), 1...1000, argument)
      case "--warmup": warmups = try number(arguments.next(), 0...100, argument)
      case "--in-flight": pipeline.inFlight = try number(arguments.next(), 1...64, argument)
      case "--batch-size": pipeline.batchSize = try number(arguments.next(), 1...65536, argument)
      case "--workers":
        let list = (arguments.next() ?? "").split(separator: ",", omittingEmptySubsequences: false)
        workers = try list.map { try number(String($0), 1...64, argument) }
        guard !workers.isEmpty, Set(workers).count == workers.count else {
          throw UsageError("--workers requires distinct worker counts")
        }
      default: throw UsageError("Unknown option \(argument)")
      }
    }
    guard positional.count <= 2 else { throw UsageError("Too many positional arguments") }
    if let first = positional.first { sessions = try number(first, 1...16000, "sessions") }
    if positional.count == 2 { destination = URL(fileURLWithPath: positional[1]) }
  }
}
