import BenchScenarios
import Foundation
import SwiftPacket

enum Preset: String, CaseIterable {
  case baseline, stress, mixed, conversations, encrypted, lan, enterprise

  func workload(_ sessions: Int, seed: UInt64 = 1, profile: EnterpriseProfile = .init()) throws
    -> Workload
  {
    let scenario: Scenario
    switch self {
    case .enterprise:
      return try Workload(enterpriseSessions: sessions, seed: seed, profile: profile)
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
  var profile = EnterpriseProfile()
  var seed: UInt64 = 1
  var truth: URL?
  var destination: URL?
  var json = false
  var repeats = 1
  var warmups = 0
  var workers = [ParallelPipeline.Configuration().workers]
  var pipeline = ParallelPipeline.Configuration()
  /// How many batches are in flight with a number of workers, if the caller did not set it.
  func inFlight(workers: Int) -> Int {
    var pipeline = pipeline
    pipeline.workers = workers
    return pipeline.inFlight
  }

  static let usage = """
    Usage: swift-packet-bench [preset] [options] [sessions] [new.pcap]

           swift-packet-bench interfaces
           swift-packet-bench record INTERFACE "BPF" MAX_PACKETS SECONDS new.pcap
           swift-packet-bench replay file.pcap [--workers LIST] [--repeat N] [--warmup N]
               [--batch-size N] [--in-flight N] [--unfused] (JSON output)
           swift-packet-bench flows --profile FILE --count N [--script FILE] [--seed N]
               [--truth new.jsonl] [--json] [new.pcap]
               [--exporter FILE [--export new.pcap] [--export-truth new.jsonl]]
               [--incidents FILE [--labels new.jsonl]] (labelled attacks and look-alikes)
           swift-packet-bench flows --script FILE --packets (list the packets to edit)
           swift-packet-bench flows --protocols (list protocols and their cases)
           swift-packet-bench flows --incident-kinds (list incidents and their ATT&CK techniques)
           swift-packet-bench coverage flows.pcap flows.jsonl [--json] (share of the generated
               behaviours that SwiftPacket decodes)
           swift-packet-bench decoders flows.pcap flows.jsonl [--protocols LIST] [--repeat N]
               [--export export.pcap] [--json] (speed of the decoder of each protocol)
           swift-packet-bench calibrate conn.log new-profile.json [--client ADDRESS]...
               [--least-percent N] [--json] (a profile with the measured mix of a Zeek log)
           swift-packet-bench merge first.pcap second.pcap [more.pcap ...] new.pcapng
           swift-packet-bench inspect file.pcap [command ...]
           swift-packet-bench compare before.json after.json [--max-slowdown PERCENT] [--json]

    Presets: \(Preset.allCases.map { "--" + $0.rawValue }.joined(separator: " "))
    Default: baseline with 4096 sessions (1...16000).

    --profile PATH      Enterprise service mix and timing JSON.
    --seed N            Enterprise fixture seed (UInt64, default 1).
    --truth PATH        Write verified enterprise flow expectations to new JSON.
    --archive           Time writing and syncing a verified temporary pcap.
    --reader MODE       memory (default), file, dispatch or next. File modes
                        use a temporary pcap when no output path is given.
    --workers 1,2,4     Compare distinct worker counts (1...64, default 4).
    --batch-size N      Packets per batch (1...65536, default 2048).
    --in-flight N       Maximum outstanding batches (1...64, default twice the workers, at least 4).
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
      case "--profile":
        guard let path = arguments.next() else { throw UsageError("--profile requires a path") }
        profile = try JSONDecoder().decode(
          EnterpriseProfile.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
      case "--seed":
        guard let text = arguments.next(), let value = UInt64(text) else {
          throw UsageError("--seed requires an unsigned 64-bit integer")
        }
        seed = value
      case "--truth":
        guard let path = arguments.next(), !path.isEmpty else {
          throw UsageError("--truth requires a path")
        }
        truth = URL(fileURLWithPath: path)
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
    if preset != .enterprise
      && (truth != nil || seen.contains("--seed") || seen.contains("--profile"))
    {
      throw UsageError("--profile, --seed and --truth require --enterprise")
    }
    guard positional.count <= 2 else { throw UsageError("Too many positional arguments") }
    if let first = positional.first { sessions = try number(first, 1...16000, "sessions") }
    if positional.count == 2 { destination = URL(fileURLWithPath: positional[1]) }
    if let truth, truth.standardizedFileURL == destination?.standardizedFileURL {
      throw UsageError("Use distinct paths for capture and truth")
    }
  }
}
