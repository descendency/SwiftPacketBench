// Run all seven workloads in separate processes, keeping raw CLI reports alongside
// a Markdown table. Use a new directory so a previous baseline stays intact.
import Foundation

struct Report: Decodable {
  struct Series: Decodable {
    struct Summary: Decodable {
      let medianNanoseconds, packetsPerSecond: Double
      let p95Nanoseconds: UInt64
    }
    let workers: Int
    let summary: Summary
    let samples: [Sample]
  }
  struct Sample: Decodable { let nanoseconds: UInt64 }
  let schemaVersion, sessions, batchSize, inFlight, warmups, packets, flows: Int
  let preset, reader, swiftPacketVersion, build: String
  let fused, archive: Bool
  let series: [Series]
}

struct Failure: Error, CustomStringConvertible {
  let description: String
  init(_ message: String) { description = message }
}

func run(_ arguments: [String]) throws {
  guard arguments.count >= 2 else {
    throw Failure(
      "Usage: swift Tools/RunSuite.swift BENCH NEW_DIRECTORY [sessions] [--reader MODE] [--archive] [--unfused]"
    )
  }
  let executable = URL(fileURLWithPath: arguments[0])
  guard FileManager.default.isExecutableFile(atPath: executable.path) else {
    throw Failure("Expected an executable at \(executable.path)")
  }
  let directory = URL(fileURLWithPath: arguments[1], isDirectory: true)
  var options = Array(arguments.dropFirst(2))
  let sessions = options.first.flatMap(Int.init) ?? 4096
  if let first = options.first, Int(first) != nil { options.removeFirst() }
  guard (1...16000).contains(sessions) else { throw Failure("Use 1...16000 sessions") }
  var flags = options.makeIterator()
  var seen = Set<String>()
  while let flag = flags.next() {
    guard seen.insert(flag).inserted else { throw Failure("Duplicate option \(flag)") }
    switch flag {
    case "--archive", "--unfused": continue
    case "--reader":
      guard let reader = flags.next(), ["memory", "file", "dispatch", "next"].contains(reader)
      else {
        throw Failure("Expected memory, file, dispatch or next")
      }
    default: throw Failure("Unknown option \(flag)")
    }
  }
  try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
  let workers = [1, 2, 4, 6, 8]
  let repeats = 20
  var lines = [String]()
  for preset in ["baseline", "stress", "mixed", "conversations", "encrypted", "lan", "enterprise"] {
    let task = Process()
    let pipe = Pipe()
    task.executableURL = executable
    task.arguments =
      [
        "--" + preset, String(sessions), "--workers",
        workers.map(String.init).joined(separator: ","),
        "--warmup", "1", "--repeat", String(repeats), "--json",
      ] + options
    task.standardOutput = pipe
    try task.run()
    let bytes = pipe.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    guard task.terminationStatus == 0 else { throw Failure("Failed to run \(preset)") }
    let result = try JSONDecoder().decode(Report.self, from: bytes)
    guard result.build == "release" else { throw Failure("Use a release build") }
    guard result.schemaVersion == 1, result.preset == preset, result.sessions == sessions,
      result.series.map(\.workers) == workers, result.warmups == 1,
      result.series.allSatisfy({
        $0.samples.count == repeats && $0.samples.allSatisfy { $0.nanoseconds > 0 }
      })
    else { throw Failure("Unexpected report for \(preset)") }
    let name = preset + ".json"
    try bytes.write(to: directory.appendingPathComponent(name), options: .withoutOverwriting)
    if lines.isEmpty {
      lines = [
        "# SwiftPacket benchmark results", "",
        "SwiftPacket \(result.swiftPacketVersion), release build. Each worker count ran one verified warmup and \(repeats) measured passes of \(sessions) sessions.",
        "",
        "Reader \(result.reader) · archive \(result.archive) · fused \(result.fused) · batch size \(result.batchSize) · in flight up to \(result.inFlight)",
        "",
        "Rates use the median replay time. The p95 is the nearest-rank duration of a whole replay.",
        "",
        "| Workload | Frames | Flows | Workers | Median ms | p95 ms | Packets/s |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
      ]
    }
    for run in result.series {
      let median = String(format: "%.3f", run.summary.medianNanoseconds / 1e6)
      let p95 = String(format: "%.3f", Double(run.summary.p95Nanoseconds) / 1e6)
      let rate = String(format: "%.0f", run.summary.packetsPerSecond)
      lines.append(
        "| [\(preset)](\(name)) | \(result.packets) | \(result.flows) | \(run.workers) | \(median) | \(p95) | \(rate) |"
      )
    }
    print("Verified \(preset) and saved \(name)")
  }
  let summary = directory.appendingPathComponent("Summary.md")
  try Data((lines.joined(separator: "\n") + "\n").utf8).write(
    to: summary, options: .withoutOverwriting)
  print(summary.path)
}

do {
  try run(Array(CommandLine.arguments.dropFirst()))
} catch {
  FileHandle.standardError.write(Data("\(error)\n".utf8))
  exit(1)
}
