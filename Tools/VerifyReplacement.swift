// Frozen against SwiftPacket 199a5b5. Run against installed binaries, with no
// access to the original benchmark targets. Never compare wall times in CI.
import Foundation

struct Measurement: Decodable {
  let group, name: String
  let fastest, median: Double
  let allocations: Double?
}

struct CheckFailed: Error, CustomStringConvertible {
  let description: String
  init(_ description: String) { self.description = description }
}

func require(_ ok: Bool, _ message: String) throws {
  guard ok else { throw CheckFailed(message) }
}

func run(_ tool: URL, _ args: [String], status: Int32 = 0) throws -> String {
  let task = Process()
  let pipe = Pipe()
  task.executableURL = tool
  task.arguments = args
  task.standardOutput = pipe
  if status != 0 { task.standardError = pipe }
  try task.run()
  let bytes = pipe.fileHandleForReading.readDataToEndOfFile()
  task.waitUntilExit()
  try require(
    task.terminationReason == .exit && task.terminationStatus == status,
    "\(tool.lastPathComponent) \(args) exited with \(task.terminationStatus), expected \(status)")
  return String(decoding: bytes, as: UTF8.self)
}

func verifyPacket(_ tool: URL) throws {
  _ = try run(tool, ["0"], status: 2)
  let text = try run(tool, ["2000"])
  let rows = text.split(separator: "\n").map(String.init)
  let labels = [
    "Packet.decode", "StackDecoder", "CapturedPacket.decoded", "StackDecoder CapturedPacket",
    "Packet.decode UDP", "StackDecoder UDP", "Packet.decode +UDP route", "StackDecoder +UDP route",
    "Packet.decode UDP route miss", "StackDecoder UDP route miss", "Packet.decode UDP route hit",
    "StackDecoder UDP route hit",
    "TCPReassembler many flows", "TCPConnectionAssembler flows", "IPDefragmenter many datagrams",
    "TCPReassembler.Engine flows", "StackDecoder+Engine flows", "HTTP + TLS engines flows",
    "StreamAssembler.Engine flows",
    "serializeLayers", "TCP checksum", "PcapFileReader", "CaptureFileReader",
    "CaptureFileReader (no copy)",
    "PcapFileReader +decode", "PcapFileReader borrowed", "CaptureFileReader +decode",
    "CaptureFileReader borrowed", "CaptureFileReader sync borrow",
  ]
  let times = rows.filter { $0.contains(" ns/packet") }
  try require(times.count == labels.count, "Missing packet measurements")
  for (row, label) in zip(times, labels) {
    let fields = row.components(separatedBy: " ns/packet")[0].split(separator: " ")
    try require(
      fields.dropLast().joined(separator: " ") == label && (Double(fields.last ?? "") ?? -1) >= 0,
      "Unexpected measurement: \(row)")
  }
  for token in [
    "StackDecoder speedup:", "HTTPStreamAssembler: 747 segments, 1044480 body bytes",
    "HTTPStreamAssembler.Engine: 1044480 body bytes",
  ] {
    try require(text.contains(token), "Missing \(token)")
  }
  try require(rows.filter { $0.contains("(500000 packets)") }.count == 8, "Capture reader counts")
  try require(
    rows.filter { $0.contains("(200000 packets)") }.count == 6 && text.contains("(50000 packets)"),
    "Flow counts")
  for decoder in ["Packet.decode", "StackDecoder"] {
    try require(
      rows.contains { $0.hasPrefix(decoder + " ") && $0.contains(" 1: ") },
      "Missing thread scaling for \(decoder)")
  }
  print(
    "Verified packet-bench, including \(times.count) per-packet timings, HTTP bodies and thread scaling"
  )
}

func verifyStages(_ tool: URL, directory: URL) throws {
  let inventory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .appendingPathComponent("StageInventory.tsv")
  var labels: [String: [String]] = [:]
  for line in try String(contentsOf: inventory, encoding: .utf8).split(separator: "\n").dropFirst()
  {
    let fields = line.split(separator: "\t")
    try require(fields.count == 3, "Malformed inventory")
    labels[String(fields[0]), default: []].append(fields.dropFirst().joined(separator: "\t"))
  }
  let profiles: [(String, [String])] = [
    ("default", []), ("decode", ["--decode"]), ("dispatch", ["--dispatch"]),
    ("streams", ["--streams"]),
    ("selection", ["--selection"]), ("tls", ["--tls"]), ("io", ["--io"]),
    ("scale", ["--scale"]), ("scale", ["--scale", "--large"]),
    ("parallel", ["--parallel"]), ("parallel", ["--parallel", "--large"]),
    ("native", ["--parallel", "--native"]),
  ]
  var count = 0
  for (index, profile) in profiles.enumerated() {
    let (key, options) = profile
    let report = directory.appendingPathComponent("\(index).json")
    let text = try run(tool, options + ["--quick", "--json", report.path])
    let rows = try JSONDecoder().decode([Measurement].self, from: Data(contentsOf: report))
    let observed = rows.map { $0.group + "\t" + $0.name }
    try require(observed == labels[key], "Stage inventory mismatch for \(options)")
    for row in rows {
      try require(
        row.fastest >= 0 && row.median >= row.fastest && (row.allocations ?? 0) >= 0,
        "Invalid timing for \(row.name)")
    }
    if key == "parallel" || key == "scale" {
      let expected =
        options.contains("--large")
        ? "Frames 100000, bytes 89486442, flows 3769, events 3443, datagrams 50"
        : "Frames 20000, bytes 15949378, flows 1479, events 1295, datagrams 22"
      try require(text.contains(expected), "Traffic changed for \(options)")
    }
    count += rows.count
  }
  try require(count == 222, "Expected 222 measurements across the stage profiles")
  _ = try run(tool, ["--parallel", "--soak", "--frames", "0"], status: 2)
  _ = try run(tool, ["--parallel", "--soak", "--queue-profile", "missing"], status: 2)
  let filtered = try run(tool, ["--quick", "--rounds", "2", "READ / PCAP, borrowed"])
  try require(
    filtered.contains("pcap, borrowed") && !filtered.contains("pcap, copied"),
    "Stage filter mismatch")
  print(
    "Verified \(count) stage results across \(profiles.count) configurations and the filtered run")
}

func verifyStorage(_ tool: URL, directory: URL) throws {
  let sustained = try run(tool, ["--parallel", "--sustain"])
  let order = sustained.split(separator: "\n").filter { $0.hasPrefix("Workers ") }.map {
    $0.split(separator: " ")[1]
  }
  try require(
    sustained.contains("Frames 1000000, bytes 923501880") && order == ["0", "4", "4", "0"],
    "Unexpected sustained run")
  let url = directory.appendingPathComponent("trace.json")
  let base = ["--parallel", "--soak", "--seconds", "1"]
  for args in [
    [],
    [
      "--analysis-only", "--workers-only", "--static", "--workers", "3", "--depth", "2", "--batch",
      "511",
    ],
    [
      "--continuous", "--prepare-next", "--write-ahead", "4", "--coalesce", "2", "--sliding",
      "--segment-passes", "3", "--destination", directory.path, "--queue-profile", url.path,
    ],
  ] {
    let log = try run(tool, base + args)
    let rows = log.split(separator: "\n").filter { $0.hasPrefix("Parallel ") }
    try require(
      rows.count == (args.isEmpty ? 2 : 1) && rows.allSatisfy { $0.contains(" missing 0 ") },
      "Missing packets during soak")
  }
  struct Trace: Decodable {
    let workerBusy: [UInt64]
    let windows: [[String: UInt64]]
  }
  let trace = try JSONDecoder().decode(Trace.self, from: Data(contentsOf: url))
  try require(trace.workerBusy.count == 4 && trace.windows.count >= 100, "Incomplete queue trace")
  try require(
    trace.windows.reduce(0) { $0 + ($1["busy"] ?? 0) } == trace.workerBusy.reduce(0, +),
    "Inconsistent queue trace")
  print("Verified sustained replay, serial and worker soaks, continuous rotation and queue trace")
}

do {
  let args = Array(CommandLine.arguments.dropFirst())
  try require(
    args.count == 1 || (args.count == 2 && args[1] == "--storage"),
    "Usage: swift Tools/VerifyReplacement.swift BIN_DIRECTORY [--storage]")
  let bin = URL(fileURLWithPath: args[0], isDirectory: true)
  let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
  defer { try? FileManager.default.removeItem(at: directory) }
  try verifyPacket(bin.appendingPathComponent("packet-bench"))
  let stage = bin.appendingPathComponent("stage-bench")
  try verifyStages(stage, directory: directory)
  if args.count == 2 { try verifyStorage(stage, directory: directory) }
} catch {
  FileHandle.standardError.write(Data("Verification failed: \(error)\n".utf8))
  exit(1)
}
