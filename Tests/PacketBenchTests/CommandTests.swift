import BenchScenarios
import FlowCraft
import Foundation
import SwiftPacket
import Testing

@testable import PacketBench

@Test func summaryStatistics() {
  let even = Distribution(times: [40, 10, 20, 21], packets: 2)
  #expect(even.medianNanoseconds == 20.5)
  #expect(even.p95Nanoseconds == 40)
  #expect(even.nanosecondsPerPacket == 10.25)
  let odd = Distribution(times: [500, 300, 200], packets: 3)
  #expect(odd.medianNanoseconds == 300)
  #expect(odd.packetsPerSecond == 10_000_000)
  #expect(Distribution(times: Array(1...20), packets: 1).p95Nanoseconds == 19)
}

@Test func invalidArguments() {
  for args in [
    ["0"], ["16001"], ["--workers"], ["--workers", "1,1"],
    ["--workers", "2,,4"], ["--workers", "65"], ["--repeat", "0"],
    ["--warmup", "101"], ["--batch-size", "0"], ["--in-flight", "0"],
    ["--mixed", "--stress"], ["--json", "--json"], ["--extra"], ["1", "file", "2"],
  ] {
    #expect(throws: UsageError.self) { try Arguments(args) }
  }
}

@Test func repeatedReplay() async throws {
  let args = try Arguments([
    "--conversations", "12", "--repeat", "2", "--workers", "2,1", "--warmup", "1",
    "--batch-size", "17", "--in-flight", "2", "--unfused", "--json",
  ])
  let results = try await Results.run(args)
  let json = try results.render(json: true)
  let read = try JSONDecoder().decode(Results.self, from: Data(json.utf8))
  #expect(read.series.map(\.workers) == [2, 1])
  #expect(read.captureSHA256.count == 64)
  #expect(!read.fused && read.batchSize == 17 && read.inFlight == 2)
  #expect(read.tlsEvents == 8 && read.sshEvents == 16 && read.httpMessages == 8)
  for run in read.series {
    #expect(run.samples.count == 2)
    for sample in run.samples {
      #expect(sample.packetsByWorker.count == run.workers)
      #expect(sample.packetsByWorker.reduce(0, +) == read.packets)
      #expect(sample.nanoseconds > 0)
    }
  }
}

@Test func compareReports() async throws {
  let run = try await Results.run(Arguments(["--workers", "1,2", "--repeat", "3", "4"]))
  let encoded = try JSONEncoder().encode(run)
  let original = try #require(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
  func modified(_ durations: [Int], _ changes: [String: Any] = [:]) throws -> Results {
    var object = original
    var all = try #require(original["series"] as? [[String: Any]])
    var samples = try #require(all[0]["samples"] as? [[String: Any]])
    for i in durations.indices { samples[i]["nanoseconds"] = durations[i] }
    all[0]["samples"] = samples
    object["series"] = all
    for (field, value) in changes { object[field] = value }
    return try JSONDecoder().decode(
      Results.self, from: JSONSerialization.data(withJSONObject: object))
  }
  let before = try modified([100, 90, 300])
  let after = try modified([110, 500, 100], ["swiftPacketVersion": "next"])
  let comparison = try Comparison(before, after, limit: 10)
  #expect(!comparison.failed)
  #expect(comparison.changes.map(\.slowdownPercent) == [10, 0])
  #expect(try Comparison(before, after, limit: 9.99).failed)
  #expect(try !Comparison(after, before, limit: 0).failed)
  #expect(try comparison.render(json: false).contains("+10.00%"))
  #expect(try comparison.render(json: true).contains("next"))
  for (key, value) in [
    "archive": true, "reader": "file", "build": "other", "batchSize": 1, "sessions": 6,
    "preset": "mixed",
    "schemaVersion": 2, "warmups": 1, "flows": 0,
    "captureSHA256": String(repeating: "b", count: 64),
    "inFlight": 3, "fused": false,
  ] as [String: Any] {
    let incompatible = try modified([], [key: value])
    #expect(throws: ReportError.self) { try Comparison(before, incompatible) }
  }
  let zero = try modified([0])
  #expect(throws: ReportError.self) { try Comparison(before, zero) }
}

@Test func comparisonArguments() throws {
  for values in [
    ["a"], ["a", "b", "--max-slowdown"], ["a", "b", "--json", "--json"], ["a", "b", "--extra"],
  ] {
    #expect(throws: UsageError.self) { try CompareArguments(values) }
  }
  for invalid in ["-1", "NaN", "infinity", "10%"] {
    #expect(throws: UsageError.self) {
      try CompareArguments(["a", "b", "--max-slowdown", invalid])
    }
  }
  let options = try CompareArguments(["a", "b", "--json", "--max-slowdown", "12.5"])
  #expect(options.limit == 12.5 && options.json)
}

@Test(arguments: ["file", "dispatch", "next"])
func offlineReaders(mode: String) async throws {
  let memory = try await Results.run(Arguments(["--stress", "12"]))
  let file = try await Results.run(
    Arguments([
      "--stress", "12", "--reader", mode,
      "--workers", "1,4", "--batch-size", "7", "--in-flight", "2", "--repeat", "2",
    ]))
  #expect(file.reader == mode)
  #expect(file.captureSHA256 == memory.captureSHA256)
  #expect(file.frameBytes == memory.frameBytes)
  #expect(file.datagrams == 2)
  #expect(try file.checkedMedians().count == 2)
}

@Test func fileExport() async throws {
  let output = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: output) }
  let options = try Arguments(["--lan", "3", output.path, "--reader", "file"])
  _ = try await Results.run(options)
  let bytes = try Data(contentsOf: output)
  let expectedBytes = 24 + 18 * 16 + 2 * 1476 + 770
  #expect(bytes.count == expectedBytes)
  await #expect(throws: (any Error).self) { try await Results.run(options) }
  #expect(try Data(contentsOf: output) == bytes)
  #expect(throws: UsageError.self) { try Arguments(["--reader", "missing"]) }
}

@Test(arguments: ["memory", "file", "dispatch", "next"])
func archiveReplay(mode: String) async throws {
  let archived = try await Results.run(
    Arguments([
      "--stress", "17", "--reader", mode,
      "--workers", "1,3", "--archive", "--repeat", "2", "--batch-size", "13",
    ]))
  #expect(archived.archive)
  #expect(archived.datagrams == 2)
  #expect(try archived.checkedMedians().count == 2)
  for sample in archived.series.flatMap(\.samples) {
    #expect(sample.archiveStallNanoseconds <= sample.retireNanoseconds)
  }
}

@Test func enterpriseExport() async throws {
  let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
  defer { try? FileManager.default.removeItem(at: root) }
  let manifest = root.appendingPathComponent("truth.json")
  let capture = root.appendingPathComponent("office.pcap")
  let options = try Arguments([
    "--enterprise", "5", "--seed", "0", "--truth", manifest.path, capture.path,
  ])
  let result = try await Results.run(options)
  let json = try JSONSerialization.jsonObject(with: Data(contentsOf: manifest)) as? [String: Any]
  #expect(json?["captureSHA256"] as? String == result.captureSHA256)
  #expect(json?["seed"] as? Int == 0)
  #expect((json?["flows"] as? [Any])?.count == 10)
  #expect(try result.checkedMedians().count == 1)
  for args in [
    ["--seed", "1"], ["--enterprise", "--seed", "-1"], ["--truth", "a"],
    ["--enterprise", "--truth", "a", "1", "a"],
  ] {
    #expect(throws: UsageError.self) { try Arguments(args) }
  }
}

@Test func externalReplay() async throws {
  let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: url) }
  let expected = try await Results.run(Arguments(["--enterprise", "9", url.path]))
  let replay = try await Replay.run([
    url.path, "--workers", "1,3", "--batch-size", "7",
    "--repeat", "2", "--warmup", "1", "--unfused",
  ])
  #expect(replay.counts.flows == 18)
  #expect(replay.counts.packets == expected.packets)
  #expect(replay.captureSHA256 == expected.captureSHA256)
  #expect(replay.series.map { $0.samples.count } == [2, 2])
  await #expect(throws: UsageError.self) { try await Replay.run([url.path, "--archive"]) }
}

@Test func interactiveCaptureReport() async throws {
  let fixture = try Preset.enterprise.workload(9)
  let list = try await PacketList(data: fixture.capture.data)
  let report = CaptureReport(list)
  #expect(report.buckets.reduce(0) { $0 + $1.bytes } == fixture.capture.frameBytes)
  #expect(report.buckets.reduce(0) { $0 + $1.packets } == fixture.capture.count)
  #expect(report.latencyMS["TCP"]?.count == 9)
  let html = try report.html()
  #expect(html.contains("Traffic overview"))
  #expect(!html.contains("example.test"))
  let empty = CaptureReport(try list.filter("port 9999"))
  #expect(empty.packets == 0 && empty.durationMS == 0)
}

@Test func boundedRecorder() async throws {
  let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: file) }
  let recording = try Recording(["lo0", "udp", "3", "10", file.path])
  let input = try Preset.enterprise.workload(4).capture.data
  let reader = try CaptureFileReader(data: input)
  defer { reader.close() }
  let n = try await recording.copy(reader)
  #expect(n == 3)
  let list = try await PacketList(data: Data(contentsOf: file))
  let original = try await PacketList(data: input)
  #expect(list.entries.map(\.record) == original.entries.prefix(3).map(\.record))
  await #expect(throws: (any Error).self) { try await recording.copy(reader) }
  #expect(throws: UsageError.self) { try Recording(["lo0", "", "3", "1", file.path]) }
  #expect(throws: UsageError.self) { try Recording(["lo0", "udp", "0", "1", file.path]) }
}

@Test func inspectorBindingsAndStreams() async throws {
  var profile = EnterpriseProfile()
  profile.services = [.redis]
  let workload = try Workload(enterpriseSessions: 2, profile: profile)
  let packets = try await PacketList(data: workload.capture.data)
  var inspector = Inspector(packets)
  _ = try inspector.execute("filter tcp port 6379")
  let index = try #require(inspector.selected.entries.first?.index)
  let chunks = try #require(inspector.selected.follow(index))
  #expect(chunks.filter { !$0.reverse }.flatMap { $0.data } == Array("*1\r\n$4\r\nPING\r\n".utf8))
  #expect(chunks.filter { $0.reverse }.flatMap { $0.data } == Array("+PONG\r\n".utf8))
  #expect(chunks.filter(\.end).count == 2)
  #expect(chunks.allSatisfy { $0.gap == 0 })
  #expect(try inspector.execute("follow \(index)").contains("sequence"))
  #expect(throws: UsageError.self) { try inspector.execute("bind ip 256 DNS") }
  #expect(throws: UsageError.self) { try inspector.execute("bind udp 123 NoSuchLayer") }
  let ids = inspector.selected.entries.map(\.index)
  _ = try inspector.execute("bind tcp 6379 DNS")
  #expect(inspector.selected.entries.map(\.index) == ids)
  #expect(inspector.selected.audit().exact < ids.count)
  _ = try inspector.execute("bindings-reset")
  #expect(inspector.selected.audit().exact == ids.count)
}

@Test func decodeCoverage() async throws {
  let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: folder) }
  let (capture, truth) = (folder.appendingPathComponent("a.pcap"), folder.appendingPathComponent("a.jsonl"))
  let profile = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().appendingPathComponent("Examples/flows-coverage.json")
  _ = try FlowCommand([
    "--profile", profile.path, "--count", "7600", "--truth", truth.path, capture.path,
  ]).run()

  let records = try DecodeCoverage.records(truth)
  let report = try DecodeCoverage.report(CaptureFileReader(contentsOf: capture), records)
  #expect(report.rows.count == 47)
  for row in report.rows { #expect(row.differences.isEmpty, "\(row.name)") }
  // SwiftPacket decodes all that the generator writes. Some protocols say little.
  let small: Set = ["rlogin", "rsh", "finger", "ident", "bittorrent-dht", "netbios-ssn"]
  for row in report.rows {
    #expect(row.typed == row.behaviours && row.measured == row.behaviours, "\(row.name)")
    #expect(row.behaviours > (small.contains(row.name) ? 0 : 10), "\(row.name)")
  }
  #expect(try DecodeCoverage([capture.path, truth.path]).run() == report.text)

  // Records that do not belong to the capture must not pass.
  let shifted = Array(records.dropFirst())
  let wrong = try DecodeCoverage.report(
    CaptureFileReader(contentsOf: capture),
    zip(records, shifted).map { try swap($0, behavioursOf: $1) })
  #expect(wrong.rows.contains { !$0.differences.isEmpty })
  #expect(throws: UsageError.self) { try DecodeCoverage([capture.path]) }
}

@Test func decoderBenchmark() async throws {
  // Each protocol that the coverage check measures has a benchmark.
  #expect(Set(DecoderBenchmark.decoders.keys) == Set(DecodeCoverage.measured.keys))

  let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: folder) }
  let paths = ["a.pcap", "a.jsonl", "export.pcap"].map { folder.appendingPathComponent($0).path }
  let examples = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().appendingPathComponent("Examples")
  _ = try FlowCommand([
    "--profile", examples.appendingPathComponent("flows-coverage.json").path, "--count", "290", "--truth", paths[1],
    "--exporter", examples.appendingPathComponent("export-ipfix.json").path, "--export", paths[2], paths[0],
  ]).run()

  // Every decoder finds messages, or the benchmark fails.
  let report = try DecoderBenchmark([paths[0], paths[1], "--export", paths[2], "--repeat", "1"]).report()
  #expect(report.rows.map(\.name) == DecoderBenchmark.decoders.keys.sorted() + ["netflow"])
  #expect(report.rows.allSatisfy { $0.messages > 0 && $0.bytes > 0 && $0.nanoseconds > 0 })
  let one = try DecoderBenchmark([paths[0], paths[1], "--protocols", "dns,sip", "--repeat", "1"]).report()
  #expect(one.rows.map(\.name) == ["dns", "sip"])
  #expect(one.text.split(separator: "\n").count == 3)

  #expect(throws: UsageError.self) { try DecoderBenchmark([paths[0]]) }
  #expect(throws: UsageError.self) { try DecoderBenchmark([paths[0], paths[1], "--repeat", "0"]) }
  #expect(throws: UsageError.self) { try DecoderBenchmark([paths[0], paths[1], "--protocols", "nothing"]) }
}

/// The queue follows the number of workers unless the caller sets it.
@Test func queueFollowsWorkers() throws {
  let chosen = try Arguments(["--in-flight", "3"])
  #expect([1, 8].map(chosen.inFlight) == [3, 3])
  #expect([1, 8].map(try Arguments([]).inFlight) == [4, 16])
}

/// `record` with the behaviours and protocol of another.
private func swap(_ record: FlowCraft.ExpectedFlow, behavioursOf other: FlowCraft.ExpectedFlow) throws -> FlowCraft.ExpectedFlow {
  var object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(record)) as? [String: Any])
  object["behaviours"] = other.behaviours
  object["protocol"] = other.protocol
  return try JSONDecoder().decode(FlowCraft.ExpectedFlow.self, from: JSONSerialization.data(withJSONObject: object))
}

/// SwiftPacket reads the flow records that the exporter wrote.
@Test(arguments: [ExportSettings.Format.netflow9, .ipfix], [false, true])
func exportedRecordsDecode(_ format: ExportSettings.Format, _ short: Bool) throws {
  let ipfix = format == .ipfix
  var settings = ExportSettings(format: format)
  settings.domain = 77
  settings.optionRecords = true
  settings.shortCounters = short
  if ipfix { (settings.bidirectional, settings.applicationNames) = (true, true) }
  var exporter = try FlowExporter(settings)
  let profile = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().appendingPathComponent("Examples/flows-coverage.json")
  var stream = try FlowStream(
    profile: JSONDecoder().decode(FlowProfile.self, from: Data(contentsOf: profile)), flows: 300, seed: 5)
  while let packet = try stream.next() { exporter.observe(packet) }
  try exporter.finish()

  var session = NetFlowSession()
  var records = [NetFlowRecord]()
  for packet in exporter.output {
    let layers = Packet.decode(Data(packet.bytes), startingAt: .ethernet, using: .standard)
    let message = try #require(layers.layer(NetFlow.self))
    #expect(message.observationDomainID == 77)
    let contents = try session.receive(message)
    #expect(contents.unknownSets.isEmpty && (contents.missedCount ?? 0) == 0)
    records += contents.records
  }
  #expect(records.contains { $0.isOptions })
  let flows = records.filter { !$0.isOptions }
  #expect(flows.count == exporter.exported.count && flows.count > 300)
  func number(_ value: NetFlowValue?) -> UInt64? { if case .unsigned(let number)? = value { number } else { nil } }
  func address(_ record: NetFlowRecord, _ side: String) -> String? {
    switch record[side + "IPv4Address"] ?? record[side + "IPv6Address"] {
    case .ipv4(let address)?: address.description
    case .ipv6(let address)?: address.description
    default: nil
    }
  }
  for (flow, truth) in zip(flows, exporter.exported) {
    #expect(address(flow, "source") == truth.source && address(flow, "destination") == truth.destination)
    let values: [(String, UInt64)] = [
      ("sourceTransportPort", UInt64(truth.sourcePort)), ("destinationTransportPort", UInt64(truth.destinationPort)),
      ("protocolIdentifier", UInt64(truth.protocol)), ("ipClassOfService", UInt64(truth.tos)),
      ("tcpControlBits", UInt64(truth.tcpFlags)), ("packetDeltaCount", truth.packets),
      ("octetDeltaCount", truth.octets), ("ingressInterface", UInt64(truth.input)),
      ("egressInterface", UInt64(truth.output)),
    ]
    for (name, value) in values { #expect(number(flow[name]) == value, "\(name)") }
    if ipfix {
      #expect(flow["flowStartMilliseconds"] == .time(Int64(truth.firstMillisecond) * 1_000_000))
      #expect(flow["flowEndMilliseconds"] == .time(Int64(truth.lastMillisecond) * 1_000_000))
      #expect(number(flow["flowEndReason"]) == UInt64(truth.endReason))
    }
    #expect(number(flow.reverse("packetDeltaCount")) == truth.reverse?.packets)
    #expect(number(flow.reverse("octetDeltaCount")) == truth.reverse?.octets)
    #expect(flow["applicationName"] == truth.application.map { .text($0) })
  }
}
