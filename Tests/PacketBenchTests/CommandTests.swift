import Foundation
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
