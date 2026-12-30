import Foundation
import SwiftPacket
import Testing

@testable import StageProfiles

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

@Test func argumentCompatibility() throws {
  let options = try StageArguments([
    "--rounds", "3", "--quick", "--json", "out.json", "--parallel", "--native", "--large",
  ])
  #expect(options.selection == "--parallel")
  #expect(options.rounds == 3 && options.quick)
  #expect(options.json?.lastPathComponent == "out.json")
  #expect(try StageArguments(["--quick"]).rounds == 1)
  #expect(try StageArguments([]).rounds == 15)
  #expect(try StageArguments(["TCP reassembly"]).selection == "TCP reassembly")
  let soak = try StageArguments([
    "--parallel", "--soak", "--continuous", "--workers", "64", "--batch", "65536",
    "--depth", "64", "--frames", "1000000", "--seconds", "86400", "--segment-passes", "4",
    "--write-ahead", "15", "--coalesce", "16", "--sliding", "--preallocate", "--prepare-next",
    "--destination", "a", "--destination", "b", "--queue-profile", "trace.json",
  ])
  #expect(soak.numbers["--depth"] == 64)
  #expect(soak.directories.map(\.lastPathComponent) == ["a", "b"])
  #expect(soak.queueProfile?.lastPathComponent == "trace.json")
}

@Test func rejectInvalidProfileOptions() {
  for args in [
    ["--json"], ["--rounds", "0"], ["--unknown"], ["--parallel", "--dispatch"],
    ["--scale", "--native"], ["--quick", "--quick"], ["--sustain"],
    ["--parallel", "--soak", "--native"],
  ] {
    #expect(throws: StageArguments.Invalid.self) { try StageArguments(args) }
  }
  for args in [
    ["--seconds", "86401"], ["--workers", "0"], ["--depth", "65"], ["--batch", "65537"],
    ["--frames", "1000001"], ["--serial-only", "--workers-only"],
    ["--continuous", "--analysis-only"],
    ["--continuous", "--serial-only"], ["--queue-profile", "out"],
    ["--continuous", "--coalesce", "2"],
    ["--continuous", "--json", "test", "--queue-profile", "test"],
    ["--continuous", "--write-ahead", "257"],
  ] {
    #expect(throws: StageArguments.Invalid.self) {
      try StageArguments(["--parallel", "--soak"] + args)
    }
  }
}

// Captures produced from SwiftPacket 199a5b5's original stage-bench Traffic.swift.
@Test func originalTrafficDigest() {
  #if DEBUG
    let fixtures = [
      (512, 138805, "1a91027a5792ed11f4f9905b6c9bbaca49f773b79217295addfcf9f1024ea47a")
    ]
  #else
    let fixtures = [
      (20000, 15_949_378, "cbf401be5495af2bd6df5b6b3af2a4c94611bcd468e3f2ff355aeb58973102a3"),
      (100000, 89_486_442, "224355a864877054952783c0a755b075f44deb5145ab6e044e492b41856ef041"),
    ]
  #endif
  for (frames, size, hash) in fixtures {
    let bytes = CaptureFileWriter.encode(
      packets: Traffic.frames(count: frames), linkType: .ethernet, format: .pcap)
    #expect(bytes.count == size)
    let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    #expect(digest == hash)
  }
}

@Test func stageHarnessFilterAndJSON() async throws {
  var harness = Harness()
  harness.filter = "Example / SELECTED"
  harness.rounds = 2
  harness.measure("Example", "ignored") {
    Issue.record("Unexpected measurement")
    return 0
  }
  await harness.measureAsync("example", "selected", operations: 2) { 2 }
  let data = try JSONEncoder().encode(harness.results)
  let rows = try JSONDecoder().decode([Harness.Result].self, from: data)
  #expect(rows.count == 1)
  let result = try #require(rows.first)
  #expect(result.fastest >= 0 && result.fastest <= result.median)
  #expect(result.allocations == nil)
}
