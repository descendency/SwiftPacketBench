import BenchScenarios
import Foundation
import PacketCraft
import SwiftPacket
import Testing

// Fixed sequence independent of the system RNG and Swift's shuffle implementation.
// Reproduce an individual case by setting SPB_FIRST_CASE and SPB_CASES=1.
private struct Choices {
  var state: UInt64

  mutating func index(_ count: Int) -> Int {
    state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
    return Int(state >> 32) % count
  }

  mutating func pick<T>(_ options: [T]) -> T { options[index(options.count)] }

  mutating func delivery() -> [Int] {
    let pieces = 2 + index(2)
    var order = Array(0..<pieces)
    for _ in 0..<pick([0, 1, 2, 4, 8, 32 - pieces]) { order.append(index(pieces)) }
    for i in (1..<order.count).reversed() { order.swapAt(i, index(i + 1)) }
    return order
  }
}

@Test func scenarioSweep() async throws {
  let env = ProcessInfo.processInfo.environment
  let count = try #require(Int(env["SPB_CASES"] ?? "8"))
  let first = try #require(Int(env["SPB_FIRST_CASE"] ?? "0"))
  try #require((1...100000).contains(count) && (0...1_000_000).contains(first))
  for seed in first..<(first + count) {
    var random = Choices(state: UInt64(seed))
    var plan = Scenario.conversations
    plan.family = random.pick([.ipv4, .ipv6, .alternating])
    plan.services = [.http, .tls, .ssh, .https12, .https13, .sshSession]
    plan.delivery = random.delivery()
    plan.initialSequence = random.pick([0, 100, .max, .max - 3, .max - 50, .max - 256, 0x7fff_ffff])
    plan.concurrency = random.pick([1, 2, 5, 8, 16, 1024])
    plan.httpBodies = random.index(2) == 0
    plan.teardown = random.index(2) == 0
    plan.replies = random.index(2) == 0
    plan.faults = [.badIPChecksum, .shortHeader, .badUDPChecksum, .invalidIHL]
    plan.taggedProbes = random.index(2) == 0
    plan.fragmentPayloadBytes = 256 + random.index(1024)
    plan.fragmentMTU = random.pick([28, 35, 60, 99, 128, 256])
    plan.order = random.pick([.forward, .reverse, .missingLast])
    if random.index(2) == 0 { plan.tunnels = [] }
    var config = ParallelPipeline.Configuration()
    config.workers = random.pick([1, 2, 3, 4, 6, 8])
    config.batchSize = random.pick([1, 7, 16, 59, 257, 2048])
    config.fused = random.index(2) == 0
    config.inFlight = random.pick([1, 2, 3, 4, 8])
    do {
      let work = try Workload(sessions: 12, scenario: plan)
      let (report, _) = try await work.measure(configuration: config)
      #expect(
        work.events.count == 4 && work.tlsEvents == 14 && work.sshEvents == 16, "Case \(seed)")
      #expect(work.certificateEvents == 2, "Case \(seed)")
      #expect(
        report.workers.reduce(0) { $0 + $1.datagrams } == (plan.order == .missingLast ? 1 : 3),
        "Case \(seed)")
    } catch {
      Issue.record(
        "SPB_FIRST_CASE=\(seed) SPB_CASES=1 failed with \(error), delivery \(plan.delivery)")
      return
    }
  }
}
