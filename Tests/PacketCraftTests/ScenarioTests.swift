import BenchScenarios
import Foundation
import PacketCraft
import SwiftPacket
import Testing

@Test(arguments: [28, 29, 35, 36, 67, 100, 539, 540, 541, 1500])
func fragmentBoundaries(mtu: Int) throws {
  let frame =
    Ether(vlan: 4094) / IP4(id: 42) / .udp(src: 30000, dst: 40001)
    / Data((0..<513).map { UInt8(truncatingIfNeeded: $0) })
  let pieces = try frame.fragments(mtu: mtu)
  let original = try frame.bytes()
  if mtu >= 541 {
    #expect(pieces == [original])
    return
  }
  var payload = Data()
  for (index, piece) in pieces.enumerated() {
    let packet = Packet.decode(piece, startingAt: .ethernet, using: .standard)
    let ip = try #require(packet.layer(IPv4.self))
    #expect(packet.layer(Dot1Q.self)?.vlanID == 4094)
    #expect(packet.isNetworkChecksumValid == true)
    #expect(ip.totalLength <= mtu && ip.totalLength == piece.count - 18)
    #expect(!ip.dontFragment && ip.identification == 42)
    #expect(Int(ip.fragmentOffset) * 8 == payload.count)
    #expect(ip.moreFragments == (index < pieces.count - 1))
    if ip.moreFragments { #expect(ip.payload.count % 8 == 0) }
    payload.append(ip.payload)
  }
  #expect(payload == original.dropFirst(38))
}

@Test(arguments: [Scenario.Order.forward, .reverse, .missingLast])
func interleavedFragments(order: Scenario.Order) async throws {
  for mtu in [28, 67, 100, 540] {
    var plan = Scenario()
    plan.fragmentMTU = mtu
    plan.order = order
    let workload = try Workload(sessions: 1, scenario: plan)
    var config = ParallelPipeline.Configuration()
    config.batchSize = 3
    let (report, _) = try await workload.measure(configuration: config)
    let count = report.workers.reduce(0) { $0 + $1.datagrams }
    #expect(count == (order == .missingLast ? 0 : 2))
  }
}

@Test(arguments: Scenario.Fault.allCases)
func malformedThenValid(fault: Scenario.Fault) async throws {
  var plan = Scenario()
  plan.faults = [fault]
  let workload = try Workload(sessions: 1, scenario: plan)
  let (report, _) = try await workload.measure()
  #expect(report.packets == 9)
  #expect(workload.events.count == 2)
}

@Test(arguments: [
  [0, 1], [1, 0], [0, 0, 1, 1], [0, 2, 1], [2, 1, 0], [1, 0, 2], [1, 2, 0], [2, 0, 1], [0, 1, 2],
  [0, 2, 2, 1, 0],
])
func deliverySchedules(schedule: [Int]) async throws {
  var plan = Scenario()
  plan.delivery = schedule
  plan.concurrency = 5
  let workload = try Workload(sessions: 13, scenario: plan)
  var config = ParallelPipeline.Configuration()
  config.batchSize = 7
  let (report, _) = try await workload.measure(configuration: config)
  #expect(report.packets == 13 * (schedule.count + 6))
  #expect(report.flows.count == 26)
  #expect(workload.events.count == 26)
}

@Test func mixedReplay() async throws {
  let workload = try Workload(sessions: 131, scenario: .stress)
  #expect(try Workload(sessions: 131, scenario: .stress).capture.data == workload.capture.data)
  for workers in [1, 4] {
    var config = ParallelPipeline.Configuration()
    config.workers = workers
    config.batchSize = 31
    config.fused = workers == 4
    let (report, _) = try await workload.measure(configuration: config)
    #expect(report.workers.filter { $0.packets > 0 }.count == workers)
    #expect(report.packets == 131 * 11 + 20)
  }
}

@Test func taggedProtocols() async throws {
  var plan = Scenario()
  plan.taggedProbes = true
  let workload = try Workload(sessions: 1, scenario: plan)
  _ = try await workload.measure()
  let frame = Ether(vlan: 0) / IP4() / .echo(id: 65535, sequence: 0, reply: true) / Data([42])
  let packet = Packet.decode(try frame.bytes(), startingAt: .ethernet, using: .standard)
  let echo = try #require(packet.layer(ICMPv4.self))
  #expect(echo.isEchoReply && echo.identifier == 65535 && echo.sequenceNumber == 0)
  #expect(packet.isTransportChecksumValid == true)
}

@Test func invalidInputs() throws {
  let frame = Ether() / IP4() / .echo(id: 1, sequence: 1)
  for mtu in [-1, 27, 65536] {
    #expect(throws: CraftError.invalidMTU) { try frame.fragments(mtu: mtu) }
  }
  #expect(throws: CraftError.invalidVLAN) {
    try (Ether(vlan: 4095) / IP4() / .udp(src: 1, dst: 2)).bytes()
  }
  for name in [
    "", "a..b", ".a", "é", String(repeating: "a", count: 64), String(repeating: "a.", count: 128),
  ] {
    #expect(throws: CraftError.invalidDNSName) { try DNSQuery(name).bytes() }
  }
  for schedule in [[], [1], [0, 2], [-1, 0, 1], [0, 1, 3], Array(repeating: 0, count: 33)] {
    var plan = Scenario()
    plan.delivery = schedule
    #expect(throws: BenchError.invalidSchedule) { try Workload(sessions: 1, scenario: plan) }
  }
}

@Test func wraparound() async throws {
  var plan = Scenario.stress
  plan.initialSequence = UInt32.max - 8
  let workload = try Workload(sessions: 17, scenario: plan)
  _ = try await workload.measure()
}

@Test func wrongFragmentOrderFailsEvenWithSameTotals() async throws {
  var plan = Scenario()
  plan.fragmentMTU = 100
  let reverse = try Workload(sessions: 1, scenario: plan)
  plan.order = .forward
  let forward = try Workload(sessions: 1, scenario: plan)
  await #expect(throws: BenchError.record(0)) {
    try await reverse.measure(replaying: forward.capture.data)
  }
}

@Test func wrongHTTPCompletionFailsEvenWithValidChecksums() async throws {
  var plan = Scenario()
  plan.delivery = [0, 0, 1]
  let delayed = try Workload(sessions: 1, scenario: plan)
  plan.delivery = [0, 1, 0]
  let earlier = try Workload(sessions: 1, scenario: plan)
  await #expect(throws: BenchError.http) {
    try await delayed.measure(replaying: earlier.capture.data)
  }
}

@Test func retransmissionsAreIdenticalAndInterleaved() async throws {
  var plan = Scenario()
  plan.concurrency = 2
  plan.delivery = [0, 2, 2, 1, 0]
  let workload = try Workload(sessions: 2, scenario: plan)
  let reader = try CaptureFileReader(data: workload.capture.data)
  defer { reader.close() }
  var frames = [Data]()
  for try await record in reader.packets() { frames.append(record.data) }
  try #require(frames.count == 22)
  for i in 0..<2 {
    #expect(frames[6 + i] == frames[14 + i])
    #expect(frames[8 + i] == frames[10 + i])
    let tcp = try [6, 8, 12].map { step in
      try #require(
        Packet.decode(frames[step + i], startingAt: .ethernet, using: .standard).layer(TCP.self))
    }
    #expect(tcp.allSatisfy { $0.sourcePort == UInt16(49152 + i) })
    #expect(tcp.map(\.sequenceNumber) == [101, 126, 105])
    let request = tcp[0].payload + tcp[2].payload + tcp[1].payload
    #expect(
      String(decoding: request, as: UTF8.self)
        == "GET /bench/\(i) HTTP/1.1\r\nHost: example.test\r\n\r\n")
  }
}

@Test func largeDatagrams() async throws {
  var plan = Scenario()
  plan.fragmentMTU = 1500
  plan.fragmentPayloadBytes = 65507
  let workload = try Workload(sessions: 1, scenario: plan)
  let (report, _) = try await workload.measure()
  #expect(report.packets == 98)
  plan.fragmentMTU = 28
  #expect(throws: BenchError.invalidSchedule) { try Workload(sessions: 1, scenario: plan) }
  plan.fragmentPayloadBytes = 65508
  #expect(throws: CraftError.oversizedPacket) { try Workload(sessions: 1, scenario: plan) }
}

@Test func dnsWireFormat() throws {
  let query = try DNSQuery("a.test.", id: 0x1234, type: 28).bytes()
  #expect(
    query
      == Data([
        0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 97, 4, 116, 101, 115, 116, 0, 0, 28, 0, 1,
      ]))
  #expect(try DNSQuery(".").bytes().count == 17)
}

@Test func replayDiagnostics() async throws {
  let work = try Workload(sessions: 3)
  var config = ParallelPipeline.Configuration()
  config.workers = 1
  config.maximumFlows = 1
  await #expect(throws: BenchError.flowEvictions(5)) {
    try await work.measure(configuration: config)
  }

  let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  var changed = work.capture.data
  changed[24] ^= 1  // Timestamp only. Decoded packet and event counts still match.
  try changed.write(to: url, options: .withoutOverwriting)
  defer { try? FileManager.default.removeItem(at: url) }
  for native in [true, false] {
    await #expect(throws: BenchError.fileChanged) {
      try await work.measure(replayingFile: url, libpcap: native)
    }
  }
}
