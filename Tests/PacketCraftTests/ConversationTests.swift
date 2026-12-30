import BenchScenarios
import Foundation
import PacketCraft
import SwiftPacket
import Testing

@Test func fullConversations() async throws {
  let workload = try Workload(sessions: 120, scenario: .conversations)
  #expect(workload.events.count == 80)
  #expect(workload.tlsEvents == 80)
  #expect(workload.sshEvents == 160)
  #expect(
    try Workload(sessions: 120, scenario: .conversations).capture.data == workload.capture.data)
  for workers in [1, 4] {
    var config = ParallelPipeline.Configuration()
    config.workers = workers
    config.fused = workers == 4
    config.batchSize = 17
    let (report, _) = try await workload.measure(configuration: config)
    #expect(report.flows.count == 242)
    #expect(report.packets == 4 + 40 * (14 + 22 + 32) + 120 + 96)
  }
}

@Test(arguments: [Scenario.Service.tls, .ssh])
func sequenceAndTeardown(service: Scenario.Service) async throws {
  var plan = Scenario()
  plan.services = [service]
  plan.teardown = true
  plan.initialSequence = .max - 7
  let work = try Workload(sessions: 1, scenario: plan)
  let (report, _) = try await work.measure()
  #expect(report.flows.count == 2)
  let reader = try CaptureFileReader(data: work.capture.data)
  defer { reader.close() }
  let handshake: Handshake = service == .tls ? .tls : .ssh
  let expected = try handshake.flights(session: 0)
  var seq: [UInt32] = [plan.initialSequence, 200]
  var bytes = [Data(), Data()]
  var fins = [0, 0]
  var count = 0
  for try await record in reader.packets() {
    let packet = record.decoded(using: .standard)
    guard let tcp = packet.layer(TCP.self) else { continue }
    let side = tcp.sourcePort == handshake.port ? 1 : 0
    #expect(tcp.sequenceNumber == seq[side])
    if tcp.ack { #expect(tcp.acknowledgmentNumber == seq[1 - side]) }
    seq[side] &+= UInt32(tcp.payload.count) + (tcp.syn || tcp.fin ? 1 : 0)
    bytes[side] += tcp.payload
    if tcp.fin { fins[side] += 1 }
    count += 1
  }
  #expect(fins == [1, 1])
  #expect(count == (service == .tls ? 16 : 20))
  for side in 0...1 {
    #expect(
      bytes[side] == expected.filter { $0.server == (side == 1) }.map(\.bytes).reduce(Data(), +))
  }
}

@Test func replySemantics() throws {
  for type in [UInt16(1), 28, 15] {
    let request = Datagram.dns(DNSQuery("bench.example", id: 456, type: type))
    let response = try #require(try request.response())
    let raw = try (Ether() / IP4() / .udp(src: 53, dst: 49152) / response).bytes()
    let parsed = try #require(
      Packet.decode(raw, startingAt: .ethernet, using: .standard).layer(DNS.self))
    #expect(parsed.isResponse && parsed.id == 456)
    if type == 15 { #expect(parsed.answers.isEmpty) }
    if type == 1 { #expect(parsed.answers.first?.rdata == Data([192, 0, 2, 42])) }
    if type == 28 {
      #expect(
        parsed.answers.first?.rdata == Data([32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 42]))
    }
  }
  #expect(try Datagram.syslog(priority: 13, message: "hello").response() == nil)
  let ntp = try #require(try Datagram.ntp(transmitTimestamp: .max).response())
  #expect(ntp.count == 48)
  #expect(ntp[24..<32] == Data(repeating: 255, count: 8))
  let sip = Datagram.sipOptions(id: 51)
  let reply = try #require(try sip.response(clientPort: 49152))
  for bytes in [try sip.bytes(clientPort: 49152), reply] {
    let text = String(decoding: bytes, as: UTF8.self)
    #expect(text.contains("bench.example:49152;branch=z9hG4bK-51"))
    #expect(text.contains("Call-ID: 51@bench.example"))
    #expect(text.hasSuffix("Content-Length: 0\r\n\r\n"))
  }
}

@Test func changedEncryptedRecord() async throws {
  var plan = Scenario()
  plan.services = [.tls]
  let work = try Workload(sessions: 1, scenario: plan)
  let reader = try CaptureFileReader(data: work.capture.data)
  defer { reader.close() }
  var changed = Capture()
  for try await record in reader.packets() {
    let packet = record.decoded(using: .standard)
    if let tcp = packet.layer(TCP.self), tcp.sourcePort == 49152, tcp.payload.first == 23 {
      var bytes = Data(tcp.payload)
      bytes[bytes.count - 1] ^= 1
      let replacement =
        Ether() / IP4()
        / .tcp(
          src: 49152, dst: 443, seq: tcp.sequenceNumber, ack: tcp.acknowledgmentNumber,
          flags: [.psh, .ack]) / bytes
      try changed.append(replacement)
    } else {
      try changed.append(raw: record.data)
    }
  }
  await #expect(throws: BenchError.transcript) { try await work.measure(replaying: changed.data) }
}

@Test func encryptedConversations() async throws {
  var plan = Scenario.encrypted
  plan.initialSequence = .max - 3
  let workload = try Workload(sessions: 120, scenario: plan)
  #expect(workload.events.isEmpty)
  #expect(workload.tlsEvents == 200)
  #expect(workload.certificateEvents == 40)
  #expect(workload.sshEvents == 160)
  #expect(workload.capture.count == 4420)
  for workers in [1, 4] {
    var config = ParallelPipeline.Configuration()
    config.workers = workers
    config.batchSize = 19
    config.fused = workers > 1
    let (report, _) = try await workload.measure(configuration: config)
    #expect(report.flows.count == 242)
    #expect(report.workers.reduce(0) { $0 + $1.events } == 360)
  }
}

@Test(arguments: [Scenario.Service.https12, .https13, .sshSession])
func encryptedDelivery(service: Scenario.Service) async throws {
  for sequence in [[0, 1], [1, 0], [2, 0, 1, 2], [0, 1, 2, 0]] {
    var plan = Scenario()
    plan.family = .alternating
    plan.services = [service]
    plan.delivery = sequence
    plan.teardown = true
    plan.concurrency = 3
    let run = try Workload(sessions: 5, scenario: plan)
    var config = ParallelPipeline.Configuration()
    config.batchSize = 3
    config.inFlight = 1
    _ = try await run.measure(configuration: config)
  }
}
