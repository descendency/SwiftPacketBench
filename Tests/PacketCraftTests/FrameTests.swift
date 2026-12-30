import BenchScenarios
import Foundation
import PacketCraft
import SwiftPacketCore
import Testing

private let udp = Ether() / IP4() / .udp(src: 1234, dst: 4321)

@Test func knownDatagram() throws {
  let frame = udp / Data("abc".utf8)
  let expected: [UInt8] = [
    2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0,
    0x45, 0, 0, 31, 0, 0, 0x40, 0, 64, 17, 0x4e, 0x97, 192, 0, 2, 1, 198, 51, 100, 2,
    4, 0xd2, 0x10, 0xe1, 0, 11, 0x39, 0x8b, 97, 98, 99,
  ]
  #expect(try frame.bytes() == Data(expected))
  #expect(udp.payload.isEmpty)
}

@Test func zeroUDPChecksumIsTransmittedAsOnes() throws {
  let data = try (udp / Data([0xfd, 0xef])).bytes()
  #expect(data[40..<42] == Data([255, 255]))
}

@Test(arguments: [0, 1, 2, 63, 1500, 65495])
func tcpRoundTrip(size: Int) throws {
  let payload = Data(repeating: 0x87, count: size)
  let frame =
    Ether() / IP4(ttl: 27, id: 123)
    / .tcp(src: 50001, dst: 50002, seq: .max, ack: 100, flags: [.psh, .ack]) / payload
  let packet = Packet.decode(try frame.bytes(), startingAt: .ethernet, using: .standard)
  #expect(packet.isNetworkChecksumValid == true)
  #expect(packet.isTransportChecksumValid == true)
  let ip = try #require(packet.layer(IPv4.self))
  #expect(ip.totalLength == size + 40)
  #expect(ip.ttl == 27 && ip.identification == 123)
  let tcp = try #require(packet.layer(TCP.self))
  #expect(tcp.payload == payload)
  #expect(tcp.sequenceNumber == .max && tcp.acknowledgmentNumber == 100)
  #expect(tcp.psh && tcp.ack && !tcp.syn)
}

@Test func bounds() throws {
  #expect(try (udp / Data(count: 65507)).bytes().count == 65549)
  #expect(throws: CraftError.oversizedPacket) { try (udp / Data(count: 65508)).bytes() }
  let tcp = Ether() / IP4() / .tcp(src: 1, dst: 2)
  #expect(throws: CraftError.oversizedPacket) { try (tcp / Data(count: 65496)).bytes() }
  var bad = udp
  bad.network.ip.src = "256.1.2.3"
  #expect(throws: CraftError.invalidAddress("256.1.2.3")) { try bad.bytes() }
  bad = udp
  bad.network.ether.dst = "ab:cd"
  #expect(throws: CraftError.invalidAddress("ab:cd")) { try bad.bytes() }
}

@Test func truncatedRecord() async throws {
  var capture = Capture()
  let raw = try udp.bytes().prefix(30)
  #expect(throws: CraftError.invalidCaptureLength) {
    try capture.append(raw: raw, originalLength: 20)
  }
  #expect(throws: CraftError.timestampOverflow) { try capture.append(raw: raw, microseconds: .max) }
  try capture.append(raw: raw, originalLength: 42, microseconds: 1_234_567)
  let reader = try CaptureFileReader(data: capture.data)
  defer { reader.close() }
  var records = reader.packets().makeAsyncIterator()
  let first = try await records.next()
  let packet = try #require(first)
  #expect(packet.info.timestampNanoseconds == 1_234_567_000)
  #expect(packet.info.originalLength == 42)
  #expect(packet.data == raw)
  #expect(try await records.next() == nil)
}

@Test func multiBatchReplay() async throws {
  let workload = try Workload(sessions: 300)
  let (report, _) = try await workload.measure()
  #expect(report.batches > 1)
  #expect(report.workers.filter { $0.packets > 0 }.count > 1)
  #expect(report.packets == 2400)
  #expect(report.flows.count == 600)
}

@Test func corruptReplayFailsVerification() async throws {
  let workload = try Workload(sessions: 2)
  var data = workload.capture.data
  data[data.count - 1] ^= 1
  await #expect(throws: BenchError.checksums) { try await workload.measure(replaying: data) }
}
