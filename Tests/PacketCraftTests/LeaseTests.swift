import BenchScenarios
import Foundation
import PacketCraft
import SwiftPacket
import Testing

@Test(arguments: [nil, UInt16(0), UInt16(4094)])
func leaseEncoding(vlan: UInt16?) throws {
  let lease = AddressLease(clientID: .max, vlan: vlan)
  let v4 = try lease.ipv4()
  let v6 = try lease.ipv6()
  let ethernet = vlan == nil ? 14 : 18
  #expect(v4.map(\.count) == [328, 328, 328, 328, 28, 28].map { $0 + ethernet })
  #expect(v6.map(\.count) == [94, 144, 136, 144, 72, 72].map { $0 + ethernet })
  let offer = v4[1].dropFirst(ethernet + 28)
  #expect(offer.prefix(8) == Data([2, 1, 6, 0, 81, 0, 255, 255]))
  #expect(offer.dropFirst(16).prefix(4) == Data([10, 1, 255, 255]))
  #expect(offer.dropFirst(236).prefix(7) == Data([99, 130, 83, 99, 53, 1, 2]))
  #expect(v4[4].suffix(10) == Data([0, 0, 0, 0, 0, 0, 10, 0, 0, 1]))
  #expect(v4[5].suffix(10) == Data([2, 66, 0, 0, 255, 255, 10, 1, 255, 255]))
  #expect(v6[0].dropFirst(ethernet + 48).prefix(4) == Data([1, 1, 255, 255]))
  #expect(v6[3].dropFirst(ethernet + 48).prefix(4) == Data([7, 2, 0, 0]))
  #expect(v6[4].prefix(6) == Data([51, 51, 255, 0, 0, 1]))
  #expect(v6[5].suffix(8) == Data([2, 1, 2, 0, 0, 0, 0, 1]))
  for data in v4 + v6 {
    let packet = Packet.decode(data, startingAt: .ethernet, using: .standard)
    #expect(packet.decodeFailure == nil)
    #expect(packet.layer(Dot1Q.self)?.vlanID == vlan)
    if packet.layer(ARP.self) == nil { #expect(packet.isTransportChecksumValid == true) }
  }
}

@Test func duplicateAddressDetection() throws {
  let frame = Ether(dst: "33:33:ff:00:00:01") / IP6(src: "::", dst: "ff02::1:ff00:1", hopLimit: 1)
  let ns = try frame.neighborSolicitation(target: "fe80::1")
  #expect(ns.count == 14 + 40 + 24)
  #expect(ns[21] == 255)
  let decoded = Packet.decode(ns, startingAt: .ethernet, using: .standard)
  #expect(decoded.isTransportChecksumValid == true)
  let option = try #require(decoded.layer(ICMPv6.self)?.neighborSolicitation)
  #expect(option.linkLayerAddress == nil)
  #expect(throws: CraftError.invalidVLAN) { try AddressLease(clientID: 0, vlan: 4095).ipv4() }
  #expect(throws: BenchError.usage) { try Workload(leases: 0) }
  #expect(throws: BenchError.invalidSchedule) { try Workload(leases: 1, concurrency: 1025) }
}

@Test(arguments: [Scenario.Family.ipv4, .ipv6, .alternating])
func leaseScheduling(family: Scenario.Family) async throws {
  let work = try Workload(leases: 67, family: family, concurrency: 5, vlan: 37)
  #expect(
    try Workload(leases: 67, family: family, concurrency: 5, vlan: 37).capture.data
      == work.capture.data)
  for workers in [1, 4] {
    var config = ParallelPipeline.Configuration()
    config.workers = workers
    config.fused = workers > 1
    config.batchSize = 3
    config.inFlight = 2
    let (report, _) = try await work.measure(configuration: config)
    #expect(report.packets == 402)
    #expect(report.flows.count == (family == .ipv4 ? 2 : family == .ipv6 ? 268 : 134))
  }
}

@Test func wrongARPTarget() async throws {
  let work = try Workload(leases: 1)
  var changed = work.capture.data
  changed[changed.count - 1] ^= 1
  await #expect(throws: BenchError.record(5)) { try await work.measure(replaying: changed) }
}
