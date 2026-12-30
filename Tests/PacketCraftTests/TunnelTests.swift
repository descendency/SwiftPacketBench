import BenchScenarios
import Foundation
import PacketCraft
import SwiftPacket
import Testing

@Test(arguments: [
  Tunnel.ipInIP, .gre(), .gre(key: 0xff01_0203), .vxlan(vni: 0xffffff), .geneve(vni: 0),
])
func crossFamilyTunnels(tunnel: Tunnel) throws {
  let vlan = Ether(vlan: 42)
  let v4 = try
    (vlan / IP4() / .udp(src: 42001, dst: 123) / Datagram.ntp(transmitTimestamp: 42).bytes())
    .bytes()
  let v6 = try
    (vlan / IP6() / .udp(src: 42001, dst: 123) / Datagram.ntp(transmitTimestamp: 42).bytes())
    .bytes()
  for inner in [v4, v6] {
    // Nonzero Data indices should not change how the link header is located.
    let slice = (Data([0]) + inner).dropFirst()
    for wire in [
      try tunnel.encapsulate(slice, over: Ether() / IP4()),
      try tunnel.encapsulate(slice, over: Ether() / IP6()),
    ] {
      let packet = Packet.decode(wire, startingAt: .ethernet, using: .standard)
      #expect(packet.decodeFailure == nil)
      #expect(packet.layer(NTP.self)?.transmitTimestamp == 42)
      #expect(packet.isTransportChecksumValid == true)
      #expect(packet.layers(ofType: IPv4.self).count + packet.layers(ofType: IPv6.self).count == 2)
      switch tunnel {
      case .ipInIP: #expect(packet.layers(ofType: UDP.self).count == 1)
      case .gre(let key):
        let gre = try #require(packet.layer(GRE.self))
        #expect(gre.key == key && gre.payload == inner.dropFirst(18))
      case .vxlan(let vni, _):
        let vx = try #require(packet.layer(VXLAN.self))
        #expect(vx.vni == vni && vx.payload == inner)
      case .geneve(let vni, _):
        let geneve = try #require(packet.layer(Geneve.self))
        #expect(geneve.vni == vni && geneve.payload == inner)
      }
    }
  }
}

@Test func invalidEncapsulation() throws {
  let route = Ether() / IP4()
  let raw = try (route / .udp(src: 42000, dst: 50000)).bytes()
  for tunnel in [Tunnel.vxlan(vni: 1 << 24), .geneve(vni: .max)] {
    #expect(throws: CraftError.invalidTunnel) { try tunnel.encapsulate(raw, over: route) }
  }
  #expect(throws: CraftError.invalidTunnel) {
    try Tunnel.ipInIP.encapsulate(raw.prefix(13), over: route)
  }
  #expect(throws: CraftError.invalidTunnel) {
    try Tunnel.gre().encapsulate(Data(count: 50), over: route)
  }
  #expect(throws: CraftError.oversizedPacket) {
    try Tunnel.vxlan(vni: 1).encapsulate(Data(count: 65535), over: route)
  }
  #expect(throws: CraftError.invalidPriority) {
    try Datagram.syslog(priority: 192, message: "").bytes()
  }
}

@Test func mixedMatrix() async throws {
  let workload = try Workload(sessions: 67, scenario: .mixed)
  #expect(workload.events.count == 134)
  for workers in [1, 4] {
    var config = ParallelPipeline.Configuration()
    config.workers = workers
    config.fused = workers == 4
    config.batchSize = 13
    let (report, _) = try await workload.measure(configuration: config)
    #expect(report.packets == 741)
    #expect(report.flows.count == 136)
    #expect(report.workers.reduce(0) { $0 + $1.validNetwork } == 34 * 11)
    #expect(report.workers.reduce(0) { $0 + $1.validTransport } == 67 * 11 + 1)
  }
}

@Test func verifyInnerAndOuterData() async throws {
  var plan = Scenario()
  plan.family = .ipv6
  plan.applications = [.syslog(priority: 13, message: "first")]
  plan.tunnels = [.geneve(vni: 44)]
  let baseline = try Workload(sessions: 1, scenario: plan)
  plan.tunnels = [.geneve(vni: 45)]
  let differentID = try Workload(sessions: 1, scenario: plan)
  await #expect(throws: BenchError.record(7)) {
    try await baseline.measure(replaying: differentID.capture.data)
  }
  plan.tunnels = [.geneve(vni: 44)]
  plan.applications = [.syslog(priority: 13, message: "other")]
  let differentMessage = try Workload(sessions: 1, scenario: plan)
  await #expect(throws: BenchError.record(7)) {
    try await baseline.measure(replaying: differentMessage.capture.data)
  }
  var badChecksum = baseline.capture.data
  let size = try Datagram.syslog(priority: 13, message: "first").bytes().count
  badChecksum[badChecksum.count - size - 14 - 40 - 8 - 8 - 2] ^= 1
  await #expect(throws: BenchError.record(7)) { try await baseline.measure(replaying: badChecksum) }
}

@Test func standaloneApplications() async throws {
  var plan = Scenario.mixed
  plan.tunnels = []
  plan.family = .ipv6
  plan.initialSequence = .max - 12
  let work = try Workload(sessions: 8, scenario: plan)
  let (report, _) = try await work.measure()
  #expect(report.workers.allSatisfy { $0.validNetwork == 0 })
}

@Test func highSourcePortRouting() async throws {
  // Session 2,669 used to collide with the WireGuard route on its syslog datagram.
  let work = try Workload(sessions: 2669, scenario: .mixed)
  let (report, _) = try await work.measure()
  #expect(report.flows.count == 5340)
}

@Test func changedHTTPBodyWithValidChecksum() async throws {
  var scenario = Scenario()
  scenario.httpBodies = true
  let workload = try Workload(sessions: 1, scenario: scenario)
  let reader = try CaptureFileReader(data: workload.capture.data)
  defer { reader.close() }
  var changed = Capture()
  for try await record in reader.packets() {
    if changed.count == 4 {
      let packet = record.decoded(using: .standard)
      let tcp = try #require(packet.layer(TCP.self))
      var body = Data(tcp.payload)
      body[body.count - 1] = 49
      let altered =
        Ether() / IP4()
        / .tcp(
          src: tcp.sourcePort, dst: tcp.destinationPort,
          seq: tcp.sequenceNumber, ack: tcp.acknowledgmentNumber, flags: [.psh, .ack]) / body
      try changed.append(altered)
    } else {
      try changed.append(raw: record.data)
    }
  }
  await #expect(throws: BenchError.http) { try await workload.measure(replaying: changed.data) }
}
