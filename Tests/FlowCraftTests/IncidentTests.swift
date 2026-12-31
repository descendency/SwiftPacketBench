import Foundation
import PacketCraft
import Testing

@testable import FlowCraft

private func run(
  _ incidents: [IncidentPlan.Incident], profile: FlowProfile? = nil, flows: Int = 0, seed: UInt64 = 1
) throws -> (packets: [GeneratedPacket], flows: [ExpectedFlow], labels: [IncidentLabel]) {
  var stream = try FlowStream(
    profile: profile, flows: flows, incidents: incidents.isEmpty ? nil : IncidentPlan(incidents), seed: seed)
  var packets = [GeneratedPacket]()
  while let packet = try stream.next() { packets.append(packet) }
  return (packets, stream.finished, stream.incidents)
}

private func network() throws -> FlowProfile {
  FlowProfile(
    clients: 5, meanGapMicroseconds: 50_000, roundTripMicroseconds: try Quantiles([1000, 2000]),
    services: [
      .init(name: "web", protocol: "http", port: 8080, servers: 3, weight: 1, shapes: [.fixed]),
      .init(name: "names", protocol: "dns", servers: 1, weight: 1, shapes: [.fixed]),
    ])
}

@Test(arguments: IncidentPlan.kinds.map(\.name)) func everyKindHasALabel(name: String) throws {
  var incident = IncidentPlan.Incident(name, start: 5_000_000)
  if IncidentKind.all.first(where: { $0.name == name })!.bytes > 0 { incident.bytes = 200_000 }
  let (packets, flows, labels) = try run([incident])
  let label = try #require(labels.first)
  #expect(labels.count == 1 && label.incident == 1 && label.kind == name)
  #expect(label.isAttack == !name.hasPrefix("harmless."))
  #expect(label.isAttack == !label.techniques.isEmpty)
  #expect(label.flows == flows.count)
  #expect(flows.allSatisfy { $0.incident == 1 && $0.name == name })
  #expect(label.firstMicrosecond == packets.first?.microsecond && label.firstMicrosecond >= 5_000_000)
  #expect(label.lastMicrosecond == packets.last?.microsecond)
  #expect(label.sources == Set(flows.map(\.client)).sorted() && label.targets == Set(flows.map(\.server)).sorted())
  #expect(label.measures["uploadBytes"] == flows.reduce(0) { $0 + $1.fromClient.payloadBytes })
  #expect(label.measures["downloadBytes"] == flows.reduce(0) { $0 + $1.fromServer.payloadBytes })
  let again = try run([incident])
  #expect(again.packets.map(\.bytes) == packets.map(\.bytes) && again.labels == labels)
}

@Test func incidentsLeaveTheRestAlone() throws {
  let profile = try network()
  let plain = try run([], profile: profile, flows: 60)
  let scan = IncidentPlan.Incident("scan.syn", start: 100_000)
  var beacon = IncidentPlan.Incident("beacon.http", start: 200_000)
  let mixed = try run([scan, beacon], profile: profile, flows: 60)
  let hosts = Set(mixed.labels.flatMap { $0.sources + $0.targets })
  #expect(mixed.flows.allSatisfy { hosts.contains($0.client) == ($0.incident != nil) })
  #expect(mixed.flows.count { $0.incident == nil } == plain.flows.count)
  let bytes = Set(mixed.packets.map(\.bytes))
  #expect(plain.packets.allSatisfy { bytes.contains($0.bytes) })
  // A change to one incident does not disturb another.
  beacon.count = 20
  #expect(try run([scan, beacon], profile: profile, flows: 60).labels[0] == mixed.labels[0])
}

@Test func incidentsUseHostsOfTheProfile() throws {
  var attack = IncidentPlan.Incident("password.guessing")
  attack.protocol = "http"
  attack.client = 3
  attack.service = "web"
  attack.targets = 2
  let (_, flows, labels) = try run([attack], profile: try network(), flows: 300)
  #expect(labels[0].sources == ["10.1.0.4"] && labels[0].targets == ["10.2.1.1", "10.2.1.2"])
  let mine = flows.filter { $0.incident == 1 }
  #expect(mine.count == 50 && mine.allSatisfy { $0.serverPort == 8080 })
  // The client shares its ports between its own flows and the attack.
  let ports = flows.filter { $0.client == "10.1.0.4" }.map(\.clientPort)
  #expect(ports.count > 60 && Set(ports).count == ports.count)
}

@Test func probesHaveTheirOwnPackets() throws {
  func flags(_ name: String) throws -> [UInt16: [UInt8]] {
    let (packets, _, _) = try run([.init(name)])
    var result = [UInt16: [UInt8]]()
    for packet in packets {
      let bytes = packet.bytes
      let ports = (UInt16(bytes[34]) << 8 | UInt16(bytes[35]), UInt16(bytes[36]) << 8 | UInt16(bytes[37]))
      result[ports.0 >= 40_000 ? ports.1 : ports.0, default: []].append(bytes[47])
    }
    return result
  }
  let half = try flags("scan.syn")
  #expect(half.count == 200)
  #expect(half[80] == [2, 0x12, 4] && half[25] == [2, 0x14] && half[139] == [2])
  let xmas = try flags("scan.xmas")
  #expect(xmas[80] == [0x29] && xmas[25] == [0x29, 0x14])
  #expect(try flags("scan.null")[25] == [0, 0x14])
  let complete = try flags("scan.connect")
  #expect(complete[80] == [2, 0x12, 0x10, 0x14] && complete[139] == [2, 2, 2])
}

@Test func invalidIncidentsHaveReasons() throws {
  func reason(_ change: (inout IncidentPlan.Incident) -> Void, kind: String = "upload.http") -> String {
    var incident = IncidentPlan.Incident(kind)
    change(&incident)
    do {
      _ = try run([incident], profile: network(), flows: 1)
      return "none"
    } catch { return String(describing: error) }
  }
  #expect(reason({ $0.kind = "x" }).contains("unknown kind"))
  #expect(reason({ $0.count = 9 }, kind: "scan.syn").contains("count must be 10"))
  #expect(reason({ $0.count = 200_001 }).contains("count must be"))
  #expect(reason({ $0.bytes = 0 }).contains("bytes must be"))
  #expect(reason({ $0.bytes = 9 }, kind: "scan.syn").contains("no bytes"))
  #expect(reason({ $0.port = 9 }, kind: "scan.syn").contains("own ports"))
  #expect(reason({ $0.protocol = "ssh" }).contains("no protocol"))
  #expect(reason({ $0.protocol = "tls" }, kind: "password.guessing").contains("protocol must be one of"))
  #expect(reason({ $0.client = 5 }).contains("position of a client"))
  #expect(reason({ $0.service = "x" }).contains("no service"))
  #expect(
    reason({
      $0.service = "web"
      $0.targets = 4
      $0.count = 4
    }).contains("only 3 servers"))
  #expect(reason({ $0.targets = 2 }).contains("1 to count"))
  #expect(reason({ $0.jitterPercent = 101 }).contains("jitter"))
  #expect(reason({ $0.bytes = 1 << 30 }, kind: "upload.tls").contains("limited to"))
  #expect(reason({ _ in }) == "none")
  #expect(throws: FlowError.self) { try run([], profile: nil) }
  #expect(throws: FlowError.self) { try FlowStream(incidents: IncidentPlan([])) }
}
