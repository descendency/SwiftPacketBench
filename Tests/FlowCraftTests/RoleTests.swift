import Foundation
import PacketCraft
import Testing

@testable import FlowCraft

private func example(_ name: String) throws -> FlowProfile {
  let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent()
  return try JSONDecoder().decode(
    FlowProfile.self, from: Data(contentsOf: root.appendingPathComponent("Examples/\(name).json")))
}

private func flows(_ profile: FlowProfile, _ count: Int, seed: UInt64 = 1) throws -> [ExpectedFlow] {
  var stream = try FlowStream(profile: profile, flows: count, seed: seed)
  while try stream.next() != nil {}
  return stream.finished
}

private func service(_ name: String, _ model: String, weight: UInt64 = 1, servers: Int = 1) -> FlowProfile.Service {
  FlowProfile.Service(name: name, protocol: model, servers: servers, weight: weight, shapes: [.fixed])
}

private func profile(_ services: [FlowProfile.Service], clients: Int = 100, gap: UInt64 = 1_000_000) -> FlowProfile {
  FlowProfile(
    clients: clients, meanGapMicroseconds: gap, roundTripMicroseconds: try! Quantiles([1000, 2000]), services: services)
}

@Test func sharesFollowTheirWeights() throws {
  var rng = FixtureRandom(seed: 1)
  let shares = try #require(Shares([0, 3, 0, 1, 0]))
  var counts = [0, 0, 0, 0, 0]
  for _ in 0..<4000 { counts[shares.pick(&rng)] += 1 }
  #expect(counts[0] == 0 && counts[2] == 0 && counts[4] == 0)
  #expect((2850...3150).contains(counts[1]))
  #expect(Shares([0, 0]) == nil)
  #expect(try Quantiles([10, 20, 40]).value(at: 750_000) == 30)
  #expect(try Quantiles([10, 20, 40]).value(at: 1_000_000) == 40)
}

/// The clock starts at 22:13:20 UTC.
@Test func hoursSetTheRate() throws {
  var profile = profile([service("a", "opaque-udp")], gap: 60_000_000)
  profile.hours = Array(repeating: 0, count: 24)
  profile.hours![9] = 1
  profile.hours![10] = 3
  let starts = try flows(profile, 3000).map(\.firstMicrosecond)
  let hours = starts.map { Int(($0 / 1_000_000 + 80_000) % 86_400 / 3600) }
  #expect(Set(hours) == [9, 10])
  let busy = Double(hours.filter { $0 == 10 }.count) / 3000
  #expect((0.70...0.80).contains(busy))
  // The average over whole days stays as given: 1,440 flows each day.
  #expect((1.8...2.4).contains(Double(starts.max()! - starts.min()!) / 86_400e6))
  profile.utcOffsetMinutes = -90
  let local = try flows(profile, 900).map { ($0.firstMicrosecond / 1_000_000 + 80_000 + 86_400 - 5400) % 86_400 / 3600 }
  #expect(Set(local) == [9, 10])
}

@Test func rolesHaveTheirOwnServicesAndHosts() throws {
  var profile = profile([service("a", "opaque-udp"), service("b", "opaque-udp")], clients: 60)
  profile.roles = [
    .init(name: "desks", clients: 50, weight: 3, services: ["b": 0]),
    .init(name: "servers", clients: 10, weight: 1, services: ["a": 0], activity: try Quantiles([0, 0, 100])),
  ]
  let flows = try flows(profile, 2000)
  let desks = flows.filter { $0.role == "desks" }
  let servers = flows.filter { $0.role == "servers" }
  #expect(desks.count + servers.count == 2000 && (1400...1600).contains(desks.count))
  #expect(desks.allSatisfy { $0.name == "a" } && servers.allSatisfy { $0.name == "b" })
  #expect(Set(desks.map(\.client)).isDisjoint(with: servers.map(\.client)))
  // Half of the servers do nothing.
  #expect(Set(servers.map(\.client)).count == 5)
}

@Test func lookupsComeFirst() throws {
  var web = service("web", "http", servers: 40)
  web.before = [.init(service: "dns", percent: 100), .init(service: "ticket", percent: 50)]
  web.visit = .init(
    connections: try Quantiles([1, 5]), gapMicroseconds: try Quantiles([10, 5000]), sameServerPercent: 50)
  var profile = profile([web, service("dns", "dns", weight: 0), service("ticket", "kerberos", weight: 0)])
  profile.ipv6Percent = 30
  let flows = try flows(profile, 300)
  let visits = Dictionary(grouping: flows) { $0.visit! }
  #expect(visits.count == 300)
  var tickets = 0
  for members in visits.values {
    #expect(Set(members.map(\.client)).count == 1)
    let lookup = try #require(members.first { $0.part == .lookup })
    let first = try #require(members.first { $0.part == .first })
    #expect(lookup.lastMicrosecond < first.firstMicrosecond)
    let name = lookup.transactions[0].request!.split(separator: " ")[1]
    #expect(name.hasPrefix("w") && name.hasSuffix(".s1.example.test"))
    if let ticket = members.first(where: { $0.part == .before }) {
      tickets += 1
      #expect(lookup.lastMicrosecond < ticket.firstMicrosecond && ticket.lastMicrosecond < first.firstMicrosecond)
    }
  }
  #expect((110...190).contains(tickets))
}

@Test(arguments: ["http", "tls", "dns", "dns-tcp", "opaque", "opaque-udp", "quic"])
func connectionsMeetMeasuredTotals(_ name: String) throws {
  var item = service("a", name)
  let isShort = name.hasPrefix("dns")
  let up = isShort ? try Quantiles([45, 80]) : try Quantiles([4000, 20_000])
  let down = isShort ? try Quantiles([120, 400]) : try Quantiles([7000, 60_000])
  item.shapes[0].exchanges = try Quantiles([1, 4])
  item.shapes[0].clientBytes = up
  item.shapes[0].serverBytes = down
  item.shapes[0].durationMicroseconds = try Quantiles([2_000_000, 300_000_000])
  let flows = try flows(profile([item]), 100)
  let sizes = flows.map(\.fromClient.payloadBytes).sorted()
  // Both ends of the range and its middle, with some tolerance for what a protocol cannot do.
  #expect(Double(sizes[5]) > 0.8 * Double(up.values[0]) && Double(sizes[95]) < 1.25 * Double(up.values.last!))
  let middle = Double(up.values[0] + up.values.last!) / 2
  #expect((0.7...1.35).contains(Double(sizes[50]) / middle))
  if flows[0].transport == .tcp {
    let times = flows.map { $0.lastMicrosecond - $0.firstMicrosecond }.sorted()
    #expect(times[0] >= 2_000_000 && times[99] < 301_000_000)
    #expect((100_000_000...200_000_000).contains(times[50]))
  }
}

/// Quiet connections stay visible, so that monitors keep them in one piece.
@Test func quietConnectionsSendProbes() throws {
  var item = service("a", "http")
  item.shapes[0].durationMicroseconds = try Quantiles([600_000_000, 600_000_000])
  var stream = try FlowStream(profile: profile([item]), flows: 1)
  var last: UInt64 = 0
  while let packet = try stream.next() {
    #expect(packet.microsecond - last < 60_000_000 || last == 0)
    last = packet.microsecond
  }
  let flow = stream.finished[0]
  #expect((599_000_000...601_000_000).contains(flow.lastMicrosecond - flow.firstMicrosecond))
}

// MARK: Calibration

private let names = [
  "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration", "orig_bytes",
  "resp_bytes", "conn_state", "history",
]

private func log(_ rows: [[String]]) -> Data {
  Data(
    (["#separator \\x09", "#fields\t" + names.joined(separator: "\t")] + rows.map { $0.joined(separator: "\t") })
      .joined(separator: "\n").utf8)
}

private let measured: [[String]] = (0..<200).flatMap { number -> [[String]] in
  let time = 1_600_000_000 + number * 30
  let web =
    number % 10 == 0
    ? ["-", "0.050000", "0", "0", "REJ", "Sr"] : ["ssl", "12.5", "2000", String(5000 + number * 100), "SF", "ShADadfF"]
  return [
    [
      "\(time).0", "C1", "192.168.1.\(number % 4 + 1)", "50000", "192.168.1.250", "53", "udp", "dns", "0.02", "40",
      "120",
      "SF", "Dd",
    ],
    ["\(time).1", "C2", "192.168.1.\(number % 4 + 1)", "50001", "93.184.216.\(number % 8)", "443", "tcp"] + web,
    ["\(time).2", "C3", "192.168.1.9", "0", "192.168.1.1", "0", "icmp", "-", "-", "-", "-", "OTH", "-"],
  ]
}

@Test func calibrationMeasuresTheMix() throws {
  let (profile, report) = try Calibration.profile(from: log(measured))
  #expect(report.lines == 600 && report.flows == 400 && report.skipped == ["icmp is not modelled": 200])
  let tls = try #require(profile.services.first { $0.protocol == "tls" })
  #expect(tls.weight == 200 && tls.external == true && tls.servers == 8 && tls.port == 443)
  // Every connection follows its lookup, so no lookup stands alone.
  #expect(tls.before?.first?.percent == 100)
  let dns = try #require(profile.services.first { $0.protocol == "dns" })
  #expect(dns.weight == 0 && dns.external == false)
  #expect(tls.shapes.reduce(0) { $0 + ($1.endings?["refused"] ?? 0) } == 20)
  #expect(tls.shapes.reduce(0) { $0 + ($1.endings?["closedByServer"] ?? 0) } == 180)
  #expect(profile.clients == 4 && profile.gapMicroseconds?.values.last == 30_000_000)
  let text = String(decoding: try JSONEncoder().encode(profile), as: UTF8.self)
  #expect(!text.contains("192.168") && !text.contains("93.184"))
  let made = try flows(profile, 300).filter { $0.name == tls.name }
  #expect(made.count == 300)
  let sizes = made.filter { $0.ending.connects }.map(\.fromServer.payloadBytes).sorted()
  #expect((13_000...17_000).contains(sizes[sizes.count / 2]))
}

@Test func calibrationReadsJSON() throws {
  let lines = measured.map { row in
    "{"
      + zip(names, row).filter { $1 != "-" }.map { name, value in
        ["id.orig_p", "id.resp_p", "duration", "orig_bytes", "resp_bytes", "ts"].contains(name)
          ? "\"\(name)\":\(value)" : "\"\(name)\":\"\(value)\""
      }.joined(separator: ",") + "}"
  }
  let json = try Calibration.profile(from: Data(lines.joined(separator: "\n").utf8))
  #expect(try json == Calibration.profile(from: log(measured)))
  var options = Calibration.Options()
  options.clients = ["192.168.1.0/30"]
  #expect(try Calibration.profile(from: log(measured), options).1.clients == 3)
  #expect(throws: FlowError.self) { try Calibration.profile(from: Data("a,b\n1,2\n".utf8)) }
  #expect(throws: FlowError.self) { try Calibration.profile(from: Data()) }
  options.clients = ["192.168.1.0/99"]
  #expect(throws: FlowError.self) { try Calibration.profile(from: log(measured), options) }
}

@Test func calibratedTailsStayNarrow() throws {
  // One huge value among many small ones must not stretch the last percent.
  let values = (0..<1000).map { UInt64($0 % 10) } + [1_000_000]
  let result = try Calibration.quantiles(values)
  #expect(result.value(at: 998_000) < 10 && result.values.last == 1_000_000)
}

@Test func badRolesAreRejected() throws {
  func reject(_ change: (inout FlowProfile) -> Void) {
    var item = profile([service("a", "http"), service("b", "dns"), service("c", "dhcp")])
    change(&item)
    #expect(throws: FlowError.self) { try item.validate() }
  }
  reject { $0.hours = [1, 2] }
  reject { $0.hours = Array(repeating: 0, count: 24) }
  reject { $0.roles = [.init(name: "x", clients: 5, weight: 1)] }
  reject { $0.roles = [.init(name: "x", clients: 100, weight: 1, services: ["nothing": 1])] }
  reject { $0.roles = [.init(name: "x", clients: 100, weight: 1, services: ["a": 0, "b": 0, "c": 0])] }
  reject { $0.services[0].before = [.init(service: "a", percent: 10)] }
  reject { $0.services[0].before = [.init(service: "c", percent: 10)] }
  reject { $0.services[0].before = [.init(service: "b", percent: 101)] }
  reject { $0.services[2].before = [.init(service: "b", percent: 10)] }
  reject { $0.services[0].popularity = .fixed(0) }
  reject { $0.services[0].shapes[0].clientBytes = .fixed(10) }
  reject { $0.utcOffsetMinutes = 2000 }
  reject { $0.gapMicroseconds = .fixed(0) }
  reject {
    $0.services[0].shapes[0].durationMicroseconds = .fixed(10)
    $0.paths = [try! JSONDecoder().decode(NetworkPath.self, from: Data("{}".utf8))]
  }
}

@Test(arguments: ["flows-browsing", "flows-roles"])
func measuredExamplesAreRepeatable(_ name: String) throws {
  let profile = try example(name)
  let first = try flows(profile, 60, seed: 4)
  #expect(try first == flows(profile, 60, seed: 4))
  #expect(first.contains { $0.part == .lookup })
}
