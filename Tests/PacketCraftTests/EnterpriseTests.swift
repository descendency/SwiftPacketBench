import BenchScenarios
import Foundation
import PacketCraft
import SwiftPacket
import Testing

@Test func editableFrames() throws {
  let options = Data([2, 4, 5, 180])
  let link = Ether(vlan: 101)
  for segment in [
    Segment.udp(src: 50000, dst: 40100), .tcp(src: 50001, dst: 80, options: options),
    .echo(id: 3, sequence: 4),
  ] {
    let raw4 = try (link / IP4() / segment / Data([1])).bytes()
    let raw6 = try (link / IP6(trafficClass: 4, flowLabel: 101) / segment / Data([1])).bytes()
    for raw in [raw4, raw6] {
      var frame = try EditableFrame(raw)
      #expect(try frame.bytes() == raw)
      frame.payload = Data([3, 4, 5, 6])
      let encoded = try frame.bytes()
      let p = Packet.decode(encoded, startingAt: .ethernet, using: .standard)
      #expect(p.isTransportChecksumValid == true)
      #expect(try EditableFrame(encoded).payload == frame.payload)
      for length in 0..<raw.count {
        #expect(throws: CraftError.self) { try EditableFrame(raw.prefix(length)) }
      }
    }
  }
  for n in [1, 41, 44] {
    #expect(throws: CraftError.self) {
      try (link / IP4() / .tcp(src: 1, dst: 2, options: Data(repeating: 1, count: n))).bytes()
    }
  }
}

@Test func declarativeFields() throws {
  let layout = try MessageLayout([
    .integer("version", bytes: 1), .length16(of: "name"),
    .bytes("name"), .integer("counter", bytes: 8),
  ])
  let values: MessageLayout.Values = [
    "version": .integer(2), "name": .bytes(Data([42])), "counter": .integer(.max),
  ]
  let data = try layout.encode(values)
  #expect(data.prefix(4) == Data([2, 0, 1, 42]))
  #expect(try layout.decode(data) == values)
  #expect(throws: CraftError.self) { try layout.decode(data.dropLast()) }
  #expect(throws: CraftError.self) { try layout.decode(data + Data([0])) }
  #expect(throws: CraftError.self) { try MessageLayout([.length16(of: "unused")]) }
  #expect(throws: CraftError.self) { try MessageLayout([.integer("v", bytes: 1), .bytes("v")]) }
  #expect(throws: CraftError.self) {
    try MessageLayout([.integer("v", bytes: 1)]).encode(["v": .integer(256)])
  }
}

@Test func enterpriseReference() async throws {
  let workload = try Workload(enterpriseSessions: 79, seed: 42)
  let copy = try Workload(enterpriseSessions: 79, seed: 42)
  #expect(copy.capture.data == workload.capture.data)
  #expect(copy.expectedFlows == workload.expectedFlows)
  #expect(try Workload(enterpriseSessions: 79, seed: 43).capture.data != workload.capture.data)
  #expect(workload.expectedFlows.count == 158)
  let list = try await PacketList(data: workload.capture.data)
  let tcp = try list.filter("tcp")
  #expect(tcp.exchanges.count == 79)
  let dns = try list.filter("udp port 53")
  #expect(dns.exchanges.count > 0)
  #expect(dns.entries.count == dns.exchanges.count * 2)
  #expect(list.exchanges.allSatisfy { $0.request < $0.response && $0.nanoseconds > 0 })
  var time: Int64 = 0
  var groups = [String: [PacketList.Entry]]()
  for entry in list.entries {
    let p = entry.packet
    #expect(entry.record.info.timestampNanoseconds >= time)
    time = entry.record.info.timestampNanoseconds
    let ports = try #require(p.transportFlow)
    let client = max(try #require(ports.source.port), try #require(ports.destination.port))
    let kind = p.layer(TCP.self) == nil ? "udp" : "tcp"
    groups["\(kind)-\(client)", default: []].append(entry)
    if let answer = p.layer(DNS.self)?.answers.first {
      #expect(
        (answer.ipv4?.description ?? answer.ipv6?.description) == p.networkFlow?.source.description)
    }
    if let tcp = p.layer(TCP.self), tcp.syn { #expect(tcp.options.count == 12) }
  }
  for flow in workload.expectedFlows {
    let group = groups.removeValue(forKey: "\(flow.transport)-\(flow.clientPort)")
    let entries = try #require(group)
    let outgoing = entries.filter { $0.packet.transportFlow?.source.port == flow.clientPort }
    let incoming = entries.filter { $0.packet.transportFlow?.source.port == flow.serverPort }
    #expect(outgoing.count == flow.clientPackets && incoming.count == flow.serverPackets)
    #expect(outgoing.reduce(0) { $0 + $1.record.data.count } == flow.clientBytes)
    #expect(incoming.reduce(0) { $0 + $1.record.data.count } == flow.serverBytes)
    #expect(entries.first?.packet.networkFlow?.source.description == flow.client)
    #expect(entries.first?.packet.networkFlow?.destination.description == flow.server)
    #expect(entries.first?.record.info.timestampNanoseconds == Int64(flow.firstMicrosecond) * 1000)
    #expect(entries.last?.record.info.timestampNanoseconds == Int64(flow.lastMicrosecond) * 1000)
  }
  #expect(groups.isEmpty)
  _ = try await workload.measure(archive: true)
}

@Test func profileAndSelection() async throws {
  var profile = EnterpriseProfile()
  profile.concurrency = 2
  profile.services = [.http]
  profile.applications = [.dns]
  profile.httpResponseSizes = [8192]
  let workload = try Workload(enterpriseSessions: 3, profile: profile)
  _ = try await workload.measure()
  let list = try await PacketList(data: workload.capture.data)
  let requests = try list.filter("udp dst port 53")
  #expect(requests.entries.count == 3)
  let edited = try requests.editing { index, frame in
    frame.payload = try DNSQuery("updated.example", id: UInt16(index)).bytes()
  }
  let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: url) }
  try edited.write(to: url)
  #expect(throws: (any Error).self) { try edited.write(to: url) }
  let copy = try await PacketList(data: Data(contentsOf: url))
  #expect(
    copy.entries.map { $0.record.info.timestampNanoseconds }
      == requests.entries.map { $0.record.info.timestampNanoseconds })
  for entry in copy.entries {
    #expect(entry.packet.layer(DNS.self)?.questions.first?.name == "updated.example")
    #expect(entry.packet.isTransportChecksumValid == true)
  }
  profile.httpResponseSizes = []
  #expect(throws: BenchError.invalidSchedule) {
    try Workload(enterpriseSessions: 3, profile: profile)
  }
}

@Test func customDatagrams() async throws {
  struct Echo: DatagramFixture {
    let port: UInt16 = 40011
    func request(clientPort: UInt16?) throws -> Data { Data([1, 2, 3]) }
    func response(clientPort: UInt16?) throws -> Data? { Data([4, 5, 6]) }
  }
  var scenario = Scenario()
  scenario.applications = [.custom(Echo()), .custom(FlowExport(sequence: 88))]
  scenario.replies = true
  let workload = try Workload(sessions: 2, scenario: scenario)
  _ = try await workload.measure()
  let list = try await PacketList(data: workload.capture.data)
  #expect(try list.filter("udp port 40011").entries.count == 2)
  #expect(
    try list.filter("udp port 2055").entries.first?.packet.layer(NetFlow.self)?.flowSequence == 88)
}

@Test func scriptedTCP() throws {
  var stream = TCPConversation(
    Ether(vlan: 12) / IP6(), clientPort: 50000, serverPort: 8080,
    clientSequence: UInt32.max - 2)
  #expect(throws: CraftError.self) { try stream.step(.close(.server)) }
  var records = try stream.step(.open)
  #expect(throws: CraftError.timestampOverflow) { try stream.step(.reset(.client), after: .max) }
  #expect(stream.microseconds == 3)
  let payload = Data(repeating: 65, count: 2801)
  records += try stream.step(.transfer(.client, payload), after: 700)
  records += try stream.step(.transfer(.server, Data([1, 2, 3])))
  records += try stream.step(.close(.server))
  #expect(stream.state == .closed)
  #expect(records.count == 15)
  #expect(records[3].microseconds == 703)
  var body = Data()
  for record in records {
    let packet = Packet.decode(record.data, startingAt: .ethernet, using: .standard)
    #expect(packet.isTransportChecksumValid == true)
    let tcp = try #require(packet.layer(TCP.self))
    if record.side == .client { body.append(tcp.payload) }
    if record.microseconds == 704 { #expect(tcp.acknowledgmentNumber == 1398) }
  }
  #expect(body == payload)
  #expect(throws: CraftError.self) { try stream.step(.open) }
  var other = TCPConversation(Ether() / IP4(), clientPort: 50001, serverPort: 8080)
  _ = try other.step(.open)
  _ = try other.step(.reset(.client))
  #expect(other.state == .reset)
}

@Test func packedConditionalLayout() throws {
  let layout = try MessageLayout([
    .bits([("version", 3), ("flags", 5)]),
    .conditionalInteger("extra", bytes: 2, when: "flags", equals: 1), .bytes("payload"),
  ])
  let values: MessageLayout.Values = [
    "version": .integer(2), "flags": .integer(1),
    "extra": .integer(0x1234), "payload": .bytes(Data([7])),
  ]
  #expect(try layout.encode(values) == Data([65, 18, 52, 7]))
  #expect(try layout.decode(layout.encode(values)) == values)
  #expect(try layout.decode(Data([64, 7]))["extra"] == nil)
  var generated = [Data]()
  let axes: [(String, [MessageLayout.Value])] = [
    ("version", [.integer(0), .integer(7)]),
    ("extra", [.integer(1), .integer(2)]),
  ]
  try layout.combinations(values, varying: axes) { generated.append($0) }
  #expect(generated.map { $0[0] } == [1, 1, 225, 225])
  #expect(generated.map { $0[2] } == [1, 2, 1, 2])
  #expect(throws: CraftError.invalidFixture) {
    try layout.combinations(values, varying: axes, limit: 3) { _ in }
  }
  #expect(throws: CraftError.invalidFixture) { try MessageLayout([.bits([("x", 7)])]) }
}

@Test func boundProtocols() async throws {
  var profile = EnterpriseProfile()
  profile.applications = [.coap]
  let workload = try Workload(enterpriseSessions: 2, profile: profile)
  _ = try await workload.measure()
  let list = try await PacketList(data: workload.capture.data)
  let udp = try list.filter("udp")
  #expect(udp.exchanges.count == 2)
  var table = try DatagramBindings.standard()
  #expect(throws: CraftError.invalidFixture) {
    try table.bind("other", port: 5683, layout: CoAPRead.header())
  }
  let codes = try udp.entries.map { try table.decode($0.packet)?.fields["code"] }
  #expect(codes.filter { $0 == .integer(69) }.count == 2)
  #expect(codes.filter { $0 == .integer(1) }.count == 2)
  for app in [EnterpriseProfile.Application.ntp, .sip] {
    profile.applications = [app]
    let sample = try Workload(enterpriseSessions: 4, profile: profile)
    let packets = try await PacketList(data: sample.capture.data)
    #expect(try packets.filter("udp").exchanges.count == 4)
  }
}

@Test func timedFixtureMachine() throws {
  enum State { case idle, waiting, complete }
  enum Action { case start, reply }
  var client = FixtureMachine<State, Action, String>(initial: .idle) { state, event in
    switch (state, event) {
    case (.idle, .input(.start)): return .init(.waiting, outputs: ["query"], timeoutAfter: 100)
    case (.waiting, .timeout): return .init(.waiting, outputs: ["retry"], timeoutAfter: 100)
    case (.waiting, .input(.reply)): return .init(.complete, outputs: ["accepted"])
    default: throw CraftError.invalidFixture
    }
  }
  _ = try client.advance(to: 10, input: .start)
  #expect(throws: CraftError.invalidFixture) { try client.advance(to: 400, timerLimit: 2) }
  #expect(client.deadline == 110)
  let replies = try client.advance(to: 210, input: .reply)
  #expect(replies.map(\.value) == ["retry", "retry", "accepted"])
  #expect(replies.map(\.microseconds) == [110, 210, 210])
  #expect(try client.advance(to: 500).isEmpty)
  #expect(throws: CraftError.invalidFixture) { try client.advance(to: 400) }
}

@Test func repeatedActivity() async throws {
  var profile = EnterpriseProfile()
  profile.services = [.http]
  profile.applications = [.sflow]
  profile.concurrency = 2
  profile.activity = .init(
    clientsPerFamily: 2, servers: 2, requestsPerConnection: 4,
    thinkMicroseconds: 1_000_000, waveGapMicroseconds: 3_600_000_000)
  let workload = try Workload(enterpriseSessions: 8, profile: profile)
  #expect(workload.events.count == 64)
  #expect(Set(workload.expectedFlows.map(\.client)).count == 4)
  #expect(Set(workload.expectedFlows.map(\.server)).count == 4)
  #expect(workload.expectedFlows.last!.lastMicrosecond > 10_800_000_000)
  for flow in workload.expectedFlows where flow.transport == "tcp" {
    #expect(flow.transactions == 4)
    #expect(try #require(flow.closeMicrosecond) < flow.lastMicrosecond)
  }
  _ = try await workload.measure()
  profile.activity?.linkMbps = 1
  let queued = try Workload(enterpriseSessions: 8, profile: profile)
  let packets = try await PacketList(data: queued.capture.data)
  var last: Int64 = 0
  for entry in packets.entries {
    let wire = Int64(max(60, entry.record.data.count) + 24) * 8000
    #expect(entry.record.info.timestampNanoseconds - last >= wire)
    last = entry.record.info.timestampNanoseconds
  }
  profile.activity?.linkMbps = 0
  #expect(throws: BenchError.invalidSchedule) {
    try Workload(enterpriseSessions: 1, profile: profile)
  }
  profile.activity?.linkMbps = nil
  profile.activity?.burstEvery = 0
  #expect(throws: BenchError.invalidSchedule) {
    try Workload(enterpriseSessions: 1, profile: profile)
  }
}

@Test(arguments: EnterpriseStream.allCases)
func applicationStream(_ service: EnterpriseStream) async throws {
  var profile = EnterpriseProfile()
  profile.services = [try #require(Scenario.Service(rawValue: service.rawValue))]
  let workload = try Workload(enterpriseSessions: 2, profile: profile)
  let tcp = workload.expectedFlows.filter { $0.transport == "tcp" }
  #expect(tcp.count == 2)
  #expect(
    tcp.allSatisfy { $0.serverPort == service.port && $0.clientPackets > 4 && $0.serverPackets > 3 }
  )
  _ = try await workload.measure()
}

@Test func wireAuditPreservesIndices() async throws {
  var capture = Capture()
  try capture.append(raw: Data([1]), originalLength: 60)
  try capture.append(raw: Data([2]))
  let audit = try await PacketList(data: capture.data).audit()
  #expect(audit.packets == 2)
  #expect(audit.exact == 0)
  #expect(audit.failures["truncated"] == [0])
  #expect(audit.failures["decode: Ethernet"] == [1])
}
