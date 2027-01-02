import Foundation
import PacketCraft
import Testing

@testable import FlowCraft

private func example(_ name: String) throws -> Data {
  let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent()
  return try Data(contentsOf: root.appendingPathComponent("Examples/\(name).json"))
}
private func profile(_ name: String) throws -> FlowProfile {
  try JSONDecoder().decode(FlowProfile.self, from: example(name))
}

private func generate(
  _ stream: FlowStream, limit: Int = .max
) throws -> (packets: [GeneratedPacket], flows: [ExpectedFlow], stream: FlowStream) {
  var stream = stream
  var packets = [GeneratedPacket]()
  while packets.count < limit, let packet = try stream.next() { packets.append(packet) }
  return (packets, stream.finished, stream)
}

private func script(
  _ messages: [FlowScript.Line], edits: [FlowScript.Edit] = [], udp: Bool = false
) -> FlowScript {
  var item = FlowScript.Connection(
    "test", start: 0, client: "10.0.0.1", clientPort: 1000, server: "10.0.0.2", serverPort: 2000)
  item.messages = messages
  item.edits = edits
  if udp { item.transport = .udp }
  return FlowScript([item])
}

/// The fast writer must agree with PacketCraft, whose frames are checked against Scapy.
@Test func writerMatchesPacketCraft() throws {
  let macs = ("02:00:00:00:00:0a", "02:00:00:00:00:0b")
  let content = Content(fill: 7, count: 33) + Content("odd length payload") + Content(fill: 0xff, count: 1500)
  let payload = content.slice(5, 1201)
  for v6 in [false, true] {
    let (a, b) = v6 ? ("2001:db8::1", "2001:db8:5::ffff") : ("10.0.0.1", "198.18.4.200")
    let client = try HostAddress(a, mac: [2, 0, 0, 0, 0, 10])
    let server = try HostAddress(b, mac: [2, 0, 0, 0, 0, 11])
    for tcp in [false, true] {
      for flags: Flags in tcp ? [.syn, [.syn, .ack], [.psh, .ack]] : [[]] {
        var writer = FrameWriter(from: client, port: 50000, to: server, port: 80, tcp: tcp)
        var frame = [UInt8]()
        try writer.write(
          content, from: 5, count: 1201, seq: 0xffff_fff0, ack: 9, flags: flags, change: nil, to: &frame)
        let options =
          flags.contains(.syn)
          ? Data([2, 4, v6 ? 5 : 5, v6 ? 0xa0 : 0xb4, 4, 2, 1, 3, 3, 7, 1, 1]) : Data()
        let segment: Segment =
          tcp
          ? .tcp(src: 50000, dst: 80, seq: 0xffff_fff0, ack: 9, flags: flags, options: options)
          : .udp(src: 50000, dst: 80)
        let ether = Ether(src: macs.0, dst: macs.1)
        let expected = Array(
          try v6
            ? (ether / IP6(src: a, dst: b) / segment / Data(payload.bytes)).bytes()
            : (ether / IP4(src: a, dst: b) / segment / Data(payload.bytes)).bytes())
        #expect(frame == expected)
      }
    }
  }
}

@Test func generationIsRepeatable() throws {
  let profile = try profile("flows-office")
  let script = try JSONDecoder().decode(FlowScript.self, from: example("flows-script"))
  func run(_ seed: UInt64) throws -> ([[UInt8]], [UInt64], [ExpectedFlow]) {
    let result = try generate(FlowStream(profile: profile, flows: 300, script: script, seed: seed))
    return (result.packets.map(\.bytes), result.packets.map(\.microsecond), result.flows)
  }
  let first = try run(7)
  let second = try run(7)
  #expect(first == second)
  #expect(first.1 == first.1.sorted())
  #expect(try run(8).0 != first.0)
  // A longer run begins with the same flows.
  let longer = try generate(FlowStream(profile: profile, flows: 600, seed: 7), limit: 2000)
  let shorter = try generate(FlowStream(profile: profile, flows: 300, seed: 7), limit: 2000)
  #expect(longer.packets.map(\.bytes) == shorter.packets.map(\.bytes))
}

/// A known seed keeps its exact output, so a change to the format of a plan is noticed.
@Test func seedKeepsItsOutput() throws {
  let result = try generate(FlowStream(profile: profile("flows-coverage"), flows: 100, seed: 1))
  var hash: UInt64 = 0xcbf2_9ce4_8422_2325
  for packet in result.packets {
    for byte in packet.bytes { hash = (hash ^ UInt64(byte)) &* 0x100_0000_01b3 }
    hash = (hash ^ packet.microsecond) &* 0x100_0000_01b3
  }
  #expect(result.packets.count == 26668)
  #expect(hash == 9_848_591_671_102_266_295)
}

@Test func everyCaseBuilds() throws {
  for model in ProtocolCatalog.models {
    let known = Set(model.behaviours.map(\.name))
    #expect(known.count == model.behaviours.count, "\(model.name) repeats a behaviour")
    #expect(Set(model.cases.map(\.name)).count == model.cases.count, "\(model.name) repeats a case")
    // Clients of DHCP have no IPv6 address.
    for v6 in model.name == "dhcp" ? [false] : [false, true] {
      for item in model.cases {
        var connection = FlowScript.Connection(
          item.name, start: 0, client: v6 ? "2001:db8::1" : "10.0.0.1", clientPort: 50000,
          server: v6 ? "2001:db8::2" : "10.0.0.2")
        connection.protocol = model.name
        connection.cases = [item.name]
        let flows = try generate(FlowStream(script: FlowScript([connection]))).flows
        let flow = try #require(flows.first { $0.name == item.name })
        // These servers speak first, and the client leaves without sending anything.
        let silent =
          model.name == "mysql"
          ? ["refused.full", "refused.host", "refused.blocked"] : ["stopped.version", "too-many"]
        let sends = !silent.contains(item.name)
        #expect(flow.serverPort == model.port && (flow.fromClient.payloadBytes > 0) == sends)
        #expect(Set(flow.behaviours).isSubset(of: known), "\(model.name) \(item.name) \(flow.behaviours)")
        #expect(model.behaviours.isEmpty == flow.behaviours.isEmpty, "\(model.name) \(item.name)")
      }
    }
  }
}

@Test func coverageStaysHigh() throws {
  let stream = try generate(FlowStream(profile: profile("flows-coverage"), flows: 7600, seed: 2)).stream
  let missing = Dictionary(uniqueKeysWithValues: stream.coverage.rows.map { ($0.protocol, $0.missing) })
  let signatures = [
    "code.DSOTYPENI", "code.BADKEY", "code.BADTIME", "type.APL", "type.HIP", "opcode.STATUS",
    "opcode.DSO", "signed.transaction",
  ]
  #expect(missing["dns"] == signatures)
  #expect(missing["dns-tcp"] == signatures)
  #expect(
    missing["tls"] == [
      "compression.deflate", "exchange.anonymous", "exchange.srp", "group.x448",
      "extension.max_fragment_length", "extension.heartbeat", "extension.delegated_credential",
      "certificate.raw-public-key", "handshake.ech-accepted", "alert.record_overflow",
    ])
  #expect(
    missing["ssh"] == [
      "transport.unimplemented", "compression.zlib", "auth.security-key", "auth.gssapi", "kex.gssapi",
      "request.xon-xoff", "channel.tun@openssh.com",
    ])
  let mail = ["session.implicit-tls", "auth.GSSAPI", "content.smime-encrypted"]
  #expect(missing["smtp"] == mail)
  #expect(missing["pop3"] == mail)
  #expect(missing["imap"].map { Set($0) } == Set(mail + ["command.COMPRESS"]))
  #expect(
    missing["ftp"].map { Set($0) } == [
      "code.110", "code.551", "type.ebcdic", "structure.record", "mode.block", "mode.compressed",
      "command.CCC", "code.232", "session.implicit-tls",
    ])
  let kerberos = ["option.validate", "padata.fx-error", "padata.spake"]
  #expect(missing["kerberos"] == kerberos)
  #expect(missing["kerberos-udp"] == kerberos)
  #expect(
    missing["redis"] == [
      "type.streamed", "command.PSYNC", "command.REPLCONF", "module.json", "module.search",
      "module.timeseries", "session.tls",
    ])
  #expect(
    missing["mysql"] == [
      "login.sha256_password", "login.multi-factor", "session.zstd", "command.BINLOG_DUMP_GTID",
      "command.CLONE", "packet.split", "binlog.format", "binlog.rows",
    ])
  #expect(
    missing["postgres"] == ["login.scram-sha-256-plus", "login.gss", "login.sspi", "session.gss"])
  #expect(
    missing["ntp"].map { Set($0) } == [
      "mode.broadcast", "auth.autokey", "nts.key-establishment", "mode.interleaved", "control.ASYNCMSG",
    ])
  #expect(missing["syslog"] == ["data.ssign"])
  #expect(missing["syslog-tcp"] == ["data.ssign", "session.tls"])
  let calls = ["auth.AKAv1-MD5", "content.smime", "call.forked"]
  #expect(missing["sip"] == calls)
  #expect(missing["sip-tcp"] == calls + ["session.tls", "session.websocket"])
  #expect(
    missing["dhcp"].map { Set($0) } == [
      "path.link-broadcast", "message.BULKLEASEQUERY", "message.FORCERENEW", "option.authentication",
    ])
  #expect(
    missing["bgp"].map { Set($0) } == [
      "attribute.BGPsec_PATH", "attribute.ATTR_SET", "capability.bgpsec", "family.l2vpn-vpls",
      "family.ipv4-sr-policy", "session.tcp-md5", "session.tcp-ao",
    ])
  #expect(missing["rdp"] == ["security.RDSTLS", "security.RDSAAD", "auth.Kerberos"])
  #expect(missing["rdpeudp"] == ["session.tls", "session.dtls"])
  #expect(missing["modbus"] == ["session.tls"])
  let dataSets = ["object.85:1", "object.86:1", "object.87:1", "object.88:1"]
  #expect(missing["dnp3"] == dataSets + ["session.tls"])
  #expect(missing["dnp3-udp"] == dataSets)
  #expect(missing["ocsp"] == ["request.service-locator", "answer.archive-cutoff"])
  #expect(missing["pe"] == [])
  #expect(missing["mqtt"] == ["session.tls", "session.websocket"])
  #expect(missing["rfb"] == ["encoding.zrle", "security.tls"])
  #expect(missing["irc"] == ["session.implicit-tls"])
  #expect(missing["xmpp"] == ["session.compression", "session.implicit-tls"])
  #expect(missing["xmpp-server"] == ["session.implicit-tls"])
  #expect(
    missing["coap"].map { Set($0) } == [
      "option.Q-Block1", "option.Q-Block2", "session.multicast", "session.dtls", "option.OSCORE",
      "token.extended",
    ])
  #expect(missing["http2"] == ["method.TRACE", "start.upgrade"])
  #expect(missing["h2"] == ["method.TRACE"])
  #expect(
    missing["quic"] == [
      "frame.ACK_ECN", "close.CRYPTO_BUFFER_EXCEEDED", "close.KEY_UPDATE_ERROR",
      "close.AEAD_LIMIT_REACHED", "close.NO_VIABLE_PATH", "loss.retransmission",
      "path.preferred-address", "method.TRACE",
    ])
  #expect(
    missing["radius"] == ["message.Disconnect-Request", "message.CoA-Request", "session.tcp", "session.tls"])
  #expect(missing["radius-accounting"] == [])
  #expect(missing["snmp"] == ["session.tcp", "session.dtls"])
  #expect(missing["snmp-trap"] == [])
  #expect(missing["tacacs"] == ["authentication.sendauth", "session.tls"])
  #expect(
    missing["telnet"] == [
      "authentication.srp", "option.line-mode", "option.tn3270e", "session.starttls", "session.implicit-tls",
    ])
  #expect(missing["nfs"] == ["operation.LAYOUTGET", "session.callback", "operation.GETXATTR"])
  for name in ["rlogin", "rsh", "portmapper", "portmapper-tcp", "mount", "nfs-udp"] { #expect(missing[name] == []) }
  #expect(missing["netbios-ns"] == ["query.broadcast"])
  #expect(missing["netbios-dgm"] == ["datagram.error", "datagram.fragments"])
  #expect(missing["bittorrent"] == ["message.hash-request", "session.encrypted", "session.utp"])
  #expect(missing["bittorrent-dht"] == ["reply.nodes6", "query.get", "query.put", "query.sample_infohashes"])
  #expect(missing["bittorrent-tracker"] == ["reply.gzip", "session.udp"])
  #expect(missing["gnutella"] == ["session.udp", "session.tls"])
  #expect(missing["ncp"] == ["session.signed"])
  for name in ["netbios-ssn", "ident", "finger"] { #expect(missing[name] == []) }
  #expect(
    missing["ldap"] == [
      "operation.transaction", "filter.absolute-true", "session.implicit-tls", "extended.cancel",
      "extended.refresh", "control.virtual-list-view", "control.persistent-search",
      "control.password-policy", "cldap.ping",
    ])
  #expect(
    missing["smb"] == [
      "context.rdma", "context.transport", "session.bound", "encryption.share", "compression.lznt1",
      "compression.lz77", "share.printer", "ioctl.trim", "lease.break", "info.streams", "info.quota",
    ])
  #expect(
    missing["http"] == [
      "transfer.gzip", "header.folded", "coding.br", "coding.zstd", "auth.digest", "webdav",
    ])
}

@Test func portsRest() throws {
  var pool = PortPool(clients: 1)
  let first = try pool.take(client: 0, at: 0)
  pool.release(first, client: 0, at: 1000)
  let second = try pool.take(client: 0, at: PortPool.restMicroseconds + 999)
  #expect(second != first)
  #expect(try pool.take(client: 0, at: PortPool.restMicroseconds + 1000) == first)
  var seen = Set([first, second])
  #expect(throws: FlowError.self) {
    while true { seen.insert(try pool.take(client: 0, at: PortPool.restMicroseconds + 1000)) }
  }
  #expect(!seen.contains(51820) && seen.count == 65536 - 49152 - 1)
}

/// A client has one port 68, so it can start only one DHCP exchange in two minutes.
@Test func fixedPortsRest() throws {
  var pool = PortPool(clients: 2)
  try pool.take(68, client: 0, at: 0)
  try pool.take(68, client: 1, at: 0)
  #expect(throws: FlowError.self) { try pool.take(68, client: 0, at: 10) }
  pool.release(68, client: 0, at: 1000)
  #expect(throws: FlowError.self) { try pool.take(68, client: 0, at: PortPool.restMicroseconds + 999) }
  try pool.take(68, client: 0, at: PortPool.restMicroseconds + 1000)

  var profile = try profile("flows-coverage")
  profile.services = profile.services.filter { $0.name == "dhcp" }
  let flows = try generate(FlowStream(profile: profile, flows: 60)).flows
  #expect(Set(flows.map(\.clientPort)) == [67, 68])
  #expect(flows.allSatisfy { !$0.client.contains(":") })
  profile.clients = 10
  #expect(throws: FlowError.self) { try generate(FlowStream(profile: profile, flows: 60)) }
}

/// Memory follows the flows that are open together, so it must not grow with the total.
@Test func openFlowsStayBounded() throws {
  func peak(_ flows: Int) throws -> Int {
    var stream = try FlowStream(profile: profile("flows-coverage"), flows: flows)
    while try stream.next() != nil { stream.finished.removeAll() }
    #expect(stream.openFlows == 0)
    return stream.peakOpenFlows
  }
  #expect(try peak(4000) < peak(1000) * 2)
}

@Test func editsChangeOnlyTheirPacket() throws {
  let messages: [FlowScript.Line] = [
    .init(.client, fill: 4000), .init(.server, text: "ok", pauseMicroseconds: 100),
  ]
  let plain = try generate(FlowStream(script: script(messages)))
  func edited(_ action: FlowScript.Edit.Action, _ set: (inout FlowScript.Edit) -> Void = { _ in })
    throws -> (packets: [GeneratedPacket], flows: [ExpectedFlow], stream: FlowStream)
  {
    var edit = FlowScript.Edit(action, packet: 4)
    set(&edit)
    return try generate(FlowStream(script: script(messages, edits: [edit])))
  }
  func payloads(_ packets: [GeneratedPacket]) -> [[UInt8]] { packets.map { Array($0.bytes[34...]) } }
  let original = payloads(plain.packets)

  let dropped = try edited(.drop)
  #expect(dropped.packets.count == plain.packets.count - 1)
  #expect(payloads(dropped.packets) == Array(original[..<4] + original[5...]))
  #expect(dropped.flows[0].edited && !plain.flows[0].edited)
  #expect(dropped.flows[0].fromClient.payloadBytes == plain.flows[0].fromClient.payloadBytes - 1460)

  let duplicated = try edited(.duplicate) { $0.microseconds = 1 }
  #expect(payloads(duplicated.packets) == Array(original[...4] + original[4...]))

  let delayed = try edited(.delay) { $0.microseconds = 30_000 }
  #expect(payloads(delayed.packets).last == original[4])
  #expect(delayed.packets.last?.microsecond == plain.packets[4].microsecond + 30_000)

  let moved = try edited(.moveAfter) { $0.target = 5 }
  #expect(payloads(moved.packets) == Array(original[..<4]) + [original[5], original[4]] + original[6...])

  let corrupt = try edited(.corrupt) { $0.checksum = .transport }
  let differences = zip(corrupt.packets, plain.packets).enumerated().flatMap { number, pair in
    pair.0.bytes.indices.filter { pair.0.bytes[$0] != pair.1.bytes[$0] }.map { [number, $0] }
  }
  #expect(differences == [[4, 50], [4, 51]])

  let changed = try edited(.change) {
    $0.ttl = 3
    $0.window = 7
    $0.text = "new"
  }.packets[4].bytes
  #expect(changed[22] == 3 && Array(changed[48..<50]) == [0, 7] && Array(changed[54...]) == Array("new".utf8))

  let cut = try edited(.truncate) { $0.bytes = 60 }.packets[4]
  #expect(cut.bytes.count == 60 && cut.originalLength == 1514)

  let pieces = try edited(.fragment) { $0.bytes = 576 }
  #expect(pieces.packets.count == plain.packets.count + 2)
  #expect(pieces.packets[4...6].flatMap { $0.bytes[34...] } == original[4])
  #expect(pieces.flows[0].fromClient.packets == plain.flows[0].fromClient.packets + 2)
}

@Test func scriptsRejectMistakes() throws {
  let hello = [FlowScript.Line(.client, text: "hello")]
  func rejects(_ script: FlowScript) { #expect(throws: FlowError.self) { try FlowStream(script: script) } }
  rejects(FlowScript([]))
  rejects(script(hello, edits: [.init(.drop, packet: 99)]))
  rejects(script(hello, edits: [.init(.drop, packet: -1)]))
  rejects(script(hello, edits: [.init(.delay, packet: 0)]))
  rejects(script(hello, edits: [.init(.moveAfter, packet: 0)]))
  rejects(script(hello, edits: [.init(.drop, packet: 0), .init(.drop, packet: 0)]))
  rejects(script([.init(.client, hex: "abc")]))
  rejects(script([.init(.client, hex: "zz")]))
  rejects(script([.init(.client, fill: -1)]))
  rejects(script([.init(.client)]))
  rejects(script([.init(.client, text: "a", segments: [0])]))
  rejects(script([], udp: true))
  rejects(script([.init(.client, fill: 65508)], udp: true))
  var item = script(hello).connections[0]
  item.server = "2001:db8::1"
  rejects(FlowScript([item]))
  item = script(hello).connections[0]
  item.clientPort = 65535
  item.repeat = .init(count: 2, everyMicroseconds: 1)
  rejects(FlowScript([item]))
  item = script(hello).connections[0]
  item.messages = nil
  item.protocol = "http"
  item.cases = ["close.header", "get"]
  rejects(FlowScript([item]))
  item.cases = ["unknown"]
  rejects(FlowScript([item]))
  item.protocol = "unknown"
  rejects(FlowScript([item]))
}

@Test func scriptsRejectOverflow() throws {
  let hello = [FlowScript.Line(.client, text: "hello")]
  for change in 0..<4 {
    var item = script(hello).connections[0]
    switch change {
    case 0: item.startMicrosecond = .max
    case 1: item.roundTripMicroseconds = .max
    case 2: item.messages?[0].pauseMicroseconds = .max
    default: item.repeat = .init(count: 2, everyMicroseconds: .max)
    }
    #expect(throws: FlowError.self) { try FlowStream(script: FlowScript([item])) }
  }
  var edit = FlowScript.Edit(.delay, packet: 0)
  edit.microseconds = .max
  #expect(throws: FlowError.self) { try FlowStream(script: script(hello, edits: [edit])) }
}

@Test func repeatedConnections() throws {
  var item = script([]).connections[0]
  item.messages = nil
  item.ending = .refused
  item.repeat = .init(count: 50, everyMicroseconds: 10, clientPortStep: 0, serverPortStep: 2)
  let flows = try generate(FlowStream(script: FlowScript([item]))).flows
  #expect(flows.map(\.serverPort).sorted() == (0..<50).map { 2000 + 2 * $0 })
  #expect(flows.allSatisfy { $0.fromClient.packets == 1 && $0.fromServer.packets == 1 })
}

@Test func profilesRejectMistakes() throws {
  let good = try profile("flows-coverage")
  func rejects(_ change: (inout FlowProfile) throws -> Void) rethrows {
    var bad = good
    try change(&bad)
    #expect(throws: FlowError.self) { try FlowStream(profile: bad, flows: 1) }
  }
  rejects { $0.clients = 0 }
  rejects { $0.meanGapMicroseconds = 0 }
  rejects { $0.ipv6Percent = 101 }
  rejects { $0.services = [] }
  rejects { $0.services[1].name = $0.services[0].name }
  rejects { $0.services[0].protocol = "unknown" }
  rejects { $0.services[0].servers = 251 }
  rejects { $0.services[0].shapes = [] }
  rejects { $0.services[0].endings = ["exploded": 1] }
  rejects { $0.services[0].endings = ["closed": 0] }
  rejects { $0.services[1].endings = ["reset": 1] }
  rejects { $0.services[0].cases = ["unknown": 1] }
  rejects { bad in
    bad.services[0].cases = [:]
    for item in HTTPModel().cases { bad.services[0].cases?[item.name] = 0 }
  }
  #expect(throws: FlowError.self) { try FlowStream(profile: good, flows: 0) }
  #expect(throws: FlowError.self) { try Quantiles([1]) }
  #expect(throws: FlowError.self) { try Quantiles([2, 1]) }
  #expect(throws: FlowError.self) { try Quantiles([1, 2], percentiles: [0, 99]) }
}

@Test func samplesFollowTheirPercentiles() throws {
  let shape = try Quantiles([0, 100, 1_000_000], percentiles: [0, 90, 100])
  var rng = FixtureRandom(seed: 3)
  let values = (0..<20_000).map { _ in shape.sample(&rng) }
  let small = values.filter { $0 <= 100 }.count
  #expect((17_800...18_200).contains(small))
  #expect(values.allSatisfy { $0 <= 1_000_000 })
  var whole = FixtureRandom(seed: 4)
  _ = try Quantiles([0, .max]).sample(&whole)
  #expect(try JSONDecoder().decode(Quantiles.self, from: JSONEncoder().encode(shape)) == shape)
}

@Test func captureFilesMustBeNew() throws {
  let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: folder) }
  let capture = folder.appendingPathComponent("a.pcap")
  let truth = folder.appendingPathComponent("a.jsonl")
  let stream = try FlowStream(profile: profile("flows-coverage"), flows: 20)
  let summary = try FlowCapture.write(stream, to: capture, truth: truth)
  let size = try Data(contentsOf: capture).count
  #expect(size == 24 + 16 * summary.packets + summary.frameBytes)
  let lines = try Data(contentsOf: truth).split(separator: 10)
  #expect(lines.count == summary.flows)
  _ = try lines.map { try JSONDecoder().decode(ExpectedFlow.self, from: Data($0)) }
  #expect(throws: FlowError.self) { try FlowCapture.write(stream, to: capture, truth: nil) }
}

/// RFC 8448 section 3, which prints every step of one handshake.
@Test func tlsKeySchedule() {
  let hash = HashKind.sha256
  let zeros = [UInt8](repeating: 0, count: 32)
  let early = hash.hmac(zeros, zeros)
  #expect(hex(early) == "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
  let derived = hash.derive(early, "derived", [])
  #expect(hex(derived) == "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
}

@Test func sessionSecretsReachTheTruth() throws {
  func flow(_ model: String, _ name: String) throws -> ExpectedFlow {
    var connection = FlowScript.Connection(
      name, start: 0, client: "10.0.0.1", clientPort: 50000, server: "10.0.0.2")
    connection.protocol = model
    connection.cases = [name]
    return try #require(try generate(FlowStream(script: FlowScript([connection]))).flows.first)
  }
  func labels(_ flow: ExpectedFlow) -> [String] {
    (flow.keyLog ?? []).map { line in
      let parts = line.split(separator: " ")
      return String(flow.protocol == "ssh" ? parts[1] : parts[0])
    }
  }
  let full = try flow("tls", "full")
  #expect(
    labels(full) == [
      "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0",
      "SERVER_TRAFFIC_SECRET_0",
    ])
  #expect(full.transactions.first?.fields?["cipher"] == "TLS_AES_128_GCM_SHA256")
  // The certificate and the chosen protocol of TLS 1.3 are encrypted, so no monitor can report them.
  #expect(full.transactions.first?.fields?["subject"] == nil)
  #expect(full.transactions.first?.fields?["next_protocol"] == nil)
  #expect(labels(try flow("tls", "tls12")) == ["CLIENT_RANDOM"])
  #expect(labels(try flow("tls", "tls10")) == ["CLIENT_RANDOM"])
  #expect(labels(try flow("ssh", "rekey")) == ["SHARED_SECRET", "SHARED_SECRET"])
  #expect(try flow("tls", "rejected.unknown_ca").transactions.first?.outcome == .error)
  // An unreadable cipher proves nothing about the messages inside.
  #expect(try flow("tls", "aes-ccm").decrypted != nil || flow("tls", "aes-ccm").keyLog != nil)
  #expect(try !flow("ssh", "chacha20").behaviours.contains { $0.hasPrefix("auth.") })
}

/// Each transfer names an endpoint, and one further connection must use it.
@Test func transfersOpenDataConnections() throws {
  for v6 in [false, true] {
    for name in ["active", "extended", "download", "protected"] {
      var connection = FlowScript.Connection(
        name, start: 0, client: v6 ? "2001:db8::1" : "10.0.0.1", clientPort: 50000,
        server: v6 ? "2001:db8::2" : "10.0.0.2")
      connection.protocol = "ftp"
      connection.cases = [name]
      let flows = try generate(FlowStream(script: FlowScript([connection]))).flows
      let control = try #require(flows.first { $0.name == name })
      let data = flows.filter { $0.protocol == "ftp-data" }
      #expect(data.count == (name == "download" ? 1 : 2))
      #expect(data.allSatisfy { control.firstMicrosecond < $0.firstMicrosecond && $0.lastMicrosecond < control.lastMicrosecond })
      if name == "active" {
        #expect(data.allSatisfy { $0.client == control.server && $0.clientPort == 20 })
      }
      if name != "protected" {
        let announced = Set(control.transactions.compactMap { $0.fields?["data_channel"] })
        let used = Set(data.map { "\($0.server.contains(":") ? "[\($0.server)]" : $0.server):\($0.serverPort)" })
        #expect(announced == used)
      }
      // The keys of a protected transfer belong to its own connection.
      #expect(data.allSatisfy { ($0.keyLog != nil) == (name == "protected") })
    }
  }
}
