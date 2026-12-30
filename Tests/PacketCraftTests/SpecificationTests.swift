import BenchScenarios
import Foundation
import PacketCraft
import SwiftPacket
import Testing

private func hex(_ text: String) -> Data {
  let digits = Array(text.utf8.filter { $0 != 32 })
  return Data(
    stride(from: 0, to: digits.count, by: 2).map {
      UInt8(String(decoding: digits[$0..<$0 + 2], as: UTF8.self), radix: 16)!
    })
}

/// Examples published with the specifications.
private struct Vectors: Decodable {
  struct Connection: Decodable {
    struct Record: Decodable {
      let server: Bool
      let type: UInt8
      let content: String
    }
    let name: String
    let client: String
    let server: String
    let keyLog: [String]
    let records: [Record]
  }
  struct TLS: Decodable { let connections: [Connection] }
  struct DFS: Decodable { let data: String }
  let tls13: TLS
  let dfs: DFS

  static func load() throws -> Self {
    let folder = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    return try JSONDecoder().decode(
      Self.self, from: Data(contentsOf: folder.appendingPathComponent("Vectors/specifications.json")))
  }
}

@Test func publishedTLS13Traces() throws {
  let connections = try Vectors.load().tls13.connections
  #expect(connections.count == 5)
  for trace in connections {
    let client = hex(trace.client)
    let server = hex(trace.server)
    let log = SSLKeyLog.parse(trace.keyLog.joined(separator: "\n"))
    let records = try TLS13Stream.decrypt(client: client, server: server, keyLog: log)
    for side in [false, true] {
      let wanted = trace.records.filter { $0.server == side }
      let found = records.filter { $0.reverse == side }
      #expect(found.map(\.contentType) == wanted.map(\.type), "\(trace.name)")
      #expect(found.map(\.content) == wanted.map { hex($0.content) }, "\(trace.name)")
      #expect(found.reduce(0) { $0 + $1.length } == (side ? server : client).count)
    }
    #expect(records.contains { $0.epoch == .early } == trace.name.contains("0-RTT"))
    // A changed tag, a missing secret and a lost record all fail.
    var damaged = client
    damaged[damaged.count - 1] ^= 1
    #expect(throws: (any Error).self) {
      try TLS13Stream.decrypt(client: damaged, server: server, keyLog: log)
    }
    #expect(throws: (any Error).self) {
      try TLS13Stream.decrypt(client: client, server: server, keyLog: .parse(trace.keyLog[0]))
    }
    #expect(throws: (any Error).self) {
      try TLS13Stream.decrypt(client: client.dropLast(1), server: server, keyLog: log)
    }
    // A wrong ClientHello length turns its random bytes into further messages.
    for size in UInt8(0)..<34 {
      var short = client
      short.replaceSubrange(6..<9, with: [0, 0, size])
      #expect(throws: (any Error).self) {
        try TLS13Stream.decrypt(client: short, server: server, keyLog: log)
      }
    }
  }
}

@Test func publishedReferral() throws {
  let wire = hex(try Vectors.load().dfs.data)
  let referral = try DFSReferral.decode(wire)
  #expect(referral.pathConsumed == 0x26)
  #expect(referral.flags == 3)
  #expect(referral.entries.map(\.version) == [3, 3])
  #expect(referral.entries.map(\.timeToLive) == [300, 300])
  #expect(referral.entries.map(\.path) == Array(repeating: #"\dfsn-dev\testroot1"#, count: 2))
  #expect(
    referral.entries.map(\.networkAddress) == [#"\cfs-41x-2c03\testroot1"#, #"\cfs-41x-2c02\testroot1"#])
  #expect(try referral.encode() == wire)
  for length in 0..<wire.count {
    #expect(throws: (any Error).self) { try DFSReferral.decode(wire.prefix(length)) }
  }
}

@Test func referralVersions() throws {
  var first = DFSReferral.Entry(version: 1)
  first.shareName = #"\files\share"#
  var second = DFSReferral.Entry(version: 2)
  second.path = #"\example.test\root"#
  second.networkAddress = #"\files\root"#
  var names = DFSReferral.Entry(version: 3)
  names.flags = 2
  names.specialName = "example.test"
  names.expandedNames = ["dc1.example.test", "dc2.example.test"]
  names.padding = Data(count: 16)
  for entry in [first, second, names] {
    let wire = try DFSReferral([entry, entry]).encode()
    let read = try DFSReferral.decode(wire)
    #expect(read.entries.count == 2)
    #expect(read.entries[1].networkAddress == entry.networkAddress)
    #expect(read.entries[1].expandedNames == entry.expandedNames)
    #expect(read.entries[1].shareName == entry.shareName)
    #expect(try read.encode() == wire)
    // Changing a string without its stored offset would write a different message.
    var changed = read
    changed.entries[0].specialName = "other.test"
    changed.entries[0].path = "other"
    changed.entries[0].shareName = changed.entries[0].shareName.map { _ in "" }
    if entry.version > 1 { #expect(throws: (any Error).self) { try changed.encode() } }
  }
  // Versions cannot be mixed, and a string cannot point into the entries.
  #expect(throws: (any Error).self) { try DFSReferral([first, second]).encode() }
  var wire = try DFSReferral([second]).encode()
  wire[24] = 8
  wire[25] = 0
  #expect(throws: (any Error).self) { try DFSReferral.decode(wire) }
}

@Test func tacacsPackets() throws {
  let secret = Data("lab secret".utf8)
  let packet = TACACSPacket(
    .accountingRequest, sequence: 1, session: 0x0102_0304,
    values: [
      "flags": 2, "authen_method": 6, "priv_lvl": 15, "authen_type": 1, "authen_service": 1,
    ], texts: ["user": Data("admin".utf8), "port": Data("tty1".utf8), "rem_addr": Data()],
    arguments: [Data("task_id=1".utf8), Data("x*".utf8)])
  let wire = try packet.encode(secret: secret)
  let (read, length) = try TACACSPacket.decode(wire + Data([1, 2]), secret: secret)
  #expect(length == wire.count)
  #expect(read == packet)
  let hidden = try TACACSPacket.decode(wire).packet
  #expect(hidden.kind == .obfuscated)
  #expect(try hidden.encode() == wire)
  #expect(throws: (any Error).self) { try TACACSPacket.decode(wire, secret: Data("wrong".utf8)) }
  #expect(throws: (any Error).self) { try TACACSPacket.decode(wire.dropLast(), secret: secret) }
  // A clear body follows the field order of section 7.1.
  var clear = packet
  clear.flags = 1
  #expect(
    try clear.encode() == hex("c0030101 01020304 0000001f 02060f0101 05040002 0902")
      + Data("admintty1task_id=1x*".utf8))
  // The same type means START only for the first packet.
  for (sequence, kind) in [(1, TACACSPacket.Kind.authenticationStart), (3, .authenticationContinue)] {
    let packet = TACACSPacket(kind, sequence: UInt8(sequence), session: 9)
    #expect(try TACACSPacket.decode(try packet.encode(secret: secret), secret: secret).packet.kind == kind)
  }
}

@Test func wrapTokenRotation() throws {
  // The rotation example in RFC 4121 section 4.2.5.
  let body = "aabbccddee ff0911"
  let rotated = "ff0911 aabbccddee"
  for (count, order) in [("0000", body), ("0003", rotated), ("000b", rotated)] {
    let wire = hex("00000018 050400ff 0003 \(count) 0000000000000007 \(order)")
    let (buffer, length) = try SASLBuffer.decode(wire)
    #expect(length == wire.count)
    guard case .kerberos(let wrap) = buffer.token else {
      Issue.record("Expected a wrap token")
      return
    }
    #expect(wrap.sequence == 7)
    #expect(wrap.plaintext == hex("aabbccddee"))
    #expect(wrap.checksum == hex("ff0911"))
    #expect(try buffer.encode() == wire)
  }
  let sealed = try SASLBuffer.decode(hex("00000012 050402ff 0000 001c 0000000000000007 aabb")).buffer
  guard case .kerberos(let wrap) = sealed.token else { return }
  #expect(wrap.ciphertext == hex("aabb"))
  #expect(wrap.plaintext == nil)
  #expect(throws: (any Error).self) {
    try SASLBuffer.decode(hex("00000012 050400ff 0003 0000 0000000000000007 aabb"))
  }
}

@Test func specificationStreams() async throws {
  var profile = EnterpriseProfile()
  profile.services = [.tacacs, .ldapSASL, .dfs]
  let workload = try Workload(enterpriseSessions: 6, profile: profile)
  let packets = try await PacketList(data: workload.capture.data)
  var seen = [Int: Int]()
  for group in packets.containing(.tcp).sessions {
    let entry = try #require(group.packets.entries.first)
    let port = Int(try #require(entry.packet.layer(TCP.self)?.destinationPort))
    switch port {
    case 49:
      let messages = try packets.tacacs(at: entry.index, secret: EnterpriseStream.tacacsSecret)
      #expect(messages.map(\.tacacs?.kind) == [.authorizationRequest, .authorizationReply])
      #expect(throws: (any Error).self) { try packets.tacacs(at: entry.index, secret: Data([1])) }
    case 389:
      let messages = try packets.protectedLDAP(at: entry.index)
      #expect(messages.count == 2 && messages.allSatisfy { $0.sasl != nil })
    default:
      let messages = try packets.referrals(at: entry.index)
      #expect(messages.count == 1)
      #expect(messages.first?.referral?.entries.count == 2)
    }
    seen[port, default: 0] += 1
  }
  #expect(seen.count == 3)
}
