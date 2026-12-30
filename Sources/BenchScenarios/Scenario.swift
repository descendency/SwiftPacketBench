import Foundation
import PacketCraft
import SwiftPacket

public struct Scenario: Sendable {
  public enum Fault: CaseIterable, Sendable {
    case badIPChecksum, badUDPChecksum, shortHeader, invalidIHL
  }
  public enum Order: Sendable { case forward, reverse, missingLast }
  public enum Family: Sendable { case ipv4, ipv6, alternating }
  public enum Service: String, Codable, Sendable {
    case http, tls, ssh, https12, https13, sshSession
    case smtp, imap, pop3, ftp, ldap, smb, redis, mysql, postgres, http2, modbus, bgp
    case tacacs, ldapSASL, dfs

    var handshake: Handshake? {
      switch self {
      case .http, .smtp, .imap, .pop3, .ftp, .ldap, .smb, .redis, .mysql, .postgres, .http2,
        .modbus, .bgp, .tacacs, .ldapSASL, .dfs:
        return nil
      case .tls: return .tls
      case .ssh: return .ssh
      case .sshSession: return .sshSession
      case .https12: return .https12
      case .https13: return .https13
      }
    }
  }

  public static var encrypted: Self {
    var plan = conversations
    plan.services = [.https12, .https13, .sshSession]
    return plan
  }

  public var services: [Service] = [.http]
  public var replies = false
  public var teardown = false

  public static var conversations: Self {
    var plan = mixed
    plan.services = [.http, .tls, .ssh]
    plan.replies = true
    plan.teardown = true
    plan.applications.insert(.dns(DNSQuery("bench.example", id: 122)), at: 0)
    return plan
  }

  public var family: Family = .ipv4
  public var applications: [Datagram] = []
  public var tunnels: [Tunnel] = []
  public var ipv6Probes = false
  public var httpBodies = false

  public static var mixed: Self {
    var plan = Self()
    plan.family = .alternating
    plan.concurrency = 64
    plan.delivery = [0, 2, 2, 1, 0]
    plan.ipv6Probes = true
    plan.httpBodies = true
    plan.applications = [
      .dns(DNSQuery("bench.example", id: 123, type: 28)),
      .ntp(transmitTimestamp: 0xe123_4567_89ab_cdef),
      .syslog(priority: 134, message: "session complete"),
      .sipOptions(id: 123),
    ]
    plan.tunnels = [.ipInIP, .gre(key: 123), .vxlan(vni: 42), .geneve(vni: 73)]
    return plan
  }

  public var concurrency = 1
  public var delivery = [0, 1]
  public var initialSequence: UInt32 = 100
  public var fragmentMTU: Int?
  public var fragmentPayloadBytes = 513
  public var order: Order = .reverse
  public var faults: [Fault] = []
  public var taggedProbes = false

  public init() {}

  public static var stress: Self {
    var plan = Self()
    plan.concurrency = 64
    plan.delivery = [0, 2, 2, 1, 0]
    plan.fragmentMTU = 100
    plan.faults = Fault.allCases
    plan.taggedProbes = true
    return plan
  }

  var parts: Int { delivery.contains(2) ? 3 : 2 }

  func validate() throws {
    guard !services.isEmpty, (1...1024).contains(concurrency), (2...32).contains(delivery.count),
      Set(delivery) == Set(0..<parts), faults.count <= 64
    else { throw BenchError.invalidSchedule }
    if let mtu = fragmentMTU {
      guard (1...65507).contains(fragmentPayloadBytes) else { throw CraftError.oversizedPacket }
      guard mtu >= 28, mtu < fragmentPayloadBytes + 28 else { throw CraftError.invalidMTU }
      // The default SwiftPacket engine accepts at most 1024 pieces per datagram.
      let stride = (mtu - 20) & ~7
      guard fragmentPayloadBytes + 8 <= stride * 1023 + mtu - 20 else {
        throw BenchError.invalidSchedule
      }
    }
  }
}

enum Probe {
  case echo6
  case fragment6(offset: Int, completed: Data?)
  case echo, dns
  case fault(Scenario.Fault)
  case fragment(id: UInt16, offset: Int, more: Bool, completed: Data?)
}

extension Workload {
  mutating func addProbes(_ plan: Scenario) throws {
    let network = Flow(
      source: Endpoint(IPv4Address(192, 0, 2, 1)),
      destination: Endpoint(IPv4Address(198, 51, 100, 2)))
    func udp(_ destination: UInt16) -> ConnectionKey {
      ConnectionKey(
        network: network,
        transport: Flow(source: Endpoint(port: 42000), destination: Endpoint(port: destination)),
        proto: .udp)
    }
    if plan.ipv6Probes {
      let route = Ether() / IP6()
      let endpoints = Flow(
        source: Endpoint(IPv6Address(high: 0x2001_0db8_0000_0000, low: 1)),
        destination: Endpoint(IPv6Address(high: 0x2001_0db8_0000_0000, low: 2)))
      let echo = route / .echo(id: 17, sequence: 23) / Data("hello".utf8)
      try append(
        echo.bytes(), key: ConnectionKey(network: endpoints, transport: nil, proto: .icmpv6),
        ip: false)
      probes.append(.echo6)
      let frame =
        route / .udp(src: 42000, dst: 40002)
        / Data((0..<3001).map { UInt8(truncatingIfNeeded: $0) })
      let pieces = try frame.fragments(mtu: 1280, id: 0x1234_5678)
      for i in pieces.indices.reversed() {
        try append(
          pieces[i], key: ConnectionKey(network: endpoints, transport: nil, proto: .udp), ip: false,
          transport: false)
        probes.append(.fragment6(offset: i * 154, completed: i == 0 ? frame.payload : nil))
      }
      datagrams += 1
    }
    if plan.taggedProbes {
      let tagged = Ether(vlan: 37) / IP4()
      let echo = tagged / .echo(id: 7, sequence: 9) / Data("probe".utf8)
      try append(echo.bytes(), key: ConnectionKey(network: network, transport: nil, proto: .icmp))
      probes.append(.echo)
      let dns =
        tagged / .udp(src: 42000, dst: 53) / (try DNSQuery("bench.example", id: 123).bytes())
      try append(dns.bytes(), key: udp(53))
      probes.append(.dns)
    }
    for fault in plan.faults {
      var raw = try (Ether() / IP4() / .udp(src: 42000, dst: 40001) / Data([1, 2, 3])).bytes()
      let original = raw.count
      switch fault {
      case .badIPChecksum: raw[24] ^= 1
      case .badUDPChecksum: raw[44] ^= 1
      case .shortHeader: raw = raw.prefix(24)
      case .invalidIHL: raw[14] = 0x44
      }
      let decoded = fault == .badIPChecksum || fault == .badUDPChecksum
      try append(
        raw, key: decoded ? udp(40001) : nil, ip: fault == .badUDPChecksum,
        transport: fault == .badIPChecksum, original: original)
      probes.append(.fault(fault))
    }
    guard let mtu = plan.fragmentMTU else { return }
    // Same endpoints and ports, different IDs and payloads. Interleave both datagrams.
    let frames = [UInt16(11), 12].map { id in
      Ether() / IP4(id: id) / .udp(src: 42000, dst: 40002)
        / Data((0..<plan.fragmentPayloadBytes).map { UInt8(truncatingIfNeeded: $0 + Int(id)) })
    }
    let sets = try frames.map { try $0.fragments(mtu: mtu) }
    var order = Array(sets[0].indices)
    switch plan.order {
    case .forward: break
    case .reverse: order.reverse()
    case .missingLast: order.removeLast()
    }
    for index in order {
      for (i, frame) in frames.enumerated() {
        let key =
          index == 0 ? udp(40002) : ConnectionKey(network: network, transport: nil, proto: .udp)
        try append(sets[i][index], key: key, transport: false)
        let done = index == order.last && plan.order != .missingLast
        if done { datagrams += 1 }
        probes.append(
          .fragment(
            id: frame.network.ip.id, offset: index * ((mtu - 20) / 8),
            more: index != sets[i].count - 1, completed: done ? frame.payload : nil))
      }
    }
  }
}

extension Workload {
  /// Independently check individual records after the timed pipeline pass.
  func verifyProbes(_ data: Data) async throws {
    let reader = try CaptureFileReader(data: data)
    defer { reader.close() }
    var records = reader.packets().makeAsyncIterator()
    var engine = IPDefragmenter.Engine()
    for (index, probe) in probes.enumerated() {
      let failure = BenchError.record(index)
      guard let record = try await records.next() else { throw failure }
      let packet = record.decoded(using: .standard)
      switch probe {
      case .echo6:
        guard let echo = packet.layer(ICMPv6.self), echo.isEchoRequest, echo.identifier == 17,
          echo.sequenceNumber == 23, packet.isTransportChecksumValid == true
        else { throw failure }
      case .fragment6(let offset, let completed):
        guard let fragment = packet.layer(IPv6Fragment.self),
          fragment.identification == 0x1234_5678,
          fragment.fragmentOffset == offset, fragment.moreFragments == (offset != 308),
          fragment.nextHeader == .udp
        else { throw failure }
        try verifyAssembly(engine.process(packet), completed, failure)
      case .dns:
        guard packet.layer(Dot1Q.self)?.vlanID == 37, let dns = packet.layer(DNS.self),
          dns.id == 123, dns.questions.map(\.name) == ["bench.example"],
          dns.questions.first?.type == 1, packet.isTransportChecksumValid == true
        else { throw failure }
      case .echo:
        guard packet.layer(Dot1Q.self)?.vlanID == 37, let echo = packet.layer(ICMPv4.self),
          echo.isEchoRequest, echo.restOfHeader == 0x70009, echo.payload == Data("probe".utf8),
          packet.isTransportChecksumValid == true
        else { throw failure }
      case .fault(let fault):
        switch fault {
        case .badIPChecksum, .badUDPChecksum:
          guard packet.isNetworkChecksumValid == (fault == .badUDPChecksum),
            packet.isTransportChecksumValid == (fault == .badIPChecksum)
          else { throw failure }
        case .shortHeader, .invalidIHL:
          guard packet.failedLayerType == .ipv4,
            (record.info.originalLength > record.data.count) == (fault == .shortHeader)
          else { throw failure }
        }
      case .fragment(let id, let offset, let more, let completed):
        guard let ip = packet.layer(IPv4.self), ip.identification == id,
          ip.fragmentOffset == offset, ip.moreFragments == more, !ip.dontFragment,
          packet.isNetworkChecksumValid == true
        else { throw failure }
        try verifyAssembly(engine.process(packet), completed, failure)
      }
    }
  }

  private func verifyAssembly(
    _ result: DefragmentationResult, _ expected: Data?, _ failure: BenchError
  ) throws {
    switch (result, expected) {
    case (.incomplete, nil): break
    case (.reassembled(let result), .some(let expected)):
      guard result.layer(UDP.self)?.payload == expected,
        result.isTransportChecksumValid == true
      else { throw failure }
    default: throw failure
    }
  }
}
