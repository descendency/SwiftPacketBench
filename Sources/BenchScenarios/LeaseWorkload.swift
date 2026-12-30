import Foundation
import PacketCraft
import SwiftPacket

extension Workload {
  /// Address allocation and link resolution without any TCP, DNS or application probes.
  public init(
    leases: Int, family: Scenario.Family = .alternating, concurrency: Int = 64, vlan: UInt16? = nil
  ) throws {
    guard (1...16000).contains(leases) else { throw BenchError.usage }
    guard (1...1024).contains(concurrency) else { throw BenchError.invalidSchedule }
    for start in stride(from: 0, to: leases, by: concurrency) {
      let clients = try (start..<min(leases, start + concurrency)).map { i in
        let v6 = family == .ipv6 || (family == .alternating && !i.isMultiple(of: 2))
        let client = AddressLease(clientID: UInt16(i), vlan: vlan)
        return (client, v6, try v6 ? client.ipv6() : client.ipv4())
      }
      for step in 0..<6 {
        for (client, v6, records) in clients {
          let check = LeaseCheck(id: client.clientID, vlan: client.vlan, v6: v6, step: step)
          leaseChecks.append(check)
          try append(records[step], key: check.key, ip: !v6 && step < 4, transport: v6 || step < 4)
        }
      }
    }
  }

  func verifyLeases(_ data: Data) async throws {
    let reader = try CaptureFileReader(data: data)
    defer { reader.close() }
    var records = reader.packets().makeAsyncIterator()
    for (index, expected) in leaseChecks.enumerated() {
      guard let record = try await records.next(),
        expected.matches(record.decoded(using: .standard))
      else { throw BenchError.record(index) }
    }
  }
}

struct LeaseCheck {
  let id: UInt16
  let vlan: UInt16?
  let v6: Bool
  let step: Int
  private var reply: Bool { !step.isMultiple(of: 2) }
  private var client: MACAddress { MACAddress(rawValue: 0x0242_0000_0000 | UInt64(id)) }
  private let gateway = MACAddress(rawValue: 0x0200_0000_0001)
  private let router = IPv4Address(10, 0, 0, 1)
  private var local: IPv6Address {
    IPv6Address(high: 0xfe80_0000_0000_0000, low: 0x10000 | UInt64(id))
  }
  private let server = IPv6Address(high: 0xfe80_0000_0000_0000, low: 1)
  private var network: Flow {
    if !v6 {
      return Flow(
        source: Endpoint(reply ? router : IPv4Address(rawValue: 0)),
        destination: Endpoint(IPv4Address(rawValue: .max)))
    }
    let group = IPv6Address(high: 0xff02_0000_0000_0000, low: step < 4 ? 0x10002 : 0x1_ff00_0001)
    return Flow(
      source: Endpoint(reply ? server : local), destination: Endpoint(reply ? local : group))
  }

  var key: ConnectionKey? {
    if step >= 4 {
      return v6 ? ConnectionKey(network: network, transport: nil, proto: .icmpv6) : nil
    }
    let ports = Flow(
      source: Endpoint(port: v6 ? 546 : 68), destination: Endpoint(port: v6 ? 547 : 67))
    return ConnectionKey(network: network, transport: reply ? ports.reversed : ports, proto: .udp)
  }

  func matches(_ packet: Packet) -> Bool {
    guard packet.decodeFailure == nil, packet.layer(Dot1Q.self)?.vlanID == vlan,
      let ether = packet.layer(Ethernet.self), ether.source == (reply ? gateway : client)
    else { return false }
    if v6 {
      let multicast = MACAddress(rawValue: step < 4 ? 0x3333_0001_0002 : 0x3333_ff00_0001)
      guard ether.destination == (reply ? client : multicast),
        packet.networkFlow == network, packet.isTransportChecksumValid == true,
        let ip = packet.layer(IPv6.self)
      else { return false }
      if step < 4 {
        guard ip.hopLimit == 1, let dhcp = packet.layer(DHCPv6.self),
          dhcp.messageType == [1, 2, 3, 7][step],
          dhcp.transactionID == UInt32(id) * 2 + (step < 2 ? 1 : 2),
          dhcp.option(1) == Data([0, 3, 0, 1] + client.bytes),
          dhcp.option(2) == (step == 0 ? nil : Data([0, 3, 0, 1] + gateway.bytes)),
          let ia = dhcp.option(3), ia.count == (step == 0 ? 12 : 40),
          ia.dropFirst(4).prefix(8)
            == (reply ? Data([0, 0, 3, 132, 0, 0, 5, 160]) : Data(count: 8)),
          ia.prefix(4).reduce(0, { $0 * 256 + Int($1) }) == Int(id) + 1
        else { return false }
        if step > 0 {
          let address = IPv6Address(high: 0x2001_0db8_0042_0000, low: 0x10000 | UInt64(id))
          guard ia.dropFirst(12).prefix(4) == Data([0, 5, 0, 24]),
            ia.dropFirst(16).prefix(16) == Data(address.bytes),
            ia.suffix(8) == (reply ? Data([0, 0, 7, 8, 0, 0, 14, 16]) : Data(count: 8))
          else { return false }
        }
        return reply
          ? dhcp.option(23) == Data(IPv6Address(high: 0x2001_0db8_0000_0000, low: 0x53).bytes)
          : dhcp.optionRequestList == [23]
      }
      guard ip.hopLimit == 255, let icmp = packet.layer(ICMPv6.self),
        let nd = reply ? icmp.neighborAdvertisement : icmp.neighborSolicitation
      else { return false }
      return nd.targetAddress == server && nd.linkLayerAddress == ether.source && nd.router == reply
        && nd.solicited == reply && nd.override == reply
    }
    let assigned = IPv4Address(rawValue: 0x0a01_0000 | UInt32(id))
    let broadcast = MACAddress(rawValue: 0xffff_ffff_ffff)
    guard ether.destination == (step == 5 ? client : broadcast) else { return false }
    if step < 4 {
      guard packet.networkFlow == network,
        packet.isNetworkChecksumValid == true, packet.isTransportChecksumValid == true,
        let dhcp = packet.layer(DHCPv4.self), dhcp.clientMAC == client, dhcp.broadcast,
        dhcp.op == (reply ? 2 : 1), dhcp.messageType == [1, 2, 3, 5][step],
        dhcp.transactionID == 0x5100_0000 | UInt32(id),
        dhcp.serverIdentifier == (step == 0 ? nil : router),
        dhcp.requestedAddress == (step == 2 ? assigned : nil)
      else { return false }
      return reply
        ? dhcp.yourAddress == assigned && dhcp.leaseTime == 3600
        : dhcp.hostname == "client-\(id)" && dhcp.parameterRequestList == [1, 3, 6, 51]
    }
    guard let arp = packet.layer(ARP.self) else { return false }
    return arp.operation == (reply ? 2 : 1) && arp.senderMAC == ether.source
      && arp.targetMAC == (reply ? client : MACAddress(rawValue: 0))
      && arp.senderIPv4 == (reply ? router : assigned)
      && arp.targetIPv4 == (reply ? assigned : router)
  }
}
