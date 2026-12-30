import Foundation

/// Six deterministic Ethernet records, with a client identity independent of the VLAN.
/// The addresses belong to a simulated network. No interface state is consulted.
public struct AddressLease: Sendable {
  public let clientID: UInt16
  public var vlan: UInt16?

  public init(clientID: UInt16, vlan: UInt16? = nil) {
    self.clientID = clientID
    self.vlan = vlan
  }

  private let router = "02:00:00:00:00:01"
  private let broadcast = "ff:ff:ff:ff:ff:ff"
  private var client: String {
    String(format: "02:42:00:00:%02x:%02x", UInt32(clientID >> 8), UInt32(clientID & 255))
  }

  /// DHCPv4 Discover, Offer, Request, ACK, then ARP for the gateway.
  public func ipv4() throws -> [Data] {
    let outgoing = Ether(src: client, dst: broadcast, vlan: vlan)
    let incoming = Ether(src: router, dst: broadcast, vlan: vlan)
    let server = "10.0.0.1"
    let assigned = "10.1.\(clientID >> 8).\(clientID & 255)"
    let address = try octets(assigned)
    let gateway = try octets(server)
    let hardware = try octets(client, mac: true)
    var frames = [Data]()
    for type: UInt8 in [1, 2, 3, 5] {
      let reply = type == 2 || type == 5
      var packet = Data([reply ? 2 : 1, 1, 6, 0])
      packet.append(contentsOf: be(0x5100_0000 | UInt32(clientID)))
      packet.append(contentsOf: [0, 0, 128, 0])  // broadcast flag
      packet.append(Data(count: 4))
      packet.append(contentsOf: reply ? address : [0, 0, 0, 0])
      packet.append(Data(count: 8))
      packet.append(contentsOf: hardware)
      packet.append(Data(count: 236 - packet.count))
      packet.append(contentsOf: [99, 130, 83, 99, 53, 1, type])
      func option(_ code: UInt8, _ value: [UInt8]) {
        packet.append(contentsOf: [code, UInt8(value.count)] + value)
      }
      option(61, [1] + hardware)
      if type != 1 { option(54, gateway) }
      if reply {
        option(51, be(UInt32(3600)))
        option(1, [255, 0, 0, 0])
        option(3, gateway)
        option(6, [10, 0, 0, 53])
      } else {
        if type == 3 { option(50, address) }
        option(12, Array("client-\(clientID)".utf8))
        option(55, [1, 3, 6, 51])
      }
      packet.append(255)
      if packet.count < 300 { packet.append(Data(count: 300 - packet.count)) }
      let route =
        (reply ? incoming : outgoing) / IP4(src: reply ? server : "0.0.0.0", dst: "255.255.255.255")
      let segment = Segment.udp(src: reply ? 67 : 68, dst: reply ? 68 : 67)
      frames.append(try (route / segment / packet).bytes())
    }
    frames.append(try outgoing.arpRequest(sender: assigned, target: server))
    frames.append(
      try Ether(src: router, dst: client, vlan: vlan).arpReply(sender: server, target: assigned))
    return frames
  }

  /// Stateful DHCPv6 with a DUID-LL and one IA_NA, then gateway resolution.
  public func ipv6() throws -> [Data] {
    let linkLocal = "fe80::1:\(String(clientID,radix:16))"
    let server = "fe80::1"
    let assigned = try IP6.address("2001:db8:42::1:\(String(clientID,radix:16))")
    let outgoing = Ether(src: client, dst: "33:33:00:01:00:02", vlan: vlan)
    let incoming = Ether(src: router, dst: client, vlan: vlan)
    let clientDUID = try [0, 3, 0, 1] + octets(client, mac: true)
    let serverDUID = try [0, 3, 0, 1] + octets(router, mac: true)
    func option(_ code: UInt16, _ value: [UInt8]) -> [UInt8] {
      be(code) + be(UInt16(value.count)) + value
    }
    var frames = [Data]()
    for type: UInt8 in [1, 2, 3, 7] {
      let reply = type == 2 || type == 7
      let transaction = UInt32(clientID) * 2 + (type <= 2 ? 1 : 2)
      var packet = Data([type] + be(transaction).dropFirst())
      packet.append(contentsOf: option(1, clientDUID))
      if type != 1 { packet.append(contentsOf: option(2, serverDUID)) }
      var identity = be(UInt32(clientID) + 1)
      identity += be(UInt32(reply ? 900 : 0)) + be(UInt32(reply ? 1440 : 0))
      if type != 1 {
        let lifetimes = be(UInt32(reply ? 1800 : 0)) + be(UInt32(reply ? 3600 : 0))
        identity += option(5, assigned + lifetimes)
      }
      packet.append(contentsOf: option(3, identity))
      if reply {
        packet.append(contentsOf: option(23, try IP6.address("2001:db8::53")))
      } else {
        packet.append(contentsOf: option(8, [0, 0]))
        packet.append(contentsOf: option(6, [0, 23]))
      }
      let route =
        (reply ? incoming : outgoing)
        / IP6(
          src: reply ? server : linkLocal,
          dst: reply ? linkLocal : "ff02::1:2", hopLimit: 1)
      let segment = Segment.udp(src: reply ? 547 : 546, dst: reply ? 546 : 547)
      frames.append(try (route / segment / packet).bytes())
    }
    let solicitation =
      Ether(src: client, dst: "33:33:ff:00:00:01", vlan: vlan)
      / IP6(src: linkLocal, dst: "ff02::1:ff00:1", hopLimit: 255)
    let advertisement = incoming / IP6(src: server, dst: linkLocal, hopLimit: 255)
    frames.append(try solicitation.neighborSolicitation(target: server))
    frames.append(try advertisement.neighborAdvertisement(target: server, router: true))
    return frames
  }
}

extension Ether {
  public func arpRequest(sender: String, target: String) throws -> Data {
    try arp(sender: sender, target: target, reply: false)
  }

  public func arpReply(sender: String, target: String) throws -> Data {
    try arp(sender: sender, target: target, reply: true)
  }

  private func arp(sender: String, target: String, reply: Bool) throws -> Data {
    var bytes: [UInt8] = [0, 1, 8, 0, 6, 4, 0, reply ? 2 : 1]
    bytes += try octets(src, mac: true) + octets(sender)
    bytes += try reply ? octets(dst, mac: true) : [UInt8](repeating: 0, count: 6)
    bytes += try octets(target)
    return try wrap(bytes, type: 0x0806)
  }
}

extension IPv6Frame {
  /// Uses this frame's Ethernet and IPv6 endpoints. Neighbor Discovery always uses hop limit 255.
  public func neighborSolicitation(target: String) throws -> Data {
    try neighbor(target: target, reply: false, router: false)
  }

  /// A solicited advertisement with the override flag set.
  public func neighborAdvertisement(target: String, router: Bool = false) throws -> Data {
    try neighbor(target: target, reply: true, router: router)
  }

  private func neighbor(target: String, reply: Bool, router: Bool) throws -> Data {
    let flags: UInt8 = reply ? (router ? 0xe0 : 0x60) : 0
    var bytes: [UInt8] = [reply ? 136 : 135, 0, 0, 0, flags, 0, 0, 0]
    bytes += try IP6.address(target)
    let src = try IP6.address(ip.src)
    if reply || src.contains(where: { $0 != 0 }) {
      bytes += [reply ? 2 : 1, 1]
      bytes += try octets(ether.src, mac: true)
    }
    var pseudo = try src + IP6.address(ip.dst)
    pseudo += be(UInt32(bytes.count)) + [0, 0, 0, 58]
    bytes.replaceSubrange(2..<4, with: be(checksum(pseudo + bytes)))
    var route = self
    route.ip.hopLimit = 255
    return try route.encode(segment: nil, payload: Data(bytes), rawProtocol: 58)
  }
}
