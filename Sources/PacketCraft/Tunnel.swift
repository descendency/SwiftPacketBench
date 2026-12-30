import Foundation

/// GRE and IP-in-IP carry the network packet. VXLAN and Geneve retain Ethernet.
public enum Tunnel: Sendable, Equatable {
  case ipInIP
  case gre(key: UInt32? = nil)
  case vxlan(vni: UInt32, source: UInt16 = 50000)
  case geneve(vni: UInt32, source: UInt16 = 50000)

  public func encapsulate(_ ethernet: Data, over network: IPv4Frame) throws -> Data {
    let (segment, payload, proto) = try wrap(ethernet)
    return try network.encode(segment: segment, payload: payload, rawProtocol: proto)
  }

  public func encapsulate(_ ethernet: Data, over network: IPv6Frame) throws -> Data {
    let (segment, payload, proto) = try wrap(ethernet)
    return try network.encode(segment: segment, payload: payload, rawProtocol: proto)
  }

  private func wrap(_ ethernet: Data) throws -> (Segment?, Data, UInt8) {
    guard ethernet.count >= 14 else { throw CraftError.invalidTunnel }
    guard ethernet.count <= 65535 else { throw CraftError.oversizedPacket }
    switch self {
    case .vxlan(let vni, let source), .geneve(let vni, let source):
      guard vni <= 0xffffff else { throw CraftError.invalidTunnel }
      let vxlan: Bool
      if case .vxlan = self { vxlan = true } else { vxlan = false }
      var data = Data(vxlan ? [8, 0, 0, 0] : [0, 0, 0x65, 0x58])
      data.append(contentsOf: be(vni << 8))
      data.append(ethernet)
      return (.udp(src: source, dst: vxlan ? 4789 : 6081), data, 17)
    case .ipInIP, .gre:
      let start = ethernet.startIndex
      let tagged = ethernet[start + 12] == 0x81 && ethernet[start + 13] == 0
      let link = tagged ? 18 : 14
      guard ethernet.count > link else { throw CraftError.invalidTunnel }
      let type = UInt16(ethernet[start + link - 2]) << 8 | UInt16(ethernet[start + link - 1])
      let v6 = type == 0x86dd
      guard v6 || type == 0x0800, ethernet.count >= link + (v6 ? 40 : 20),
        ethernet[start + link] >> 4 == (v6 ? 6 : 4)
      else { throw CraftError.invalidTunnel }
      var data = Data()
      if case .gre(let key) = self {
        data.append(contentsOf: [key == nil ? 0 : 0x20, 0] + be(type))
        if let key { data.append(contentsOf: be(key)) }
      }
      data.append(ethernet.dropFirst(link))
      return (nil, data, self == .ipInIP ? (v6 ? 41 : 4) : 47)
    }
  }
}
