import Foundation

public struct IP6: Sendable {
  public var src, dst: String
  public var hopLimit, trafficClass: UInt8
  public var flowLabel: UInt32

  public init(
    src: String = "2001:db8::1", dst: String = "2001:db8::2",
    hopLimit: UInt8 = 64, trafficClass: UInt8 = 0, flowLabel: UInt32 = 0
  ) {
    self.src = src
    self.dst = dst
    self.hopLimit = hopLimit
    self.trafficClass = trafficClass
    self.flowLabel = flowLabel
  }

  // Expand at most one run of omitted zero words. No zone IDs on the wire.
  static func address(_ text: String) throws -> [UInt8] {
    let error = CraftError.invalidAddress(text)
    guard text.utf8.count <= 39 else { throw error }
    let halves = text.components(separatedBy: "::")
    guard halves.count <= 2 else { throw error }
    func words(_ half: String) throws -> [UInt8] {
      if half.isEmpty { return [] }
      return try half.split(separator: ":", omittingEmptySubsequences: false).flatMap { word in
        guard (1...4).contains(word.count), word.allSatisfy({ $0.isHexDigit }),
          let n = UInt16(word, radix: 16)
        else { throw error }
        return be(n)
      }
    }
    let left = try words(halves[0])
    if halves.count == 1 {
      guard left.count == 16 else { throw error }
      return left
    }
    let right = try words(halves[1])
    let zeros = 16 - left.count - right.count
    guard zeros > 0 else { throw error }
    return left + Array(repeating: 0, count: zeros) + right
  }
}

public struct IPv6Frame: Sendable {
  public var ether: Ether
  public var ip: IP6
}
extension Ether {
  public static func / (ether: Ether, ip: IP6) -> IPv6Frame { IPv6Frame(ether: ether, ip: ip) }
}
extension IPv6Frame {
  public static func / (network: Self, segment: Segment) -> Frame6 {
    Frame6(network: network, segment: segment)
  }

  func encode(segment: Segment?, payload: Data, rawProtocol: UInt8 = 0) throws -> Data {
    guard ip.flowLabel <= 0xfffff else { throw CraftError.invalidFlowLabel }
    guard payload.count <= 65535 else { throw CraftError.oversizedPacket }
    let addresses = try IP6.address(ip.src) + IP6.address(ip.dst)
    let (proto, transport) =
      try segment?.encode(payload: payload, addresses: addresses, v6: true) ?? (
        rawProtocol, Array(payload)
      )
    var header = be(0x6000_0000 | UInt32(ip.trafficClass) << 20 | ip.flowLabel)
    header += be(UInt16(transport.count)) + [proto, ip.hopLimit]
    return try ether.wrap(header + addresses + transport, type: 0x86dd)
  }
}

public struct Frame6: Sendable {
  public var network: IPv6Frame
  public var segment: Segment
  public var payload = Data()

  public static func / (frame: Self, payload: Data) -> Self {
    var result = frame
    result.payload.append(payload)
    return result
  }

  public func bytes() throws -> Data {
    try network.encode(segment: segment, payload: payload)
  }

  public func fragments(mtu: Int, id: UInt32) throws -> [Data] {
    guard (1280...65575).contains(mtu) else { throw CraftError.invalidMTU }
    let raw = try bytes()
    let link = network.ether.vlan == nil ? 14 : 18
    guard raw.count - link > mtu else { return [raw] }
    let payload = raw.dropFirst(link + 40)
    var pieces: [Data] = []
    var offset = 0
    while offset < payload.count {
      let more = payload.count - offset > mtu - 48
      let size = more ? (mtu - 48) & ~7 : payload.count - offset
      var piece = Data(raw.prefix(link + 40))
      piece.replaceSubrange((link + 4)..<(link + 6), with: be(UInt16(size + 8)))
      piece[link + 6] = 44
      piece.append(contentsOf: [raw[link + 6], 0])
      piece.append(contentsOf: be(UInt16(offset) | (more ? 1 : 0)) + be(id))
      piece.append(payload.dropFirst(offset).prefix(size))
      pieces.append(piece)
      offset += size
    }
    return pieces
  }
}
