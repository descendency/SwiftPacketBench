import Foundation

public enum CraftError: Error, Equatable {
  case invalidFixture, invalidTunnel, invalidPriority, invalidFlowLabel
  case invalidVLAN, invalidMTU, invalidDNSName
  case invalidAddress(String)
  case oversizedPacket
  case invalidCaptureLength
  case timestampOverflow
}

public struct Ether: Sendable {
  public var src, dst: String
  public var vlan: UInt16?

  public init(
    src: String = "02:00:00:00:00:01", dst: String = "02:00:00:00:00:02", vlan: UInt16? = nil
  ) {
    self.vlan = vlan
    self.src = src
    self.dst = dst
  }

  public static func / (ether: Self, ip: IP4) -> IPv4Frame {
    IPv4Frame(ether: ether, ip: ip)
  }
}

public struct IP4: Sendable {
  public var src, dst: String
  public var ttl: UInt8
  public var id: UInt16

  public init(
    src: String = "192.0.2.1", dst: String = "198.51.100.2", ttl: UInt8 = 64, id: UInt16 = 0
  ) {
    self.src = src
    self.dst = dst
    self.ttl = ttl
    self.id = id
  }
}

public struct Flags: OptionSet, Sendable {
  public let rawValue: UInt8
  public init(rawValue: UInt8) { self.rawValue = rawValue }
  public static let fin = Self(rawValue: 1)
  public static let syn = Self(rawValue: 2)
  public static let rst = Self(rawValue: 4)
  public static let psh = Self(rawValue: 8)
  public static let ack = Self(rawValue: 16)
  public static let urg = Self(rawValue: 32)
  public static let ece = Self(rawValue: 64)
  public static let cwr = Self(rawValue: 128)
}

public enum Segment: Sendable {
  case echo(id: UInt16, sequence: UInt16, reply: Bool = false)
  case udp(src: UInt16, dst: UInt16)
  case tcp(
    src: UInt16, dst: UInt16, seq: UInt32 = 0, ack: UInt32 = 0,
    flags: Flags = .syn, window: UInt16 = 65535, options: Data = Data())
}

public struct IPv4Frame: Sendable {
  public var ether: Ether
  public var ip: IP4

  public static func / (network: Self, segment: Segment) -> Frame {
    Frame(network: network, segment: segment)
  }
}

public struct Frame: Sendable {
  public var network: IPv4Frame
  public var segment: Segment
  public var payload = Data()

  public static func / (frame: Self, payload: Data) -> Self {
    var result = frame
    result.payload.append(payload)
    return result
  }

  /// Ethernet II without FCS or padding. Recalculate all derived fields on each build.
  public func bytes() throws -> Data {
    try network.encode(segment: segment, payload: payload)
  }
}

extension Segment {
  func encode(payload: Data, addresses: [UInt8], v6: Bool) throws -> (UInt8, [UInt8]) {
    let limit = v6 ? 65535 : 65515
    var transport: [UInt8] = []
    let proto: UInt8
    let checksumOffset: Int
    switch self {
    case .echo(let id, let sequence, let reply):
      guard payload.count <= limit - 8 else { throw CraftError.oversizedPacket }
      proto = v6 ? 58 : 1
      checksumOffset = 2
      transport = [v6 ? (reply ? 129 : 128) : (reply ? 0 : 8), 0, 0, 0] + be(id) + be(sequence)
    case .udp(let src, let dst):
      proto = 17
      checksumOffset = 6
      guard payload.count <= limit - 8 else { throw CraftError.oversizedPacket }
      transport = be(src) + be(dst) + be(UInt16(8 + payload.count)) + [0, 0]
    case .tcp(let src, let dst, let seq, let ack, let flags, let window, let options):
      proto = 6
      checksumOffset = 16
      guard options.count <= 40, options.count.isMultiple(of: 4) else {
        throw CraftError.invalidFixture
      }
      guard payload.count <= limit - 20 - options.count else { throw CraftError.oversizedPacket }
      transport = be(src) + be(dst) + be(seq) + be(ack)
      transport += [UInt8(5 + options.count / 4) << 4, flags.rawValue] + be(window) + [0, 0, 0, 0]
      transport += options
    }
    transport += payload
    let length = UInt16(transport.count)
    let pseudo =
      v6
      ? addresses + be(UInt32(length)) + [0, 0, 0, proto]
      : addresses + [0, proto] + be(length)
    let sum = checksum(proto == 1 ? transport : pseudo + transport)
    // A zero UDP field means checksum omitted.
    let wireSum: UInt16 = proto == 17 && sum == 0 ? 0xffff : sum
    transport.replaceSubrange(checksumOffset..<(checksumOffset + 2), with: be(wireSum))

    return (proto, transport)
  }
}

extension IPv4Frame {
  func encode(segment: Segment?, payload: Data, rawProtocol: UInt8 = 0) throws -> Data {
    guard payload.count <= 65515 else { throw CraftError.oversizedPacket }
    let addresses = try octets(ip.src) + octets(ip.dst)
    let (proto, transport) =
      try segment?.encode(payload: payload, addresses: addresses, v6: false) ?? (
        rawProtocol, Array(payload)
      )
    let length = UInt16(transport.count)
    var header = [0x45, 0] + be(length + 20) + be(ip.id)
    header += [0x40, 0, ip.ttl, proto, 0, 0] + addresses
    header.replaceSubrange(10..<12, with: be(checksum(header)))
    return try ether.wrap(header + transport, type: 0x0800)
  }
}

extension Ether {
  func wrap(_ bytes: [UInt8], type: UInt16) throws -> Data {
    var link = try octets(self.dst, mac: true) + octets(self.src, mac: true)
    if let vlan = self.vlan {
      guard vlan < 4095 else { throw CraftError.invalidVLAN }
      link += [0x81, 0] + be(vlan)
    }
    return Data(link + be(type) + bytes)
  }
}

func octets(_ address: String, mac: Bool = false) throws -> [UInt8] {
  let parts = address.split(separator: mac ? ":" : ".", omittingEmptySubsequences: false)
  guard parts.count == (mac ? 6 : 4) else { throw CraftError.invalidAddress(address) }
  return try parts.map { part in
    guard mac ? part.count == 2 : (1...3).contains(part.count),
      part.allSatisfy({ $0.isHexDigit }),
      let byte = UInt8(part, radix: mac ? 16 : 10)
    else {
      throw CraftError.invalidAddress(address)
    }
    return byte
  }
}

func be<T: FixedWidthInteger>(_ value: T) -> [UInt8] {
  withUnsafeBytes(of: value.bigEndian) { Array($0) }
}

func checksum(_ bytes: [UInt8]) -> UInt16 {
  var sum: UInt32 = 0
  for i in stride(from: 0, to: bytes.count, by: 2) {
    sum += UInt32(bytes[i]) << 8
    if i + 1 < bytes.count { sum += UInt32(bytes[i + 1]) }
  }
  while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16) }
  return ~UInt16(sum)
}

extension Frame {
  /// MTU includes the IP header but excludes the link header. The full
  /// transport checksum is computed before splitting the IP payload.
  public func fragments(mtu: Int) throws -> [Data] {
    guard (28...65535).contains(mtu) else { throw CraftError.invalidMTU }
    let raw = try bytes()
    let link = network.ether.vlan == nil ? 14 : 18
    guard raw.count - link > mtu else { return [raw] }
    let payload = raw.dropFirst(link + 20)
    let strideBytes = (mtu - 20) & ~7
    var result: [Data] = []
    var offset = 0
    while offset < payload.count {
      let more = payload.count - offset > mtu - 20
      let size = more ? strideBytes : payload.count - offset
      var header = Array(raw[link..<(link + 20)])
      header.replaceSubrange(2..<4, with: be(UInt16(20 + size)))
      let flags = UInt16(offset / 8) | (more ? 0x2000 : 0)
      header.replaceSubrange(6..<8, with: be(flags))
      header[10] = 0
      header[11] = 0
      header.replaceSubrange(10..<12, with: be(checksum(header)))
      var fragment = Data(raw.prefix(link))
      fragment.append(contentsOf: header)
      fragment.append(payload.dropFirst(offset).prefix(size))
      result.append(fragment)
      offset += size
    }
    return result
  }
}
