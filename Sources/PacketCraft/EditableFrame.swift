import Foundation

/// Reopen canonical PacketCraft Ethernet frames. Reject unsupported headers,
/// padding and invalid checksums instead of losing information on rebuild.
public enum EditableFrame: Sendable {
  case ipv4(Frame)
  case ipv6(Frame6)

  public init(_ raw: Data) throws {
    let b = Array(raw)
    let invalid = CraftError.invalidFixture
    guard b.count >= 14 else { throw invalid }
    func word(_ i: Int) -> UInt16 { UInt16(b[i]) << 8 | UInt16(b[i + 1]) }
    func long(_ i: Int) -> UInt32 { UInt32(word(i)) << 16 | UInt32(word(i + 2)) }
    func mac(_ i: Int) -> String {
      b[i..<i + 6].map { String(format: "%02x", $0) }.joined(separator: ":")
    }
    let link = word(12) == 0x8100 ? 18 : 14
    guard b.count >= link + 20 else { throw invalid }
    let ether = Ether(src: mac(6), dst: mac(0), vlan: link == 18 ? word(14) : nil)
    let v6 = word(link - 2) == 0x86dd
    let t = link + (v6 ? 40 : 20)
    guard b.count >= t + 8 else { throw invalid }
    let segment: Segment
    let offset: Int
    switch b[link + (v6 ? 6 : 9)] {
    case 17:
      segment = .udp(src: word(t), dst: word(t + 2))
      offset = t + 8
    case 6:
      guard b.count >= t + 20 else { throw invalid }
      offset = t + Int(b[t + 12] >> 4) * 4
      guard offset >= t + 20, offset <= b.count else { throw invalid }
      segment = .tcp(
        src: word(t), dst: word(t + 2), seq: long(t + 4), ack: long(t + 8),
        flags: Flags(rawValue: b[t + 13]), window: word(t + 14), options: Data(b[t + 20..<offset]))
    case 1, 58:
      segment = .echo(id: word(t + 4), sequence: word(t + 6), reply: b[t] == (v6 ? 129 : 0))
      offset = t + 8
    default: throw invalid
    }
    let data = Data(b[offset...])
    if v6 {
      func ip(_ i: Int) -> String {
        (0..<8).map { String(word(i + 2 * $0), radix: 16) }.joined(separator: ":")
      }
      let header = IP6(
        src: ip(link + 8), dst: ip(link + 24), hopLimit: b[link + 7],
        trafficClass: UInt8(truncatingIfNeeded: long(link) >> 20), flowLabel: long(link) & 0xfffff)
      self = .ipv6(ether / header / segment / data)
    } else {
      func ip(_ i: Int) -> String { b[i..<i + 4].map(String.init).joined(separator: ".") }
      let header = IP4(src: ip(link + 12), dst: ip(link + 16), ttl: b[link + 8], id: word(link + 4))
      self = .ipv4(ether / header / segment / data)
    }
    guard try bytes() == raw else { throw invalid }
  }

  public var payload: Data {
    get {
      switch self {
      case .ipv4(let f): f.payload
      case .ipv6(let f): f.payload
      }
    }
    set {
      switch self {
      case .ipv4(var f):
        f.payload = newValue
        self = .ipv4(f)
      case .ipv6(var f):
        f.payload = newValue
        self = .ipv6(f)
      }
    }
  }

  public func bytes() throws -> Data {
    switch self {
    case .ipv4(let f): try f.bytes()
    case .ipv6(let f): try f.bytes()
    }
  }
}

extension EditableFrame {
  public var segment: Segment {
    get {
      switch self {
      case .ipv4(let frame): frame.segment
      case .ipv6(let frame): frame.segment
      }
    }
    set {
      switch self {
      case .ipv4(var frame):
        frame.segment = newValue
        self = .ipv4(frame)
      case .ipv6(var frame):
        frame.segment = newValue
        self = .ipv6(frame)
      }
    }
  }
}
