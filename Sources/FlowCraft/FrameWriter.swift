import Foundation
import PacketCraft

/// One address in both text and wire form.
public struct HostAddress: Hashable, Sendable {
  public let text: String
  let bytes: [UInt8]
  let mac: [UInt8]
  public var isIPv6: Bool { bytes.count == 16 }

  /// Accepts IPv4 dotted decimal and IPv6 text without a zone.
  public init(_ text: String, mac: [UInt8] = [2, 0, 0, 0, 0, 1]) throws {
    // PacketCraft validates the text. Its frames are also the test reference for this writer.
    let probe =
      try text.contains(":")
      ? (Ether() / IP6(src: text) / .udp(src: 1, dst: 1)).bytes()[22..<38]
      : (Ether() / IP4(src: text) / .udp(src: 1, dst: 1)).bytes()[26..<30]
    bytes = Array(probe)
    self.text = text
    self.mac = mac
  }

  init(v4 bytes: [UInt8], mac: [UInt8]) {
    text = bytes.map(String.init).joined(separator: ".")
    self.bytes = bytes
    self.mac = mac
  }

  /// `2001:db8:group:subgroup::host`, with nonzero numbers in every place.
  init(v6 group: UInt16, _ subgroup: UInt16, host: UInt16, mac: [UInt8]) {
    text = "2001:db8:" + [group, subgroup].map { String($0, radix: 16) }.joined(separator: ":")
      + "::" + String(host, radix: 16)
    let words = [0x2001, 0xdb8, group, subgroup, 0, 0, 0, host]
    bytes = words.flatMap { [UInt8($0 >> 8), UInt8(truncatingIfNeeded: $0)] }
    self.mac = mac
  }
}

/// Changes made to one packet after its headers are complete.
struct FrameChange: Equatable {
  var ttl: UInt8?
  var window: UInt16?
  var flags: UInt8?
  var sequenceOffset: UInt32 = 0
  var acknowledgmentOffset: UInt32 = 0
  var payload: Content?
  var badNetworkChecksum = false
  var badTransportChecksum = false
  /// Keep only this many bytes in the capture.
  var capturedBytes: Int?
  var fragmentMTU: Int?
}

/// Builds Ethernet frames for one direction of one connection.
struct FrameWriter {
  private var header: [UInt8]
  private let v6: Bool
  private let tcp: Bool
  private var identifier: UInt16 = 0
  /// Sum of the pseudo-header addresses and protocol number.
  private let pseudo: UInt64
  private static let synOptions: [UInt8] = [2, 4, 0, 0, 4, 2, 1, 3, 3, 7, 1, 1]

  var segmentSize: Int { v6 ? 1440 : 1460 }

  init(from: HostAddress, port: UInt16, to: HostAddress, port toPort: UInt16, tcp: Bool) {
    v6 = from.isIPv6
    self.tcp = tcp
    let proto: UInt8 = tcp ? 6 : 17
    header = to.mac + from.mac
    if v6 {
      header += [0x86, 0xdd, 0x60, 0, 0, 0, 0, 0, proto, 64] + from.bytes + to.bytes
    } else {
      header += [8, 0, 0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, proto, 0, 0] + from.bytes + to.bytes
    }
    header += [UInt8(port >> 8), UInt8(truncatingIfNeeded: port)]
    header += [UInt8(toPort >> 8), UInt8(truncatingIfNeeded: toPort)]
    header += Array(repeating: 0, count: tcp ? 16 : 4)
    pseudo = Self.sum(from.bytes[...]) + Self.sum(to.bytes[...]) + UInt64(proto)
  }

  mutating func setPort(_ port: UInt16, ofSource: Bool) {
    Self.put(port, &header, (v6 ? 54 : 34) + (ofSource ? 0 : 2))
  }

  private static func sum(_ bytes: ArraySlice<UInt8>) -> UInt64 {
    bytes.withUnsafeBytes { raw in
      var total: UInt64 = 0
      var i = 0
      while i + 4 <= raw.count {
        total += UInt64(UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: i, as: UInt32.self)))
        i += 4
      }
      if i + 2 <= raw.count {
        total += UInt64(raw[i]) << 8 | UInt64(raw[i + 1])
        i += 2
      }
      if i < raw.count { total += UInt64(raw[i]) << 8 }
      return total
    }
  }

  private static func fold(_ value: UInt64) -> UInt16 {
    var value = value
    while value > 0xffff { value = (value & 0xffff) + (value >> 16) }
    return ~UInt16(value)
  }

  private static func put(_ value: UInt16, _ bytes: inout [UInt8], _ offset: Int) {
    bytes[offset] = UInt8(value >> 8)
    bytes[offset + 1] = UInt8(truncatingIfNeeded: value)
  }

  private static func put(_ value: UInt32, _ bytes: inout [UInt8], _ offset: Int) {
    put(UInt16(value >> 16), &bytes, offset)
    put(UInt16(truncatingIfNeeded: value), &bytes, offset + 2)
  }

  /// Replaces `frame` with a complete packet.
  mutating func write(
    _ content: Content?, from start: Int, count: Int, seq: UInt32, ack: UInt32, flags: Flags,
    change: FrameChange?, wire: Wire? = nil, to frame: inout [UInt8]
  ) throws {
    frame.removeAll(keepingCapacity: true)
    frame += header
    let ip = 14
    let transport = v6 ? 54 : 34
    if tcp {
      Self.put(seq &+ (change?.sequenceOffset ?? 0), &frame, transport + 4)
      Self.put(ack &+ (change?.acknowledgmentOffset ?? 0), &frame, transport + 8)
      frame[transport + 13] = change?.flags ?? flags.rawValue
      Self.put(change?.window ?? wire?.window ?? 65535, &frame, transport + 14)
      frame[transport + 12] = 5 << 4
      if let wire {
        frame[transport + 12] = UInt8(5 + wire.options.count / 4) << 4
        frame += wire.options
      } else if flags.contains(.syn) {
        frame[transport + 12] = 8 << 4
        var options = Self.synOptions
        Self.put(UInt16(segmentSize), &options, 2)
        frame += options
      }
    }
    if let payload = change?.payload {
      payload.copy(from: 0, count: payload.count, to: &frame)
    } else {
      content?.copy(from: start, count: count, to: &frame)
    }
    guard let length = UInt16(exactly: frame.count - transport),
      v6 || length <= UInt16.max - 20
    else { throw FlowError("A packet exceeds 65,535 bytes") }
    if !tcp { Self.put(length, &frame, transport + 4) }
    let at = transport + (tcp ? 16 : 6)
    var check = Self.fold(pseudo + UInt64(length) + Self.sum(frame[transport...]))
    // A zero UDP checksum means that there is none.
    if !tcp && check == 0 { check = 0xffff }
    if change?.badTransportChecksum == true { check ^= 0x5555 }
    Self.put(check, &frame, at)
    if v6 {
      Self.put(length, &frame, ip + 4)
      if let wire { frame[ip + 1] = wire.ecn << 4 }
      if let ttl = change?.ttl { frame[ip + 7] = ttl }
    } else {
      Self.put(length + 20, &frame, ip + 2)
      Self.put(wire?.identifier ?? identifier, &frame, ip + 4)
      identifier &+= 1
      if let wire { frame[ip + 1] = wire.ecn }
      if let ttl = change?.ttl { frame[ip + 8] = ttl }
      sealIP(&frame, bad: change?.badNetworkChecksum == true)
    }
  }

  private func sealIP(_ frame: inout [UInt8], bad: Bool) {
    Self.put(UInt16(0), &frame, 24)
    var check = Self.fold(Self.sum(frame[14..<34]))
    if bad { check ^= 0x5555 }
    Self.put(check, &frame, 24)
  }

  /// Splits a complete IPv4 frame. Every fragment except the last holds a multiple of eight bytes.
  func fragments(_ frame: [UInt8], mtu: Int) throws -> [[UInt8]] {
    guard !v6 else { throw FlowError("Only IPv4 packets can be fragmented") }
    guard mtu >= 28 else { throw FlowError("The MTU must be at least 28") }
    guard frame.count - 14 > mtu else { return [frame] }
    let step = (mtu - 20) & ~7
    return stride(from: 34, to: frame.count, by: step).map { start in
      let end = min(start + step, frame.count)
      var piece = Array(frame[..<34]) + frame[start..<end]
      Self.put(UInt16(end - start + 20), &piece, 16)
      Self.put(UInt16((start - 34) / 8) | (end < frame.count ? 0x2000 : 0), &piece, 20)
      sealIP(&piece, bad: false)
      return piece
    }
  }
}
