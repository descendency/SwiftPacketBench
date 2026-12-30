import BenchScenarios
import Foundation
import PacketCraft
import SwiftPacket
import Testing

@Test func ipv6WireVector() throws {
  let frame =
    Ether() / IP6(hopLimit: 32, trafficClass: 0xab, flowLabel: 0xcdef0)
    / .udp(src: 1234, dst: 4321) / Data("abc".utf8)
  let raw = try frame.bytes()
  #expect(
    raw.dropFirst(12)
      == Data([
        0x86, 0xdd, 0x6a, 0xbc, 0xde, 0xf0, 0, 11, 17, 32,
        0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        4, 0xd2, 0x10, 0xe1, 0, 11, 0xca, 0x4d, 97, 98, 99,
      ]))
  var changed = raw
  changed[37] ^= 1
  #expect(
    Packet.decode(changed, startingAt: .ethernet, using: .standard).isTransportChecksumValid
      == false)
}

@Test(arguments: ["::", "::1", "ff02::", "ABCD:1234:0:1:2:3:4:5", "2001:DB8:abcd::f"])
func ipv6AddressForms(source: String) throws {
  let raw = try
    (Ether(vlan: 100) / IP6(src: source) / .echo(id: 1, sequence: 65535, reply: true)
    / Data([1, 2, 3])).bytes()
  let packet = Packet.decode(raw, startingAt: .ethernet, using: .standard)
  #expect(packet.layer(Dot1Q.self)?.vlanID == 100)
  #expect(packet.layer(ICMPv6.self)?.isEchoReply == true)
  #expect(packet.isNetworkChecksumValid == nil)
  #expect(packet.isTransportChecksumValid == true)
}

@Test func ipv6InvalidInputs() throws {
  for bad in [
    "", ":::1", "1::2::3", ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7::8", "abcdg::", "1:2:3", "fe80::1%en0",
    "10000::",
  ] {
    #expect(throws: CraftError.invalidAddress(bad)) {
      try (Ether() / IP6(dst: bad) / .udp(src: 5, dst: 9)).bytes()
    }
  }
  #expect(throws: CraftError.invalidFlowLabel) {
    try (Ether() / IP6(flowLabel: 1 << 20) / .echo(id: 0, sequence: 1)).bytes()
  }
  let frame = Ether() / IP6() / .tcp(src: 41000, dst: 42000)
  #expect(throws: CraftError.oversizedPacket) { try (frame / Data(count: 65516)).bytes() }
  #expect(throws: CraftError.invalidMTU) { try frame.fragments(mtu: 1279, id: 1) }
}

@Test(arguments: [0, 1232, 1233, 4097, 65527])
func ipv6FragmentRoundTrip(size: Int) async throws {
  let frame =
    Ether(vlan: 12) / IP6(flowLabel: 0xfffff) / .udp(src: 39000, dst: 40000)
    / Data((0..<size).map { UInt8(truncatingIfNeeded: $0) })
  let pieces = try frame.fragments(mtu: 1280, id: .max)
  var engine = IPDefragmenter.Engine()
  for (index, piece) in pieces.enumerated().reversed() {
    #expect(piece.count <= 1298)
    let packet = Packet.decode(piece, startingAt: .ethernet, using: .standard)
    if pieces.count > 1 {
      let header = try #require(packet.layer(IPv6Fragment.self))
      #expect(header.fragmentOffset == index * 154)
      #expect(header.moreFragments == (index != pieces.count - 1))
    }
    let result = engine.process(packet)
    if index == 0 {
      let whole = try #require(result.packet)
      #expect(whole.layer(UDP.self)?.payload == frame.payload)
      #expect(whole.isTransportChecksumValid == true)
    } else {
      #expect(result.packet == nil)
    }
  }
  #expect(engine.pendingCount == 0)
  var capture = Capture()
  try capture.append(frame)
  let reader = try CaptureFileReader(data: capture.data)
  defer { reader.close() }
  var it = reader.packets().makeAsyncIterator()
  let record = try await it.next()
  #expect(try record?.data == frame.bytes())
}
