import BenchScenarios
import Foundation
import PacketCraft
import SwiftPacket
import Testing

@Test func typedCatalog() async throws {
  var catalog = ProtocolCatalog()
  try catalog.register(CoAPHeader.self, on: [.udp(5683)])
  #expect(throws: CraftError.invalidFixture) {
    try catalog.register(CoAPHeader.self, on: [.tcp(5683)])
  }
  let message = try CoAPRead(id: 12).request(clientPort: nil)
  let frame = Ether() / IP4() / .udp(src: 50100, dst: 5683) / message
  var capture = Capture()
  try capture.append(frame)
  let packets = try await PacketList(data: capture.data, registry: catalog.registry)
  let packet = try #require(packets.entries.first?.packet)
  let layer = try #require(packet.layer(FixtureLayer<CoAPHeader>.self))
  #expect(layer.fields["messageID"] == .integer(12))
  var stack = try LayerStack(decoded: packet)
  #expect(try stack.bytes() == frame.bytes())
  try stack.replace(FixtureLayer<CoAPHeader>.self) { current in
    var values = current.fields
    values["messageID"] = .integer(123)
    return try FixtureLayer<CoAPHeader>(values)
  }
  let changed = Packet.decode(try stack.bytes(), startingAt: .ethernet, using: catalog.registry)
  #expect(changed.isTransportChecksumValid == true)
  #expect(changed.layer(FixtureLayer<CoAPHeader>.self)?.fields["messageID"] == .integer(123))
  let eth = try #require(packet.layer(Ethernet.self))
  let ip = try #require(packet.layer(IPv4.self))
  let udp = try #require(packet.layer(UDP.self))
  #expect(try (LayerStack(eth) / ip / udp / message).bytes() == frame.bytes())
}

@Test func nestedVariants() throws {
  let child = try MessageLayout([.bytes("text")])
  let layout = try MessageLayout([.integer("id", bytes: 1), .nested16("child", child)])
  let row: MessageLayout.Values = ["text": .bytes(Data([1, 2, 3]))]
  let rows = try layout.variants(
    ["child": .message(row)], varying: [("id", [.integer(4), .integer(5)])])
  #expect(try layout.encode(rows[1]) == Data([5, 0, 3, 1, 2, 3]))
  #expect(try layout.decode(layout.encode(rows[0])) == rows[0])
  #expect(throws: CraftError.invalidFixture) { try layout.decode(Data([1, 0, 2, 1])) }
}
