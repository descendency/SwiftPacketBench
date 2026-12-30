import Foundation
import PacketCraft
import SwiftPacket

/// Local, value-semantic UDP bindings, independent of SwiftPacket's global defaults.
public struct DatagramBindings: Sendable {
  public struct Message: Sendable {
    public let name: String
    public let fields: MessageLayout.Values
  }
  private var layouts: [UInt16: (String, MessageLayout)] = [:]
  public init() {}
  public mutating func bind(_ name: String, port: UInt16, layout: MessageLayout) throws {
    guard !name.isEmpty, layouts[port] == nil else { throw CraftError.invalidFixture }
    layouts[port] = (name, layout)
  }
  public func decode(_ packet: Packet) throws -> Message? {
    guard let udp = packet.lastLayer(UDP.self),
      let (name, layout) = layouts[udp.destinationPort] ?? layouts[udp.sourcePort]
    else { return nil }
    return Message(name: name, fields: try layout.decode(udp.payload))
  }
  public static func standard() throws -> Self {
    var table = Self()
    try table.bind("CoAP", port: 5683, layout: CoAPRead.header())
    return table
  }
}
