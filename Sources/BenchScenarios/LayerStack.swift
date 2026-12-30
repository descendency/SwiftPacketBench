import Foundation
import PacketCraft
import SwiftPacket

/// Opt-in SwiftPacket serializer for arbitrary stacks. Keep the independent
/// PacketCraft encoder as the source of benchmark expectations.
public struct LayerStack {
  public private(set) var layers: [any SerializableLayer]
  public init(_ first: any SerializableLayer) { layers = [first] }

  /// Reject captures which would lose bytes when reserialized.
  public init(decoded packet: Packet) throws {
    layers = try packet.layers.map { layer in
      guard let serializable = layer as? any SerializableLayer else {
        throw SerializationError.layerNotSerializable(layer.layerType)
      }
      return serializable
    }
    guard try bytes(options: .init(fixLengths: false, computeChecksums: false)) == packet.data
    else { throw CraftError.invalidFixture }
  }

  public static func / (outer: Self, inner: any SerializableLayer) -> Self {
    var stack = outer
    stack.layers.append(inner)
    return stack
  }

  public static func / (outer: Self, inner: Data) -> Self { outer / Payload(inner) }

  public mutating func replace<L: SerializableLayer>(
    _ type: L.Type, occurrence: Int = 0,
    with transform: (L) throws -> L
  ) throws {
    var remaining = occurrence
    for i in layers.indices {
      guard let value = layers[i] as? L else { continue }
      if remaining == 0 {
        layers[i] = try transform(value)
        return
      }
      remaining -= 1
    }
    throw CraftError.invalidFixture
  }

  public func bytes(options: SerializeOptions = .init()) throws -> Data {
    try serializeLayers(layers, options: options)
  }
}
