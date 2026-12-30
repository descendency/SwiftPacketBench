import Foundation
import PacketCraft
import SwiftPacket

public protocol FixtureProtocol: Sendable {
  static var identifier: String { get }
  static var name: String { get }
  static func layout() throws -> MessageLayout
}

public struct FixtureLayer<P: FixtureProtocol>: Layer, SerializableLayer {
  public static var layerType: LayerType {
    LayerType(identifier: P.identifier, name: P.name, category: .application)
  }
  public let fields: MessageLayout.Values
  public let layerContents: Data
  public var layerPayload: Data { Data() }

  public init(_ fields: MessageLayout.Values) throws {
    self.fields = fields
    layerContents = try P.layout().encode(fields)
  }
  fileprivate init(_ data: Data, layout: MessageLayout) throws {
    fields = try layout.decode(data)
    layerContents = data
  }
  public func serialize(
    into buffer: inout SerializeBuffer, context: SerializationContext,
    options: SerializeOptions
  ) throws { buffer.prepend(layerContents) }
}

private struct FixtureDecoder<P: FixtureProtocol>: LayerDecoder {
  let layout: MessageLayout
  func decode(_ data: Data) throws -> DecodeResult {
    DecodeResult(layer: try FixtureLayer<P>(data, layout: layout), next: .done)
  }
}

public enum CoAPHeader: FixtureProtocol {
  public static let identifier = "org.swiftpacketbench.coap"
  public static let name = "CoAP"
  public static func layout() throws -> MessageLayout { try CoAPRead.header() }
}

public struct ProtocolCatalog: Sendable {
  public enum Binding: Hashable, Sendable {
    case udp(UInt16)
    case tcp(UInt16)
    case etherType(UInt16)
    case ip(UInt8)
  }
  public private(set) var registry = DecoderRegistry.standard
  public private(set) var bindings = [Binding: LayerType]()
  private var installed = Set<LayerType>()
  public init() {}
  public mutating func register<P: FixtureProtocol>(_ type: P.Type, on routes: [Binding]) throws {
    let layer = FixtureLayer<P>.layerType
    guard !P.identifier.isEmpty, !P.name.isEmpty, !installed.contains(layer), !routes.isEmpty,
      Set(routes).count == routes.count, routes.allSatisfy({ bindings[$0] == nil })
    else { throw CraftError.invalidFixture }
    let decoder = FixtureDecoder<P>(layout: try P.layout())
    registry.register(layer, decoder: decoder)
    installed.insert(layer)
    for route in routes {
      bindings[route] = layer
      switch route {
      case .udp(let port): registry.route(udpPort: port, to: layer)
      case .tcp(let port): registry.route(tcpPort: port, to: layer)
      case .etherType(let id): registry.route(etherType: EtherType(rawValue: id), to: layer)
      case .ip(let id): registry.route(ipProtocol: IPProtocol(rawValue: id), to: layer)
      }
    }
  }
}
