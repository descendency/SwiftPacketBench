import Foundation
import PacketCraft
import SwiftPacket

/// Complete application units carried by a datagram or a single TCP segment.
public protocol ApplicationUnit: Codable, Sendable {
  static var name: String { get }
  init(wire: Data) throws
  func encoded() throws -> Data
}

public struct ApplicationLayer<Unit: ApplicationUnit>: Layer, SerializableLayer {
  public static var layerType: LayerType {
    LayerType(
      identifier: "org.swiftpacketbench.unit." + Unit.name, name: Unit.name, category: .application)
  }
  public let unit: Unit
  public let layerContents: Data
  public var layerPayload: Data { Data() }
  public init(_ unit: Unit) throws {
    self.unit = unit
    layerContents = try unit.encoded()
  }
  public func serialize(
    into buffer: inout SerializeBuffer, context: SerializationContext,
    options: SerializeOptions
  ) throws { buffer.prepend(layerContents) }
}

private struct UnitDecoder<U: ApplicationUnit>: LayerDecoder {
  func decode(_ data: Data) throws -> DecodeResult {
    let layer = try ApplicationLayer(U(wire: data))
    guard layer.layerContents == data else { throw CraftError.invalidFixture }
    return DecodeResult(layer: layer, next: .done)
  }
}

extension DecoderRegistry {
  public mutating func install<U: ApplicationUnit>(_ unit: U.Type) {
    register(ApplicationLayer<U>.layerType, decoder: UnitDecoder<U>())
  }
  public static var inspection: Self {
    var registry = Self.standard
    registry.install(CoAPMessage.self)
    registry.install(MQTTFrames.self)
    registry.install(SomeIPMessage.self)
    registry.route(udpPort: 5683, to: ApplicationLayer<CoAPMessage>.layerType)
    return registry
  }
  /// The layers that ``inspection`` can produce. The editable CoAP layer here takes the place of
  /// SwiftPacket's own.
  public static var inspectionLayers: [LayerType] {
    LayerType.allBuiltIn.filter { $0 != .coap } + [
      ApplicationLayer<CoAPMessage>.layerType,
      ApplicationLayer<MQTTFrames>.layerType, ApplicationLayer<SomeIPMessage>.layerType,
    ]
  }
}

public struct CoAPMessage: ApplicationUnit, Equatable {
  public static let name = "CoAP"
  public struct Option: Codable, Sendable, Equatable {
    public var number: UInt16
    public var value: Data
    public init(_ number: UInt16, _ value: Data) {
      self.number = number
      self.value = value
    }
  }
  public var type, code: UInt8
  public var messageID: UInt16
  public var token, payload: Data
  public var options: [Option]
  public init(
    type: UInt8, code: UInt8, messageID: UInt16, token: Data = Data(),
    options: [Option] = [], payload: Data = Data()
  ) {
    self.type = type
    self.code = code
    self.messageID = messageID
    self.token = token
    self.options = options
    self.payload = payload
  }

  public init(wire: Data) throws {
    var rest = wire
    func read(_ n: Int) throws -> Data {
      guard rest.count >= n else { throw CraftError.invalidFixture }
      defer { rest = rest.dropFirst(n) }
      return Data(rest.prefix(n))
    }
    func extended(_ nibble: UInt8) throws -> Int {
      switch nibble {
      case 0...12: return Int(nibble)
      case 13: return 13 + Int(try read(1)[0])
      case 14: return 269 + (try read(2)).reduce(0) { $0 * 256 + Int($1) }
      default: throw CraftError.invalidFixture
      }
    }
    let h = try read(4)
    guard h[0] >> 6 == 1, h[0] & 15 <= 8, h[1] != 0 || (h[0] & 15 == 0 && rest.isEmpty)
    else { throw CraftError.invalidFixture }
    self.init(
      type: (h[0] >> 4) & 3, code: h[1], messageID: UInt16(h[2]) * 256 + UInt16(h[3]),
      token: try read(Int(h[0] & 15)))
    var number = 0
    while let byte = rest.popFirst() {
      if byte == 255 {
        guard !rest.isEmpty else { throw CraftError.invalidFixture }
        payload = Data(rest)
        break
      }
      number += try extended(byte >> 4)
      guard let id = UInt16(exactly: number) else { throw CraftError.invalidFixture }
      options.append(Option(id, try read(extended(byte & 15))))
    }
  }

  public func encoded() throws -> Data {
    func field(_ n: Int) throws -> (UInt8, Data) {
      switch n {
      case 0...12: return (UInt8(n), Data())
      case 13...268: return (13, Data([UInt8(n - 13)]))
      case 269...65804:
        return (14, Data([UInt8((n - 269) >> 8), UInt8(truncatingIfNeeded: n - 269)]))
      default: throw CraftError.invalidFixture
      }
    }
    guard type < 4, token.count <= 8,
      code != 0 || (token.isEmpty && options.isEmpty && payload.isEmpty)
    else { throw CraftError.invalidFixture }
    var wire = Data([
      64 | (type << 4) | UInt8(token.count), code, UInt8(messageID >> 8),
      UInt8(truncatingIfNeeded: messageID),
    ])
    wire.append(token)
    var last = 0
    for item in options {
      let delta = try field(Int(item.number) - last)
      let length = try field(item.value.count)
      wire.append(delta.0 << 4 | length.0)
      wire.append(delta.1)
      wire.append(length.1)
      wire.append(item.value)
      last = Int(item.number)
    }
    if !payload.isEmpty {
      wire.append(255)
      wire.append(payload)
    }
    return wire
  }
}

public struct MQTTFrames: ApplicationUnit, Equatable {
  public static let name = "MQTT"
  public struct Frame: Codable, Equatable, Sendable {
    public var type, flags: UInt8
    public var body: Data
    public init(type: UInt8, flags: UInt8 = 0, body: Data = Data()) {
      self.type = type
      self.flags = flags
      self.body = body
    }
  }
  public var frames: [Frame]
  public init(_ frames: [Frame]) { self.frames = frames }
  public init(wire: Data) throws {
    var rest = wire
    frames = []
    while let header = rest.popFirst() {
      var count = 0
      var shift = 0
      while true {
        guard shift < 28, let byte = rest.popFirst(), shift == 0 || byte != 0 else {
          throw CraftError.invalidFixture
        }
        count |= Int(byte & 127) << shift
        if byte < 128 { break }
        shift += 7
      }
      guard rest.count >= count else { throw CraftError.invalidFixture }
      frames.append(Frame(type: header >> 4, flags: header & 15, body: Data(rest.prefix(count))))
      rest = rest.dropFirst(count)
    }
    try validate()
  }
  private func validate() throws {
    guard !frames.isEmpty else { throw CraftError.invalidFixture }
    for frame in frames {
      guard (1...15).contains(frame.type), frame.flags < 16, frame.body.count < 1 << 28,
        frame.type == 3
          ? (frame.flags & 6 != 6) : frame.flags == ([6, 8, 10].contains(frame.type) ? 2 : 0),
        ![12, 13].contains(frame.type) || frame.body.isEmpty
      else { throw CraftError.invalidFixture }
    }
  }
  public func encoded() throws -> Data {
    try validate()
    var wire = Data()
    for frame in frames {
      wire.append(frame.type << 4 | frame.flags)
      var count = frame.body.count
      repeat {
        let low = UInt8(count & 127)
        count >>= 7
        wire.append(count == 0 ? low : low | 128)
      } while count != 0
      wire.append(frame.body)
    }
    return wire
  }
}

public struct SomeIPMessage: ApplicationUnit, Equatable {
  public static let name = "SOME/IP"
  public var service, method, client, session: UInt16
  public var interfaceVersion, messageType, returnCode: UInt8
  public var payload: Data
  public init(
    service: UInt16, method: UInt16, client: UInt16, session: UInt16,
    interfaceVersion: UInt8 = 1, messageType: UInt8 = 0, returnCode: UInt8 = 0,
    payload: Data = Data()
  ) {
    self.service = service
    self.method = method
    self.client = client
    self.session = session
    self.interfaceVersion = interfaceVersion
    self.messageType = messageType
    self.returnCode = returnCode
    self.payload = payload
  }
  public init(wire: Data) throws {
    let h = Array(wire.prefix(16))
    func word(_ i: Int) -> UInt16 { UInt16(h[i]) << 8 | UInt16(h[i + 1]) }
    guard h.count == 16, h[12] == 1,
      UInt32(word(4)) << 16 | UInt32(word(6)) == UInt32(exactly: wire.count - 8)
    else { throw CraftError.invalidFixture }
    self.init(
      service: word(0), method: word(2), client: word(8), session: word(10),
      interfaceVersion: h[13], messageType: h[14], returnCode: h[15],
      payload: Data(wire.dropFirst(16)))
  }
  public func encoded() throws -> Data {
    guard let size = UInt32(exactly: payload.count + 8) else { throw CraftError.oversizedPacket }
    var wire = Data()
    for word in [
      service, method, UInt16(size >> 16), UInt16(truncatingIfNeeded: size), client, session,
    ] {
      wire.append(UInt8(word >> 8))
      wire.append(UInt8(truncatingIfNeeded: word))
    }
    wire.append(contentsOf: [1, interfaceVersion, messageType, returnCode])
    wire.append(payload)
    return wire
  }
}
