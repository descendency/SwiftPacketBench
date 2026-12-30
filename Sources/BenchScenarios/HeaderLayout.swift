import Foundation
import PacketCraft
import SwiftPacket

/// Portable, declarative descriptions of packed integers and byte strings.
/// The byte offset is relative to the beginning of the captured frame.
public struct HeaderLayout: Codable, Sendable {
  /// Compare masked bits of an earlier, unconditional unsigned integer.
  public struct Condition: Codable, Sendable {
    public let source: String
    public let mask: UInt64
    public let equals: UInt64
    public let inverted: Bool
    public init(source: String, mask: UInt64 = .max, equals: UInt64, inverted: Bool = false) {
      self.source = source
      self.mask = mask
      self.equals = equals
      self.inverted = inverted
    }
  }

  public enum UUIDOrder: String, Codable, Sendable {
    case network, mixed, reversed

    // Each permutation is its own inverse. Keep UUIDs in network order in memory.
    func convert(_ data: Data) throws -> Data {
      guard data.count == 16 else { throw CraftError.invalidFixture }
      switch self {
      case .network: return data
      case .reversed: return Data(data.reversed())
      case .mixed:
        var bytes = Array(data)
        bytes[0..<4].reverse()
        bytes[4..<6].reverse()
        bytes[6..<8].reverse()
        return Data(bytes)
      }
    }
  }

  public struct Scale: Codable, Sendable {
    public let factor: Double
    public let offset: Double
    public let unit: String
    public init(factor: Double, offset: Double = 0, unit: String = "") {
      self.factor = factor
      self.offset = offset
      self.unit = unit
    }

    func validate() throws {
      guard factor.isFinite, factor != 0, offset.isFinite else { throw CraftError.invalidFixture }
    }
  }

  public struct Field: Codable, Sendable {
    public let name: String
    public let bits: Int
    public let littleEndian: Bool?
    public let signed: Bool?
    public let binary: Bool?
    public let lengthFrom: String?
    public let lengthIncludes: Int?
    public let condition: Condition?
    public let members: [Field]?
    public let countFrom: String?
    public let remaining: Bool?
    public let nullTerminated: Bool?
    public let uuidOrder: UUIDOrder?
    public let scale: Scale?

    /// Convert raw wire counts without discarding their exact integer representation.
    public func measurement(_ value: Value) throws -> Double {
      guard let scale else { throw CraftError.invalidFixture }
      try scale.validate()
      let raw: Double
      switch value {
      case .unsigned(let n): raw = Double(n)
      case .negative(let n): raw = Double(n)
      default: throw CraftError.invalidFixture
      }
      let result = raw * scale.factor + scale.offset
      guard result.isFinite else { throw CraftError.invalidFixture }
      return result
    }

    public func quantize(_ measurement: Double) throws -> Value {
      guard let scale, (1...64).contains(bits) else { throw CraftError.invalidFixture }
      try scale.validate()
      let raw = ((measurement - scale.offset) / scale.factor).rounded(.toNearestOrEven)
      if raw < 0 {
        guard signed == true, let n = Int64(exactly: raw),
          bits == 64 || n >= -(Int64(1) << (bits - 1))
        else { throw CraftError.invalidFixture }
        return .negative(n)
      }
      let width = bits - (signed == true ? 1 : 0)
      guard let n = UInt64(exactly: raw), width == 64 || n < UInt64(1) << width else {
        throw CraftError.invalidFixture
      }
      return .unsigned(n)
    }

    fileprivate func child() -> HeaderLayout? {
      guard let members else { return nil }
      return HeaderLayout(offset: 0, fields: members)
    }

    fileprivate func present(in values: [String: Value]) throws -> Bool {
      guard let condition else { return true }
      guard case .unsigned(let source) = values[condition.source] else {
        throw CraftError.invalidFixture
      }
      return ((source & condition.mask) == condition.equals) != condition.inverted
    }
    public init(
      name: String, bits: Int, littleEndian: Bool = false, signed: Bool = false,
      binary: Bool = false, lengthFrom: String? = nil, lengthIncludes: Int? = nil,
      condition: Condition? = nil, members: [Field]? = nil, countFrom: String? = nil,
      remaining: Bool = false, nullTerminated: Bool = false, uuidOrder: UUIDOrder? = nil,
      scale: Scale? = nil
    ) {
      self.uuidOrder = uuidOrder
      self.scale = scale
      self.members = members
      self.countFrom = countFrom
      self.remaining = remaining ? true : nil
      self.nullTerminated = nullTerminated ? true : nil
      self.condition = condition
      self.lengthIncludes = lengthIncludes
      self.signed = signed ? true : nil
      self.binary = binary ? true : nil
      self.lengthFrom = lengthFrom
      self.littleEndian = littleEndian ? true : nil
      self.name = name
      self.bits = bits
    }
  }
  public let offset: Int
  public let fields: [Field]
  public init(offset: Int, fields: [Field]) {
    self.offset = offset
    self.fields = fields
  }

  public enum Value: Codable, Sendable, Equatable {
    case unsigned(UInt64)
    case negative(Int64)
    case bytes(Data)
    case record([String: Value])
    case list([Value])
    /// The selected type of a dispatched record.
    case name(String)

    public init(from decoder: Decoder) throws {
      let input = try decoder.singleValueContainer()
      if let value = try? input.decode(UInt64.self) {
        self = .unsigned(value)
      } else if let value = try? input.decode(Int64.self), value < 0 {
        self = .negative(value)
      } else if let data = try? input.decode(Data.self) {
        self = .bytes(data)
      } else if let name = try? input.decode(String.self), name.contains(".") {
        self = .name(name)
      } else if let list = try? input.decode([Value].self) {
        self = .list(list)
      } else {
        self = .record(try input.decode([String: Value].self))
      }
    }

    public func encode(to encoder: Encoder) throws {
      var output = encoder.singleValueContainer()
      switch self {
      case .unsigned(let n): try output.encode(n)
      case .negative(let n): try output.encode(n)
      case .bytes(let data): try output.encode(data)
      case .record(let record): try output.encode(record)
      case .list(let list): try output.encode(list)
      case .name(let name): try output.encode(name)
      }
    }
  }

  // Validate even when called with a layout decoded from untrusted JSON.
  private func validate(depth: Int = 0) throws {
    guard depth <= 8, offset >= 0, (1...1024).contains(fields.count) else {
      throw CraftError.invalidFixture
    }
    var names = Set<String>()
    var counts = Set<String>()
    var pending = 0
    for field in fields {
      guard !field.name.isEmpty, names.insert(field.name).inserted else {
        throw CraftError.invalidFixture
      }
      if field.uuidOrder != nil {
        guard field.binary == true, field.bits == 128 else { throw CraftError.invalidFixture }
      }
      if let scale = field.scale {
        guard field.binary != true, field.members == nil else { throw CraftError.invalidFixture }
        try scale.validate()
      }
      if depth > 0 {
        guard field.condition == nil, field.countFrom == nil, field.lengthFrom == nil,
          field.remaining != true, field.nullTerminated != true
        else { throw CraftError.invalidFixture }
      }
      if field.remaining == true {
        guard field.name == fields.last?.name, field.lengthFrom == nil,
          field.countFrom == nil, field.nullTerminated != true
        else { throw CraftError.invalidFixture }
      }
      if let count = field.countFrom {
        guard counts.contains(count), field.condition == nil else {
          throw CraftError.invalidFixture
        }
      }
      if field.nullTerminated == true || (field.remaining == true && field.members == nil) {
        guard field.binary == true, field.bits == 0, field.lengthFrom == nil else {
          throw CraftError.invalidFixture
        }
      }
      if let rule = field.condition {
        guard counts.contains(rule.source), pending == 0, field.bits % 8 == 0,
          rule.equals & rule.mask == rule.equals, field.lengthFrom == nil
        else { throw CraftError.invalidFixture }
      }
      if let overhead = field.lengthIncludes {
        guard field.lengthFrom != nil, (0...65535).contains(overhead) else {
          throw CraftError.invalidFixture
        }
      }
      if let child = field.child() {
        guard pending == 0, field.bits > 0, field.bits <= 524280, field.bits % 8 == 0,
          field.binary != true, field.signed != true, field.littleEndian != true,
          field.lengthFrom == nil, field.nullTerminated != true
        else { throw CraftError.invalidFixture }
        try child.validate(depth: depth + 1)
        guard child.fields.reduce(0, { $0 + $1.bits }) == field.bits else {
          throw CraftError.invalidFixture
        }
        continue
      }
      guard field.countFrom == nil else { throw CraftError.invalidFixture }
      if field.binary == true {
        guard pending == 0, field.signed != true, field.littleEndian != true,
          field.bits % 8 == 0, (0...524280).contains(field.bits)
        else { throw CraftError.invalidFixture }
        if let name = field.lengthFrom {
          guard counts.contains(name), field.bits == 0 else { throw CraftError.invalidFixture }
        }
      } else {
        guard field.lengthFrom == nil, (1...64).contains(field.bits),
          field.bits <= 64 - pending,
          field.littleEndian != true || (pending == 0 && field.bits % 8 == 0)
        else { throw CraftError.invalidFixture }
        if field.signed != true && field.condition == nil { counts.insert(field.name) }
        pending = (pending + field.bits) % 8
      }
    }
    guard pending == 0 else { throw CraftError.invalidFixture }
  }

  public func encodeValues(_ input: [String: Value]) throws -> Data {
    try validate()
    var values = input
    for field in fields {
      if let source = field.countFrom, case .list(let entries) = values[field.name] {
        let count = Value.unsigned(UInt64(entries.count))
        if let provided = values[source], provided != count { throw CraftError.invalidFixture }
        values[source] = count
      }
      guard let source = field.lengthFrom, case .bytes(let data) = values[field.name] else {
        continue
      }
      guard data.count <= 65535 else { throw CraftError.invalidFixture }
      let count = Value.unsigned(UInt64(data.count + (field.lengthIncludes ?? 0)))
      if let provided = values[source], provided != count { throw CraftError.invalidFixture }
      values[source] = count
    }
    let resolved = values
    var result = Data()
    var bit = 0
    for field in fields {
      guard try field.present(in: resolved) else { continue }
      guard let value = values.removeValue(forKey: field.name) else {
        throw CraftError.invalidFixture
      }
      if let child = field.child() {
        let records: [Value]
        if field.countFrom != nil || field.remaining == true {
          guard case .list(let list) = value, list.count <= 65535 / (field.bits / 8) else {
            throw CraftError.invalidFixture
          }
          records = list
        } else {
          records = [value]
        }
        for record in records {
          guard case .record(let members) = record else { throw CraftError.invalidFixture }
          result.append(try child.encodeValues(members))
        }
        continue
      }
      if field.binary == true {
        guard case .bytes(let data) = value, data.count <= 65535,
          field.lengthFrom != nil || field.remaining == true || field.nullTerminated == true
            || data.count == field.bits / 8
        else { throw CraftError.invalidFixture }
        result.append(try field.uuidOrder?.convert(data) ?? data)
        if field.nullTerminated == true {
          guard !data.contains(0) else { throw CraftError.invalidFixture }
          result.append(0)
        }
        continue
      }
      let width = field.bits
      var raw: UInt64
      switch value {
      case .unsigned(let n):
        let usable = width - (field.signed == true ? 1 : 0)
        guard usable == 64 || n < UInt64(1) << usable else { throw CraftError.invalidFixture }
        raw = n
      case .negative(let n):
        guard field.signed == true, n < 0, width == 64 || n >= -(Int64(1) << (width - 1))
        else { throw CraftError.invalidFixture }
        raw = UInt64(bitPattern: n)
      case .bytes, .record, .list, .name: throw CraftError.invalidFixture
      }
      if field.littleEndian == true { raw = raw.byteSwapped >> (64 - width) }
      for shift in (0..<width).reversed() {
        if bit == 0 { result.append(0) }
        result[result.count - 1] |= UInt8((raw >> shift) & 1) << (7 - bit)
        bit = (bit + 1) % 8
      }
    }
    guard values.isEmpty else { throw CraftError.invalidFixture }
    return result
  }

  public func decodeValues(_ data: Data) throws -> [String: Value] {
    try validate()
    guard offset <= data.count else { throw CraftError.invalidFixture }
    var cursor = data.startIndex + offset
    let start = cursor
    var bit = 0
    var values = [String: Value]()
    for field in fields {
      guard try field.present(in: values) else { continue }
      if let child = field.child() {
        let width = field.bits / 8
        let available = data.endIndex - cursor
        var count = 1
        if let source = field.countFrom {
          guard case .unsigned(let n) = values[source], n <= 65535 else {
            throw CraftError.invalidFixture
          }
          count = Int(n)
        } else if field.remaining == true {
          guard available % width == 0 else { throw CraftError.invalidFixture }
          count = available / width
        }
        guard count <= min(available, 65535) / width else { throw CraftError.invalidFixture }
        var records = [Value]()
        for _ in 0..<count {
          records.append(.record(try child.decodeValues(data[cursor..<(cursor + width)])))
          cursor += width
        }
        values[field.name] =
          field.countFrom != nil || field.remaining == true ? .list(records) : records[0]
        continue
      }
      if field.binary == true {
        var count = field.bits / 8
        if let name = field.lengthFrom {
          let overhead = UInt64(field.lengthIncludes ?? 0)
          guard case .unsigned(let size) = values[name], size >= overhead, size - overhead <= 65535
          else {
            throw CraftError.invalidFixture
          }
          count = Int(size - overhead)
        }
        if field.remaining == true { count = data.endIndex - cursor }
        if field.nullTerminated == true {
          guard let end = data[cursor...].prefix(65536).firstIndex(of: 0) else {
            throw CraftError.invalidFixture
          }
          count = end - cursor
        }
        guard count <= 65535, count <= data.endIndex - cursor else {
          throw CraftError.invalidFixture
        }
        let bytes = Data(data[cursor..<(cursor + count)])
        values[field.name] = .bytes(try field.uuidOrder?.convert(bytes) ?? bytes)
        cursor += count + (field.nullTerminated == true ? 1 : 0)
        continue
      }
      let width = field.bits
      guard (width + bit + 7) / 8 <= data.endIndex - cursor else { throw CraftError.invalidFixture }
      var raw: UInt64 = 0
      for _ in 0..<width {
        raw = (raw << 1) | UInt64((data[cursor] >> (7 - bit)) & 1)
        bit += 1
        if bit == 8 {
          cursor += 1
          bit = 0
        }
      }
      if field.littleEndian == true { raw = raw.byteSwapped >> (64 - width) }
      if field.signed == true, raw & (UInt64(1) << (width - 1)) != 0 {
        values[field.name] = .negative(Int64(bitPattern: raw << (64 - width)) >> (64 - width))
      } else {
        values[field.name] = .unsigned(raw)
      }
    }
    guard try encodeValues(values) == data[start..<cursor] else { throw CraftError.invalidFixture }
    return values
  }

  public func encode(_ values: [String: UInt64]) throws -> Data {
    try encodeValues(values.mapValues(Value.unsigned))
  }
  public func decode(_ data: Data) throws -> [String: UInt64] {
    try decodeValues(data).mapValues {
      guard case .unsigned(let n) = $0 else { throw CraftError.invalidFixture }
      return n
    }
  }
}

/// Portable layouts are plain JSON. Reading one never imports a Python module.
public struct HeaderCatalog: Decodable, Sendable {
  public struct Definition: Decodable, Sendable {
    public let fields: [HeaderLayout.Field]
    public let complete: Bool
    public func layout(at offset: Int = 0) -> HeaderLayout {
      HeaderLayout(offset: offset, fields: fields)
    }
  }
  public let version: Int
  public let source: String
  public let headers: [String: Definition]

  public init(data: Data) throws {
    self = try JSONDecoder().decode(Self.self, from: data)
    guard (1...6).contains(version), !headers.isEmpty, !headers.keys.contains("") else {
      throw CraftError.invalidFixture
    }
  }
}
