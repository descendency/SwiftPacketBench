import Foundation
import PacketCraft

/// Data-driven records with computed lengths, alternatives, recursion and type dispatch.
/// Decoding accepts a record only when encoding its values reproduces the same bytes.
public struct RecordCatalog: Decodable, Sendable {
  public typealias Value = HeaderLayout.Value

  public enum VariableInteger: String, Codable, Sendable { case quic, msb, lsb, big, prefix }

  /// Selects a record type from the bytes at the current position.
  public indirect enum Choice: Codable, Sendable {
    case type(String)
    case stop
    case fail
    case test(RecordExpression, Choice, Choice)
    case table(RecordExpression, [Int64: Choice], Choice)

    private enum Key: String, CodingKey {
      case type, stop, fail, `if`, then, `else`, `switch`, cases, `default`
    }

    public init(from decoder: Decoder) throws {
      let input = try decoder.container(keyedBy: Key.self)
      if let name = try input.decodeIfPresent(String.self, forKey: .type) {
        self = .type(name)
      } else if input.contains(.stop) {
        self = .stop
      } else if input.contains(.fail) {
        self = .fail
      } else if let test = try input.decodeIfPresent(RecordExpression.self, forKey: .if) {
        self = .test(
          test, try input.decode(Choice.self, forKey: .then),
          try input.decode(Choice.self, forKey: .else))
      } else {
        var cases = [Int64: Choice]()
        for (key, value) in try input.decode([String: Choice].self, forKey: .cases) {
          guard let number = Int64(key) else { throw CraftError.invalidFixture }
          cases[number] = value
        }
        self = .table(
          try input.decode(RecordExpression.self, forKey: .switch), cases,
          try input.decode(Choice.self, forKey: .default))
      }
    }

    public func encode(to encoder: Encoder) throws {
      var output = encoder.container(keyedBy: Key.self)
      switch self {
      case .type(let name): try output.encode(name, forKey: .type)
      case .stop: try output.encode(true, forKey: .stop)
      case .fail: try output.encode(true, forKey: .fail)
      case .test(let test, let then, let other):
        try output.encode(test, forKey: .if)
        try output.encode(then, forKey: .then)
        try output.encode(other, forKey: .else)
      case .table(let key, let cases, let other):
        try output.encode(key, forKey: .switch)
        try output.encode(
          Dictionary(uniqueKeysWithValues: cases.map { (String($0), $1) }), forKey: .cases)
        try output.encode(other, forKey: .default)
      }
    }

    var types: [String] {
      switch self {
      case .type(let name): return [name]
      case .stop, .fail: return []
      case .test(_, let a, let b): return a.types + b.types
      case .table(_, let cases, let other): return cases.values.flatMap(\.types) + other.types
      }
    }

    /// Returns nil when a list ends.
    func select(_ scope: RecordExpression.Scope) throws -> String? {
      switch self {
      case .type(let name): return name
      case .stop: return nil
      case .fail: throw CraftError.invalidFixture
      case .test(let test, let then, let other):
        return try (try test.evaluate(scope) != 0 ? then : other).select(scope)
      case .table(let key, let cases, let other):
        return try (cases[try key.evaluate(scope)] ?? other).select(scope)
      }
    }
  }

  public struct Field: Codable, Sendable {
    public let name: String
    public let bits: Int
    public var littleEndian: Bool?
    /// Read the least significant bit of each byte first.
    public var lsbFirst: Bool?
    public var signed: Bool?
    public var binary: Bool?
    public var uuidOrder: HeaderLayout.UUIDOrder?
    public var scale: HeaderLayout.Scale?
    public var varint: VariableInteger?
    /// The only accepted value of a scalar.
    public var require: UInt64?
    /// Reverse this many bytes before reading the first bit.
    public var swap: Int?
    /// The largest accepted value of a scalar.
    public var maximum: UInt64?
    public var lengthExpr: RecordExpression?
    /// Where this field starts, relative to its record. Reading resumes at the furthest byte used.
    public var at: RecordExpression?
    public var countExpr: RecordExpression?
    /// The byte count of each list element, evaluated at its first byte.
    public var elementExpr: RecordExpression?
    public var when: RecordExpression?
    /// Use the first matching field among those sharing a name.
    public var alternative: Bool?
    public var remaining: Bool?
    /// The byte which fills omitted padding, zero by default.
    public var fill: UInt8?
    public var list: Bool?
    /// The record can end after this field when no bytes remain.
    public var mayEnd: Bool?
    public var nullTerminated: Bool?
    public var unit: Int?
    /// A sequence of length-prefixed DNS labels or a compression pointer.
    public var labels: Bool?
    /// Fields sharing this name are stored after the enclosing structure, like an embedded NDR pointer's target.
    public var deferred: String?
    /// Read all outstanding deferred fields after this one.
    public var flush: Bool?
    public var members: [Field]?
    public var type: String?
    public var choose: Choice?

    public init(name: String, bits: Int = 0) {
      self.name = name
      self.bits = bits
    }

    var isRecord: Bool { members != nil || type != nil || choose != nil }
    var isScalar: Bool { !isRecord && binary != true }
    var isOptional: Bool { when != nil || alternative == true }
    var isPayload: Bool { name == "$payload" }
    var isPadding: Bool { name.hasPrefix("$pad") }

    fileprivate func validate(types: Set<String>, depth: Int) throws {
      let kinds = [members != nil, type != nil, choose != nil].filter { $0 }.count
      guard !name.isEmpty, name != "$type", name != "$box", kinds <= 1, depth <= 8, (0...524280).contains(bits)
      else { throw CraftError.invalidFixture }
      for name in (choose?.types ?? []) + (type.map { [$0] } ?? []) {
        guard types.contains(name) else { throw CraftError.invalidFixture }
      }
      if isRecord {
        guard bits == 0, binary != true, list == true || (countExpr == nil && elementExpr == nil)
        else {
          throw CraftError.invalidFixture
        }
        try members?.forEach { try $0.validate(types: types, depth: depth + 1) }
      } else if binary == true {
        guard bits % 8 == 0, (unit ?? 1) == 1 || unit == 2, uuidOrder == nil || bits == 128 else {
          throw CraftError.invalidFixture
        }
      } else {
        guard (1...64).contains(bits), littleEndian != true || bits % 8 == 0,
          (swap ?? 1) > 0, (swap ?? 1) <= 65535, varint != .prefix || bits <= 8
        else { throw CraftError.invalidFixture }
        try scale?.validate()
      }
    }
  }

  public struct Definition: Decodable, Sendable {
    public let complete: Bool
    public let fields: [Field]
    public init(complete: Bool = true, fields: [Field]) {
      self.complete = complete
      self.fields = fields
    }
  }

  public struct Decoded: Sendable {
    public let fields: [String: Value]
    /// Bytes read from the requested offset.
    public let byteCount: Int
  }

  public let version: Int
  public let source: String
  public let headers: [String: Definition]
  public let types: [String: [Field]]

  private enum CodingKeys: String, CodingKey { case version, source, headers, types }

  public init(
    source: String = "local", headers: [String: Definition], types: [String: [Field]] = [:]
  ) throws {
    version = 7
    self.source = source
    self.headers = headers
    self.types = types
    try validate()
  }

  public init(data: Data) throws {
    self = try JSONDecoder().decode(Self.self, from: data)
    try validate()
  }

  private func validate() throws {
    guard version == 7, !headers.isEmpty else { throw CraftError.invalidFixture }
    let names = Set(types.keys)
    for fields in headers.values.map(\.fields) + Array(types.values) {
      guard fields.count <= 2048 else { throw CraftError.invalidFixture }
      try fields.forEach { try $0.validate(types: names, depth: 0) }
    }
  }

  /// Decode a named layout. Context supplies the values of a parent or underlayer when one is needed.
  public func decode(
    _ name: String, from data: Data, at offset: Int = 0, context: [String: Value] = [:],
    options: [String: Int64] = [:]
  ) throws -> Decoded {
    guard let definition = headers[name], offset >= 0, offset <= data.count else {
      throw CraftError.invalidFixture
    }
    let original = Array(data.dropFirst(offset))
    var reader = RecordReader(catalog: self, bytes: original, options: options)
    let values = try reader.decode(definition.fields, type: name, context: context)
    let count = reader.cursor
    var writer = RecordWriter(catalog: self, options: options)
    guard
      try writer.encode(definition.fields, type: name, values: values, context: context)
        == Array(original[..<count])
    else { throw CraftError.invalidFixture }
    return Decoded(fields: values, byteCount: count)
  }

  /// Encode values, deriving omitted lengths, counts and padding when they have one solution.
  public func encode(
    _ name: String, _ values: [String: Value], context: [String: Value] = [:],
    options: [String: Int64] = [:]
  ) throws -> Data {
    guard let definition = headers[name] else { throw CraftError.invalidFixture }
    var writer = RecordWriter(catalog: self, options: options)
    let data = Data(
      try writer.encode(definition.fields, type: name, values: values, context: context))
    let decoded = try decode(name, from: data, context: context, options: options)
    guard decoded.byteCount == data.count,
      Self.matches(.record(values), .record(decoded.fields))
    else { throw CraftError.invalidFixture }
    return data
  }

  // Derived fields may be absent from the caller's input, but supplied values must survive exactly.
  private static func matches(_ supplied: Value, _ decoded: Value) -> Bool {
    switch (supplied, decoded) {
    case (.record(let a), .record(let b)):
      return a.allSatisfy { key, value in b[key].map { matches(value, $0) } ?? false }
    case (.list(let a), .list(let b)):
      return a.count == b.count && zip(a, b).allSatisfy(matches)
    default: return supplied == decoded
    }
  }
}

/// Limits shared by both directions. They bound recursion through self-referential types.
private let maximumDepth = 24
private let maximumRecords = 200_000

/// The state of a record whose deferred fields are still outstanding.
private final class RecordBox {
  var scope = RecordExpression.Scope()
}

/// Consecutive deferred fields and the record which will hold their values.
private struct DeferredGroup {
  let name: String
  let fields: [RecordCatalog.Field]
  let box: RecordBox
  let start: Int
  let depth: Int

  /// Collect the groups of one record in declaration order.
  static func groups(_ fields: [RecordCatalog.Field]) -> [String: [RecordCatalog.Field]] {
    var result = [String: [RecordCatalog.Field]]()
    for field in fields {
      if let name = field.deferred { result[name, default: []].append(field) }
    }
    return result
  }
}

private struct RecordReader {
  let catalog: RecordCatalog
  var bytes: [UInt8]
  let options: [String: Int64]
  var cursor = 0
  private var bit = 0
  private var records = 0
  private var boxes = [RecordBox]()
  private var pending = [DeferredGroup]()

  init(catalog: RecordCatalog, bytes: [UInt8], options: [String: Int64]) {
    self.catalog = catalog
    self.bytes = bytes
    self.options = options
  }

  mutating func decode(
    _ fields: [RecordCatalog.Field], type: String, context: [String: HeaderLayout.Value]
  ) throws -> [String: HeaderLayout.Value] {
    let values = try record(fields, type: type, end: bytes.count, context: context, depth: 0)
    try flush(end: bytes.count)
    guard !boxes.isEmpty else { return values }
    guard case .record(let result) = resolve(.record(values)) else {
      throw CraftError.invalidFixture
    }
    return result
  }

  /// Replace each placeholder after its deferred fields have been read.
  private func resolve(_ value: HeaderLayout.Value) -> HeaderLayout.Value {
    switch value {
    case .list(let list): return .list(list.map(resolve))
    case .record(var record):
      if case .unsigned(let index) = record.removeValue(forKey: "$box") {
        let type = record["$type"]
        record = boxes[Int(index)].scope.values
        record["$type"] = type
      }
      return .record(record.mapValues(resolve))
    default: return value
    }
  }

  /// Read deferred fields in the order their pointers appeared. Their targets can add more.
  private mutating func flush(end: Int) throws {
    while !pending.isEmpty {
      let queue = pending
      pending.removeAll()
      for group in queue {
        for field in group.fields {
          let applied = try step(
            field, scope: &group.box.scope, start: group.start, end: end, depth: group.depth + 1)
          if applied, field.flush == true { try flush(end: end) }
        }
      }
    }
  }

  mutating func record(
    _ fields: [RecordCatalog.Field], type: String? = nil, end: Int,
    context: [String: HeaderLayout.Value], depth: Int, base: Int? = nil
  ) throws -> [String: HeaderLayout.Value] {
    records += 1
    guard depth <= maximumDepth, records <= maximumRecords, bit == 0 else {
      throw CraftError.invalidFixture
    }
    let start = cursor
    var scope = RecordExpression.Scope(
      type: type, context: context, options: options, origin: start, base: base ?? start,
      total: end - start)
    var groups = DeferredGroup.groups(fields)
    let box = groups.isEmpty ? nil : RecordBox()
    let index = boxes.count
    if let box { boxes.append(box) }
    for field in fields {
      if let name = field.deferred {
        if let box, let members = groups.removeValue(forKey: name) {
          pending.append(
            DeferredGroup(name: name, fields: members, box: box, start: start, depth: depth))
        }
        continue
      }
      let applied = try step(field, scope: &scope, start: start, end: end, depth: depth)
      if applied, field.flush == true {
        // The queue can include targets which belong to this unfinished record.
        box?.scope = scope
        try flush(end: end)
        if let box { scope = box.scope }
      }
      if applied, field.mayEnd == true, cursor == end, bit == 0 { break }
    }
    guard bit == 0 else { throw CraftError.invalidFixture }
    if let box {
      box.scope = scope
      scope.values["$box"] = .unsigned(UInt64(index))
    }
    return scope.values
  }

  /// Read one field, returning false when its condition excludes it.
  private mutating func step(
    _ field: RecordCatalog.Field, scope: inout RecordExpression.Scope, start: Int, end: Int,
    depth: Int
  ) throws -> Bool {
    // An empty record has no value, but its alternative has still been selected.
    if field.alternative == true, scope.wire[field.name] != nil { return false }
    scope.position = cursor - start
    let snapshot = bytes
    let origin = cursor
    scope.peek = { origin + $0 < end ? snapshot[origin + $0] : nil }
    scope.record = { start + $0 < end ? snapshot[start + $0] : nil }
    if let when = field.when, try when.evaluate(scope) == 0 { return false }
    guard scope.values[field.name] == nil else { throw CraftError.invalidFixture }
    var first = origin
    if let place = try field.at?.evaluate(scope) {
      guard bit == 0, place >= 0, place <= end - start else { throw CraftError.invalidFixture }
      first = start + Int(place)
      cursor = first
      scope.position = first - start
      scope.peek = { first + $0 < end ? snapshot[first + $0] : nil }
    }
    if let value = try read(field, end: end, scope: scope, depth: depth) {
      scope.values[field.name] = value
    }
    scope.wire[field.name] = cursor - first
    cursor = max(cursor, origin)
    return true
  }

  private mutating func read(
    _ field: RecordCatalog.Field, end: Int, scope: RecordExpression.Scope, depth: Int
  ) throws -> HeaderLayout.Value? {
    if field.isScalar { return try scalar(field, end: end) }
    guard bit == 0 else { throw CraftError.invalidFixture }
    var limit = end
    if let length = try field.lengthExpr?.evaluate(scope) {
      guard length >= 0, length <= end - cursor else { throw CraftError.invalidFixture }
      limit = cursor + Int(length)
    }
    if field.binary == true { return .bytes(try binary(field, end: end, limit: limit)) }
    if field.isPayload {
      if limit == cursor { return nil }
      let value = try child(field, end: limit, scope: scope, depth: depth)
      guard field.lengthExpr == nil || cursor == limit else { throw CraftError.invalidFixture }
      return value
    }
    if field.list != true {
      if field.lengthExpr != nil, limit == cursor { return nil }
      guard let value = try child(field, end: limit, scope: scope, depth: depth),
        field.lengthExpr == nil || cursor == limit
      else { throw CraftError.invalidFixture }
      return value
    }
    var list = [HeaderLayout.Value]()
    if let count = try field.countExpr?.evaluate(scope) {
      guard count >= 0, count <= limit - cursor else { throw CraftError.invalidFixture }
      for _ in 0..<count {
        guard let value = try element(field, end: limit, scope: scope, depth: depth) else {
          throw CraftError.invalidFixture
        }
        list.append(value)
      }
    } else {
      while cursor < limit {
        let before = cursor
        let next = try element(field, end: limit, scope: scope, depth: depth, last: list.last)
        guard let value = next else { break }
        guard cursor > before else { throw CraftError.invalidFixture }
        list.append(value)
      }
    }
    return .list(list)
  }

  /// The containing record's values with the bytes of one child and the list element before it.
  private func local(
    _ scope: RecordExpression.Scope, end: Int, last: HeaderLayout.Value? = nil
  ) -> RecordExpression.Scope {
    let origin = cursor
    let snapshot = bytes
    var local = scope
    if let last { local.values["$last"] = last }
    local.position = 0
    local.total = end - origin
    local.peek = { origin + $0 < end ? snapshot[origin + $0] : nil }
    return local
  }

  /// Read one list element inside its own bounds.
  private mutating func element(
    _ field: RecordCatalog.Field, end: Int, scope: RecordExpression.Scope, depth: Int,
    last: HeaderLayout.Value? = nil
  ) throws -> HeaderLayout.Value? {
    guard let expression = field.elementExpr else {
      return try child(field, end: end, scope: scope, depth: depth, last: last)
    }
    let length = try expression.evaluate(local(scope, end: end))
    guard length > 0, length <= end - cursor else { throw CraftError.invalidFixture }
    let limit = cursor + Int(length)
    let value = try child(field, end: limit, scope: scope, depth: depth, last: last)
    guard value == nil || cursor == limit else { throw CraftError.invalidFixture }
    return value
  }

  private mutating func child(
    _ field: RecordCatalog.Field, end: Int, scope: RecordExpression.Scope, depth: Int,
    last: HeaderLayout.Value? = nil
  ) throws -> HeaderLayout.Value? {
    if let members = field.members {
      return .record(
        try record(
          members, end: end, context: RecordWriter.nested(scope, field), depth: depth + 1,
          base: scope.base))
    }
    var name = field.type
    if let choice = field.choose {
      let local = local(scope, end: end, last: last)
      guard let selected = try choice.select(local) else { return nil }
      name = selected
    }
    guard let name, let fields = catalog.types[name] else { throw CraftError.invalidFixture }
    var values = try record(
      fields, type: name, end: end, context: RecordWriter.nested(scope, field), depth: depth + 1)
    if field.choose != nil { values["$type"] = .name(name) }
    return .record(values)
  }

  private mutating func binary(_ field: RecordCatalog.Field, end: Int, limit: Int) throws -> Data {
    var stop = cursor + field.bits / 8
    var trailer = 0
    if field.lengthExpr != nil {
      stop = limit
      if field.labels == true {
        // A bounded name ends at its limit, even when its final empty label is missing.
        var place = cursor
        while place < limit {
          let length = Int(bytes[place])
          place += length & 0xc0 != 0 ? 2 : length + 1
          if length == 0 || length & 0xc0 != 0 { break }
        }
        guard place >= limit else { throw CraftError.invalidFixture }
      }
    } else if field.remaining == true {
      stop = end
    } else if field.nullTerminated == true {
      let unit = field.unit ?? 1
      stop = cursor
      while stop + unit <= end, bytes[stop..<(stop + unit)].contains(where: { $0 != 0 }) {
        stop += unit
      }
      trailer = unit
    } else if field.labels == true {
      stop = cursor
      while true {
        guard stop < end else { throw CraftError.invalidFixture }
        let length = Int(bytes[stop])
        stop += length & 0xc0 != 0 ? 2 : length + 1
        if length == 0 || length & 0xc0 != 0 { break }
      }
    }
    guard stop + trailer <= end else { throw CraftError.invalidFixture }
    let data = Data(bytes[cursor..<stop])
    cursor = stop + trailer
    return try field.uuidOrder?.convert(data) ?? data
  }

  private mutating func bits(_ count: Int, end: Int, lsbFirst: Bool = false) throws -> UInt64 {
    guard (count + bit + 7) / 8 <= end - cursor else { throw CraftError.invalidFixture }
    var raw: UInt64 = 0
    for index in 0..<count {
      if lsbFirst {
        raw |= UInt64((bytes[cursor] >> bit) & 1) << index
      } else {
        raw = raw << 1 | UInt64((bytes[cursor] >> (7 - bit)) & 1)
      }
      bit += 1
      if bit == 8 {
        cursor += 1
        bit = 0
      }
    }
    return raw
  }

  private mutating func scalar(_ field: RecordCatalog.Field, end: Int) throws
    -> HeaderLayout.Value
  {
    if let swap = field.swap {
      guard bit == 0, swap <= end - cursor else { throw CraftError.invalidFixture }
      bytes[cursor..<(cursor + swap)].reverse()
    }
    if let form = field.varint {
      let value = try variable(form, prefix: field.bits, end: end)
      guard value <= field.maximum ?? .max else { throw CraftError.invalidFixture }
      return .unsigned(value)
    }
    guard field.littleEndian != true || bit == 0 else { throw CraftError.invalidFixture }
    var raw = try bits(field.bits, end: end, lsbFirst: field.lsbFirst == true)
    let width = field.bits
    if field.littleEndian == true { raw = raw.byteSwapped >> (64 - width) }
    if let require = field.require, raw != require { throw CraftError.invalidFixture }
    if let maximum = field.maximum, raw > maximum { throw CraftError.invalidFixture }
    if field.signed == true, raw & (UInt64(1) << (width - 1)) != 0 {
      return .negative(Int64(bitPattern: raw << (64 - width)) >> (64 - width))
    }
    return .unsigned(raw)
  }

  private mutating func variable(
    _ form: RecordCatalog.VariableInteger, prefix: Int, end: Int
  ) throws -> UInt64 {
    if form == .quic {
      guard bit == 0, cursor < end else { throw CraftError.invalidFixture }
      let width = 8 << Int(bytes[cursor] >> 6)
      return try bits(width, end: end) & (UInt64.max >> (64 - width + 2))
    }
    var value: UInt64 = 0
    if form == .prefix {
      guard bit == 8 - prefix else { throw CraftError.invalidFixture }
      value = try bits(prefix, end: end)
      if value < UInt64(1) << prefix - 1 { return value }
    } else if bit != 0 {
      throw CraftError.invalidFixture
    }
    if form == .big {
      for _ in 0..<9 {
        let byte = UInt64(try bits(8, end: end))
        value = value << 7 | byte & 0x7f
        if byte & 0x80 == 0 { return value }
      }
      throw CraftError.invalidFixture
    }
    for shift in stride(from: 0, to: 63, by: 7) {
      let byte = UInt64(try bits(8, end: end))
      let part = form == .lsb ? byte >> 1 : byte & 0x7f
      let more = form == .lsb ? byte & 1 != 0 : byte & 0x80 != 0
      let sum = value.addingReportingOverflow(part << shift)
      guard !sum.overflow else { throw CraftError.invalidFixture }
      value = sum.partialValue
      if !more { return value }
    }
    throw CraftError.invalidFixture
  }
}

private struct RecordWriter {
  let catalog: RecordCatalog
  let options: [String: Int64]
  private var records = 0
  private var pending = [DeferredGroup]()

  init(catalog: RecordCatalog, options: [String: Int64]) {
    self.catalog = catalog
    self.options = options
  }

  static func nested(
    _ scope: RecordExpression.Scope, _ field: RecordCatalog.Field
  ) -> [String: HeaderLayout.Value] {
    var parent = scope.values
    if let type = scope.type { parent["$type"] = .name(type) }
    for key in ["parent", "underlayer"] {
      if let value = scope.context[key] { parent[key] = value }
    }
    // A payload sees the record below it. Other children see the record containing them.
    return [field.isPayload ? "underlayer" : "parent": .record(parent)]
  }

  mutating func encode(
    _ fields: [RecordCatalog.Field], type: String, values: [String: HeaderLayout.Value],
    context: [String: HeaderLayout.Value]
  ) throws -> [UInt8] {
    var bytes = try record(
      fields, type: type, values: values, context: context, origin: 0, depth: 0)
    try flush(&bytes, origin: 0)
    return bytes
  }

  /// Append deferred fields in the order their pointers were written.
  private mutating func flush(_ bytes: inout [UInt8], origin: Int) throws {
    while !pending.isEmpty {
      let queue = pending
      pending.removeAll()
      for group in queue {
        bytes += try write(
          group.fields, scope: &group.box.scope, start: origin + bytes.count - group.start,
          depth: group.depth + 1, box: nil)
      }
    }
  }

  private mutating func record(
    _ fields: [RecordCatalog.Field], type: String? = nil, values supplied: [String: HeaderLayout.Value],
    context: [String: HeaderLayout.Value], origin: Int, depth: Int, base: Int? = nil
  ) throws -> [UInt8] {
    records += 1
    guard depth <= maximumDepth, records <= maximumRecords else { throw CraftError.invalidFixture }
    let known = Set(fields.map(\.name)).union(["$type"])
    guard supplied.keys.allSatisfy(known.contains) else { throw CraftError.invalidFixture }
    let measured = fields.contains {
      $0.when?.isMeasured == true || $0.at != nil && ($0.lengthExpr?.isMeasured == true || $0.at?.isMeasured == true)
    }
    let outstanding = pending
    // Conditions can depend on the record size, which is unknown until it has been encoded.
    var total: Int? = measured ? 1 << 16 : nil
    for _ in 0..<4 {
      pending = outstanding
      var scope = RecordExpression.Scope(
        values: supplied, type: type, context: context, options: options, origin: origin,
        base: base ?? origin, total: total)
      let box = fields.contains { $0.deferred != nil } ? RecordBox() : nil
      let bytes = try write(fields, scope: &scope, start: 0, depth: depth, box: box)
      box?.scope = scope
      if !measured || bytes.count == total { return bytes }
      total = bytes.count
    }
    throw CraftError.invalidFixture
  }

  private mutating func write(
    _ fields: [RecordCatalog.Field], scope: inout RecordExpression.Scope, start: Int, depth: Int,
    box: RecordBox?
  ) throws -> [UInt8] {
    // A deferred group can hold only one of the alternatives which share a name.
    let shared = Set(Dictionary(grouping: fields, by: \.name).filter { $0.value.count > 1 }.keys)
      .union(fields.filter { $0.alternative == true }.map(\.name))
    var bodies = [Int: [UInt8]]()
    var places = [Int: Int]()
    var groups = box == nil ? [:] : DeferredGroup.groups(fields)

    // Resolve variable content first because lengths normally precede it on the wire.
    var used = Set<String>()
    var width = start * 8
    // The end of the last field written, which can lie before a trailer placed earlier.
    var tail = start
    var optional = false
    for (index, field) in fields.enumerated() {
      scope.position = width / 8
      if let box, let name = field.deferred {
        if let members = groups.removeValue(forKey: name) {
          pending.append(
            DeferredGroup(
              name: name, fields: members, box: box, start: scope.origin, depth: depth))
        }
        try derive(field, fields: fields, scope: &scope)
        continue
      }
      if used.contains(field.name) { continue }
      if let require = field.require, scope.values[field.name] == nil, !field.isOptional {
        scope.values[field.name] = .unsigned(require)
      }
      if shared.contains(field.name), let when = field.when {
        guard try when.evaluate(scope) != 0 else { continue }
      }
      if field.isPadding, scope.values[field.name] == nil {
        // Filling an omitted tail would itself make the record long enough to have one.
        if let when = field.when, try when.isMeasured || when.evaluate(scope) == 0 { continue }
        guard let count = try field.lengthExpr?.evaluate(scope), (0...65535).contains(count) else {
          throw CraftError.invalidFixture
        }
        scope.values[field.name] = .bytes(Data(repeating: field.fill ?? 0, count: Int(count)))
      }
      guard let value = scope.values[field.name] else {
        // Omitted integers can still be solved below. Other omissions must be permitted by the layout.
        let empty = field.isRecord && field.list != true && field.lengthExpr != nil
        if field.isPayload, field.isRecord, !empty { continue }
        guard field.isScalar || field.isOptional || optional || empty else {
          throw CraftError.invalidFixture
        }
        if empty, let when = field.when, (try? when.evaluate(scope)) == 0 { continue }
        if empty { try solve(field.lengthExpr, equals: 0, fields: fields, scope: &scope) }
        let chosen = shared.contains(field.name) && field.alternative == true
        if field.isScalar, field.varint == nil, !field.isOptional || chosen {
          width += field.bits
          used.insert(field.name)
        }
        continue
      }
      used.insert(field.name)
      if field.isScalar {
        if let form = field.varint {
          width += try Self.variable(form, prefix: field.bits, value: value).count * 8
            - (form == .prefix ? 8 - field.bits : 0)
        } else {
          width += field.bits
        }
        scope.wire[field.name] = field.bits / 8
      } else {
        if let at = field.at {
          // An omitted offset places the field after everything written so far.
          try solve(at, equals: width / 8, fields: fields, scope: &scope)
          let target = at.isSearched ? Int64(tail) : try at.evaluate(scope)
          guard let place = Int(exactly: target), place >= start, place <= 1 << 24
          else { throw CraftError.invalidFixture }
          places[index] = place - start
          scope.position = place
        }
        var body = try self.body(field, value: value, scope: scope, depth: depth)
        scope.wire[field.name] = body.count
        try solve(field.lengthExpr, equals: body.count, fields: fields, scope: &scope)
        if let count = field.countExpr, case .list(let list) = value {
          try solve(count, equals: list.count, fields: fields, scope: &scope)
        }
        if field.flush == true {
          box?.scope = scope
          try flush(&body, origin: scope.origin + width / 8)
          if let box { scope = box.scope }
        }
        bodies[index] = body
        if let place = places[index] {
          width = max(width, (start + place + body.count) * 8)
          tail = start + place + body.count
        } else {
          width += body.count * 8
          tail = width / 8
        }
      }
      optional = optional || field.mayEnd == true
    }

    var output = [UInt8]()
    var bit = 0
    var swaps = [(start: Int, count: Int)]()
    used.removeAll()
    optional = false
    for (index, field) in fields.enumerated() {
      if box != nil, field.deferred != nil { continue }
      if used.contains(field.name) { continue }
      if shared.contains(field.name), let when = field.when, try when.evaluate(scope) == 0 {
        continue
      }
      guard let value = scope.values[field.name] else {
        let empty = field.isRecord && field.list != true && field.lengthExpr != nil
        guard field.isOptional || optional || empty || field.isPayload && field.isRecord else {
          throw CraftError.invalidFixture
        }
        continue
      }
      used.insert(field.name)
      if field.isScalar {
        if let swap = field.swap { swaps.append((output.count, swap)) }
        try scalar(field, value: value, output: &output, bit: &bit)
      } else {
        guard bit == 0, let body = bodies[index] else { throw CraftError.invalidFixture }
        if let place = places[index] {
          let end = place + body.count
          if output.count < end { output += [UInt8](repeating: 0, count: end - output.count) }
          output.replaceSubrange(place..<end, with: body)
        } else {
          output += body
        }
      }
      optional = optional || field.mayEnd == true
      while let swap = swaps.first, bit == 0, output.count >= swap.start + swap.count {
        output[swap.start..<(swap.start + swap.count)].reverse()
        swaps.removeFirst()
      }
    }
    guard bit == 0, swaps.isEmpty else { throw CraftError.invalidFixture }
    return output
  }

  /// Fill an omitted length or count from a value which will be written later.
  private func derive(
    _ field: RecordCatalog.Field, fields: [RecordCatalog.Field],
    scope: inout RecordExpression.Scope
  ) throws {
    switch scope.values[field.name] {
    case .list(let list): try solve(field.countExpr, equals: list.count, fields: fields, scope: &scope)
    case .bytes(let data) where !field.isPadding:
      try solve(field.lengthExpr, equals: data.count, fields: fields, scope: &scope)
    default: break
    }
  }

  /// Find the smallest omitted integer that produces the required result.
  private func solve(
    _ expression: RecordExpression?, equals target: Int, fields: [RecordCatalog.Field],
    scope: inout RecordExpression.Scope
  ) throws {
    guard let expression else { return }
    let missing = expression.fields.filter { scope.values[$0] == nil }
    guard missing.count == 1, let name = missing.first,
      let source = fields.first(where: { $0.name == name && $0.isScalar })
    else { return }
    var trial = scope
    func result(_ value: Int64) -> Int64? {
      trial.values[name] = .unsigned(UInt64(value))
      return try? expression.evaluate(trial)
    }
    var low: Int64 = 0
    let usable = source.bits - (source.signed == true ? 1 : 0)
    var high: Int64 = usable >= 32 ? Int64(UInt32.max) : (Int64(1) << usable) - 1
    guard result(high).map({ $0 >= Int64(target) }) ?? false else { return }
    while low < high {
      let middle = low + (high - low) / 2
      if let value = result(middle), value >= Int64(target) {
        high = middle
      } else {
        low = middle + 1
      }
    }
    // Expressions such as a direct count start below the target and rise monotonically.
    guard result(low) == Int64(target) else { return }
    scope.values[name] = .unsigned(UInt64(low))
  }

  private mutating func body(
    _ field: RecordCatalog.Field, value: HeaderLayout.Value, scope: RecordExpression.Scope,
    depth: Int
  ) throws -> [UInt8] {
    let origin = scope.origin + (scope.position ?? 0)
    if field.binary == true {
      guard case .bytes(let data) = value else { throw CraftError.invalidFixture }
      let variable =
        field.lengthExpr != nil || field.remaining == true || field.nullTerminated == true
        || field.labels == true
      guard variable || data.count == field.bits / 8 else { throw CraftError.invalidFixture }
      let bytes = Array(try field.uuidOrder?.convert(data) ?? data)
      return field.nullTerminated == true
        ? bytes + [UInt8](repeating: 0, count: field.unit ?? 1) : bytes
    }
    let values: [HeaderLayout.Value]
    if field.list == true {
      guard case .list(let list) = value else { throw CraftError.invalidFixture }
      values = list
    } else {
      values = [value]
    }
    var result = [UInt8]()
    for value in values {
      guard case .record(let members) = value else { throw CraftError.invalidFixture }
      if let fields = field.members {
        result += try record(
          fields, values: members, context: Self.nested(scope, field),
          origin: origin + result.count, depth: depth + 1, base: scope.base)
        continue
      }
      var name = field.type
      if field.choose != nil {
        guard case .name(let selected) = members["$type"] else { throw CraftError.invalidFixture }
        name = selected
      }
      guard let name, let fields = catalog.types[name] else { throw CraftError.invalidFixture }
      result += try record(
        fields, type: name, values: members, context: Self.nested(scope, field), origin: origin + result.count,
        depth: depth + 1)
    }
    return result
  }

  private static func variable(
    _ form: RecordCatalog.VariableInteger, prefix: Int, value: HeaderLayout.Value
  ) throws -> [UInt8] {
    guard case .unsigned(var rest) = value else { throw CraftError.invalidFixture }
    var result = [UInt8]()
    switch form {
    case .quic:
      let size = rest < 64 ? 0 : rest < 16384 ? 1 : rest < 1 << 30 ? 2 : 3
      guard rest < 1 << 62 else { throw CraftError.invalidFixture }
      rest |= UInt64(size) << (8 * (1 << size) - 2)
      for index in (0..<(1 << size)).reversed() {
        result.append(UInt8(truncatingIfNeeded: rest >> (8 * index)))
      }
      return result
    case .prefix:
      let maximum = UInt64(1) << prefix - 1
      if rest < maximum { return [UInt8(rest)] }
      result.append(UInt8(maximum))
      rest -= maximum
    case .big:
      guard rest < 1 << 63 else { throw CraftError.invalidFixture }
      result = [UInt8(rest & 0x7f)]
      rest >>= 7
      while rest != 0 {
        result.insert(UInt8(rest & 0x7f) | 0x80, at: 0)
        rest >>= 7
      }
      return result
    case .msb, .lsb: break
    }
    repeat {
      let part = UInt8(rest & 0x7f)
      rest >>= 7
      let more: UInt8 = rest == 0 ? 0 : 1
      result.append(form == .lsb ? part << 1 | more : part | more << 7)
    } while rest != 0
    return result
  }

  private func scalar(
    _ field: RecordCatalog.Field, value: HeaderLayout.Value, output: inout [UInt8], bit: inout Int
  ) throws {
    let width = field.bits
    func append(_ raw: UInt64, _ count: Int, lsbFirst: Bool = false) {
      for index in 0..<count {
        if bit == 0 { output.append(0) }
        let shift = lsbFirst ? index : count - 1 - index
        let place = lsbFirst ? bit : 7 - bit
        output[output.count - 1] |= UInt8(raw >> UInt64(shift) & 1) << UInt8(place)
        bit = (bit + 1) % 8
      }
    }
    if let maximum = field.maximum {
      guard case .unsigned(let n) = value, n <= maximum else { throw CraftError.invalidFixture }
    }
    if let form = field.varint {
      let bytes = try Self.variable(form, prefix: width, value: value)
      if form == .prefix {
        guard bit == 8 - width else { throw CraftError.invalidFixture }
        append(UInt64(bytes[0]), width)
        output += bytes.dropFirst()
      } else {
        guard bit == 0 else { throw CraftError.invalidFixture }
        output += bytes
      }
      return
    }
    var raw: UInt64
    switch value {
    case .unsigned(let n):
      let usable = width - (field.signed == true ? 1 : 0)
      guard usable == 64 || n < UInt64(1) << usable else { throw CraftError.invalidFixture }
      raw = n
    case .negative(let n):
      guard field.signed == true, n < 0, width == 64 || n >= -(Int64(1) << (width - 1)) else {
        throw CraftError.invalidFixture
      }
      raw = UInt64(bitPattern: n)
    default: throw CraftError.invalidFixture
    }
    if let require = field.require, raw != require { throw CraftError.invalidFixture }
    if field.littleEndian == true {
      guard bit == 0 else { throw CraftError.invalidFixture }
      raw = raw.byteSwapped >> (64 - width)
    }
    append(raw, width, lsbFirst: field.lsbFirst == true)
  }
}
