import Foundation
import PacketCraft

/// A bounded integer expression evaluated while reading a record. The JSON form is an integer,
/// an earlier field name, or an array holding an operator and its operands.
public indirect enum RecordExpression: Codable, Sendable, Equatable {
  public enum Measure: String, Sendable {
    case total, available, position, offset, fail
    /// Bytes from the start of the enclosing named record, even inside a list element.
    case within
    /// The byte count of the domain name at the current position.
    case name
  }
  public enum Operator: String, Sendable {
    case add = "+", subtract = "-", multiply = "*", divide = "//", remainder = "%"
    case and = "&", or = "|", xor = "^", shiftLeft = "<<", shiftRight = ">>"
    case equal = "==", notEqual = "!=", less = "<", lessEqual = "<=", greater = ">"
    case greaterEqual = ">=", minimum = "min", maximum = "max"
  }

  case constant(Int64)
  case field(String)
  case fallback(String, Int64)
  /// The byte count of an earlier binary value.
  case size(String)
  /// The encoded byte count of any earlier field.
  case wire(String)
  case peek(Int)
  /// Whether an earlier field is present.
  case has(String)
  /// A value inside an earlier record.
  case path([String])
  /// The byte at a computed offset from the start of a record being selected.
  case at(RecordExpression)
  /// The byte at a computed offset from the start of the containing record.
  case earlier(RecordExpression)
  /// Where a byte pattern first occurs in the record at or after an offset, or -1.
  case find(RecordExpression, [UInt8])
  /// Whether an earlier binary value equals known bytes.
  case same(String, [UInt8])
  case option(String, Int64)
  case context([String])
  case identity([String], String)
  case measure(Measure)
  case membership(RecordExpression, [Int64])
  case negate(RecordExpression)
  case all(RecordExpression, RecordExpression)
  case any(RecordExpression, RecordExpression)
  case choose(RecordExpression, RecordExpression, RecordExpression)
  case apply(Operator, RecordExpression, RecordExpression)

  public init(from decoder: Decoder) throws {
    guard decoder.codingPath.count <= 160 else { throw CraftError.invalidFixture }
    if let input = try? decoder.singleValueContainer() {
      if let value = try? input.decode(Int64.self) {
        self = .constant(value)
        return
      }
      if let name = try? input.decode(String.self) {
        guard !name.isEmpty else { throw CraftError.invalidFixture }
        self = .field(name)
        return
      }
    }
    var input = try decoder.unkeyedContainer()
    let name = try input.decode(String.self)
    func strings() throws -> [String] {
      var result = [String]()
      while !input.isAtEnd { result.append(try input.decode(String.self)) }
      guard !result.isEmpty else { throw CraftError.invalidFixture }
      return result
    }
    func pattern() throws -> [UInt8] {
      var result = [UInt8]()
      while !input.isAtEnd { result.append(try input.decode(UInt8.self)) }
      guard result.count <= 256 else { throw CraftError.invalidFixture }
      return result
    }
    func next() throws -> RecordExpression { try input.decode(RecordExpression.self) }
    switch name {
    case "default": self = .fallback(try input.decode(String.self), try input.decode(Int64.self))
    case "size": self = .size(try input.decode(String.self))
    case "wire": self = .wire(try input.decode(String.self))
    case "peek":
      let offset = try input.decode(Int.self)
      guard (0...65535).contains(offset) else { throw CraftError.invalidFixture }
      self = .peek(offset)
    case "path": self = .path(try strings())
    case "has": self = .has(try input.decode(String.self))
    case "at": self = .at(try next())
    case "earlier": self = .earlier(try next())
    case "find":
      let start = try next()
      let bytes = try pattern()
      guard !bytes.isEmpty else { throw CraftError.invalidFixture }
      self = .find(start, bytes)
    case "same": self = .same(try input.decode(String.self), try pattern())
    case "option": self = .option(try input.decode(String.self), try input.decode(Int64.self))
    case "context": self = .context(try strings())
    case "is":
      var path = try strings()
      let target = path.removeLast()
      guard !path.isEmpty else { throw CraftError.invalidFixture }
      self = .identity(path, target)
    case "in":
      let value = try next()
      var items = [Int64]()
      while !input.isAtEnd { items.append(try input.decode(Int64.self)) }
      self = .membership(value, items)
    case "not": self = .negate(try next())
    case "and": self = .all(try next(), try next())
    case "or": self = .any(try next(), try next())
    case "if": self = .choose(try next(), try next(), try next())
    default:
      if let measure = Measure(rawValue: name) {
        self = .measure(measure)
      } else if let operation = Operator(rawValue: name) {
        self = .apply(operation, try next(), try next())
      } else {
        throw CraftError.invalidFixture
      }
    }
    guard input.isAtEnd else { throw CraftError.invalidFixture }
  }

  public func encode(to encoder: Encoder) throws {
    switch self {
    case .constant(let value):
      var output = encoder.singleValueContainer()
      try output.encode(value)
      return
    case .field(let name):
      var output = encoder.singleValueContainer()
      try output.encode(name)
      return
    default: break
    }
    var output = encoder.unkeyedContainer()
    func write(_ name: String, _ operands: RecordExpression...) throws {
      try output.encode(name)
      for operand in operands { try output.encode(operand) }
    }
    switch self {
    case .constant, .field: break
    case .fallback(let name, let value):
      try write("default")
      try output.encode(name)
      try output.encode(value)
    case .size(let name):
      try write("size")
      try output.encode(name)
    case .wire(let name):
      try write("wire")
      try output.encode(name)
    case .peek(let offset):
      try write("peek")
      try output.encode(offset)
    case .path(let path):
      try write("path")
      for name in path { try output.encode(name) }
    case .has(let name):
      try write("has")
      try output.encode(name)
    case .at(let offset): try write("at", offset)
    case .earlier(let offset): try write("earlier", offset)
    case .find(let start, let bytes):
      try write("find", start)
      for byte in bytes { try output.encode(byte) }
    case .same(let name, let bytes):
      try write("same")
      try output.encode(name)
      for byte in bytes { try output.encode(byte) }
    case .option(let name, let value):
      try write("option")
      try output.encode(name)
      try output.encode(value)
    case .context(let path):
      try write("context")
      for name in path { try output.encode(name) }
    case .identity(let path, let target):
      try write("is")
      for name in path + [target] { try output.encode(name) }
    case .measure(let measure): try write(measure.rawValue)
    case .membership(let value, let items):
      try write("in", value)
      for item in items { try output.encode(item) }
    case .negate(let value): try write("not", value)
    case .all(let left, let right): try write("and", left, right)
    case .any(let left, let right): try write("or", left, right)
    case .choose(let test, let then, let other): try write("if", test, then, other)
    case .apply(let operation, let left, let right): try write(operation.rawValue, left, right)
    }
  }

  /// Field names whose values determine this expression.
  var fields: Set<String> {
    switch self {
    case .field(let name), .fallback(let name, _): return [name]
    case .membership(let value, _), .negate(let value), .at(let value), .earlier(let value),
      .find(let value, _):
      return value.fields
    case .all(let a, let b), .any(let a, let b), .apply(_, let a, let b):
      return a.fields.union(b.fields)
    case .choose(let a, let b, let c): return a.fields.union(b.fields).union(c.fields)
    default: return []
    }
  }

  /// Whether the result depends on a byte search, which only a reader can perform.
  var isSearched: Bool {
    switch self {
    case .find: return true
    case .membership(let value, _), .negate(let value), .at(let value), .earlier(let value):
      return value.isSearched
    case .all(let a, let b), .any(let a, let b), .apply(_, let a, let b):
      return a.isSearched || b.isSearched
    case .choose(let a, let b, let c): return a.isSearched || b.isSearched || c.isSearched
    default: return false
    }
  }

  /// Whether the result depends on the size of the whole record.
  var isMeasured: Bool {
    switch self {
    case .measure(let measure): return measure == .total || measure == .available
    case .membership(let value, _), .negate(let value), .at(let value), .earlier(let value),
      .find(let value, _):
      return value.isMeasured
    case .all(let a, let b), .any(let a, let b), .apply(_, let a, let b):
      return a.isMeasured || b.isMeasured
    case .choose(let a, let b, let c): return a.isMeasured || b.isMeasured || c.isMeasured
    default: return false
    }
  }

  struct Scope {
    var values: [String: HeaderLayout.Value] = [:]
    /// The record type being read, used when a child asks about its parent.
    var type: String?
    var wire: [String: Int] = [:]
    var context: [String: HeaderLayout.Value] = [:]
    var options: [String: Int64] = [:]
    var position: Int?
    /// Where the record starts in the decoded stream.
    var origin = 0
    /// Where the enclosing named record starts in the decoded stream.
    var base = 0
    var total: Int?
    var peek: (Int) -> UInt8? = { _ in nil }
    /// Bytes counted from the start of the containing record.
    var record: (Int) -> UInt8? = { _ in nil }

    func lookup(_ path: [String]) -> HeaderLayout.Value? {
      var current: HeaderLayout.Value = .record(context)
      for name in path {
        guard case .record(let record) = current, let next = record[name] else { return nil }
        current = next
      }
      return current
    }
  }

  private static func integer(_ value: HeaderLayout.Value?) throws -> Int64 {
    switch value {
    case .unsigned(let n):
      guard let result = Int64(exactly: n) else { throw CraftError.invalidFixture }
      return result
    case .negative(let n): return n
    default: throw CraftError.invalidFixture
    }
  }

  func evaluate(_ scope: Scope) throws -> Int64 {
    switch self {
    case .constant(let value): return value
    case .field(let name): return try Self.integer(scope.values[name])
    case .fallback(let name, let value):
      return try scope.values[name].map { try Self.integer($0) } ?? value
    case .size(let name):
      guard case .bytes(let data) = scope.values[name] else { throw CraftError.invalidFixture }
      return Int64(data.count)
    case .wire(let name):
      // A skipped field occupies no bytes.
      return Int64(scope.wire[name] ?? 0)
    case .peek(let offset):
      guard let byte = scope.peek(offset) else { throw CraftError.invalidFixture }
      return Int64(byte)
    case .path(let path):
      var current: HeaderLayout.Value = .record(scope.values)
      for name in path {
        guard case .record(let record) = current, let next = record[name] else {
          throw CraftError.invalidFixture
        }
        current = next
      }
      return try Self.integer(current)
    case .has(let name): return scope.values[name] == nil ? 0 : 1
    case .earlier(let offset):
      guard let place = Int(exactly: try offset.evaluate(scope)), place >= 0, place <= 1 << 20,
        let byte = scope.record(place)
      else { throw CraftError.invalidFixture }
      return Int64(byte)
    case .at(let offset):
      guard let place = Int(exactly: try offset.evaluate(scope)), place >= 0, place <= 1 << 20,
        let byte = scope.peek(place)
      else { throw CraftError.invalidFixture }
      return Int64(byte)
    case .find(let start, let bytes):
      guard var place = Int(exactly: try start.evaluate(scope)), place >= 0,
        place == 0 || scope.record(place - 1) != nil
      else { throw CraftError.invalidFixture }
      while scope.record(place + bytes.count - 1) != nil {
        if bytes.indices.allSatisfy({ scope.record(place + $0) == bytes[$0] }) { return Int64(place) }
        place += 1
      }
      return -1
    case .same(let name, let bytes):
      guard case .bytes(let data) = scope.values[name] else { return 0 }
      return data.elementsEqual(bytes) ? 1 : 0
    case .option(let name, let value): return scope.options[name] ?? value
    case .context(let path):
      let value = scope.lookup(path)
      if path.last == "parent" || path.last == "underlayer" { return value == nil ? 0 : 1 }
      return try Self.integer(value)
    case .identity(let path, let target):
      guard case .name(let name) = scope.lookup(path + ["$type"]) else { return 0 }
      return name == target || name.hasSuffix("." + target) ? 1 : 0
    case .measure(let measure):
      let position = scope.position
      switch measure {
      case .fail: throw CraftError.invalidFixture
      case .name:
        var length = 0
        while true {
          guard let byte = scope.peek(length) else { throw CraftError.invalidFixture }
          length += byte & 0xc0 != 0 ? 2 : Int(byte) + 1
          if byte == 0 || byte & 0xc0 != 0 { return Int64(length) }
        }
      case .position:
        guard let position else { throw CraftError.invalidFixture }
        return Int64(position)
      case .offset:
        guard let position else { throw CraftError.invalidFixture }
        return Int64(scope.origin + position)
      case .within:
        guard let position else { throw CraftError.invalidFixture }
        return Int64(scope.origin + position - scope.base)
      case .total:
        guard let total = scope.total else { throw CraftError.invalidFixture }
        return Int64(total)
      case .available:
        guard let position, let total = scope.total else { throw CraftError.invalidFixture }
        return Int64(total - position)
      }
    case .membership(let value, let items): return items.contains(try value.evaluate(scope)) ? 1 : 0
    case .negate(let value): return try value.evaluate(scope) == 0 ? 1 : 0
    case .all(let left, let right):
      let value = try left.evaluate(scope)
      return value == 0 ? value : try right.evaluate(scope)
    case .any(let left, let right):
      let value = try left.evaluate(scope)
      return value != 0 ? value : try right.evaluate(scope)
    case .choose(let test, let then, let other):
      return try (try test.evaluate(scope) != 0 ? then : other).evaluate(scope)
    case .apply(let operation, let left, let right):
      return try Self.apply(operation, try left.evaluate(scope), try right.evaluate(scope))
    }
  }

  private static func apply(_ operation: Operator, _ a: Int64, _ b: Int64) throws -> Int64 {
    func checked(_ result: (partialValue: Int64, overflow: Bool)) throws -> Int64 {
      guard !result.overflow else { throw CraftError.invalidFixture }
      return result.partialValue
    }
    switch operation {
    case .add: return try checked(a.addingReportingOverflow(b))
    case .subtract: return try checked(a.subtractingReportingOverflow(b))
    case .multiply: return try checked(a.multipliedReportingOverflow(by: b))
    case .divide, .remainder:
      // Match Python's floor division for negative operands.
      let quotient = try checked(a.dividedReportingOverflow(by: b))
      let rest = try checked(a.remainderReportingOverflow(dividingBy: b))
      let adjust = rest != 0 && (rest < 0) != (b < 0)
      return operation == .divide ? quotient - (adjust ? 1 : 0) : rest + (adjust ? b : 0)
    case .and: return a & b
    case .or: return a | b
    case .xor: return a ^ b
    case .shiftLeft:
      guard (0..<63).contains(b), (a << b) >> b == a else { throw CraftError.invalidFixture }
      return a << b
    case .shiftRight:
      guard b >= 0 else { throw CraftError.invalidFixture }
      return a >> min(b, 63)
    case .equal: return a == b ? 1 : 0
    case .notEqual: return a != b ? 1 : 0
    case .less: return a < b ? 1 : 0
    case .lessEqual: return a <= b ? 1 : 0
    case .greater: return a > b ? 1 : 0
    case .greaterEqual: return a >= b ? 1 : 0
    case .minimum: return min(a, b)
    case .maximum: return max(a, b)
    }
  }
}
