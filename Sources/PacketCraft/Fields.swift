import Foundation

/// An offline application message layout. Integers are unsigned and big endian.
/// Lengths are derived from the named byte string on every serialization.
public struct MessageLayout: Sendable {
  public enum Field: Sendable {
    case integer(String, bytes: Int)
    case bits([(name: String, width: Int)])
    case conditionalInteger(String, bytes: Int, when: String, equals: UInt64)
    case length16(of: String)
    case nested16(String, MessageLayout)
    case bytes(String)
  }
  public enum Value: Equatable, Sendable {
    case integer(UInt64)
    case bytes(Data)
    case message(Values)
  }
  public typealias Values = [String: Value]
  public let fields: [Field]
  public init(_ fields: [Field]) throws {
    var names = Set<String>()
    var lengths = Set<String>()
    var selectors = Set<String>()
    for (index, field) in fields.enumerated() {
      switch field {
      case .nested16(let name, _):
        guard names.insert(name).inserted, !lengths.contains(name) else {
          throw CraftError.invalidFixture
        }
      case .bits(let parts):
        var width = 0
        for part in parts {
          guard (1...64).contains(part.width), names.insert(part.name).inserted,
            !lengths.contains(part.name)
          else { throw CraftError.invalidFixture }
          width += part.width
          selectors.insert(part.name)
        }
        guard (8...64).contains(width), width % 8 == 0 else { throw CraftError.invalidFixture }
      case .conditionalInteger(let name, let width, let selector, _):
        guard selectors.contains(selector), (1...8).contains(width),
          names.insert(name).inserted, !lengths.contains(name)
        else { throw CraftError.invalidFixture }
      case .integer(let name, let width):
        selectors.insert(name)
        guard (1...8).contains(width), names.insert(name).inserted, !lengths.contains(name)
        else { throw CraftError.invalidFixture }
      case .length16(let name):
        guard !names.contains(name), lengths.insert(name).inserted else {
          throw CraftError.invalidFixture
        }
      case .bytes(let name):
        guard names.insert(name).inserted, lengths.remove(name) != nil || index == fields.count - 1
        else { throw CraftError.invalidFixture }
      }
    }
    guard lengths.isEmpty else { throw CraftError.invalidFixture }
    self.fields = fields
  }

  public func encode(_ values: Values) throws -> Data {
    var result = Data()
    var unused = values
    for field in fields {
      switch field {
      case .nested16(let name, let layout):
        guard case .message(let child) = unused.removeValue(forKey: name) else {
          throw CraftError.invalidFixture
        }
        let encoded = try layout.encode(child)
        guard let length = UInt16(exactly: encoded.count) else { throw CraftError.oversizedPacket }
        result.append(contentsOf: be(length))
        result.append(encoded)
      case .bits(let parts):
        var packed: UInt64 = 0
        var width = 0
        for part in parts {
          guard case .integer(let n) = unused.removeValue(forKey: part.name),
            part.width == 64 || n < UInt64(1) << part.width
          else { throw CraftError.invalidFixture }
          packed = (packed << part.width) | n
          width += part.width
        }
        result.append(contentsOf: be(packed).suffix(width / 8))
      case .integer(let name, let width), .conditionalInteger(let name, let width, _, _):
        if case .conditionalInteger(_, _, let key, let expected) = field,
          values[key] != .integer(expected)
        {
          continue
        }
        guard case .integer(let value) = unused.removeValue(forKey: name),
          width == 8 || value < (UInt64(1) << (width * 8))
        else { throw CraftError.invalidFixture }
        result.append(contentsOf: be(value).suffix(width))
      case .length16(let name):
        guard case .bytes(let data) = values[name], let size = UInt16(exactly: data.count)
        else { throw CraftError.invalidFixture }
        result.append(contentsOf: be(size))
      case .bytes(let name):
        guard case .bytes(let data) = unused.removeValue(forKey: name) else {
          throw CraftError.invalidFixture
        }
        result.append(data)
      }
    }
    guard unused.isEmpty else { throw CraftError.invalidFixture }
    return result
  }

  /// Stream a Cartesian product in declaration order, varying the last axis fastest.
  public func combinations(
    _ base: Values, varying axes: [(String, [Value])],
    limit: Int = 65536, emit: (Data) throws -> Void
  ) throws {
    for values in try variants(base, varying: axes, limit: limit) { try emit(encode(values)) }
  }

  /// Reiterable and random-access. Only materialize the requested combination.
  public struct Variants: RandomAccessCollection, Sendable {
    fileprivate let base: Values
    fileprivate let axes: [(String, [Value])]
    public var startIndex: Int { 0 }
    public let endIndex: Int
    public subscript(index: Int) -> Values {
      precondition(indices.contains(index))
      var values = base
      var cursor = index
      for (name, choices) in axes.reversed() {
        values[name] = choices[cursor % choices.count]
        cursor /= choices.count
      }
      return values
    }
  }

  public func variants(_ base: Values, varying axes: [(String, [Value])], limit: Int = 65536)
    throws -> Variants
  {
    var count = 1
    var seen = Set<String>()
    guard limit > 0 else { throw CraftError.invalidFixture }
    for (name, choices) in axes {
      guard seen.insert(name).inserted, !choices.isEmpty, count <= limit / choices.count
      else { throw CraftError.invalidFixture }
      count *= choices.count
    }
    return Variants(base: base, axes: axes, endIndex: count)
  }

  public func decode(_ data: Data) throws -> Values {
    var input = data[...]
    var sizes = [String: Int]()
    var result = Values()
    func read(_ count: Int) throws -> Data {
      guard input.count >= count else { throw CraftError.invalidFixture }
      defer { input = input.dropFirst(count) }
      return Data(input.prefix(count))
    }
    for field in fields {
      switch field {
      case .nested16(let name, let layout):
        let size = try read(2).reduce(0) { ($0 << 8) | Int($1) }
        result[name] = .message(try layout.decode(read(size)))
      case .bits(let parts):
        let width = parts.reduce(0) { $0 + $1.width }
        var packed = try read(width / 8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        for part in parts.reversed() {
          result[part.name] = .integer(packed & (UInt64.max >> (64 - part.width)))
          packed >>= part.width
        }
      case .integer(let name, let width), .conditionalInteger(let name, let width, _, _):
        if case .conditionalInteger(_, _, let key, let expected) = field,
          result[key] != .integer(expected)
        {
          continue
        }
        result[name] = .integer(try read(width).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) })
      case .length16(let name):
        sizes[name] = try read(2).reduce(0) { ($0 << 8) | Int($1) }
      case .bytes(let name):
        result[name] = .bytes(try read(sizes[name] ?? input.count))
      }
    }
    guard input.isEmpty else { throw CraftError.invalidFixture }
    return result
  }
}

/// Stable SplitMix64 sequence for repeatable fixture selection and capture timing.
public struct FixtureRandom: RandomNumberGenerator, Sendable {
  private var state: UInt64
  public init(seed: UInt64) { state = seed }
  public mutating func next() -> UInt64 {
    state &+= 0x9e37_79b9_7f4a_7c15
    var x = state
    x = (x ^ (x >> 30)) &* 0xbf58_476d_1ce4_e5b9
    x = (x ^ (x >> 27)) &* 0x94d0_49bb_1331_11eb
    return x ^ (x >> 31)
  }
}
