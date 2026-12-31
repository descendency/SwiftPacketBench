import Foundation
import PacketCraft

/// A distribution given by percentiles. A plain list of values has equal spacing.
public struct Quantiles: Codable, Equatable, Sendable {
  /// Millionths of the population, from 0 to 1,000,000.
  private let points: [UInt64]
  public let values: [UInt64]

  private struct Explicit: Codable {
    let percentiles: [Double]
    let values: [UInt64]
  }

  public init(_ values: [UInt64], percentiles: [Double]? = nil) throws {
    let points: [UInt64]
    if let percentiles {
      guard percentiles.allSatisfy({ (0...100).contains($0) }) else {
        throw FlowError("Percentiles must be 0 to 100")
      }
      points = percentiles.map { UInt64(($0 * 10_000).rounded()) }
    } else {
      points = values.indices.map { UInt64($0) * 1_000_000 / UInt64(max(1, values.count - 1)) }
    }
    guard values.count >= 2, points.count == values.count, points.first == 0,
      points.last == 1_000_000, zip(points, points.dropFirst()).allSatisfy({ $0 < $1 }),
      zip(values, values.dropFirst()).allSatisfy({ $0 <= $1 })
    else {
      throw FlowError("A distribution needs rising percentiles from 0 to 100 and values in order")
    }
    self.points = points
    self.values = values
  }

  static func fixed(_ value: UInt64) -> Self { try! Self([value, value]) }

  public init(from decoder: any Decoder) throws {
    if let list = try? decoder.singleValueContainer().decode([UInt64].self) {
      try self.init(list)
    } else {
      let explicit = try Explicit(from: decoder)
      try self.init(explicit.values, percentiles: explicit.percentiles)
    }
  }

  public func encode(to encoder: any Encoder) throws {
    try Explicit(percentiles: points.map { Double($0) / 10_000 }, values: values).encode(to: encoder)
  }

  /// Integer interpolation gives the same result on every platform.
  func sample(_ rng: inout FixtureRandom) -> UInt64 {
    let (place, fraction) = rng.next().multipliedFullWidth(by: 1_000_000)
    return value(at: place, fraction)
  }

  /// The value below which `place` millionths of the population lie.
  func value(at place: UInt64, _ fraction: UInt64 = 0) -> UInt64 {
    guard place < 1_000_000 else { return values.last! }
    var slot = 0
    while place >= points[slot + 1] { slot += 1 }
    // Both parts stay far below the overflow limit with 32 fraction bits.
    let part = (place - points[slot]) << 32 | fraction >> 32
    let whole = (points[slot + 1] - points[slot]) << 32
    let product = (values[slot + 1] - values[slot]).multipliedFullWidth(by: part)
    return values[slot] + whole.dividingFullWidth(product).quotient
  }
}

/// The traffic mix of a network.
public struct FlowProfile: Codable, Equatable, Sendable {
  /// Sizes and timing that occur together, so that large downloads keep their small requests.
  public struct Shape: Codable, Equatable, Sendable {
    public var weight: UInt64
    /// Requests per connection.
    public var exchanges: Quantiles
    /// Body bytes per exchange.
    public var up, down: Quantiles
    /// The user's pause between exchanges.
    public var thinkMicroseconds: Quantiles
    /// Weights that replace the endings of the service.
    public var endings: [String: UInt64]? = nil
    /// Measured payload of a whole connection. The model then chooses cases and bodies to match, and
    /// `up` and `down` do not apply.
    public var clientBytes, serverBytes: Quantiles?
    /// Measured time from the first packet to the last.
    public var durationMicroseconds: Quantiles?

    static let fixed = Shape(
      weight: 1, exchanges: .fixed(1), up: .fixed(100), down: .fixed(1000),
      thinkMicroseconds: .fixed(1000))

    var isFitted: Bool { clientBytes != nil || durationMicroseconds != nil }
  }

  public enum Variety: String, Codable, Sendable {
    /// Common cases appear more often.
    case weighted
    /// Walk through every case in order, for coverage.
    case sweep
  }

  public struct Service: Codable, Equatable, Sendable {
    public var name: String
    /// A name from `ProtocolCatalog`.
    public var `protocol`: String
    public var port: UInt16?
    public var servers: Int
    public var weight: UInt64
    /// Put the servers outside the private network.
    public var external: Bool?
    public var shapes: [Shape]
    public var endings: [String: UInt64]?
    public var variety: Variety?
    /// Weights that replace the defaults of single cases. Zero removes a case.
    public var cases: [String: UInt64]?
    /// How flows spread over the servers, as a distribution of relative popularity.
    public var popularity: Quantiles?
    /// Flows that prepare a connection, in this order.
    public var before: [Link]?
    public var visit: Visit?
  }

  /// Where the numbers come from.
  public var about: String?

  public var clients: Int
  public var meanGapMicroseconds: UInt64
  /// Measured time between flows, in place of the average.
  public var gapMicroseconds: Quantiles?
  /// 24 weights for the hours of the day.
  public var hours: [UInt64]?
  /// The local time of `hours`. Captures start at 22:13 UTC.
  public var utcOffsetMinutes: Int?
  /// Groups of clients. Without this list all clients are alike.
  public var roles: [Role]?
  public var ipv6Percent: UInt64?
  public var roundTripMicroseconds: Quantiles
  public var services: [Service]
  /// Networks between the hosts, for TCP connections without linked ones. Without this list nothing
  /// is lost.
  public var paths: [NetworkPath]?

  /// Rejects anything that planning could not use.
  public func validate() throws {
    guard (1...60_000).contains(clients) else { throw FlowError("clients must be 1 to 60,000") }
    guard (1...3_600_000_000).contains(meanGapMicroseconds) else {
      throw FlowError("meanGapMicroseconds must be 1 to 3,600,000,000")
    }
    guard (ipv6Percent ?? 0) <= 100 else { throw FlowError("ipv6Percent must be 0 to 100") }
    guard roundTripMicroseconds.values.last! <= 60_000_000 else {
      throw FlowError("Round trips are limited to one minute")
    }
    guard (1...250).contains(services.count), services.contains(where: { $0.weight > 0 }) else {
      throw FlowError("A profile needs 1 to 250 services and a positive weight")
    }
    guard Set(services.map(\.name)).count == services.count else {
      throw FlowError("Service names must differ")
    }
    try validateRoles()
    if let paths {
      guard !services.contains(where: { $0.shapes.contains { $0.isFitted } }) else {
        throw FlowError("paths cannot be combined with measured bytes and durations")
      }
      for path in paths {
        try path.validate("profile")
        guard path.faults == nil else { throw FlowError("Only scripts can place single faults") }
      }
      guard paths.contains(where: { $0.weight ?? 1 > 0 }) else {
        throw FlowError("paths need a positive weight")
      }
    }
    for service in services {
      func check(_ ok: Bool, _ reason: String) throws {
        guard ok else { throw FlowError("\(service.name): \(reason)") }
      }
      let model = try ProtocolCatalog.model(service.protocol)
      func endings(_ weights: [String: UInt64]?) throws {
        guard let weights else { return }
        for (name, weight) in weights {
          guard let ending = Conversation.Ending(rawValue: name) else {
            throw FlowError("\(service.name): unknown ending \(name)")
          }
          try check(weight <= 1_000_000_000, "ending weight is too large")
          try check(
            model.transport == .tcp || ending == .closed || weight == 0, "only TCP has other endings")
        }
        try check(weights.values.contains { $0 > 0 }, "endings need a positive weight")
      }
      try check((1...250).contains(service.servers), "servers must be 1 to 250")
      try check(service.weight <= 1_000_000_000, "weight is too large")
      try check(
        !service.shapes.isEmpty && service.shapes.allSatisfy { $0.weight <= 1_000_000_000 }
          && service.shapes.contains { $0.weight > 0 }, "shapes need a positive weight")
      for shape in service.shapes {
        try check(
          shape.exchanges.values.last! <= 10_000
            && (shape.exchanges.values.first! >= 1 || model.transport == .tcp),
          "exchanges must be 1 to 10,000, and 0 only for silent TCP connections")
        try check(
          (shape.clientBytes == nil) == (shape.serverBytes == nil), "clientBytes and serverBytes belong together")
        try check(
          max(shape.clientBytes?.values.last ?? 0, shape.serverBytes?.values.last ?? 0) <= 1 << 32,
          "connections are limited to 4 GiB")
        try check(
          shape.durationMicroseconds?.values.last ?? 0 <= 86_400_000_000, "durations are limited to one day")
        try endings(shape.endings)
        try check(
          max(shape.up.values.last!, shape.down.values.last!) <= 1 << 32, "bodies are limited to 4 GiB")
        try check(
          shape.thinkMicroseconds.values.last! <= 86_400_000_000, "pauses are limited to one day")
      }
      try endings(service.endings)
      for (name, weight) in service.cases ?? [:] {
        try check(model.cases.contains { $0.name == name }, "\(model.name) has no case \(name)")
        try check(weight <= 1_000_000_000, "case weight is too large")
      }
      try check(
        model.cases.contains { (service.cases?[$0.name] ?? $0.weight) > 0 }, "every case is disabled")
    }
  }
}
