import Foundation
import PacketCraft

extension FlowProfile {
  /// Clients that behave alike, such as workstations or cameras.
  public struct Role: Codable, Equatable, Sendable {
    public var name: String
    public var clients: Int
    /// The share of all flows that this group starts.
    public var weight: UInt64
    /// New weights for services. Services that are not listed keep the weight of the profile.
    public var services: [String: UInt64]?
    /// 24 weights for the hours of the day. They replace those of the profile.
    public var hours: [UInt64]?
    /// How the flows of the group spread over its clients, as a distribution of relative activity.
    public var activity: Quantiles?
  }

  /// Flows that come before a connection of a service, from the same client.
  public struct Link: Codable, Equatable, Sendable {
    /// Another service of the profile. A DNS service looks up the address of the server.
    public var service: String
    public var percent: UInt64
    /// Time from the end of the earlier flow to the start of the next one.
    public var waitMicroseconds: Quantiles?
    /// Measured bytes and durations of these flows, in place of those of the service.
    public var shapes: [Shape]?
  }

  /// Several connections that belong together, such as those of a web page.
  public struct Visit: Codable, Equatable, Sendable {
    public var connections: Quantiles
    /// Time between the starts of two connections.
    public var gapMicroseconds: Quantiles
    /// Further connections to the server of the first one. The others choose a server again.
    public var sameServerPercent: UInt64?
  }

  static let largestWeight: UInt64 = 1_000_000

  func validateRoles() throws {
    if let gapMicroseconds {
      guard (1...3_600_000_000).contains(gapMicroseconds.values.last!) else {
        throw FlowError("gapMicroseconds must end between 1 and 3,600,000,000")
      }
    }
    func check(_ hours: [UInt64]?, _ name: String) throws {
      guard let hours else { return }
      guard hours.count == 24, hours.allSatisfy({ $0 <= Self.largestWeight }), hours.contains(where: { $0 > 0 })
      else { throw FlowError("\(name): hours needs 24 weights up to 1,000,000, and one above zero") }
    }
    try check(hours, "profile")
    guard (-1440...1440).contains(utcOffsetMinutes ?? 0) else {
      throw FlowError("utcOffsetMinutes must be -1440 to 1440")
    }
    if let roles {
      guard (1...50).contains(roles.count), Set(roles.map(\.name)).count == roles.count else {
        throw FlowError("roles needs 1 to 50 groups with different names")
      }
      guard roles.allSatisfy({ (1...60_000).contains($0.clients) }),
        roles.reduce(0, { $0 + $1.clients }) == clients
      else { throw FlowError("The clients of all roles must add up to clients") }
      guard roles.allSatisfy({ $0.weight <= Self.largestWeight }), roles.contains(where: { $0.weight > 0 }) else {
        throw FlowError("roles need weights up to 1,000,000, and one above zero")
      }
      for role in roles {
        try check(role.hours, role.name)
        guard role.activity.map({ Shares($0, count: role.clients) != nil }) ?? true else {
          throw FlowError("\(role.name): activity must reach a value above zero")
        }
        for (name, weight) in role.services ?? [:] {
          guard services.contains(where: { $0.name == name }), weight <= 1_000_000_000 else {
            throw FlowError("\(role.name): \(name) is no service of the profile, or its weight is too large")
          }
        }
        guard role.weight == 0 || services.contains(where: { role.services?[$0.name] ?? $0.weight > 0 }) else {
          throw FlowError("\(role.name): no service has a positive weight")
        }
      }
    }
    for service in services {
      func fail(_ reason: String) -> FlowError { FlowError("\(service.name): \(reason)") }
      guard service.popularity.map({ Shares($0, count: service.servers) != nil }) ?? true else {
        throw fail("popularity must reach a value above zero")
      }
      if let visit = service.visit {
        guard (1...1000).contains(visit.connections.values.first!), visit.connections.values.last! <= 1000 else {
          throw fail("a visit has 1 to 1,000 connections")
        }
        guard visit.gapMicroseconds.values.last! <= 3_600_000_000, visit.sameServerPercent ?? 100 <= 100 else {
          throw fail("the gaps of a visit are limited to one hour, and percentages to 100")
        }
      }
      let model = try ProtocolCatalog.model(service.protocol)
      guard !model.hasFixedClientPort || (service.before == nil && service.visit == nil) else {
        throw fail("\(model.name) cannot be linked")
      }
      for link in service.before ?? [] {
        guard let other = services.first(where: { $0.name == link.service }), other.name != service.name,
          try !ProtocolCatalog.model(other.protocol).hasFixedClientPort
        else { throw fail("\(link.service) cannot come before this service") }
        guard link.shapes?.contains(where: { $0.weight > 0 }) ?? true else {
          throw fail("shapes need a positive weight")
        }
        guard link.percent <= 100, link.waitMicroseconds?.values.last ?? 0 <= 3_600_000_000 else {
          throw fail("percent is limited to 100, and waits to one hour")
        }
      }
    }
  }
}

/// Draws positions in proportion to their weights.
struct Shares {
  private let ends: [UInt64]

  init?(_ weights: [UInt64]) {
    var total: UInt64 = 0
    ends = weights.map { weight in
      total += weight
      return total
    }
    if total == 0 { return nil }
  }

  /// Members at even places of a distribution.
  init?(_ quantiles: Quantiles, count: Int) {
    // The limit keeps the sum of 60,000 members far from overflow.
    self.init(
      (0..<count).map { place in
        min(quantiles.value(at: UInt64(2 * place + 1) * 500_000 / UInt64(count)), 1 << 40)
      })
  }

  func pick(_ rng: inout FixtureRandom) -> Int {
    let place = rng.next() % ends.last!
    var low = 0
    var high = ends.count - 1
    while low < high {
      let middle = (low + high) / 2
      if ends[middle] > place { high = middle } else { low = middle + 1 }
    }
    return low
  }
}

/// The groups of clients and their activity over the day.
struct Population {
  private struct Group {
    let first: Int
    let count: Int
    let activity: Shares?
    let services: Shares?
  }
  private let groups: [Group]
  /// Shares of the groups in each hour. Nil in hours without traffic.
  private let shares: [Shares?]
  /// Thousandths of the average rate in each hour.
  private let rates: [UInt64]
  private let offset: UInt64
  private static let hour: UInt64 = 3_600_000_000
  private static let day: UInt64 = 24 * hour

  init?(_ profile: FlowProfile) {
    guard profile.roles != nil || profile.hours != nil else { return nil }
    let roles =
      profile.roles ?? [FlowProfile.Role(name: "clients", clients: profile.clients, weight: 1)]
    var first = 0
    groups = roles.map { role in
      defer { first += role.clients }
      return Group(
        first: first, count: role.clients, activity: role.activity.flatMap { Shares($0, count: role.clients) },
        services: Shares(profile.services.map { role.services?[$0.name] ?? $0.weight }))
    }
    let even = Array(repeating: UInt64(1), count: 24)
    let weights = (0..<24).map { hour in
      roles.map { role in
        // Each day has the weight of the role, however its hours are written.
        let hours = role.hours ?? profile.hours ?? even
        return hours[hour] * role.weight * 1_000 / hours.reduce(0, +)
      }
    }
    shares = weights.map { Shares($0) }
    let sums = weights.map { $0.reduce(0, +) }
    let total = max(1, sums.reduce(0, +))
    rates = sums.map { $0 * 24_000 / total }
    let start = Int(FlowCapture.epochSeconds % 86_400) + (profile.utcOffsetMinutes ?? 0) * 60
    offset = UInt64((start + 2 * 86_400) % 86_400) * 1_000_000
  }

  private func hour(at clock: UInt64) -> Int { Int((clock + offset) % Self.day / Self.hour) }

  /// Moves the clock by a gap that is short in busy hours and long in quiet ones.
  func advance(_ clock: inout UInt64, by gap: UInt64) {
    var work = gap * 1_000
    while true {
      let rate = rates[hour(at: clock)]
      let left = Self.hour - (clock + offset) % Self.hour
      if rate > 0, shares[hour(at: clock)] != nil {
        if work <= (left - 1) * rate {
          clock += work / rate
          return
        }
        work -= min(work, left * rate)
      }
      clock += left
    }
  }

  func pick(at clock: UInt64, _ rng: inout FixtureRandom) -> (group: Int, client: Int, service: Int) {
    let number = shares[hour(at: clock)]!.pick(&rng)
    let group = groups[number]
    let client = group.activity?.pick(&rng) ?? Int(rng.next() % UInt64(group.count))
    return (number, group.first + client, group.services!.pick(&rng))
  }

  /// The members of a group, for protocols whose clients take turns.
  func client(_ turn: Int, in group: Int) -> Int { groups[group].first + turn % groups[group].count }
}
