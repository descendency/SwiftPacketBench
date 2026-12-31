import PacketCraft

/// Chooses exchanges and sizes so that a connection carries a given number of bytes in each
/// direction and lasts a given time.
struct Fitter {
  private struct Case {
    let index: Int
    let weight: UInt64
    /// Bytes with empty bodies.
    let up, down: Int
    /// Bytes that bodies can add.
    let upRoom, downRoom: Int
    let ends: Bool
  }
  private let model: any ProtocolModel
  private let cases: [Case]

  /// Measures every case once. Cases with linked connections cannot be fitted.
  init?(_ model: any ProtocolModel, weights: [UInt64]) {
    self.model = model
    cases = model.cases.indices.compactMap { index in
      guard weights[index] > 0 else { return nil }
      func measure(_ size: Int) -> (up: Int, down: Int)? {
        var builder = ConversationBuilder(
          model, rng: FixtureRandom(seed: 1), client: "10.1.0.1", server: "10.2.1.1", shape: .fixed)
        builder.fit = Fit(up: size, down: size)
        guard (try? builder.add(index)) != nil, builder.followUps.isEmpty else { return nil }
        return builder.conversation.totals
      }
      guard let small = measure(0), let large = measure(Self.probe) else { return nil }
      return Case(
        index: index, weight: weights[index], up: small.up, down: small.down,
        upRoom: Self.room(large.up - small.up), downRoom: Self.room(large.down - small.down),
        ends: model.cases[index].endsConnection)
    }
    if cases.isEmpty { return nil }
  }

  private static let probe = 3000
  /// A body that took all of the probe has no small limit.
  private static func room(_ growth: Int) -> Int { growth >= probe ? .max / 200 : max(0, growth) }

  /// The usual case among those that can meet the totals, or else the nearest one.
  private func choose(_ up: Int, _ down: Int, last: Bool, without excluded: Set<Int>, _ rng: inout FixtureRandom)
    -> Case
  {
    /// Missing or extra bytes in percent of the goal. Small goals tolerate some more.
    func miss(_ base: Int, _ goal: Int, _ room: Int) -> Int {
      let short = goal - base
      if short >= 0 { return last ? max(0, short - room) * 100 / (goal + 30) : 0 }
      return -short * 100 / (goal + 30)
    }
    var near = [Case]()
    var best = (Int.max, cases[0])
    for item in cases where !excluded.contains(item.index) {
      let error = miss(item.up, up, item.upRoom) + miss(item.down, down, item.downRoom)
      if error <= 12 { near.append(item) }
      if error < best.0 { best = (error, item) }
    }
    guard let shares = Shares(near.map(\.weight)) else { return best.1 }
    return near[shares.pick(&rng)]
  }

  func build(_ start: ConversationBuilder, exchanges: Int, up: Int, down: Int) throws -> ConversationBuilder {
    var excluded = Set<Int>()
    var best: (miss: Int, builder: ConversationBuilder)?
    // Some cases limit their bodies, which shows only with large ones.
    for _ in 0..<4 where excluded.count < cases.count {
      let (builder, last) = try attempt(start, exchanges, up, down, without: excluded)
      let totals = builder.conversation.totals
      let miss = abs(totals.up - up) * 100 / (up + 30) + abs(totals.down - down) * 100 / (down + 30)
      if miss < best?.miss ?? .max { best = (miss, builder) }
      if miss <= 15 { break }
      excluded.insert(last)
    }
    return best!.builder
  }

  /// Returns the connection and its last case.
  private func attempt(
    _ start: ConversationBuilder, _ exchanges: Int, _ up: Int, _ down: Int, without excluded: Set<Int>
  ) throws -> (ConversationBuilder, Int) {
    var chooser = start
    var left = (up, down)
    var chosen = [Int]()
    // A request has some hundred bytes, so a small total cannot hold many.
    let count = max(1, min(exchanges, up / 300))
    for number in 0..<count {
      let item = choose(left.0, left.1, last: number + 1 == count, without: excluded, &chooser.rng)
      chosen.append(item.index)
      left = (max(0, left.0 - item.up), max(0, left.1 - item.down))
      if item.ends { break }
    }
    var fit = Fit(up: 0, down: 0)
    var result = start
    // Bodies change the bytes around them, such as acknowledgments in QUIC, so measure again.
    for _ in 0..<5 {
      result = start
      result.rng = chooser.rng
      result.fit = fit
      for index in chosen where !result.isFinished { try result.add(index) }
      let totals = result.conversation.totals
      let miss = (up - totals.up, down - totals.down)
      if abs(miss.0) <= up / 200, abs(miss.1) <= down / 200 { break }
      var next = fit
      if fit.up + miss.0 > 0 || fit.up > 0 { next.up = max(0, fit.up + miss.0) }
      if fit.down + miss.1 > 0 || fit.down > 0 { next.down = max(0, fit.down + miss.1) }
      next.upSlots = max(1, result.fit!.upCalls)
      next.downSlots = max(1, result.fit!.downCalls)
      if next == fit { break }
      fit = next
    }
    return (result, chosen.last!)
  }
}

/// Body bytes that a connection still has to carry, shared among its exchanges.
struct Fit: Equatable {
  var up, down: Int
  var upSlots = 1
  var downSlots = 1
  var upCalls = 0
  var downCalls = 0

  init(up: Int, down: Int) { (self.up, self.down) = (up, down) }

  static func == (a: Self, b: Self) -> Bool {
    a.up == b.up && a.down == b.down && a.upSlots == b.upSlots && a.downSlots == b.downSlots
  }

  private static func part(_ total: Int, _ call: Int, _ slots: Int) -> Int {
    guard call < slots else { return 0 }
    // Parts grow like 1, 2, 3, so that the bodies of a connection differ.
    let sum = slots * (slots + 1) / 2
    let part = total / sum * (call + 1)
    return call + 1 == slots ? total - total / sum * (sum - slots) : part
  }
  mutating func nextUp() -> Int {
    defer { upCalls += 1 }
    return Self.part(up, upCalls, upSlots)
  }
  mutating func nextDown() -> Int {
    defer { downCalls += 1 }
    return Self.part(down, downCalls, downSlots)
  }
}

extension Conversation {
  var totals: (up: Int, down: Int) {
    messages.reduce(into: (0, 0)) { sum, message in
      if message.fromServer { sum.1 += message.content.count } else { sum.0 += message.content.count }
    }
  }

  /// A monitor may end a flow after one quiet minute, so shorter pauses keep it in one piece.
  static let longestQuiet: UInt64 = 45_000_000

  /// Changes the pauses so that the packets span `target`. Returns the round trip to use.
  mutating func stretch(
    to target: UInt64, from natural: UInt64, roundTrip: UInt64, _ rng: inout FixtureRandom
  ) -> UInt64 {
    if !ending.connects { return ending == .refused ? min(60_000_000, max(50, target)) : roundTrip }
    guard natural <= target else {
      func shorter(_ value: UInt64) -> UInt64 {
        natural.dividingFullWidth(value.multipliedFullWidth(by: target)).quotient
      }
      for index in messages.indices { messages[index].pauseMicroseconds = shorter(messages[index].pauseMicroseconds) }
      return max(50, shorter(roundTrip))
    }
    var rest = target - natural
    /// Turns of one side.
    func turns(server: Bool) -> [Int] {
      messages.indices.dropFirst().filter {
        messages[$0].fromServer == server && messages[$0 - 1].fromServer != server
      }
    }
    /// Spreads the time over these messages. What exceeds the limit of a message stays in `rest`.
    func spread(_ places: some BidirectionalCollection<Int>, limit: UInt64) {
      var places = Array(places)
      var kept: UInt64 = 0
      while let place = places.popLast() {
        let even = rest / UInt64(places.count + 1)
        let wait = min(places.isEmpty ? rest : even / 2 + rng.next() % (even + 1), rest)
        let used = min(messages[place].pauseMicroseconds, limit)
        let part = min(wait, limit - used)
        messages[place].pauseMicroseconds += part
        rest -= wait
        kept += wait - part
      }
      rest += kept
    }
    guard transport == .tcp else {
      // Users pause late in a connection, after its handshake. An answer that takes longer than some
      // seconds would find no one waiting for it.
      let clients = turns(server: false)
      spread(clients.suffix((clients.count + 1) / 2), limit: 25_000_000)
      spread(turns(server: true), limit: 4_000_000)
      return roundTrip
    }
    idleBefore = messages.count
    // A TLS client says goodbye when it closes, not before the quiet time.
    if `protocol` == "tls" || `protocol` == "h2", messages.count > 1, messages.last?.fromServer == false {
      idleBefore = messages.count - 1
    }
    let places = turns(server: false).filter { $0 != idleBefore }
    // Connections often stay open after their last answer.
    let part = places.isEmpty ? rest : rest / 1000 * (rng.next() % 1001)
    rest -= part
    spread(places, limit: Self.longestQuiet)
    idle = part + rest
    return roundTrip
  }
}
