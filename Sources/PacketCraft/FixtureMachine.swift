/// Deterministic offline protocol automaton. A transition replaces the current
/// deadline. A timeout at the same instant as an input runs first.
public struct FixtureMachine<State: Sendable, Input: Sendable, Output: Sendable>: Sendable {
  public enum Event: Sendable {
    case input(Input)
    case timeout
  }
  public struct Transition: Sendable {
    public let state: State
    public let outputs: [Output]
    public let timeoutAfter: UInt64?
    public init(_ state: State, outputs: [Output] = [], timeoutAfter: UInt64? = nil) {
      self.state = state
      self.outputs = outputs
      self.timeoutAfter = timeoutAfter
    }
  }
  public struct Emission: Sendable {
    public let microseconds: UInt64
    public let value: Output
  }

  public private(set) var state: State
  public private(set) var microseconds: UInt64 = 0
  public private(set) var deadline: UInt64?
  private let transition: @Sendable (State, Event) throws -> Transition

  public init(initial: State, transition: @escaping @Sendable (State, Event) throws -> Transition) {
    state = initial
    self.transition = transition
  }

  /// Passing no input advances only the virtual clock. Bound timer cascades per call.
  public mutating func advance(to time: UInt64, input: Input? = nil, timerLimit: Int = 1024)
    throws -> [Emission]
  {
    guard time >= microseconds, timerLimit >= 0 else { throw CraftError.invalidFixture }
    var next = self
    var result = [Emission]()
    func apply(_ event: Event, at instant: UInt64) throws {
      let change = try next.transition(next.state, event)
      next.state = change.state
      next.deadline = nil
      if let delay = change.timeoutAfter {
        guard delay > 0 else { throw CraftError.invalidFixture }
        let (deadline, overflow) = instant.addingReportingOverflow(delay)
        guard !overflow else { throw CraftError.timestampOverflow }
        next.deadline = deadline
      }
      for value in change.outputs { result.append(Emission(microseconds: instant, value: value)) }
    }
    var remaining = timerLimit
    while let deadline = next.deadline, deadline <= time {
      guard remaining > 0 else { throw CraftError.invalidFixture }
      remaining -= 1
      try apply(.timeout, at: deadline)
    }
    if let input { try apply(.input(input), at: time) }
    next.microseconds = time
    self = next
    return result
  }
}
