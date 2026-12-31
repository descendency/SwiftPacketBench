import Foundation

/// The network between the two hosts of a TCP connection, and how both react to it. Without a path
/// every packet arrives in order and at once.
public struct NetworkPath: Codable, Equatable, Sendable {
  public enum Side: String, Codable, Sendable { case client, server }
  /// Where the capture takes place. Packets lost before this point are never seen.
  public enum Place: String, Codable, Sendable { case client, middle, server }
  public enum Congestion: String, Codable, Sendable { case reno, cubic }
  public enum Closing: String, Codable, Sendable {
    case normal
    /// The client ends its direction after its last message, while the server may still send.
    case half
    /// Both sides end at the same time.
    case simultaneous
  }
  public enum WindowProbe: String, Codable, Sendable {
    /// An empty segment with an old sequence number, as Linux sends.
    case empty
    /// One byte beyond the window, as BSD and Windows send.
    case byte
  }

  /// One event at one packet. Packets are numbered per side from zero in the order of sending, with
  /// the handshake, acknowledgments and retransmissions.
  public struct Fault: Codable, Equatable, Sendable {
    public enum Action: String, Codable, Sendable {
      case lose, duplicate, delay
      /// Set the congestion mark, as a full router with ECN does.
      case mark
      /// Deliver the packet but leave it out of the capture.
      case miss
      /// Lose this packet and everything after it in both directions.
      case cut
    }
    public var from: Side
    public var packet: Int
    public var action: Action
    /// For `delay` and the distance of a `duplicate`.
    public var microseconds: UInt64?

    public init(_ action: Action, from: Side, packet: Int, microseconds: UInt64? = nil) {
      self.action = action
      self.from = from
      self.packet = packet
      self.microseconds = microseconds
    }
  }

  public var name: String?
  /// Relative frequency among the paths of a profile.
  public var weight: UInt64?
  public var lossPercent: Double?
  /// Average number of packets that are lost in a row.
  public var lossRun: Double?
  public var duplicatePercent: Double?
  public var reorderPercent: Double?
  /// How much later a reordered packet arrives.
  public var reorderMicroseconds: UInt64?
  /// The slowest link, with a queue in front of it.
  public var kilobitsPerSecond: UInt64?
  public var queuePackets: Int?
  public var capture: Place?
  /// Packets that arrive but that the capture leaves out. Spares SYN, FIN and RST.
  public var captureLossPercent: Double?
  /// Largest payload that the client accepts in one segment.
  public var segmentSize: Int?
  public var receiveBuffer: Int?
  /// How fast the applications read. A slow reader closes the window.
  public var readKilobitsPerSecond: UInt64?
  public var congestion: Congestion?
  public var selectiveAcknowledgment: Bool?
  public var timestamps: Bool?
  public var windowScale: Bool?
  public var ecn: Bool?
  /// The first message of the client travels inside the SYN.
  public var fastOpen: Bool?
  public var closing: Closing?
  public var windowProbe: WindowProbe?
  /// Quiet time after which the client sends a keep-alive probe.
  public var keepAliveMicroseconds: UInt64?
  public var faults: [Fault]?

  public init(name: String? = nil, faults: [Fault]? = nil) {
    self.name = name
    self.faults = faults
  }

  func validate(_ owner: String) throws {
    func check(_ ok: Bool, _ reason: String) throws {
      guard ok else { throw FlowError("\(owner): path \(name ?? "") \(reason)") }
    }
    for percent in [lossPercent, duplicatePercent, reorderPercent, captureLossPercent] {
      try check((0...50).contains(percent ?? 0), "percentages must be 0 to 50")
    }
    try check((1...100).contains(lossRun ?? 1), "lossRun must be 1 to 100")
    try check(weight ?? 1 <= 1_000_000_000, "weight is too large")
    try check(reorderMicroseconds ?? 0 <= 10_000_000, "reorderMicroseconds is limited to 10 seconds")
    try check((8...100_000_000).contains(kilobitsPerSecond ?? 8), "kilobitsPerSecond must be 8 to 100,000,000")
    try check((1...100_000).contains(queuePackets ?? 1), "queuePackets must be 1 to 100,000")
    try check(
      queuePackets == nil || kilobitsPerSecond != nil, "queuePackets needs kilobitsPerSecond")
    try check((88...1460).contains(segmentSize ?? 88), "segmentSize must be 88 to 1460")
    try check((2920...1 << 23).contains(receiveBuffer ?? 2920), "receiveBuffer must be 2,920 to 8,388,608")
    try check(
      (8...100_000_000).contains(readKilobitsPerSecond ?? 8), "readKilobitsPerSecond must be 8 to 100,000,000")
    try check(
      (100_000...3_600_000_000).contains(keepAliveMicroseconds ?? 100_000),
      "keepAliveMicroseconds must be 100,000 to 3,600,000,000")
    for fault in faults ?? [] {
      try check(fault.packet >= 0, "faults need a packet number")
      try check(fault.microseconds ?? 0 <= 60_000_000, "faults are limited to one minute")
      try check(fault.action != .delay || fault.microseconds != nil, "a delay needs microseconds")
      try check(fault.action != .mark || ecn == true, "a mark needs ecn")
    }
  }

  /// TCP behaviours in the documents that define them.
  public static let behaviours: [Behaviour] = [
    ("option.window-scale", "RFC 7323"), ("option.sack-permitted", "RFC 2018"),
    ("option.timestamps", "RFC 7323"), ("option.fast-open", "RFC 7413"),
    ("option.multipath", "RFC 8684"), ("option.authentication", "RFC 5925"),
    ("option.user-timeout", "RFC 5482"),
    ("handshake.syn-retry", "RFC 6298"), ("handshake.syn-ack-retry", "RFC 6298"),
    ("handshake.simultaneous", "RFC 9293"),
    ("acknowledgment.delayed", "RFC 9293"), ("acknowledgment.duplicate", "RFC 5681"),
    ("acknowledgment.selective", "RFC 2018"), ("acknowledgment.duplicate-data", "RFC 2883"),
    ("acknowledgment.challenge", "RFC 5961"),
    ("retransmit.fast", "RFC 5681"), ("retransmit.partial", "RFC 6582"),
    ("retransmit.selective", "RFC 6675"), ("retransmit.probe", "RFC 8985"),
    ("retransmit.timeout", "RFC 6298"), ("retransmit.backoff", "RFC 6298"),
    ("retransmit.needless", "RFC 2883"), ("retransmit.repacketized", "RFC 9293"),
    ("retransmit.undo", "RFC 4015"),
    ("network.reordered", "RFC 4737"), ("network.duplicated", "RFC 5560"),
    ("network.path-mtu", "RFC 4821"), ("sequence.wrap", "RFC 9293"), ("sequence.old-duplicate", "RFC 7323"),
    ("congestion.growth", "RFC 5681"), ("congestion.limited-transmit", "RFC 3042"),
    ("window.closed", "RFC 9293"), ("window.probe-empty", "RFC 1122"),
    ("window.probe-byte", "RFC 9293"), ("window.reopened", "RFC 9293"),
    ("ecn.negotiated", "RFC 3168"), ("ecn.marked", "RFC 3168"), ("ecn.echo", "RFC 3168"),
    ("ecn.reduced", "RFC 3168"), ("ecn.accurate", "RFC 9768"),
    ("keepalive.probe", "RFC 9293"), ("urgent.data", "RFC 9293"),
    ("close.half", "RFC 9293"), ("close.simultaneous", "RFC 9293"), ("close.fin-retry", "RFC 9293"),
    ("capture.missed", "RFC 7011"),
  ].map { Behaviour(name: $0.0, source: $0.1) }
}

/// What a monitor should find in the sequence numbers of one direction, up to the close.
public struct ExpectedStream: Codable, Equatable, Sendable {
  /// Different payload bytes in the capture.
  public var streamBytes: Int64 = 0
  /// Payload bytes that had been captured before, and packets that hold nothing else.
  public var repeatedBytes: Int64 = 0
  public var repeatedPackets = 0
  /// Packets with new bytes from before the highest captured byte.
  public var latePackets = 0
  /// Payload bytes that later packets prove were sent, but that are not in the capture.
  public var missingBytes: Int64 = 0
}

/// The effect of a network path on one connection.
public struct ExpectedPath: Codable, Equatable, Sendable {
  public var name: String?
  public var fromClient = ExpectedStream()
  public var fromServer = ExpectedStream()
  /// Names from `NetworkPath.behaviours` that the capture shows.
  public var behaviours: [String] = []
  /// The network went away before the planned end.
  public var stoppedEarly: Bool?
}

/// Reads the captured packets of one connection as a monitor would.
struct PathTally {
  private struct Half {
    /// Captured sequence ranges after the SYN, in order and apart.
    var ranges: [(start: Int64, end: Int64)] = []
    /// Just past the highest captured number, with SYN and FIN.
    var end: Int64 = 0
    var finish: Int64?
    /// What the first FIN acknowledged.
    var finishAcknowledged: Int64 = 0
    /// Highest number that the other side acknowledged.
    var acknowledged: Int64 = 0
    var stream = ExpectedStream()
  }

  private(set) var expected: ExpectedPath
  private var halves = [Half(), Half()]
  private let first: [UInt32]
  private var names = Set<String>()

  init(_ path: NetworkPath, client: UInt32, server: UInt32) {
    expected = ExpectedPath(name: path.name)
    first = [client, server]
  }

  /// The distance from the first number, close to one that is known.
  private static func unwrap(_ value: UInt32, from first: UInt32, near known: Int64) -> Int64 {
    let place = value &- first
    return known + Int64(Int32(bitPattern: place &- UInt32(truncatingIfNeeded: known)))
  }

  mutating func note(_ step: PacketStep) {
    let side = step.fromServer ? 1 : 0
    let start = Self.unwrap(step.seq, from: first[side], near: halves[side].end)
    let syn = step.flags.contains(.syn)
    let fin = step.flags.contains(.fin)
    let end = start + Int64(step.length) + (syn ? 1 : 0) + (fin ? 1 : 0)
    for event in step.wire?.events ?? [] {
      // A repeated packet looks like any other if nothing at or after its place was captured.
      let needsPast = event.hasPrefix("retransmit.") || event.hasSuffix("-retry")
      if needsPast, start >= halves[side].end { continue }
      if event == "acknowledgment.duplicate" {
        // The first one may have been lost before the capture.
        let known = halves[1 - side].acknowledged
        guard Self.unwrap(step.ack, from: first[1 - side], near: known) == known else { continue }
      }
      names.insert(event)
    }
    if step.wire?.window == 0, !step.flags.contains(.rst) { names.insert("window.closed") }
    if syn { names.formUnion(step.wire?.optionNames ?? []) }
    let place = Int64(first[side]) + start
    if step.length > 0, place >> 32 != (place + Int64(step.length)) >> 32 { names.insert("sequence.wrap") }
    if step.flags.contains(.ack), !step.flags.contains(.rst) {
      let value = Self.unwrap(step.ack, from: first[1 - side], near: halves[1 - side].acknowledged)
      halves[1 - side].acknowledged = max(halves[1 - side].acknowledged, value)
    }
    let data = start + (syn ? 1 : 0)
    if step.length > 0 {
      let new = Self.insert(data, data + Int64(step.length), into: &halves[side].ranges)
      halves[side].stream.streamBytes += new
      halves[side].stream.repeatedBytes += Int64(step.length) - new
      if new == 0 {
        halves[side].stream.repeatedPackets += 1
      } else if start < halves[side].end, !syn {
        halves[side].stream.latePackets += 1
      }
    }
    if fin, halves[side].finish == nil {
      halves[side].finish = end - 1
      halves[side].finishAcknowledged = Self.unwrap(
        step.ack, from: first[1 - side], near: halves[1 - side].acknowledged)
    }
    if !step.flags.contains(.rst) { halves[side].end = max(halves[side].end, end) }
    if step.length > 0, end - halves[side].acknowledged > Int64(NetworkPath.growthLimit) {
      names.insert("congestion.growth")
    }
  }

  /// Returns how many bytes were new.
  private static func insert(
    _ start: Int64, _ end: Int64, into ranges: inout [(start: Int64, end: Int64)]
  ) -> Int64 {
    var low = ranges.count
    while low > 0, ranges[low - 1].end >= start { low -= 1 }
    var high = low
    var merged = (start: start, end: end)
    var known: Int64 = 0
    while high < ranges.count, ranges[high].start <= end {
      known += max(0, min(end, ranges[high].end) - max(start, ranges[high].start))
      merged = (min(merged.start, ranges[high].start), max(merged.end, ranges[high].end))
      high += 1
    }
    ranges.replaceSubrange(low..<high, with: [merged])
    return end - start - known
  }

  func finish(missed: Bool) -> ExpectedPath {
    var expected = expected
    var halves = halves
    for side in 0...1 {
      let half = halves[side]
      let last = half.finish ?? max(half.end, half.acknowledged)
      halves[side].stream.missingBytes = max(0, last - 1 - half.stream.streamBytes)
    }
    expected.fromClient = halves[0].stream
    expected.fromServer = halves[1].stream
    var names = names
    if let client = halves[0].finish, let server = halves[1].finish,
      halves[0].finishAcknowledged <= server, halves[1].finishAcknowledged <= client
    {
      names.insert("close.simultaneous")
    }
    // The evidence of other events may be among the packets that the capture left out.
    expected.behaviours = missed ? ["capture.missed"] : names.sorted()
    return expected
  }
}

extension NetworkPath {
  static let coverageName = "tcp"
  /// Twice the usual initial window. More bytes in flight prove that the sender opened its window.
  static let growthLimit = 2 * 10 * 1460
}
