import PacketCraft

/// Header values of a packet that crossed a simulated path.
struct Wire: Equatable {
  var window: UInt16
  var options: [UInt8] = []
  var identifier: UInt16
  /// The two congestion bits of the IP header.
  var ecn: UInt8 = 0
  /// Names from `NetworkPath.behaviours` that this packet shows.
  var events: [String] = []
  /// The same for the options of a SYN.
  var optionNames: [String] = []
}

/// Two TCP endpoints that react to a lossy path. The caller receives the packets that cross the
/// capture point, in time order.
///
/// Loss recovery follows RFC 6298, 5681, 6582 and 6675 with the tail loss probe and the time
/// threshold of RFC 8985. The window grows as in RFC 5681 or RFC 9438.
struct TCPSimulation {
  // MARK: Types

  private struct Packet {
    var fromServer: Bool
    var seq: Int64
    var ack: Int64
    var flags: Flags
    var message = -1
    var offset = 0
    var length = 0
    var window = 0
    var selective: [(Int64, Int64)] = []
    var stamp: UInt32 = 0
    var echo: UInt32 = 0
    var identifier: UInt16 = 0
    var capable = false
    var marked = false
    var events: [String] = []

    var space: Int64 {
      Int64(length) + (flags.contains(.syn) ? 1 : 0) + (flags.contains(.fin) ? 1 : 0)
    }
    var end: Int64 { seq + space }
  }

  /// A segment that waits for its acknowledgment.
  private struct Sent {
    var packet: Packet
    var time: UInt64
    var repeats = 0
    var delivered = false
    var lost = false
    /// Sent again since it was declared lost.
    var resent = false
  }

  private enum Mode { case open, recovery, timeout }
  private enum Clock: Int, CaseIterable { case resend, acknowledge, persist, reorder, read, keepAlive }

  private struct Endpoint {
    // Sending
    var una: Int64 = 0
    var next: Int64 = 0
    var sent: [Sent] = []
    var outbox: [(message: Int, offset: Int, segment: Int)] = []
    /// The place of each written message in the stream.
    var ends: [(end: Int64, message: Int)] = []
    var written: Int64 = 1
    var window = 10 * 1460
    var threshold = Int.max / 2
    var peerWindow = 65535
    /// Sequence and acknowledgment of the packet that set the window.
    var windowSource: (Int64, Int64) = (-1, -1)
    var duplicates = 0
    var mode = Mode.open
    var recover: Int64 = 0
    var smoothed: UInt64 = 0
    var variance: UInt64 = 0
    var timeout: UInt64 = 1_000_000
    var backoff = 0
    var probing = false
    var probed = false
    /// When the latest delivered segment was sent.
    var newest: UInt64 = 0
    var peak = 0.0
    var epoch: UInt64?
    var reducedAt: Int64 = -1
    var announceReduction = false
    var limited: Int64 = -1
    var wantsClose = false
    var closeSent = false
    var freeAt: UInt64 = 0
    var queueFreeAt: UInt64 = 0
    var identifier: UInt16
    var transmitted = 0
    var losing = false
    // Receiving
    var expected: Int64 = 0
    var pieces: [(start: Int64, end: Int64)] = []
    var newestPiece: Int64 = -1
    var repeated: (Int64, Int64)?
    var consumed: Int64 = 1
    var edge: Int64 = 0
    var pending = 0
    /// Arrivals since the last one with something new.
    var stale = 0
    /// The latest acknowledgment that was sent.
    var announced: Int64 = -1
    var recentStamp: UInt32 = 0
    var echoing = false
    var peerClosed: Int64?
    var sawClose = false
    var wasSmall = false
    var wasClosed = false
    var synchronized = false
    var established = false
    var dead = false
    var deadlines = [UInt64?](repeating: nil, count: Clock.allCases.count)
    var alarms = [UInt64?](repeating: nil, count: Clock.allCases.count)
    var probes = 0
  }

  private enum Event {
    case arrive(Packet)
    case capture(Packet)
    case alarm(Int, Clock)
    case write(Int)
    case close(Int)
    case reset(Int)
  }
  private struct Entry {
    let time: UInt64
    let order: UInt64
    let event: Event
  }

  // MARK: State

  private let conversation: Conversation
  private let path: NetworkPath
  private let roundTrip: UInt64
  private let first: [UInt32]
  private let segment: Int
  private let buffer: Int
  private let selective, timestamps, scaled, ecn, fastOpen: Bool
  private let place: NetworkPath.Place
  private var rng: FixtureRandom
  private var ends: [Endpoint]
  private var heap: [Entry] = []
  private var order: UInt64 = 0
  private var now: UInt64
  private let start: UInt64
  private var output: PacketStep?
  private var closing = false
  private var isCut = false
  /// The capture left a packet out.
  private(set) var missed = false
  /// The connection gave up before its planned end.
  private(set) var gaveUp = false

  private static let gap: UInt64 = 12
  private static let reaction: UInt64 = 20
  private static let delayedAcknowledgment: UInt64 = 40_000
  private static let shortestTimeout: UInt64 = 200_000
  /// RFC 6298, section 2.5, and the limit of Linux.
  private static let longestTimeout: UInt64 = 120_000_000
  private static let retries = 6
  /// The path never takes more copies of one segment than this, so connections complete.
  private static let mostLosses = 3

  init(
    _ conversation: Conversation, path: NetworkPath, start: UInt64, roundTrip: UInt64,
    segmentSize: Int, clientSequence: UInt32, serverSequence: UInt32, seed: UInt64
  ) {
    self.conversation = conversation
    self.path = path
    self.roundTrip = roundTrip
    self.start = start
    now = start
    first = [clientSequence, serverSequence]
    rng = FixtureRandom(seed: seed)
    selective = path.selectiveAcknowledgment ?? true
    timestamps = path.timestamps ?? false
    scaled = path.windowScale ?? true
    ecn = path.ecn ?? false
    place = path.capture ?? .client
    segment = min(segmentSize, path.segmentSize ?? segmentSize) - (timestamps ? 12 : 0)
    buffer = min(path.receiveBuffer ?? 1 << 18, scaled ? .max : 65535)
    fastOpen = path.fastOpen == true && conversation.messages.first?.fromServer == false
    ends = [
      Endpoint(identifier: UInt16(truncatingIfNeeded: rng.next())),
      Endpoint(identifier: UInt16(truncatingIfNeeded: rng.next())),
    ]
    // RFC 6928.
    for side in 0...1 { ends[side].window = min(10 * segment, max(2 * segment, 14600)) }
    open()
  }

  // MARK: Events

  mutating func next() -> PacketStep? {
    while output == nil, let entry = pop() {
      now = entry.time
      switch entry.event {
      case .capture(let packet): output = step(packet)
      case .arrive(let packet): receive(packet)
      case .alarm(let side, let clock): ring(side, clock, entry.time)
      case .write(let message): write(message)
      case .close(let side):
        ends[side].wantsClose = true
        push(side)
      case .reset(let side): reset(side)
      }
    }
    defer { output = nil }
    return output
  }

  private mutating func schedule(_ time: UInt64, _ event: Event) {
    heap.append(Entry(time: time, order: order, event: event))
    order += 1
    var child = heap.count - 1
    while child > 0, before(child, (child - 1) / 2) {
      heap.swapAt(child, (child - 1) / 2)
      child = (child - 1) / 2
    }
  }

  private func before(_ a: Int, _ b: Int) -> Bool {
    (heap[a].time, heap[a].order) < (heap[b].time, heap[b].order)
  }

  private mutating func pop() -> Entry? {
    guard let top = heap.first else { return nil }
    let last = heap.removeLast()
    guard !heap.isEmpty else { return top }
    heap[0] = last
    var parent = 0
    while true {
      var least = parent
      for child in [2 * parent + 1, 2 * parent + 2] where child < heap.count && before(child, least) {
        least = child
      }
      guard least != parent else { return top }
      heap.swapAt(parent, least)
      parent = least
    }
  }

  private mutating func set(_ side: Int, _ clock: Clock, _ time: UInt64?) {
    ends[side].deadlines[clock.rawValue] = time
    guard let time else { return }
    if let alarm = ends[side].alarms[clock.rawValue], alarm <= time { return }
    ends[side].alarms[clock.rawValue] = time
    schedule(time, .alarm(side, clock))
  }

  private mutating func ring(_ side: Int, _ clock: Clock, _ time: UInt64) {
    guard ends[side].alarms[clock.rawValue] == time else { return }
    ends[side].alarms[clock.rawValue] = nil
    guard let deadline = ends[side].deadlines[clock.rawValue], !ends[side].dead else { return }
    guard deadline <= time else { return set(side, clock, deadline) }
    ends[side].deadlines[clock.rawValue] = nil
    switch clock {
    case .resend: expire(side)
    case .acknowledge: acknowledge(side, "acknowledgment.delayed")
    case .persist: probe(side)
    case .reorder:
      findLosses(side)
      push(side)
    case .read: read(side)
    case .keepAlive: keepAlive(side)
    }
  }

  // MARK: The network

  private mutating func chance(_ percent: Double?) -> Bool {
    guard let percent, percent > 0 else { return false }
    return rng.next() % 1_000_000 < UInt64((percent * 10_000).rounded())
  }

  private mutating func isLost(_ side: Int) -> Bool {
    guard let percent = path.lossPercent, percent > 0 else { return false }
    // Two states with the wanted average loss and run length.
    let run = max(path.lossRun ?? 1, 1)
    if ends[side].losing {
      ends[side].losing = run > 1 && chance(100 - 100 / run)
    }
    if !ends[side].losing {
      let rate = percent / 100
      ends[side].losing = chance(100 * rate / (run * (1 - rate) + (run == 1 ? rate : 0)))
    }
    return ends[side].losing
  }

  private mutating func transmit(_ original: Packet, repeats: Int = 0) {
    var packet = original
    let side = packet.fromServer ? 1 : 0
    let number = ends[side].transmitted
    ends[side].transmitted += 1
    packet.identifier = ends[side].identifier
    ends[side].identifier &+= 1
    packet.window = advertise(side, packet)
    packet.stamp = UInt32(truncatingIfNeeded: (now - start) / 1000) &+ first[side] >> 3
    packet.echo = ends[side].recentStamp
    let faults = (path.faults ?? []).filter { ($0.from == .server) == packet.fromServer && $0.packet == number }
    func has(_ action: NetworkPath.Fault.Action) -> Bool { faults.contains { $0.action == action } }

    let departs = max(now, ends[side].freeAt)
    ends[side].freeAt = departs + Self.gap
    let atSender = (side == 0 && place == .client) || (side == 1 && place == .server)
    let control = packet.flags.contains(.syn) || packet.flags.contains(.fin) || packet.flags.contains(.rst)
    let hidden = has(.miss) || (!control && chance(path.captureLossPercent))
    func note(_ time: UInt64, _ packet: Packet) {
      if hidden { missed = true } else { schedule(time, .capture(packet)) }
    }
    if atSender { note(departs, packet) }

    if has(.cut) { isCut = true }
    var lost = isCut || has(.lose)
    var leaves = departs
    if let rate = path.kilobitsPerSecond, !isCut {
      let size = UInt64(packet.length + 66)
      let serial = max(1, size * 8000 / rate)
      let begins = max(departs, ends[side].queueFreeAt)
      let waiting = Int((begins - departs) / max(1, UInt64(1526) * 8000 / rate))
      let limit = path.queuePackets ?? 100
      if waiting >= limit, repeats < Self.mostLosses, !packet.flags.contains(.rst) {
        lost = true
      } else {
        ends[side].queueFreeAt = begins + serial
        if packet.capable, waiting >= max(1, limit / 2) { packet.marked = true }
      }
      leaves = begins + serial
    }
    if packet.capable, has(.mark) { packet.marked = true }
    // Loss may not stop a connection for good. A reset has no second chance.
    let random = isLost(side)
    if random, repeats < Self.mostLosses, !packet.flags.contains(.rst) { lost = true }
    // Half of the losses on the way happen before a capture point in the middle.
    let early = place == .middle && lost && !isCut && rng.next() % 2 == 0
    if !lost {
      if let fault = faults.first(where: { $0.action == .delay }) {
        leaves += fault.microseconds ?? 0
        if !atSender { packet.events.append("network.reordered") }
      } else if packet.length > 0 || packet.flags == .ack, chance(path.reorderPercent) {
        leaves += path.reorderMicroseconds ?? 1000
        if !atSender { packet.events.append("network.reordered") }
      }
    }
    if place == .middle, !lost || early { note(leaves + roundTrip / 4, packet) }
    guard !lost else { return }
    let arrives = leaves + roundTrip / 2
    if !atSender, place != .middle { note(arrives, packet) }
    schedule(arrives, .arrive(packet))
    var copy: UInt64?
    if let fault = faults.first(where: { $0.action == .duplicate }) {
      copy = fault.microseconds ?? 1
    } else if !control, chance(path.duplicatePercent) {
      copy = 1 + rng.next() % 100
    }
    if let copy {
      if !atSender {
        packet.events.append("network.duplicated")
        note(place == .middle ? leaves + roundTrip / 4 + copy : arrives + copy, packet)
      }
      schedule(arrives + copy, .arrive(packet))
    }
  }

  private func step(_ packet: Packet) -> PacketStep {
    let side = packet.fromServer ? 1 : 0
    let syn = packet.flags.contains(.syn)
    var options = [UInt8]()
    var names = [String]()
    func put(_ value: UInt32) { options += (0..<4).map { UInt8(truncatingIfNeeded: value >> (24 - 8 * $0)) } }
    func stamp() {
      options += [8, 10]
      put(packet.stamp)
      put(packet.echo)
    }
    if syn {
      options += [2, 4, UInt8(announced >> 8), UInt8(truncatingIfNeeded: announced)]
      if selective {
        options += [4, 2]
        names.append("option.sack-permitted")
      } else {
        options += [1, 1]
      }
      if timestamps {
        stamp()
        names.append("option.timestamps")
      } else {
        options += [1, 1]
      }
      if scaled {
        options += [1, 3, 3, 7]
        names.append("option.window-scale")
      }
      if fastOpen && !packet.fromServer {
        options += [34, 10] + (0..<8).map { UInt8(truncatingIfNeeded: first[0] >> ($0 % 4 * 8)) ^ UInt8($0) }
        names.append("option.fast-open")
      }
    } else if !packet.flags.contains(.rst) {
      if timestamps {
        options += [1, 1]
        stamp()
      }
      if !packet.selective.isEmpty {
        options += [1, 1, 5, UInt8(2 + 8 * packet.selective.count)]
        for (from, to) in packet.selective {
          put(number(from, 1 - side))
          put(number(to, 1 - side))
        }
      }
    }
    while options.count % 4 != 0 { options.append(1) }
    var step = PacketStep(time: now, fromServer: packet.fromServer)
    step.seq = number(packet.seq, side)
    step.ack = packet.flags.contains(.ack) ? number(packet.ack, 1 - side) : 0
    // A host that refuses has no sequence number of its own.
    if packet.fromServer, conversation.ending == .refused { step.seq = 0 }
    step.flags = packet.flags
    step.message = packet.message
    step.offset = packet.offset
    step.length = packet.length
    var events = packet.events
    if packet.marked { events.append("ecn.marked") }
    step.wire = Wire(
      window: UInt16(clamping: syn || !scaled ? packet.window : packet.window >> 7), options: options,
      identifier: packet.identifier, ecn: packet.marked ? 3 : packet.capable ? 2 : 0, events: events,
      optionNames: names)
    return step
  }

  private var announced: Int { segment + (timestamps ? 12 : 0) }

  private func number(_ place: Int64, _ side: Int) -> UInt32 {
    first[side] &+ UInt32(truncatingIfNeeded: place)
  }

  // MARK: Sending

  private mutating func open() {
    var packet = Packet(fromServer: false, seq: 0, ack: 0, flags: .syn)
    if ecn { packet.flags.formUnion([.ece, .cwr]) }
    if fastOpen {
      let message = conversation.messages[0]
      let wanted = message.segments.first ?? segment
      packet.message = 0
      // A SYN has long options, so it holds a little less.
      packet.length = min(message.content.count, wanted, segment - 40)
      enqueue(0)
      ends[0].outbox[0].offset = packet.length
      if packet.length == message.content.count { ends[0].outbox.removeFirst() }
      afterWriting(0)
    }
    sendTracked(packet)
  }

  /// Sends a segment that needs an acknowledgment.
  private mutating func sendTracked(_ packet: Packet) {
    let side = packet.fromServer ? 1 : 0
    var packet = packet
    if ends[side].synchronized { packet.ack = ends[side].expected }
    ends[side].next = max(ends[side].next, packet.end)
    ends[side].sent.append(Sent(packet: packet, time: now))
    transmit(decorated(packet, side))
    armResend(side)
  }

  /// Adds what every packet of an open connection carries, and settles the delayed acknowledgment.
  private mutating func decorated(_ original: Packet, _ side: Int) -> Packet {
    var packet = original
    if ends[side].synchronized {
      packet.flags.insert(.ack)
      packet.ack = ends[side].expected
      ends[side].pending = 0
      ends[side].announced = packet.ack
      ends[side].deadlines[Clock.acknowledge.rawValue] = nil
      if ends[side].echoing && !packet.flags.contains(.syn) {
        packet.flags.insert(.ece)
        packet.events.append("ecn.echo")
      }
    }
    if ecn && packet.length > 0 && !packet.flags.contains(.syn) {
      // RFC 3168 forbids the mark on retransmissions.
      packet.capable = !packet.events.contains { $0.hasPrefix("retransmit.") }
      if ends[side].announceReduction {
        ends[side].announceReduction = false
        packet.flags.insert(.cwr)
        packet.events.append("ecn.reduced")
      }
    }
    if selective, !packet.flags.contains(.syn), packet.length == 0 {
      packet.selective = blocks(side)
      if ends[side].repeated != nil { packet.events.append("acknowledgment.duplicate-data") }
      if packet.selective.count > (ends[side].repeated == nil ? 0 : 1) {
        packet.events.append("acknowledgment.selective")
      }
    }
    ends[side].repeated = nil
    if let interval = path.keepAliveMicroseconds, side == 0, ends[0].established {
      set(0, .keepAlive, now + interval)
    }
    return packet
  }

  private func blocks(_ side: Int) -> [(Int64, Int64)] {
    var result = [(Int64, Int64)]()
    if let repeated = ends[side].repeated { result.append(repeated) }
    let limit = timestamps ? 3 : 4
    // The block with the latest arrival comes first.
    let pieces = ends[side].pieces
    let recent = pieces.first { $0.start <= ends[side].newestPiece && ends[side].newestPiece < $0.end }
    if let recent { result.append((recent.start, recent.end)) }
    for piece in pieces.reversed() where result.count < limit && piece.start != recent?.start {
      result.append((piece.start, piece.end))
    }
    return Array(result.prefix(limit))
  }

  private mutating func acknowledge(_ side: Int, _ event: String? = nil) {
    guard ends[side].synchronized, !ends[side].dead else { return }
    var packet = Packet(fromServer: side == 1, seq: ends[side].next, ack: 0, flags: .ack)
    if let event { packet.events = [event] }
    // Answers to repeated segments get through in the end, like the segments themselves.
    transmit(decorated(packet, side), repeats: ends[side].stale)
  }

  private mutating func reset(_ side: Int) {
    var packet = Packet(fromServer: side == 1, seq: ends[side].next, ack: ends[side].expected, flags: [.rst, .ack])
    packet.events = []
    transmit(packet)
    kill(side)
  }

  private mutating func kill(_ side: Int) {
    ends[side].dead = true
    ends[side].deadlines = ends[side].deadlines.map { _ in nil }
  }

  private mutating func resend(_ side: Int, _ index: Int, _ event: String?) {
    ends[side].sent[index].repeats += 1
    ends[side].sent[index].resent = true
    ends[side].sent[index].time = now
    var packet = ends[side].sent[index].packet
    if packet.flags.contains(.syn) {
      packet.events = [packet.fromServer ? "handshake.syn-ack-retry" : "handshake.syn-retry"]
    } else {
      packet.events = [event].compactMap { $0 }
      if packet.flags.contains(.fin) { packet.events.append("close.fin-retry") }
      if ends[side].backoff > 1 { packet.events.append("retransmit.backoff") }
      if ends[1 - side].expected >= packet.end { packet.events.append("retransmit.needless") }
    }
    transmit(decorated(packet, side), repeats: ends[side].sent[index].repeats)
  }

  /// Bytes that the sender believes to be on the way.
  private func inFlight(_ side: Int) -> Int {
    var total: Int64 = 0
    for item in ends[side].sent where !item.delivered && (!item.lost || item.resent) {
      total += item.packet.space
    }
    if !selective { total -= Int64(ends[side].duplicates * segment) }
    return Int(max(0, total))
  }

  /// Sends what the windows allow, lost segments first.
  private mutating func push(_ side: Int) {
    guard ends[side].established || side == 0 && ends[0].una > 0, !ends[side].dead else { return }
    var flight = inFlight(side)
    for index in ends[side].sent.indices {
      let item = ends[side].sent[index]
      guard item.lost, !item.resent, !item.delivered else { continue }
      guard flight == 0 || flight + segment <= ends[side].window || index == 0 else { break }
      let event =
        switch ends[side].mode {
        case .timeout: "retransmit.timeout"
        case .recovery where index == 0 && ends[side].duplicates >= 2 && item.repeats == 0:
          "retransmit.fast"
        case .recovery where !selective: "retransmit.partial"
        default: "retransmit.selective"
        }
      resend(side, index, event)
      flight += Int(item.packet.space)
      armResend(side)
    }
    while let item = ends[side].outbox.first {
      let message = conversation.messages[item.message]
      let left = message.content.count - item.offset
      let wanted = item.segment < message.segments.count ? message.segments[item.segment] : segment
      let size = min(left, max(1, min(wanted, segment)))
      let outstanding = Int(ends[side].next - ends[side].una)
      if outstanding + size > ends[side].peerWindow {
        // Without anything on the way, only the reader can continue the connection.
        if outstanding == 0, ends[side].deadlines[Clock.persist.rawValue] == nil {
          set(side, .persist, now + min(ends[side].timeout << min(ends[side].probes, 6), Self.longestTimeout))
        }
        break
      }
      // RFC 3042 lets one new segment out for each of the first two duplicates.
      let extra = ends[side].mode == .open && ends[side].duplicates < 3 ? ends[side].duplicates * segment : 0
      let base = !selective && ends[side].mode == .open ? inFlight(side) + ends[side].duplicates * segment : flight
      guard base == 0 || base + size <= ends[side].window + extra else { break }
      var packet = Packet(
        fromServer: side == 1, seq: ends[side].next, ack: 0, flags: size == left ? [.psh, .ack] : .ack,
        message: item.message, offset: item.offset, length: size)
      if extra > 0, base + size > ends[side].window { packet.events = ["congestion.limited-transmit"] }
      if size == left {
        ends[side].outbox.removeFirst()
      } else {
        ends[side].outbox[0].offset += size
        ends[side].outbox[0].segment += 1
      }
      if ends[side].sent.isEmpty { ends[side].probed = false }
      ends[side].probes = 0
      ends[side].deadlines[Clock.persist.rawValue] = nil
      sendTracked(packet)
      flight += size
    }
    if ends[side].wantsClose, !ends[side].closeSent, ends[side].outbox.isEmpty {
      ends[side].closeSent = true
      var packet = Packet(fromServer: side == 1, seq: ends[side].next, ack: 0, flags: [.fin, .ack])
      if path.closing == .half, side == 0, !ends[0].sawClose, closing == false { packet.events = ["close.half"] }
      sendTracked(packet)
    }
  }

  private mutating func armResend(_ side: Int) {
    guard ends[side].sent.contains(where: { !$0.delivered }) else {
      ends[side].deadlines[Clock.resend.rawValue] = nil
      return
    }
    let timeout = min(ends[side].timeout << min(ends[side].backoff, 8), Self.longestTimeout)
    ends[side].probing = false
    if selective, ends[side].mode == .open, !ends[side].probed, ends[side].smoothed > 0,
      ends[side].backoff == 0, ends[side].sent.allSatisfy({ !$0.packet.flags.contains(.syn) })
    {
      // RFC 8985, section 7.2.
      let single = ends[side].next - ends[side].una <= Int64(segment)
      let wait = max(2 * ends[side].smoothed, 10_000) + (single ? Self.shortestTimeout : 0)
      if wait < timeout {
        ends[side].probing = true
        set(side, .resend, now + wait)
        return
      }
    }
    set(side, .resend, now + timeout)
  }

  private mutating func expire(_ side: Int) {
    guard let last = ends[side].sent.lastIndex(where: { !$0.delivered }) else { return }
    if ends[side].probing {
      ends[side].probed = true
      resend(side, last, "retransmit.probe")
      // A probe replaces nothing, so the segment is still only once on the way.
      armResend(side)
      return
    }
    guard ends[side].backoff < Self.retries else {
      gaveUp = true
      kill(side)
      return
    }
    if ends[side].mode != .timeout {
      shrink(side)
      ends[side].mode = .timeout
      ends[side].recover = ends[side].next
    }
    ends[side].window = segment
    ends[side].backoff += 1
    ends[side].duplicates = 0
    for index in ends[side].sent.indices where !ends[side].sent[index].delivered {
      ends[side].sent[index].lost = true
      ends[side].sent[index].resent = false
    }
    if ends[side].established || (side == 0 && ends[0].una > 0) {
      push(side)
    } else {
      resend(side, 0, nil)
      armResend(side)
    }
  }

  private mutating func probe(_ side: Int) {
    guard let item = ends[side].outbox.first, ends[side].sent.isEmpty else { return }
    let left = conversation.messages[item.message].content.count - item.offset
    if ends[side].peerWindow > 0 {
      // RFC 9293 section 3.8.6.2.1 sends a small segment when the window stays small.
      let size = min(ends[side].peerWindow, left, segment)
      let packet = Packet(
        fromServer: side == 1, seq: ends[side].next, ack: 0, flags: size == left ? [.psh, .ack] : .ack,
        message: item.message, offset: item.offset, length: size)
      if size == left { ends[side].outbox.removeFirst() } else { ends[side].outbox[0].offset += size }
      return sendTracked(packet)
    }
    ends[side].probes += 1
    var packet = Packet(fromServer: side == 1, seq: ends[side].next - 1, ack: 0, flags: .ack)
    if path.windowProbe == .byte {
      packet.seq += 1
      packet.message = item.message
      packet.offset = item.offset
      packet.length = 1
      packet.events = ["window.probe-byte"]
    } else {
      packet.events = ["window.probe-empty"]
    }
    transmit(decorated(packet, side))
    set(side, .persist, now + min(ends[side].timeout << min(ends[side].probes, 6), Self.longestTimeout))
  }

  private mutating func keepAlive(_ side: Int) {
    guard !closing, ends[side].sent.isEmpty, ends[side].outbox.isEmpty, !ends[side].closeSent else { return }
    var packet = Packet(fromServer: side == 1, seq: ends[side].next - 1, ack: 0, flags: .ack)
    packet.events = ["keepalive.probe"]
    transmit(decorated(packet, side))
  }

  // MARK: Congestion control

  private mutating func shrink(_ side: Int) {
    let flight = max(inFlight(side), Int(ends[side].next - ends[side].una) / 2)
    let window = min(ends[side].window, max(flight, segment))
    ends[side].peak = Double(window) / Double(segment)
    ends[side].epoch = nil
    ends[side].threshold = max(path.congestion == .reno ? window / 2 : window * 7 / 10, 2 * segment)
    ends[side].window = ends[side].threshold
  }

  private mutating func grow(_ side: Int, by bytes: Int) {
    if ends[side].window < ends[side].threshold {
      ends[side].window += min(bytes, 2 * segment)
      return
    }
    guard path.congestion != .reno else {
      ends[side].window += max(1, segment * min(bytes, segment) / ends[side].window)
      return
    }
    // RFC 9438 in segments and seconds. Only basic operations keep the result equal everywhere.
    let epoch = ends[side].epoch ?? now
    ends[side].epoch = epoch
    let seconds = Double(now - epoch + ends[side].smoothed) / 1e6
    let window = Double(ends[side].window) / Double(segment)
    let peak = max(ends[side].peak, 1)
    let distance = seconds - Self.cubeRoot(peak * 0.3 / 0.4)
    let cubic = 0.4 * distance * distance * distance + peak
    let trip = Double(max(ends[side].smoothed, 1)) / 1e6
    let friendly = peak * 0.7 + 3 * 0.3 / 1.7 * (seconds / trip)
    let target = min(max(cubic, friendly), 1.5 * window)
    if target > window {
      ends[side].window += max(1, Int((target - window) / window * Double(min(bytes, segment))))
    }
  }

  private static func cubeRoot(_ value: Double) -> Double {
    var root = max(value, 1)
    for _ in 0..<40 { root = (2 * root + value / (root * root)) / 3 }
    return root
  }

  private mutating func measure(_ side: Int, _ sample: UInt64) {
    let sample = max(sample, 1)
    if ends[side].smoothed == 0 {
      ends[side].smoothed = sample
      ends[side].variance = sample / 2
    } else {
      let smoothed = ends[side].smoothed
      let distance = smoothed > sample ? smoothed - sample : sample - smoothed
      ends[side].variance = (3 * ends[side].variance + distance) / 4
      ends[side].smoothed = (7 * smoothed + sample) / 8
    }
    ends[side].timeout = max(Self.shortestTimeout, ends[side].smoothed + 4 * ends[side].variance)
  }

  // MARK: Receiving

  private mutating func receive(_ packet: Packet) {
    let side = packet.fromServer ? 0 : 1
    guard !ends[side].dead else { return }
    now += 1
    if packet.flags.contains(.rst) { return kill(side) }
    if packet.flags.contains(.syn) {
      synchronize(side, packet)
      return
    }
    guard ends[side].synchronized else { return }
    if packet.stamp != 0, packet.seq <= ends[side].expected { ends[side].recentStamp = packet.stamp }
    takeAcknowledgment(side, packet)
    if side == 1, !ends[1].established, packet.ack >= 1 {
      ends[1].established = true
      begin(1)
    }
    take(side, packet)
    push(side)
  }

  private mutating func synchronize(_ side: Int, _ packet: Packet) {
    if side == 1 {
      switch conversation.ending {
      case .unanswered: return
      case .refused:
        transmit(Packet(fromServer: true, seq: 0, ack: packet.end, flags: [.rst, .ack]))
        return
      default: break
      }
    }
    guard !ends[side].synchronized else {
      // The other side did not see the answer.
      if side == 0 {
        acknowledge(0)
      } else if !ends[1].established, !ends[1].sent.isEmpty {
        resend(1, 0, nil)
        armResend(1)
      }
      return
    }
    ends[side].synchronized = true
    ends[side].expected = 1
    ends[side].recentStamp = packet.stamp
    ends[side].peerWindow = packet.window
    if side == 1 {
      if packet.length > 0 {
        ends[1].expected = packet.end
        consume(1)
      }
      var answer = Packet(fromServer: true, seq: 0, ack: 0, flags: [.syn, .ack])
      if ecn { answer.flags.insert(.ece) }
      sendTracked(answer)
    } else {
      takeAcknowledgment(0, packet)
      ends[0].established = true
      var answer = Packet(fromServer: false, seq: ends[0].next, ack: 0, flags: .ack)
      if ecn { answer.events = ["ecn.negotiated"] }
      now += Self.reaction
      transmit(decorated(answer, 0))
      begin(0)
      push(0)
    }
  }

  private mutating func takeAcknowledgment(_ side: Int, _ packet: Packet) {
    guard packet.flags.contains(.ack), packet.ack <= ends[side].next else { return }
    let old = ends[side].una
    let changed = packet.window != ends[side].peerWindow
    if packet.ack >= old, (packet.seq, packet.ack) >= ends[side].windowSource {
      ends[side].peerWindow = packet.window
      ends[side].windowSource = (packet.seq, packet.ack)
      if changed, ends[side].deadlines[Clock.persist.rawValue] != nil, packet.window >= segment {
        ends[side].deadlines[Clock.persist.rawValue] = nil
        ends[side].probes = 0
      }
    }
    if ecn, packet.flags.contains(.ece), !packet.flags.contains(.syn), packet.ack > ends[side].reducedAt {
      shrink(side)
      ends[side].reducedAt = ends[side].next
      ends[side].announceReduction = true
    }
    var progress = false
    if selective {
      for (from, to) in packet.selective where to > packet.ack {
        for index in ends[side].sent.indices
        where !ends[side].sent[index].delivered && ends[side].sent[index].packet.seq >= from
          && ends[side].sent[index].packet.end <= to
        {
          ends[side].sent[index].delivered = true
          ends[side].newest = max(ends[side].newest, ends[side].sent[index].time)
          progress = true
        }
      }
    }
    if packet.ack > old {
      var covered = 0
      var sample: UInt64?
      while covered < ends[side].sent.count, ends[side].sent[covered].packet.end <= packet.ack {
        let item = ends[side].sent[covered]
        // RFC 6298 rejects samples of repeated segments, unless timestamps tell them apart.
        if item.repeats == 0, !item.delivered { sample = now - item.time }
        ends[side].newest = max(ends[side].newest, item.repeats == 0 ? item.time : 0)
        covered += 1
      }
      ends[side].sent.removeFirst(covered)
      ends[side].una = packet.ack
      ends[side].duplicates = 0
      ends[side].backoff = 0
      ends[side].probed = false
      if let sample { measure(side, sample) }
      if ends[side].mode != .open, packet.ack >= ends[side].recover {
        if ends[side].mode == .recovery { ends[side].window = ends[side].threshold }
        ends[side].mode = .open
      }
      if ends[side].mode == .recovery {
        // RFC 6582: the first segment after a partial acknowledgment is missing too.
        if !selective, !ends[side].sent.isEmpty {
          ends[side].sent[0].lost = true
          ends[side].sent[0].resent = false
        }
      } else {
        grow(side, by: Int(packet.ack - old))
      }
      findLosses(side)
      armResend(side)
    } else if packet.ack == old, packet.space == 0, !changed || progress, !ends[side].sent.isEmpty,
      ends[side].established
    {
      ends[side].duplicates += 1
      findLosses(side)
    }
  }

  /// Declares segments lost, and starts a recovery if there are new ones.
  private mutating func findLosses(_ side: Int) {
    guard ends[side].mode != .timeout else { return }
    var found = false
    if ends[side].duplicates >= 3, ends[side].mode == .open, let item = ends[side].sent.first, !item.delivered {
      ends[side].sent[0].lost = true
      ends[side].sent[0].resent = false
      found = true
    }
    if selective {
      var above = 0
      var wait: UInt64?
      let window = ends[side].smoothed * 5 / 4 + 1000
      for index in ends[side].sent.indices.reversed() {
        let item = ends[side].sent[index]
        if item.delivered {
          above += 1
          continue
        }
        guard above > 0, !item.lost || item.resent else { continue }
        if above >= 3, item.repeats == 0 {
          ends[side].sent[index].lost = true
          found = true
        } else if item.time < ends[side].newest {
          if now >= item.time + window {
            ends[side].sent[index].lost = true
            ends[side].sent[index].resent = false
            found = true
          } else {
            wait = min(wait ?? .max, item.time + window)
          }
        }
      }
      if let wait { set(side, .reorder, wait) }
    }
    if found, ends[side].mode == .open {
      let duplicates = ends[side].duplicates
      shrink(side)
      ends[side].duplicates = duplicates
      ends[side].mode = .recovery
      ends[side].recover = ends[side].next
    }
  }

  private mutating func take(_ side: Int, _ packet: Packet) {
    if packet.marked { ends[side].echoing = true }
    if packet.flags.contains(.cwr) { ends[side].echoing = false }
    let expected = ends[side].expected
    guard packet.space > 0 else {
      if packet.seq < expected { acknowledge(side) }
      return
    }
    if packet.end <= expected {
      ends[side].repeated = (packet.seq, packet.end)
      ends[side].stale += 1
      return acknowledge(side)
    }
    // Nothing fits into a closed window.
    guard packet.seq < max(ends[side].edge, expected + (packet.length == 0 ? 1 : 0)) else {
      return acknowledge(side)
    }
    if packet.flags.contains(.fin) { ends[side].peerClosed = packet.end - 1 }
    if packet.seq > expected {
      if let known = ends[side].pieces.first(where: { $0.start <= packet.seq && packet.end <= $0.end }) {
        ends[side].repeated = (packet.seq, packet.end)
        _ = known
      }
      merge(side, packet.seq, packet.end)
      ends[side].newestPiece = packet.seq
      return acknowledge(side, ends[side].announced == expected ? "acknowledgment.duplicate" : nil)
    }
    let hadPieces = !ends[side].pieces.isEmpty
    merge(side, packet.seq, packet.end)
    ends[side].expected = ends[side].pieces.removeFirst().end
    ends[side].stale = 0
    consume(side)
    ends[side].pending += 1
    let closed = ends[side].peerClosed.map { ends[side].expected > $0 } ?? false
    if hadPieces || ends[side].pending >= 2 || closed {
      acknowledge(side)
    } else {
      set(side, .acknowledge, now + Self.delayedAcknowledgment)
    }
    if closed, !ends[side].sawClose {
      ends[side].sawClose = true
      peerHasClosed(side)
    }
  }

  private mutating func merge(_ side: Int, _ start: Int64, _ end: Int64) {
    var merged = (start: start, end: end)
    ends[side].pieces.removeAll { piece in
      guard piece.start <= merged.end, merged.start <= piece.end else { return false }
      merged = (min(piece.start, merged.start), max(piece.end, merged.end))
      return true
    }
    let index = ends[side].pieces.firstIndex { $0.start > merged.start } ?? ends[side].pieces.endIndex
    ends[side].pieces.insert(merged, at: index)
  }

  /// The window that a packet announces. Its right edge never moves back.
  private mutating func advertise(_ side: Int, _ packet: Packet) -> Int {
    guard ends[side].synchronized || packet.flags.contains(.syn) else { return 0 }
    let expected = ends[side].expected
    var free = max(0, buffer - Int(max(0, expected - ends[side].consumed)))
    // RFC 9293 section 3.8.6.2.2 avoids small windows.
    if free < min(segment, buffer / 2) { free = 0 }
    let edge = max(ends[side].edge, expected + Int64(free))
    var window = Int(edge - expected)
    if packet.flags.contains(.syn) {
      window = min(window, 65535)
    } else if scaled {
      // Values are rounded up so that the edge stays.
      window = min((window + 127) >> 7, 65535) << 7
    }
    window = min(window, scaled ? 65535 << 7 : 65535)
    ends[side].edge = max(ends[side].edge, expected + Int64(window))
    if window < min(segment, buffer / 2) { ends[side].wasSmall = true }
    ends[side].wasClosed = window == 0
    return window
  }

  /// Hands bytes to the application, at once or at its own pace.
  private mutating func consume(_ side: Int) {
    guard let rate = path.readKilobitsPerSecond else {
      ends[side].consumed = ends[side].expected
      deliver(side)
      return
    }
    guard ends[side].deadlines[Clock.read.rawValue] == nil else { return }
    let waiting = min(ends[side].expected - ends[side].consumed, Int64(max(1460, buffer / 2)))
    if waiting > 0 { set(side, .read, now + max(1, UInt64(waiting) * 8000 / rate)) }
  }

  private mutating func read(_ side: Int) {
    let size = min(ends[side].expected - ends[side].consumed, Int64(max(1460, buffer / 2)))
    ends[side].consumed += size
    deliver(side)
    if ends[side].wasSmall, buffer - Int(ends[side].expected - ends[side].consumed) >= min(2 * segment, buffer / 2) {
      ends[side].wasSmall = false
      acknowledge(side, ends[side].wasClosed ? "window.reopened" : nil)
    }
    consume(side)
  }

  // MARK: The applications

  private mutating func begin(_ side: Int) {
    guard let message = conversation.messages.first else {
      if side == (closesFromServer ? 1 : 0) { finish(side) }
      return
    }
    if fastOpen { return }
    if (message.fromServer ? 1 : 0) == side {
      schedule(now + Self.reaction + message.pauseMicroseconds, .write(0))
    }
  }

  private mutating func enqueue(_ message: Int) {
    let side = conversation.messages[message].fromServer ? 1 : 0
    ends[side].outbox.append((message, 0, 0))
    ends[side].written += Int64(conversation.messages[message].content.count)
    ends[side].ends.append((ends[side].written, message))
  }

  private mutating func write(_ message: Int) {
    let side = conversation.messages[message].fromServer ? 1 : 0
    guard !ends[side].dead else { return }
    enqueue(message)
    push(side)
    afterWriting(message)
  }

  private mutating func afterWriting(_ message: Int) {
    let side = conversation.messages[message].fromServer
    let next = message + 1
    if next < conversation.messages.count, conversation.messages[next].fromServer == side {
      schedule(now + Self.gap + conversation.messages[next].pauseMicroseconds, .write(next))
    }
    if path.closing == .half, !side, !closesFromServer, conversation.ending == .closed,
      !conversation.messages[next...].contains(where: { !$0.fromServer })
    {
      schedule(now + Self.reaction, .close(0))
    }
  }

  /// Tells the reader about messages that have arrived in full.
  private mutating func deliver(_ side: Int) {
    while let entry = ends[1 - side].ends.first, entry.end <= ends[side].consumed {
      ends[1 - side].ends.removeFirst()
      let next = entry.message + 1
      if next == conversation.messages.count {
        completed()
      } else if conversation.messages[next].fromServer == (side == 1) {
        schedule(now + Self.reaction + conversation.messages[next].pauseMicroseconds, .write(next))
      }
    }
  }

  private var closesFromServer: Bool {
    conversation.ending == .closedByServer || conversation.ending == .resetByServer
  }

  /// Both applications have everything.
  private mutating func completed() { finish(closesFromServer ? 1 : 0) }

  private mutating func finish(_ side: Int) {
    guard !closing else { return }
    closing = true
    let time = now + Self.reaction
    switch conversation.ending {
    case .closed, .closedByServer:
      if path.closing == .simultaneous {
        schedule(time, .close(side))
        schedule(time + 1, .close(1 - side))
      } else if path.closing == .half, side == 0, conversation.messages.contains(where: { !$0.fromServer }) {
        schedule(time, .close(1))
      } else {
        // The news needs a moment to reach the side that closes.
        schedule(time + roundTrip / 2, .close(side))
      }
    case .reset, .resetByServer: schedule(time + roundTrip / 2 + Self.delayedAcknowledgment, .reset(side))
    case .abandoned, .refused, .unanswered: break
    }
  }

  private mutating func peerHasClosed(_ side: Int) {
    guard !ends[side].closeSent, path.closing != .half || side == 0 || closing else { return }
    schedule(now + Self.reaction, .close(side))
  }
}
