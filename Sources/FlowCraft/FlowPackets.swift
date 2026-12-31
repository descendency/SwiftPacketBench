import Foundation
import PacketCraft

/// One planned packet. Its payload stays in the conversation until it is written.
struct PacketStep: Equatable {
  var time: UInt64
  var fromServer: Bool
  var seq: UInt32 = 0
  var ack: UInt32 = 0
  var flags: Flags = []
  var message = -1
  var offset = 0
  var length = 0
  /// Position of a `FrameChange`, for edited packets.
  var change = -1
  /// Header values from a simulated path.
  var wire: Wire?

  static func == (a: Self, b: Self) -> Bool {
    a.time == b.time && a.fromServer == b.fromServer && a.seq == b.seq && a.ack == b.ack
      && a.flags.rawValue == b.flags.rawValue && a.message == b.message && a.offset == b.offset
      && a.length == b.length && a.change == b.change && a.wire == b.wire
  }
}

/// Turns a conversation into packets, a round trip at a time. Without a path, nothing is lost and the
/// capture point is at the client.
struct FlowPackets {
  let conversation: Conversation
  private let roundTrip: UInt64
  private let segmentSize: Int
  private var time: UInt64
  private var queue: [PacketStep] = []
  private var head = 0
  private var clientNext: UInt32
  private var serverNext: UInt32
  private var stage = Stage.opening
  private var simulation: TCPSimulation?
  /// A simulated capture left out a packet.
  var missed: Bool { simulation?.missed ?? wasMissed }
  /// A simulated connection stopped before its planned end.
  var gaveUp: Bool { simulation?.gaveUp ?? didGiveUp }
  private var wasMissed = false
  private var didGiveUp = false
  private enum Stage {
    case opening
    case message(Int, sent: Int, segment: Int)
    case closing, finished
  }

  /// Full segments per round trip without a path.
  static let window = 32
  private static let segmentGap: UInt64 = 12
  private static let keepAlive = Conversation.longestQuiet
  private static let turnaround: UInt64 = 20
  /// A receiver with nothing to send acknowledges after this long.
  private static let delayedAcknowledgment: UInt64 = 40_000

  init(
    _ conversation: Conversation, start: UInt64, roundTrip: UInt64, segmentSize: Int,
    clientSequence: UInt32, serverSequence: UInt32, path: NetworkPath? = nil, seed: UInt64 = 0
  ) {
    self.conversation = conversation
    self.roundTrip = roundTrip
    self.segmentSize = segmentSize
    time = start
    clientNext = clientSequence
    serverNext = serverSequence
    if let path, conversation.transport == .tcp {
      simulation = TCPSimulation(
        conversation, path: path, start: start, roundTrip: roundTrip, segmentSize: segmentSize,
        clientSequence: clientSequence, serverSequence: serverSequence, seed: seed)
    }
  }

  /// A fixed list of packets, for scripted connections with edits.
  init(_ conversation: Conversation, steps: [PacketStep], from source: FlowPackets) {
    self.init(
      conversation, start: 0, roundTrip: 0, segmentSize: 1, clientSequence: 0, serverSequence: 0)
    queue = steps
    stage = .finished
    wasMissed = source.missed
    didGiveUp = source.gaveUp
  }

  mutating func next() -> PacketStep? {
    if simulation != nil { return simulation!.next() }
    while head == queue.count {
      queue.removeAll(keepingCapacity: true)
      head = 0
      if case .finished = stage { return nil }
      refill()
    }
    defer { head += 1 }
    return queue[head]
  }

  private mutating func send(
    _ fromServer: Bool, _ flags: Flags, message: Int = -1, offset: Int = 0, length: Int = 0
  ) {
    queue.append(
      PacketStep(
        time: time, fromServer: fromServer, seq: fromServer ? serverNext : clientNext,
        ack: flags.contains(.ack) ? (fromServer ? clientNext : serverNext) : 0, flags: flags,
        message: message, offset: offset, length: length))
    let used = UInt32(length) + (flags.contains(.syn) || flags.contains(.fin) ? 1 : 0)
    if fromServer { serverNext &+= used } else { clientNext &+= used }
  }

  private mutating func refill() {
    guard conversation.transport == .tcp else {
      sendDatagrams()
      return
    }
    switch stage {
    case .opening: open()
    case .message(let index, let sent, let segment): sendWindow(index, sent, segment)
    case .closing: close()
    case .finished: break
    }
  }

  private mutating func sendDatagrams() {
    // Datagrams are short, so the whole conversation fits in the queue.
    for (index, message) in conversation.messages.enumerated() {
      wait(before: index)
      send(message.fromServer, [], message: index, length: message.content.count)
    }
    stage = .finished
  }

  private mutating func wait(before index: Int) {
    let message = conversation.messages[index]
    if index > 0 {
      let turned = conversation.messages[index - 1].fromServer != message.fromServer
      time += turned ? (message.fromServer ? roundTrip : Self.turnaround) : Self.segmentGap
    } else if message.fromServer {
      time += roundTrip
    }
    time += message.pauseMicroseconds
  }

  private mutating func open() {
    let first = clientNext
    send(false, .syn)
    switch conversation.ending {
    case .unanswered:
      // RFC 6298 retries after one second and doubles the wait.
      for delay: UInt64 in [1_000_000, 2_000_000] {
        time += delay
        clientNext = first
        send(false, .syn)
      }
      stage = .finished
    case .refused:
      time += roundTrip
      serverNext = 0
      send(true, [.rst, .ack])
      stage = .finished
    default:
      time += roundTrip
      send(true, [.syn, .ack])
      time += Self.turnaround
      send(false, .ack)
      stage = conversation.messages.isEmpty ? .closing : .message(0, sent: 0, segment: 0)
    }
  }

  private mutating func sendWindow(_ index: Int, _ start: Int, _ firstSegment: Int) {
    let message = conversation.messages[index]
    let total = message.content.count
    if start == 0 {
      rest(before: index)
      wait(before: index)
    } else {
      time += roundTrip
    }
    var sent = start
    var segment = firstSegment
    var acknowledgments = [UInt32]()
    var unacknowledged = 0
    for _ in 0..<Self.window where sent < total {
      let wanted = segment < message.segments.count ? message.segments[segment] : segmentSize
      let size = min(total - sent, max(1, min(wanted, segmentSize)))
      segment += 1
      let last = sent + size == total
      send(
        message.fromServer, last ? [.psh, .ack] : .ack, message: index, offset: sent, length: size)
      sent += size
      time += Self.segmentGap
      unacknowledged += 1
      if unacknowledged == 2 || (last && needsAcknowledgment(after: index)) {
        unacknowledged = 0
        if message.fromServer {
          send(false, .ack)
          time += 1
        } else {
          acknowledgments.append(clientNext)
        }
      }
    }
    if !acknowledgments.isEmpty {
      // Server acknowledgments reach the capture point one round trip later.
      time += roundTrip
      for number in acknowledgments {
        send(true, .ack)
        queue[queue.count - 1].ack = number
        time += 1
      }
    }
    if sent < total {
      stage = .message(index, sent: sent, segment: segment)
    } else {
      stage =
        index + 1 < conversation.messages.count
        ? .message(index + 1, sent: 0, segment: 0) : .closing
    }
  }

  /// Whether the receiver cannot acknowledge with its own next message.
  private func needsAcknowledgment(after index: Int) -> Bool {
    guard index + 1 < conversation.messages.count else { return true }
    let next = conversation.messages[index + 1]
    return next.fromServer != conversation.messages[index].fromServer
      && next.pauseMicroseconds + (conversation.idleBefore == index + 1 ? conversation.idle : 0)
        > Self.delayedAcknowledgment
  }

  /// Waits, and sends a keep-alive probe (RFC 9293 section 3.8.4) as often as browsers do.
  private mutating func rest(before index: Int) {
    guard conversation.idle > 0, conversation.idleBefore == index else { return }
    var left = conversation.idle
    while left > Self.keepAlive {
      time += Self.keepAlive
      left -= Self.keepAlive
      send(false, .ack)
      queue[queue.count - 1].seq = clientNext &- 1
      guard left > roundTrip else { continue }
      time += roundTrip
      left -= roundTrip
      send(true, .ack)
    }
    time += left
  }

  private mutating func close() {
    rest(before: conversation.messages.count)
    time += Self.turnaround
    switch conversation.ending {
    case .closed, .closedByServer:
      let server = conversation.ending == .closedByServer
      if server { time += roundTrip }
      send(server, [.fin, .ack])
      time += server ? Self.turnaround : roundTrip
      send(!server, [.fin, .ack])
      time += server ? roundTrip : Self.turnaround
      send(server, .ack)
    case .reset: send(false, [.rst, .ack])
    case .resetByServer:
      time += roundTrip
      send(true, [.rst, .ack])
    case .abandoned, .refused, .unanswered: break
    }
    stage = .finished
  }
}
