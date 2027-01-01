import Foundation
import PacketCraft

/// Hand-written connections with exact messages, segments and packet faults.
public struct FlowScript: Codable, Sendable {
  public struct Line: Codable, Sendable {
    public enum Side: String, Codable, Sendable { case client, server }
    public var from: Side
    public var text: String?
    public var hex: String?
    /// This many copies of the letter `x`, after any text.
    public var fill: Int?
    public var pauseMicroseconds: UInt64?
    public var segments: [Int]?

    public init(
      _ from: Side, text: String? = nil, hex: String? = nil, fill: Int? = nil,
      pauseMicroseconds: UInt64? = nil, segments: [Int]? = nil
    ) {
      self.from = from
      self.text = text
      self.hex = hex
      self.fill = fill
      self.pauseMicroseconds = pauseMicroseconds
      self.segments = segments
    }

    func message() throws -> Message {
      var content = Content(text ?? "")
      if let hex {
        let digits = Array(hex.filter { !$0.isWhitespace })
        guard digits.count.isMultiple(of: 2) else { throw FlowError("Odd number of hex digits") }
        content.append(
          try stride(from: 0, to: digits.count, by: 2).map { i -> UInt8 in
            guard digits[i].isHexDigit, digits[i + 1].isHexDigit,
              let byte = UInt8(String(digits[i...i + 1]), radix: 16)
            else { throw FlowError("Invalid hex digits") }
            return byte
          })
      }
      guard (0...1 << 30).contains(fill ?? 0) else { throw FlowError("fill must be 0 to 2^30") }
      content.append(fill: UInt8(ascii: "x"), count: fill ?? 0)
      guard pauseMicroseconds ?? 0 <= FlowScript.longestWait else {
        throw FlowError("Pauses are limited to one day")
      }
      guard (segments ?? []).allSatisfy({ $0 > 0 }) else {
        throw FlowError("Segment sizes must be positive")
      }
      return Message(
        fromServer: from == .server, content, pause: pauseMicroseconds ?? 0,
        segments: segments ?? [])
    }
  }

  /// One change to one packet. Packets are numbered from zero before any edit.
  public struct Edit: Codable, Sendable {
    public enum Action: String, Codable, Sendable {
      case drop, duplicate, delay, moveAfter, corrupt, change, truncate, fragment
    }
    public enum Checksum: String, Codable, Sendable { case ip, transport }

    public var packet: Int
    public var action: Action
    /// For `delay`, and the distance of a `duplicate`.
    public var microseconds: UInt64?
    /// The packet number for `moveAfter`.
    public var target: Int?
    public var checksum: Checksum?
    public var ttl: UInt8?
    public var window: UInt16?
    public var flags: UInt8?
    public var sequenceOffset: Int32?
    public var acknowledgmentOffset: Int32?
    /// Replaces the payload. With `duplicate`, only the copy changes.
    public var text: String?
    /// The MTU for `fragment`, or the captured length for `truncate`.
    public var bytes: Int?

    public init(_ action: Action, packet: Int) {
      self.action = action
      self.packet = packet
    }
  }

  /// Copies of a connection, for scans and thresholds.
  public struct Repetition: Codable, Sendable {
    public var count: Int
    public var everyMicroseconds: UInt64
    public var clientPortStep: UInt16?
    public var serverPortStep: UInt16?

    public init(
      count: Int, everyMicroseconds: UInt64, clientPortStep: UInt16? = nil,
      serverPortStep: UInt16? = nil
    ) {
      self.count = count
      self.everyMicroseconds = everyMicroseconds
      self.clientPortStep = clientPortStep
      self.serverPortStep = serverPortStep
    }
  }

  public struct Connection: Codable, Sendable {
    public var name: String
    public var startMicrosecond: UInt64
    public var client: String
    public var clientPort: UInt16
    public var server: String
    /// Defaults to the port of `protocol`.
    public var serverPort: UInt16?
    public var transport: Conversation.Transport?
    public var roundTripMicroseconds: UInt64?
    /// Exact messages. Use either these or named cases.
    public var messages: [Line]?
    /// A modelled protocol whose `cases` run in order.
    public var `protocol`: String?
    public var cases: [String]?
    public var ending: Conversation.Ending?
    public var edits: [Edit]?
    public var transactions: [ExpectedTransaction]?
    /// The network between the hosts, and exact faults to which both sides react.
    public var path: NetworkPath?
    /// First sequence numbers, 1000 and 5000 by default.
    public var clientSequence, serverSequence: UInt32?
    public var `repeat`: Repetition?

    public init(
      _ name: String, start: UInt64, client: String, clientPort: UInt16, server: String,
      serverPort: UInt16? = nil
    ) {
      self.name = name
      startMicrosecond = start
      self.client = client
      self.clientPort = clientPort
      self.server = server
      self.serverPort = serverPort
    }
  }

  public var connections: [Connection]
  public init(_ connections: [Connection]) { self.connections = connections }
}

/// A connection with fixed addresses that is ready to send.
struct ReadyFlow {
  var name: String
  var scripted = false
  var edited = false
  var start: UInt64
  var client, server: HostAddress
  var clientPort: UInt16
  var roundTrip: UInt64
  var conversation: Conversation
  var clientSequence: UInt32
  var serverSequence: UInt32
  var edits: [FlowScript.Edit] = []
  var path: NetworkPath?
  var pathSeed: UInt64 = 0
  /// Position of the generated client, whose ports are managed.
  var clientIndex: Int?
  /// The group of flows that belong together, and the place of this one in it.
  var visit: UInt64?
  var part: ExpectedFlow.Part?
  var role: String?
  /// The number of the incident that this flow belongs to.
  var incident: Int?
  /// Packets that replace those of the conversation.
  var probe: Probe?

  /// When the last packet passes.
  var lastTime: UInt64 {
    guard var (packets, _) = try? packets() else { return start }
    var last = start
    while let step = packets.next() { last = max(last, step.time) }
    return last
  }

  /// The connections that this one causes, in the order of their start.
  func followUps(_ links: [ConversationBuilder.FollowUp], port: UInt16) -> [ReadyFlow] {
    guard !links.isEmpty else { return [] }
    var arrivals = Array(repeating: start, count: conversation.messages.count)
    var packets = FlowPackets(
      conversation, start: start, roundTrip: roundTrip, segmentSize: client.isIPv6 ? 1440 : 1460,
      clientSequence: 0, serverSequence: 0)
    while let step = packets.next() {
      if step.message >= 0 { arrivals[step.message] = step.time }
    }
    return links.map { link in
      // The other side needs a moment to react.
      let delay = arrivals[link.message] - start + 200
      var flow = self
      flow.start = start + delay
      flow.edited = false
      flow.edits = []
      flow.path = nil
      flow.part = nil
      flow.conversation = link.conversation
      flow.clientSequence &+= UInt32(truncatingIfNeeded: delay)
      flow.serverSequence &+= UInt32(truncatingIfNeeded: delay)
      if let source = link.fromServerPort {
        (flow.client, flow.server) = (server, client)
        flow.clientPort = source
        flow.clientIndex = nil
      } else if !link.ownPort {
        flow.conversation.serverPort = port
      }
      return flow
    }.sorted { $0.start < $1.start }
  }

  /// Packets and the changes that they refer to.
  func packets() throws -> (FlowPackets, [FrameChange]) {
    let segment = client.isIPv6 ? 1440 : 1460
    var packets = FlowPackets(
      conversation, start: start, roundTrip: roundTrip, segmentSize: segment,
      clientSequence: clientSequence, serverSequence: serverSequence, path: path, seed: pathSeed)
    if let probe { return (FlowPackets(conversation, steps: probe.steps(self), from: packets), []) }
    guard !edits.isEmpty else { return (packets, []) }
    var steps = [PacketStep]()
    while let step = packets.next() {
      steps.append(step)
      guard steps.count <= 100_000 else {
        throw FlowError("\(name): edited connections are limited to 100,000 packets")
      }
    }
    let (edited, changes) = try Self.apply(edits, to: steps, conversation, name: name)
    return (FlowPackets(conversation, steps: edited, from: packets), changes)
  }

  private static func apply(
    _ edits: [FlowScript.Edit], to original: [PacketStep], _ conversation: Conversation,
    name: String
  ) throws -> ([PacketStep], [FrameChange]) {
    var steps = original.map(Optional.some)
    var copies = [PacketStep]()
    var changes = [FrameChange]()
    func time(_ number: Int) -> UInt64 { steps[number]?.time ?? original[number].time }
    func change(_ step: inout PacketStep, _ body: (inout FrameChange) -> Void) {
      var next = step.change >= 0 ? changes[step.change] : FrameChange()
      body(&next)
      step.change = changes.count
      changes.append(next)
    }
    func fields(_ edit: FlowScript.Edit, _ change: inout FrameChange) {
      if let ttl = edit.ttl { change.ttl = ttl }
      if let window = edit.window { change.window = window }
      if let flags = edit.flags { change.flags = flags }
      if let offset = edit.sequenceOffset {
        change.sequenceOffset = UInt32(bitPattern: offset)
      }
      if let offset = edit.acknowledgmentOffset {
        change.acknowledgmentOffset = UInt32(bitPattern: offset)
      }
      if let text = edit.text { change.payload = Content(text) }
      if edit.checksum == .ip { change.badNetworkChecksum = true }
      if edit.checksum == .transport { change.badTransportChecksum = true }
    }
    for edit in edits {
      let number = edit.packet
      func failure(_ reason: String) -> FlowError {
        FlowError("\(name): \(edit.action.rawValue) of packet \(number) \(reason)")
      }
      guard steps.indices.contains(number), var step = steps[number] else {
        throw failure("refers to no packet. The connection has \(steps.count)")
      }
      guard edit.microseconds ?? 0 <= FlowScript.longestWait else {
        throw failure("waits for more than one day")
      }
      switch edit.action {
      case .drop:
        steps[number] = nil
        continue
      case .duplicate:
        var copy = step
        copy.time += edit.microseconds ?? 1
        change(&copy) { fields(edit, &$0) }
        copies.append(copy)
        continue
      case .delay:
        guard let wait = edit.microseconds else { throw failure("needs microseconds") }
        step.time += wait
      case .moveAfter:
        guard let target = edit.target, steps.indices.contains(target) else {
          throw failure("needs a valid target")
        }
        step.time = time(target) + 1
      case .corrupt:
        guard edit.checksum != nil else { throw failure("needs checksum ip or transport") }
        change(&step) { fields(edit, &$0) }
      case .change: change(&step) { fields(edit, &$0) }
      case .truncate:
        guard let size = edit.bytes, size >= 14 else { throw failure("needs at least 14 bytes") }
        change(&step) { $0.capturedBytes = size }
      case .fragment:
        guard let size = edit.bytes, size >= 28 else { throw failure("needs an MTU of 28 or more") }
        change(&step) { $0.fragmentMTU = size }
      }
      steps[number] = step
    }
    // A stable order keeps packets with equal times as written.
    let all = steps.compactMap { $0 } + copies
    let sorted = all.enumerated().sorted { ($0.element.time, $0.offset) < ($1.element.time, $1.offset) }
    return (sorted.map(\.element), changes)
  }
}

extension FlowScript {
  /// One day.
  static let longestWait: UInt64 = 86_400_000_000

  /// Validates every connection and returns the copies in start order.
  func flows(seed: UInt64) throws -> [ReadyFlow] {
    var result = [ReadyFlow]()
    for (number, item) in connections.enumerated() {
      func failure(_ reason: String) -> FlowError { FlowError("\(item.name): \(reason)") }
      let client = try HostAddress(item.client, mac: [2, 3, 0, 0, 0, 1])
      let server = try HostAddress(item.server, mac: [2, 3, 0, 0, 0, 2])
      guard client.isIPv6 == server.isIPv6 else { throw failure("mixes IPv4 and IPv6") }
      let repetition = item.repeat ?? Repetition(count: 1, everyMicroseconds: 0, clientPortStep: 0)
      guard (1...1_000_000).contains(repetition.count) else {
        throw failure("repeat count must be 1 to 1,000,000")
      }
      // These limits also keep every later sum of times far from overflow.
      guard item.startMicrosecond <= 1_000_000_000_000_000,
        repetition.everyMicroseconds <= Self.longestWait,
        item.roundTripMicroseconds ?? 0 <= 60_000_000
      else {
        throw failure("Starts are limited to 10^15 microseconds, waits to a day and round trips to a minute")
      }
      let clientStep = Int(repetition.clientPortStep ?? 1)
      let serverStep = Int(repetition.serverPortStep ?? 0)
      for copy in 0..<repetition.count {
        var rng = FixtureRandom(seed: seed)
        rng = FixtureRandom(seed: rng.next() ^ (UInt64(number) << 32 | UInt64(copy)) &* 0xa24b_aed4_963e_e407)
        let (conversation, links) = try item.conversation(&rng, client: client, server: server)
        guard let clientPort = UInt16(exactly: Int(item.clientPort) + copy * clientStep),
          let serverPort = UInt16(exactly: Int(conversation.serverPort) + copy * serverStep)
        else { throw failure("runs out of ports") }
        var ready = ReadyFlow(
          name: item.name, scripted: true, edited: !(item.edits ?? []).isEmpty,
          start: item.startMicrosecond + UInt64(copy) * repetition.everyMicroseconds,
          client: client, server: server, clientPort: clientPort,
          roundTrip: item.roundTripMicroseconds ?? 500, conversation: conversation,
          clientSequence: item.clientSequence ?? 1000, serverSequence: item.serverSequence ?? 5000,
          edits: item.edits ?? [])
        if let path = item.path {
          try path.validate(item.name)
          guard conversation.transport == .tcp, links.isEmpty else {
            throw failure("A path needs a TCP connection without linked ones")
          }
          ready.path = path
          ready.pathSeed = rng.next()
          // After a cut only the author knows how much of a modelled exchange a monitor can see.
          let isCut = path.faults?.contains { $0.action == .cut } ?? false
          if isCut, item.protocol != nil, item.transactions == nil { ready.edited = true }
        }
        ready.conversation.serverPort = serverPort
        result.append(ready)
        for (offset, var next) in ready.followUps(links, port: serverPort).enumerated() {
          if next.client == client {
            // Script ports are fixed, so further connections count up from the first.
            guard let port = UInt16(exactly: Int(clientPort) + offset + 1) else {
              throw failure("runs out of ports")
            }
            next.clientPort = port
          }
          next.name += " (\(next.conversation.protocol ?? "linked"))"
          result.append(next)
        }
      }
    }
    return result.enumerated().sorted { ($0.element.start, $0.offset) < ($1.element.start, $1.offset) }
      .map(\.element)
  }

  /// The numbered packets of each connection before edits, to help write them.
  public func packetList() throws -> String {
    var lines = [String]()
    var seen = Set<String>()
    for var flow in try flows(seed: 1) where seen.insert(flow.name).inserted {
      lines.append(flow.name)
      flow.edits = []
      var (packets, _) = try flow.packets()
      var number = 0
      while number < 1000, let step = packets.next() {
        let names: [(Flags, String)] = [
          (.syn, "SYN"), (.fin, "FIN"), (.rst, "RST"), (.psh, "PSH"), (.ack, "ACK"),
        ]
        let flags = names.filter { step.flags.contains($0.0) }.map(\.1).joined(separator: " ")
        let side = step.fromServer ? "server" : "client"
        lines.append(
          "  \(number)  \(step.time)  \(side)  \(flow.conversation.transport == .udp ? "UDP" : flags)"
            + "  \(step.length) bytes")
        number += 1
      }
    }
    return lines.joined(separator: "\n")
  }
}

extension FlowScript.Connection {
  func conversation(
    _ rng: inout FixtureRandom, client: HostAddress, server: HostAddress
  ) throws -> (Conversation, [ConversationBuilder.FollowUp]) {
    func failure(_ reason: String) -> FlowError { FlowError("\(name): \(reason)") }
    var result: Conversation
    var links = [ConversationBuilder.FollowUp]()
    if let named = `protocol` {
      guard messages == nil else { throw failure("Use either messages or protocol cases") }
      let model = try ProtocolCatalog.model(named)
      var builder = ConversationBuilder(
        model, rng: rng, client: client.text, server: server.text, shape: .fixed,
        roundTrip: roundTripMicroseconds ?? 500)
      for name in cases ?? [] {
        guard let index = model.cases.firstIndex(where: { $0.name == name }) else {
          throw failure("\(named) has no case \(name)")
        }
        guard !builder.isFinished else { throw failure("No case can follow one that ends the connection") }
        try builder.add(index)
      }
      rng = builder.rng
      links = builder.followUps
      result = builder.conversation
      if let serverPort { result.serverPort = serverPort }
    } else {
      guard let serverPort else { throw failure("needs serverPort") }
      result = Conversation(transport ?? .tcp, serverPort: serverPort)
      result.messages = try (messages ?? []).map { try $0.message() }
    }
    if let ending { result.ending = ending }
    if let transactions { (result.transactions, result.decrypted) = (transactions, transactions) }
    if !result.ending.connects {
      guard messages == nil && cases == nil else { throw failure("This ending carries no messages") }
    }
    if result.transport == .udp {
      guard !result.messages.isEmpty else { throw failure("A UDP exchange needs a message") }
      // IPv6 datagrams must fit in one Ethernet packet because only IPv4 is fragmented.
      let limit = client.isIPv6 ? 1452 : 65507
      guard result.messages.allSatisfy({ $0.content.count <= limit }) else {
        throw failure("A datagram is limited to \(limit) bytes")
      }
    } else if result.messages.contains(where: { $0.content.count == 0 }) {
      throw failure("A TCP message cannot be empty")
    }
    return (result, links)
  }
}
