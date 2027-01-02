import Foundation
import PacketCraft

/// One captured packet in time order.
public struct GeneratedPacket: Sendable {
  /// Microseconds from the start of the capture.
  public let microsecond: UInt64
  public let bytes: [UInt8]
  public let originalLength: Int
}

/// Every open flow merged into one stream of packets. Memory grows with the number of flows that
/// are open together, not with the total.
public struct FlowStream: Sendable {
  private struct Open {
    var packets: FlowPackets
    var step: PacketStep
    var changes: [FrameChange]
    var client, server: FrameWriter
    var tally: FlowTally
    var clientIndex: Int?
  }

  private struct Due {
    let time: UInt64
    /// Breaks ties in the order that packets were planned.
    let order: UInt64
    let slot: Int
  }

  private var plan: FlowPlan?
  private let services: [String]
  private var remaining: Int
  private var waiting: FlowPlan.Planned?
  private var scripts: ArraySlice<ReadyFlow>
  private var later: [ReadyFlow] = []
  private var slots: [Open?] = []
  private var free: [Int] = []
  private var due: [Due] = []
  private var order: UInt64 = 0
  private var nextID: UInt64 = 0
  private var ports: PortPool
  private var pieces: [GeneratedPacket] = []

  /// Flows whose last packet has been returned. Empty this list to keep memory bounded.
  public var finished: [ExpectedFlow] = []
  public private(set) var coverage = BehaviourCoverage()
  /// One label for each incident. They are complete once every flow has finished.
  public var incidents: [IncidentLabel] { labels.map(\.complete) }
  private var labels: [IncidentLabel] = []
  public private(set) var openFlows = 0
  public private(set) var peakOpenFlows = 0
  public private(set) var packetCount = 0

  /// - Parameters:
  ///   - flows: Generated flows. Follow-up connections and scripts come in addition.
  public init(
    profile: FlowProfile? = nil, flows: Int = 0, script: FlowScript? = nil,
    incidents: IncidentPlan? = nil, seed: UInt64 = 1
  ) throws {
    guard flows >= 0, (profile != nil) == (flows > 0) else {
      throw FlowError("Give a profile together with a positive number of flows")
    }
    guard profile != nil || script?.connections.isEmpty == false || incidents != nil else {
      throw FlowError("Nothing to generate")
    }
    plan = try profile.map { try FlowPlan($0, seed: seed) }
    services = profile?.services.map(\.protocol) ?? []
    remaining = flows
    scripts = try script?.flows(seed: seed)[...] ?? []
    // Copies share their edits, so one of each finds every invalid edit before any output.
    var checked = Set<String>()
    for flow in scripts where !flow.edits.isEmpty && checked.insert(flow.name).inserted {
      _ = try flow.packets()
    }
    if let incidents {
      let (attacks, labels) = try incidents.flows(seed: seed, profile: profile)
      self.labels = labels
      let all = Array(scripts) + attacks
      scripts = all.enumerated().sorted { ($0.element.start, $0.offset) < ($1.element.start, $1.offset) }
        .map(\.element)[...]
    }
    ports = PortPool(clients: profile?.clients ?? 0)
    advancePlan()
  }

  private mutating func advancePlan() {
    waiting = nil
    guard remaining > 0 else { return }
    remaining -= 1
    waiting = plan?.next()
  }

  /// The next packet, or nil at the end.
  public mutating func next() throws -> GeneratedPacket? {
    if !pieces.isEmpty { return count(pieces.removeFirst()) }
    while true {
      let limit = due.first?.time ?? .max
      let planned = waiting?.flow.start ?? .max
      let scripted = scripts.first?.start ?? .max
      let follow = later.first?.start ?? .max
      let first = min(planned, scripted, follow)
      guard first <= limit, first != .max else { break }
      if first == planned, let item = waiting {
        coverage.note(services[item.service], item.flow.conversation.behaviours)
        for (service, extra) in item.followUps {
          coverage.note(services[service], extra.conversation.behaviours)
          let place = later.firstIndex { $0.start > extra.start } ?? later.endIndex
          later.insert(extra, at: place)
        }
        advancePlan()
        try open(item.flow)
      } else if first == scripted {
        try open(scripts.removeFirst())
      } else {
        try open(later.removeFirst())
      }
    }
    guard let top = due.first, var flow = slots[top.slot] else { return nil }
    slots[top.slot] = nil
    let packets = try write(&flow)
    if let step = flow.packets.next() {
      flow.step = step
      slots[top.slot] = flow
      due[0] = Due(time: step.time, order: takeOrder(), slot: top.slot)
    } else {
      free.append(top.slot)
      openFlows -= 1
      let record = flow.tally.finished(flow.packets)
      if let path = record.path { coverage.note(NetworkPath.coverageName, Set(path.behaviours)) }
      if let incident = record.incident { labels[incident - 1].note(record) }
      finished.append(record)
      if let client = flow.clientIndex {
        ports.release(flow.tally.flow.clientPort, client: client, at: flow.tally.flow.lastMicrosecond)
        if let moved = flow.tally.flow.moved {
          ports.release(moved.clientPort, client: client, at: moved.lastMicrosecond)
        }
      }
      let last = due.removeLast()
      if !due.isEmpty { due[0] = last }
    }
    sink()
    if packets.count > 1 { pieces = Array(packets.dropFirst()) }
    return count(packets[0])
  }

  private mutating func count(_ packet: GeneratedPacket) -> GeneratedPacket {
    packetCount += 1
    return packet
  }

  private mutating func takeOrder() -> UInt64 {
    defer { order += 1 }
    return order
  }

  private mutating func open(_ ready: ReadyFlow) throws {
    var ready = ready
    if let client = ready.clientIndex {
      if let port = ready.conversation.clientPort {
        try ports.take(port, client: client, at: ready.start)
        ready.clientPort = port
      } else {
        ready.clientPort = try ports.take(client: client, at: ready.start)
      }
    }
    let id = nextID
    nextID += 1
    var (packets, changes) = try ready.packets()
    guard let step = packets.next() else {
      throw FlowError("\(ready.name): the edits remove every packet")
    }
    let conversation = ready.conversation
    let tcp = conversation.transport == .tcp
    var expected = ExpectedFlow(
        id: id, name: ready.name, scripted: ready.scripted, edited: ready.edited,
        transport: conversation.transport, client: ready.client.text, server: ready.server.text,
        clientPort: ready.clientPort, serverPort: conversation.serverPort,
        firstMicrosecond: step.time, lastMicrosecond: step.time, ending: conversation.ending,
        transactions: conversation.transactions,
        decrypted: conversation.keyLog.isEmpty || conversation.decrypted == conversation.transactions
          ? nil : conversation.decrypted,
        behaviours: conversation.behaviours.sorted(),
        protocol: conversation.protocol,
        keyLog: conversation.keyLog.isEmpty ? nil : conversation.keyLog)
    (expected.visit, expected.part, expected.role) = (ready.visit, ready.part, ready.role)
    expected.incident = ready.incident
    let tally = FlowTally(
      expected,
      path: ready.path.map {
        PathTally($0, client: ready.clientSequence, server: ready.serverSequence)
      })
    let flow = Open(
      packets: packets, step: step, changes: changes,
      client: FrameWriter(
        from: ready.client, port: ready.clientPort, to: ready.server, port: conversation.serverPort,
        tcp: tcp),
      server: FrameWriter(
        from: ready.server, port: conversation.serverPort, to: ready.client, port: ready.clientPort,
        tcp: tcp),
      tally: tally, clientIndex: ready.clientIndex)
    let slot: Int
    if let reused = free.popLast() {
      slot = reused
      slots[slot] = flow
    } else {
      slot = slots.count
      slots.append(flow)
    }
    openFlows += 1
    peakOpenFlows = max(peakOpenFlows, openFlows)
    due.append(Due(time: step.time, order: takeOrder(), slot: slot))
    rise()
  }

  private mutating func write(_ flow: inout Open) throws -> [GeneratedPacket] {
    let step = flow.step
    let change = step.change >= 0 ? flow.changes[step.change] : nil
    if let place = flow.packets.conversation.movesAt, step.message >= place, flow.tally.flow.moved == nil {
      try move(&flow, at: step.time)
    }
    let content = step.message >= 0 ? flow.packets.conversation.messages[step.message].content : nil
    var frame = [UInt8]()
    frame.reserveCapacity(step.length + 90)
    func write(_ writer: inout FrameWriter) throws -> [[UInt8]] {
      try writer.write(
        content, from: step.offset, count: step.length, seq: step.seq, ack: step.ack,
        flags: step.flags, change: change, wire: step.wire, to: &frame)
      // Datagrams above the usual Ethernet limit are split, as a sender would do.
      let limit = change?.fragmentMTU ?? 1500
      guard frame.count - 14 > limit, change?.fragmentMTU != nil || flow.tally.flow.transport == .udp
      else { return [frame] }
      return try writer.fragments(frame, mtu: limit)
    }
    let frames = step.fromServer ? try write(&flow.server) : try write(&flow.client)
    flow.tally.note(
      step, flags: change?.flags.map { Flags(rawValue: $0) } ?? step.flags,
      payload: change?.payload?.count ?? step.length,
      frame: frames.reduce(0) { $0 + $1.count }, packets: frames.count)
    return frames.map { bytes in
      let kept = min(change?.capturedBytes ?? bytes.count, bytes.count)
      return GeneratedPacket(
        microsecond: step.time, bytes: kept == bytes.count ? bytes : Array(bytes[..<kept]),
        originalLength: bytes.count)
    }
  }

  /// Gives the client of a flow another port.
  private mutating func move(_ flow: inout Open, at time: UInt64) throws {
    let old = flow.tally.flow.clientPort
    // Scripts set their ports themselves, in small steps.
    let new = try flow.clientIndex.map { try ports.take(client: $0, at: time) } ?? (old < 40_000 ? old + 20_000 : old - 20_000)
    flow.client.setPort(new, ofSource: true)
    flow.server.setPort(new, ofSource: false)
    flow.tally.flow.moved = .init(clientPort: new, firstMicrosecond: time, lastMicrosecond: time)
  }

  // MARK: Heap

  private func before(_ a: Int, _ b: Int) -> Bool {
    (due[a].time, due[a].order) < (due[b].time, due[b].order)
  }

  private mutating func rise() {
    var place = due.count - 1
    while place > 0, before(place, (place - 1) / 2) {
      due.swapAt(place, (place - 1) / 2)
      place = (place - 1) / 2
    }
  }

  private mutating func sink() {
    var place = 0
    while true {
      var least = place
      for child in [2 * place + 1, 2 * place + 2] where child < due.count && before(child, least) {
        least = child
      }
      guard least != place else { return }
      due.swapAt(place, least)
      place = least
    }
  }
}

/// Client ports from the dynamic range. A released port rests before it is used again, so a monitor
/// cannot confuse two connections.
struct PortPool {
  private struct Client {
    var fresh = 49152
    var rested: [(port: UInt16, time: UInt64)] = []
    var head = 0
  }
  private var clients: [Client]
  /// When each fixed port becomes free again.
  private var fixed: [UInt64: UInt64] = [:]
  static let restMicroseconds: UInt64 = 120_000_000

  init(clients: Int) { self.clients = Array(repeating: Client(), count: clients) }

  mutating func take(client index: Int, at time: UInt64) throws -> UInt16 {
    var client = clients[index]
    clients[index].rested = []
    defer { clients[index] = client }
    if client.head < client.rested.count,
      client.rested[client.head].time + Self.restMicroseconds <= time
    {
      let port = client.rested[client.head].port
      client.head += 1
      if client.head > 1024 {
        client.rested.removeFirst(client.head)
        client.head = 0
      }
      return port
    }
    // Decoders give UDP port 51820 to WireGuard.
    if client.fresh == 51820 { client.fresh += 1 }
    guard client.fresh <= 65535 else {
      throw FlowError(
        "A client has no free ports. Add clients or increase meanGapMicroseconds")
    }
    defer { client.fresh += 1 }
    return UInt16(client.fresh)
  }

  private static func key(_ port: UInt16, _ client: Int) -> UInt64 { UInt64(client) << 16 | UInt64(port) }

  /// Takes a port that the protocol fixes.
  mutating func take(_ port: UInt16, client index: Int, at time: UInt64) throws {
    let key = Self.key(port, index)
    guard fixed[key, default: 0] <= time else {
      throw FlowError(
        "A client needs port \(port) again too soon. Add clients or increase meanGapMicroseconds")
    }
    fixed[key] = .max
  }

  mutating func release(_ port: UInt16, client index: Int, at time: UInt64) {
    if fixed[Self.key(port, index)] == .max {
      fixed[Self.key(port, index)] = time + Self.restMicroseconds
      return
    }
    clients[index].rested.append((port, time))
  }
}
