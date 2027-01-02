import FlowCraft
import Foundation
import SwiftPacket

/// The `coverage` subcommand: how much of the generated traffic SwiftPacket decodes.
///
/// It decodes every flow and compares the behaviours that the typed values show with those in the
/// flow's truth record. ``NotDecoding`` lists those that do not count.
struct DecodeCoverage {
  private let capture, truth: URL
  private var json = false

  init(_ arguments: [String]) throws {
    var paths = [URL]()
    for argument in arguments {
      if argument == "--json" { json = true; continue }
      guard !argument.hasPrefix("--") else { throw UsageError("Unknown coverage option \(argument)") }
      paths.append(URL(fileURLWithPath: argument))
    }
    guard paths.count == 2 else { throw UsageError("coverage needs a capture and its truth file") }
    (capture, truth) = (paths[0], paths[1])
  }

  func run() throws -> String {
    let report = try Self.report(CaptureFileReader(contentsOf: capture), Self.records(truth))
    return json ? try jsonString(report) : report.text
  }

  static func records(_ url: URL) throws -> [ExpectedFlow] {
    let decoder = JSONDecoder()
    return try Data(contentsOf: url, options: .mappedIfSafe).split(separator: 10).map {
      try decoder.decode(ExpectedFlow.self, from: Data($0))
    }
  }

  // MARK: Report

  struct Report: Codable, Equatable {
    struct Row: Codable, Equatable {
      let name: String
      var flows = 0
      /// Behaviours in the truth file, without those that are not about decoding.
      var behaviours = 0
      var typed = 0
      /// Behaviours whose result comes from decoding the capture.
      var measured = 0
      /// Measured behaviours that some flow has and its decoded values do not show, or the reverse.
      var differences: [String] = []
      var missing: [String] = []
    }
    let rows: [Row]
    var behaviours: Int { rows.reduce(0) { $0 + $1.behaviours } }
    var typed: Int { rows.reduce(0) { $0 + $1.typed } }

    var text: String {
      func percent(_ part: Int, _ whole: Int) -> String {
        String(format: "%5.1f%%", whole == 0 ? 0 : Double(part) * 100 / Double(whole))
      }
      func line(_ name: String, _ total: Int, _ typed: Int, _ measured: Int) -> String {
        name.padding(toLength: 13, withPad: " ", startingAt: 0)
          + " \(percent(typed, total)) typed  \(typed) of \(total)"
          + (measured == 0 ? "" : ", \(measured) measured")
      }
      var lines = rows.map { line($0.name, $0.behaviours, $0.typed, $0.measured) }
      lines.append(line("total", behaviours, typed, rows.reduce(0) { $0 + $1.measured }))
      for row in rows where !row.differences.isEmpty {
        lines.append("\(row.name) differs from the truth file: \(row.differences.joined(separator: ", "))")
      }
      return lines.joined(separator: "\n")
    }
  }

  static func report(_ capture: CaptureFileReader, _ records: [ExpectedFlow]) throws -> Report {
    let traffic = try Traffic(capture, records)
    var rows: [String: Report.Row] = [:]
    var claimed: [String: Set<String>] = [:]
    var wrong: [String: Set<String>] = [:]
    for (index, record) in records.enumerated() {
      guard let name = record.protocol, !record.behaviours.isEmpty else { continue }
      rows[name, default: .init(name: name)].flows += 1
      claimed[name, default: []].formUnion(record.behaviours)
      guard let measured = measured[name] else { continue }
      let truth = Set(record.behaviours.filter { measured.covers($0) })
      let shown = measured.observe(traffic.flows[index], record).filter { measured.covers($0) }
      for behaviour in truth.subtracting(shown) { wrong[name, default: []].insert("\(behaviour) not shown") }
      for behaviour in shown.subtracting(truth) where !measured.isLoose(behaviour) { wrong[name, default: []].insert("\(behaviour) not expected") }
    }
    for (name, behaviours) in claimed {
      var row = rows[name]!
      row.differences = wrong[name, default: []].sorted()
      for behaviour in behaviours.sorted() {
        let isMeasured = measured[name]?.covers(behaviour) == true
        if !isMeasured, NotDecoding.contains(behaviour, of: name) { continue }
        row.behaviours += 1
        if isMeasured { row.measured += 1 }
        if isMeasured, wrong[name]?.contains("\(behaviour) not shown") != true {
          row.typed += 1
        } else {
          row.missing.append(behaviour)
        }
      }
      rows[name] = row
    }
    return Report(rows: rows.values.sorted { $0.name < $1.name })
  }

  // MARK: Traffic

  /// What both sides of one flow sent.
  struct Flow {
    /// The layer above UDP in each datagram, in order.
    var datagrams: [(fromServer: Bool, layer: any Layer)] = []
    /// The first datagram after the client took another port.
    var movedAt: Int?
    /// TCP bytes in sequence order, without repeated ones, and in turns of the two sides.
    var turns: [Turn] = []
    /// The size of each TCP segment that brought new bytes.
    var segments: [(fromServer: Bool, size: Int)] = []
    var client: Data { turns.reduce(into: Data()) { if !$1.fromServer { $0 += $1.bytes } } }
    var server: Data { turns.reduce(into: Data()) { if $1.fromServer { $0 += $1.bytes } } }
  }
  struct Turn {
    let fromServer: Bool
    var bytes: Data
  }

  struct Traffic {
    var flows: [Flow]

    /// The bytes of one side that wait for earlier ones.
    private struct Side {
      private var next: UInt32?
      private var waiting: [(sequence: UInt32, bytes: Data)] = []

      mutating func start(_ sequence: UInt32) { next = sequence }
      /// Returns what `bytes` add to the stream.
      mutating func add(_ sequence: UInt32, _ bytes: Data) -> Data {
        guard var next else { return Data() }
        var new = Data()
        waiting.append((sequence, bytes))
        while let index = waiting.firstIndex(where: { Int32(bitPattern: next &- $0.sequence) >= 0 }) {
          let part = waiting.remove(at: index)
          let known = Int(next &- part.sequence)
          guard known < part.bytes.count else { continue }
          new += part.bytes.dropFirst(known)
          next &+= UInt32(part.bytes.count - known)
        }
        self.next = next
        return new
      }
    }

    private struct Key: Hashable {
      let client, server: String
      let clientPort, serverPort: UInt16
      let tcp: Bool
      func from(_ port: UInt16) -> Key {
        Key(client: client, server: server, clientPort: port, serverPort: serverPort, tcp: tcp)
      }
    }

    init(_ capture: CaptureFileReader, _ records: [ExpectedFlow]) throws {
      func address(_ text: String) -> String { IPv6Address(string: text)?.description ?? text }
      flows = Array(repeating: Flow(), count: records.count)
      var byKey: [Key: [Int]] = [:]
      for (index, record) in records.enumerated() where record.protocol.map({ measured[$0] != nil }) == true {
        let key = Key(
          client: address(record.client), server: address(record.server), clientPort: record.clientPort,
          serverPort: record.serverPort, tcp: record.transport == .tcp)
        byKey[key, default: []].append(index)
        if let moved = record.moved {
          byKey[key.from(moved.clientPort), default: []].append(index)
        }
      }
      func begin(_ index: Int, _ port: UInt16) -> UInt64 {
        let record = records[index]
        return port == record.clientPort ? record.firstMicrosecond : record.moved?.firstMicrosecond ?? 0
      }
      for key in byKey.keys {
        byKey[key]!.sort { begin($0, key.clientPort) < begin($1, key.clientPort) }
      }

      var sides = Array(repeating: (Side(), Side()), count: records.count)
      for captured in capture.parsedPackets {
        let packet = captured.decoded(using: .standard)
        let source, destination: String
        if let ip = packet.layer(IPv4.self) {
          (source, destination) = (ip.sourceAddress.description, ip.destinationAddress.description)
        } else if let ip = packet.layer(IPv6.self) {
          (source, destination) = (ip.sourceAddress.description, ip.destinationAddress.description)
        } else {
          continue
        }
        let (tcp, udp) = (packet.layer(TCP.self), packet.layer(UDP.self))
        guard let from = tcp?.sourcePort ?? udp?.sourcePort, let to = tcp?.destinationPort ?? udp?.destinationPort
        else { continue }
        // Truth records count from the start of the traffic.
        let time = UInt64(max(0, captured.info.timestampNanoseconds / 1000 - Int64(FlowCapture.epochSeconds) * 1_000_000))
        // Ports are used again after a rest, so the latest flow that has begun is the right one.
        func flow(_ client: String, _ clientPort: UInt16, _ server: String, _ serverPort: UInt16) -> Int? {
          let key = Key(
            client: client, server: server, clientPort: clientPort, serverPort: serverPort, tcp: tcp != nil)
          return byKey[key]?.last { begin($0, clientPort) <= time }
        }
        let fromServer: Bool
        let index: Int
        if let found = flow(source, from, destination, to) {
          (index, fromServer) = (found, false)
        } else if let found = flow(destination, to, source, from) {
          (index, fromServer) = (found, true)
        } else {
          continue
        }
        if let tcp {
          func add(_ side: inout Side) {
            if tcp.flags.contains(.syn) { side.start(tcp.sequenceNumber &+ 1) }
            if tcp.payload.isEmpty { return }
            let new = side.add(tcp.sequenceNumber, tcp.payload)
            if new.isEmpty { return }
            flows[index].segments.append((fromServer, new.count))
            if flows[index].turns.last?.fromServer == fromServer {
              flows[index].turns[flows[index].turns.count - 1].bytes += new
            } else {
              flows[index].turns.append(Turn(fromServer: fromServer, bytes: new))
            }
          }
          if fromServer { add(&sides[index].1) } else { add(&sides[index].0) }
        } else if let position = packet.layers.firstIndex(where: { $0 is UDP }), position + 1 < packet.layers.count {
          if flows[index].movedAt == nil, (fromServer ? to : from) != records[index].clientPort {
            flows[index].movedAt = flows[index].datagrams.count
          }
          flows[index].datagrams.append((fromServer, packet.layers[position + 1]))
        }
      }
    }
  }

  // MARK: Checks

  struct Check: Sendable {
    /// Behaviours that the check decides, each a full name or a group.
    let scope: Set<String>
    /// Names or groups that a truth record gives only if its case is about them. A flow may show
    /// more of these than its record says.
    var loose: Set<String> = []
    let observe: @Sendable (Flow, ExpectedFlow) -> Set<String>

    func covers(_ behaviour: String) -> Bool {
      Self.has(scope, behaviour)
    }
    func isLoose(_ behaviour: String) -> Bool { Self.has(loose, behaviour) }
    private static func has(_ names: Set<String>, _ behaviour: String) -> Bool {
      names.contains(behaviour) || names.contains(String(behaviour.prefix { $0 != "." }))
    }
  }

  static let measured = [
    devices, infrastructure, databases, services, directories, security, web, mail, calls, text,
    access, contents, messaging, desktops, remote, peers,
  ].reduce(into: [:]) { $0.merge($1) { $1 } }

  /// Everything that `next` finds in a stream, up to what it cannot read.
  static func layers(_ stream: Data, _ next: (Data) -> (any Layer, Int)?) -> [any Layer] {
    var (found, rest) = ([any Layer](), stream)
    while !rest.isEmpty, let (layer, count) = next(rest), count > 0 {
      found.append(layer)
      rest = rest.dropFirst(count)
    }
    return found
  }

  /// Everything that `next` finds in a stream, up to what it cannot read.
  static func messages<T>(_ stream: Data, _ next: (Data) -> (T, Int)?) -> [T] {
    var (found, rest) = ([T](), stream)
    while !rest.isEmpty, let (message, count) = next(rest), count > 0 {
      found.append(message)
      rest = rest.dropFirst(count)
    }
    return found
  }

  /// What a protocol finds at the start of the bytes that one side has sent.
  enum Step {
    case incomplete
    case took(Int)
    /// The rest of the connection is inside TLS.
    case secures(Int)
  }
  /// Gives both sides of a connection to `next`, in order, and opens TLS with the keys of the record.
  static func converse(_ flow: Flow, _ record: ExpectedFlow, _ next: (Data, Bool) -> Step) {
    var (rest, secured) = ([false: Data(), true: Data()], [false: Data(), true: Data()])
    var session: TLSSessionDecryptor?
    func open(_ session: inout TLSSessionDecryptor, _ fromServer: Bool) {
      while let part = TLSRecord.parse(secured[fromServer]!) {
        secured[fromServer] = secured[fromServer]!.dropFirst(part.wireLength)
        if let content = session.receive(part, fromServer: fromServer), content.contentType == 23 {
          rest[fromServer]! += content.bytes
        }
      }
    }
    for turn in flow.turns {
      let side = turn.fromServer
      if session == nil {
        rest[side]! += turn.bytes
      } else {
        secured[side]! += turn.bytes
        open(&session!, side)
      }
      steps: while let bytes = rest[side], !bytes.isEmpty {
        switch next(bytes, side) {
        case .incomplete: break steps
        case .took(let count): rest[side] = bytes.dropFirst(count)
        case .secures(let count):
          session = TLSSessionDecryptor(keyLog: .parse((record.keyLog ?? []).joined(separator: "\n")))
          secured[side] = bytes.dropFirst(count)
          rest[side] = Data()
          open(&session!, side)
        }
      }
    }
  }

  /// The bytes that hexadecimal digits stand for.
  static func bytes(hex: Substring) -> Data {
    let digits = Array(hex)
    return Data(
      stride(from: 0, to: digits.count - 1, by: 2).compactMap { UInt8(String(digits[$0...($0 + 1)]), radix: 16) })
  }
}
