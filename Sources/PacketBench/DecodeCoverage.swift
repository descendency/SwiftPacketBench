import FlowCraft
import Foundation
import SwiftPacket

/// The `coverage` subcommand: how much of the generated traffic SwiftPacket decodes.
///
/// For the groups in ``measured``, it decodes every flow and compares the behaviours that the typed
/// values show with those in the flow's truth record. ``DecodeRatings`` covers the rest.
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
      /// Isolated, but left as bytes or text.
      var raw = 0
      /// Behaviours whose result comes from decoding the capture.
      var measured = 0
      /// Measured behaviours that some flow has and its decoded values do not show, or the reverse.
      var differences: [String] = []
      var missing: [String] = []
    }
    let rows: [Row]
    var behaviours: Int { rows.reduce(0) { $0 + $1.behaviours } }
    var typed: Int { rows.reduce(0) { $0 + $1.typed } }
    var raw: Int { rows.reduce(0) { $0 + $1.raw } }

    var text: String {
      func percent(_ part: Int, _ whole: Int) -> String {
        String(format: "%5.1f%%", whole == 0 ? 0 : Double(part) * 100 / Double(whole))
      }
      func line(_ name: String, _ total: Int, _ typed: Int, _ raw: Int, _ measured: Int) -> String {
        name.padding(toLength: 13, withPad: " ", startingAt: 0)
          + " \(percent(typed, total)) typed  \(percent(typed + raw, total)) with raw  \(typed) of \(total)"
          + (measured == 0 ? "" : ", \(measured) measured")
      }
      var lines = rows.map { line($0.name, $0.behaviours, $0.typed, $0.raw, $0.measured) }
      lines.append(line("total", behaviours, typed, raw, rows.reduce(0) { $0 + $1.measured }))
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
      for behaviour in shown.subtracting(truth) { wrong[name, default: []].insert("\(behaviour) not expected") }
    }
    for (name, behaviours) in claimed {
      var row = rows[name]!
      row.differences = wrong[name, default: []].sorted()
      for behaviour in behaviours.sorted() {
        let rating: DecodeRatings.Rating
        if let measured = measured[name], measured.covers(behaviour) {
          row.measured += 1
          let failed = wrong[name]?.contains("\(behaviour) not shown") == true
          rating = failed ? .missing : .typed
        } else {
          rating = DecodeRatings.rating(behaviour, of: name)
        }
        if rating == .notDecoding { continue }
        row.behaviours += 1
        if rating == .typed { row.typed += 1 }
        if rating == .raw { row.raw += 1 }
        if rating == .missing { row.missing.append(behaviour) }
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
    /// TCP bytes in sequence order, without repeated ones.
    var client = Data()
    var server = Data()
  }

  private struct Traffic {
    var flows: [Flow]

    private struct Segments {
      var start: UInt32?
      var parts: [(sequence: UInt32, bytes: Data)] = []

      func joined() -> Data {
        guard let start else { return Data() }
        var stream = Data()
        let ordered = parts.map { (Int(Int32(bitPattern: $0.sequence &- start)), $0.bytes) }.sorted { $0.0 < $1.0 }
        for (offset, bytes) in ordered {
          guard offset >= 0, offset <= stream.count else { break }
          stream += bytes.dropFirst(stream.count - offset)
        }
        return stream
      }
    }

    private struct Key: Hashable {
      let client, server: String
      let clientPort, serverPort: UInt16
      let tcp: Bool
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
      }
      for key in byKey.keys {
        byKey[key]!.sort { records[$0].firstMicrosecond < records[$1].firstMicrosecond }
      }

      var segments = Array(repeating: (Segments(), Segments()), count: records.count)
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
          return byKey[key]?.last { records[$0].firstMicrosecond <= time }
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
          func add(_ side: inout Segments) {
            if tcp.flags.contains(.syn) { side.start = tcp.sequenceNumber &+ 1 }
            if !tcp.payload.isEmpty { side.parts.append((tcp.sequenceNumber, tcp.payload)) }
          }
          if fromServer { add(&segments[index].1) } else { add(&segments[index].0) }
        } else if let position = packet.layers.firstIndex(where: { $0 is UDP }), position + 1 < packet.layers.count {
          flows[index].datagrams.append((fromServer, packet.layers[position + 1]))
        }
      }
      for index in flows.indices where !segments[index].0.parts.isEmpty || !segments[index].1.parts.isEmpty {
        flows[index].client = segments[index].0.joined()
        flows[index].server = segments[index].1.joined()
      }
    }
  }

  // MARK: Checks

  struct Check: Sendable {
    /// Behaviours that the check decides, each a full name or a group.
    let scope: Set<String>
    /// Members of a group in `scope` that the decoded values do not show.
    var except: Set<String> = []
    let observe: @Sendable (Flow, ExpectedFlow) -> Set<String>

    func covers(_ behaviour: String) -> Bool {
      !except.contains(behaviour)
        && (scope.contains(behaviour) || scope.contains(String(behaviour.prefix { $0 != "." })))
    }
  }

  static let measured: [String: Check] = [
    "coap": Check(
      scope: [
        "type", "method", "code", "option", "format", "token", "observe", "response", "discovery", "block",
      ], observe: coap),
    "tacacs": Check(
      scope: ["authentication", "authorization", "accounting", "body", "version", "connection.single"],
      observe: tacacs),
    "sip": Check(scope: sipScope, observe: { flow, _ in sip(flow.datagrams.map(\.layer)) }),
    "sip-tcp": Check(
      scope: sipScope,
      observe: { flow, _ in
        sip([flow.client, flow.server].flatMap { stream in
          layers(stream) { bytes in
            switch SIPFramer.parse(bytes) {
            case .message(let message, let count): return (message, count)
            case .keepAlive(let count): return (Payload(bytes.prefix(count)), count)
            case .incomplete, .malformed: return nil
            }
          }
        })
      }),
    "syslog": Check(
      scope: ["facility", "severity", "message.long"],
      observe: { flow, _ in syslog(flow.datagrams.compactMap { $0.layer as? Syslog }) }),
    "syslog-tcp": Check(
      scope: ["facility", "severity", "message.long", "framing"],
      observe: { flow, _ in
        var framings = Set<String>()
        let messages = layers(flow.client) { bytes in
          guard case .message(let message, let framing, let count) = SyslogTCPFramer.parse(bytes) else { return nil }
          framings.insert(framing == .octetCounting ? "framing.octet-counting" : "framing.newline")
          return (message, count)
        }
        if messages.count > 1 { framings.insert("framing.several") }
        return syslog(messages.compactMap { $0 as? Syslog }).union(framings)
      }),
    "kerberos": Check(
      scope: ["message", "error", "etype"],
      observe: { flow, _ in
        var messages = [KerberosMessage]()
        for stream in [flow.client, flow.server] {
          var rest = stream
          while rest.count > 4, let message = KerberosMessage.parse(rest) {
            messages.append(message)
            rest = rest.dropFirst(4 + rest.prefix(4).reduce(0) { $0 << 8 | Int($1) })
          }
        }
        return kerberos(messages)
      }),
    "kerberos-udp": Check(
      scope: ["message", "error", "etype"],
      observe: { flow, _ in kerberos(flow.datagrams.compactMap { ($0.layer as? Kerberos)?.message }) }),
  ]

  /// Everything that `next` finds in a stream, up to what it cannot read.
  private static func layers(_ stream: Data, _ next: (Data) -> (any Layer, Int)?) -> [any Layer] {
    var (found, rest) = ([any Layer](), stream)
    while !rest.isEmpty, let (layer, count) = next(rest), count > 0 {
      found.append(layer)
      rest = rest.dropFirst(count)
    }
    return found
  }

  private static func coap(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    let formats: [UInt16: String] = [
      0: "text", 40: "link-format", 41: "xml", 42: "octet-stream", 47: "exi", 50: "json", 51: "json-patch",
      52: "merge-patch", 60: "cbor", 110: "senml+json", 112: "senml+cbor",
    ]
    var shown = Set<String>()
    var promised = Set<Data>()
    var observed = Set<Data>()
    var asked: [UInt16: Data] = [:]
    var notices: [UInt16: Data] = [:]
    for (fromServer, layer) in flow.datagrams {
      guard let message = layer as? CoAP else { continue }
      switch message.type {
      case .confirmable: shown.insert("type.CON")
      case .nonConfirmable: shown.insert("type.NON")
      case .acknowledgement: shown.insert("type.ACK")
      case .reset: shown.insert("type.RST")
      }
      for option in message.options { shown.insert("option.\(option.number)") }
      if let format = message.contentFormat, let name = formats[format.rawValue] { shown.insert("format.\(name)") }
      if message.isEmpty {
        if message.type == .acknowledgement, fromServer, let token = asked[message.messageID] {
          promised.insert(token)
        }
        if message.type == .reset, notices[message.messageID] != nil { shown.insert("observe.reset") }
        continue
      }
      if let method = message.code.method {
        shown.insert("method.\(method)")
        asked[message.messageID] = message.token
        if message.token.isEmpty { shown.insert("token.empty") }
        if message.token.count == 8 { shown.insert("token.long") }
        if message.uriPath == "/.well-known/core" { shown.insert("discovery.core") }
        if let block = message.block2, block.number == 0, block.size < 1024 { shown.insert("block.early-size") }
        if message.observe == 0 { shown.insert("observe.register") }
        if message.observe == 1 { shown.insert("observe.cancel") }
      } else if message.code.isResponse {
        shown.insert("code.\(message.code)")
        switch message.type {
        case .acknowledgement: shown.insert("response.piggybacked")
        case .nonConfirmable: shown.insert("response.non-confirmable")
        default: if promised.contains(message.token) { shown.insert("response.separate") }
        }
        if message.observe != nil {
          if !observed.insert(message.token).inserted {
            shown.insert("observe.notify")
            notices[message.messageID] = message.token
          }
        }
      }
    }
    return shown
  }

  private static func tacacs(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    let prefix = "TACACS_SECRET "
    let secret = record.keyLog?.first { $0.hasPrefix(prefix) }.map { line in
      let digits = Array(line.dropFirst(prefix.count))
      return Data(stride(from: 0, to: digits.count - 1, by: 2).compactMap { UInt8(String(digits[$0...($0 + 1)]), radix: 16) })
    }
    typealias Message = TACACSPlusMessage
    let status: [Message.AuthenticationReply.Status: String] = [
      .pass: "pass", .fail: "fail", .getData: "getdata", .getUser: "getuser", .getPassword: "getpass",
      .restart: "restart", .error: "error", .follow: "follow",
    ]
    let permission: [Message.AuthorizationReply.Status: String] = [
      .passAdd: "pass-add", .passReplace: "pass-replace", .fail: "fail", .error: "error", .follow: "follow",
    ]
    var shown = Set<String>()
    for stream in [flow.client, flow.server] {
      var rest = stream
      while case .packet(let packet, let count) = TACACSPlusPacket.parse(rest) {
        rest = rest.dropFirst(count)
        shown.insert("version.\(packet.minorVersion)")
        if packet.isSingleConnection { shown.insert("connection.single") }
        guard let message = packet.message(secret: secret) else { continue }
        shown.insert(packet.isUnencrypted ? "body.clear" : "body.obfuscated")
        switch message {
        case .authenticationStart(let start):
          if start.action == .changePassword {
            shown.insert("authentication.change-password")
          } else if start.origin.isEnable {
            shown.insert("authentication.enable")
          } else {
            switch start.origin.authenticationType {
            case .ascii: shown.insert("authentication.ascii")
            case .pap: shown.insert("authentication.pap")
            case .chap: shown.insert("authentication.chap")
            case .msCHAP: shown.insert("authentication.mschap")
            case .msCHAPv2: shown.insert("authentication.mschapv2")
            default: break
            }
          }
        case .authenticationReply(let reply):
          if let name = reply.status.flatMap({ status[$0] }) { shown.insert("authentication.status.\(name)") }
        case .authenticationContinue(let more):
          if more.isAbort { shown.insert("authentication.abort") }
        case .authorizationRequest(let request):
          shown.insert(request.command == nil ? "authorization.shell" : "authorization.command")
        case .authorizationReply(let reply):
          if let name = reply.status.flatMap({ permission[$0] }) { shown.insert("authorization.status.\(name)") }
        case .accountingRequest(let request):
          if request.isStart { shown.insert("accounting.start") }
          if request.isStop { shown.insert("accounting.stop") }
          if request.isWatchdog { shown.insert("accounting.watchdog") }
        case .accountingReply(let reply):
          switch reply.status {
          case .success: shown.insert("accounting.status.success")
          case .error: shown.insert("accounting.status.error")
          case .follow: shown.insert("accounting.status.follow")
          case nil: break
          }
        }
      }
    }
    return shown
  }

  private static let sipScope: Set<String> = ["method", "code", "header", "form", "path", "keepalive"]
  private static let sipHeaders: [String] =
    ((try? ProtocolCatalog.model("sip").behaviours) ?? []).compactMap {
      $0.name.hasPrefix("header.") ? String($0.name.dropFirst(7)) : nil
    }

  private static func sip(_ layers: [any Layer]) -> Set<String> {
    var shown = Set<String>()
    for layer in layers {
      guard let message = layer as? SIP else {
        if let payload = layer as? Payload, payload.bytes.allSatisfy({ $0 == 13 || $0 == 10 }) {
          shown.insert("keepalive.crlf")
        }
        continue
      }
      switch message.kind {
      case .request(let method, _, _): shown.insert("method.\(method)")
      case .response(_, let code, _): shown.insert("code.\(code)")
      }
      for name in sipHeaders where message.header(name) != nil { shown.insert("header.\(name)") }
      if message.headers.contains(where: { $0.name.count == 1 }) { shown.insert("form.compact") }
      // The decoder joins folded lines, so the bytes tell that there was one.
      let head = message.layerContents.dropLast(message.body.count)
      if head.range(of: Data("\r\n ".utf8)) != nil, message.header("Via") != nil { shown.insert("form.folded") }
      if message.values(of: "Via").count > 1 { shown.insert("path.several-hops") }
    }
    return shown
  }

  private static func syslog(_ messages: [Syslog]) -> Set<String> {
    let facilities = [
      "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp",
      "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
    ]
    let severities = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]
    var shown = Set<String>()
    for message in messages {
      if let facility = message.facility { shown.insert("facility.\(facilities[Int(facility)])") }
      if let severity = message.severity { shown.insert("severity.\(severities[Int(severity)])") }
      if message.layerContents.count > 1024 { shown.insert("message.long") }
    }
    return shown
  }

  private static func kerberos(_ messages: [KerberosMessage]) -> Set<String> {
    let names: [KerberosMessageType: String] = [
      .asReq: "AS-REQ", .asRep: "AS-REP", .tgsReq: "TGS-REQ", .tgsRep: "TGS-REP", .krbError: "KRB-ERROR",
    ]
    var shown = Set<String>()
    for message in messages {
      if let name = names[message.messageType] { shown.insert("message.\(name)") }
      if let code = message.errorCode { shown.insert("error.\(code)") }
      // The generator lists the ciphers that a reply uses, not those that a request offers.
      if message.messageType == .asRep || message.messageType == .tgsRep {
        for type in message.encryptionTypes { shown.insert("etype.\(type)") }
      }
    }
    return shown
  }
}
