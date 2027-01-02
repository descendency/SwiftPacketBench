import FlowCraft
import Foundation
import SwiftPacket

/// The `decoders` subcommand: how fast SwiftPacket reads the messages of each protocol.
///
/// Reading the capture, putting the TCP streams in order, and opening the TLS under another
/// protocol happen before the clock starts. Each TCP segment goes to its decoder by itself, as it
/// does in a monitor.
struct DecoderBenchmark {
  private let capture, truth: URL
  private var export: URL?
  private var protocols: Set<String>?
  private var rounds = 9
  private var json = false

  init(_ values: [String]) throws {
    var arguments = values.makeIterator()
    var paths = [URL]()
    func text(_ option: String) throws -> String {
      guard let value = arguments.next(), !value.isEmpty else { throw UsageError("\(option) requires a value") }
      return value
    }
    while let argument = arguments.next() {
      switch argument {
      case "--json": json = true
      case "--export": export = URL(fileURLWithPath: try text(argument))
      case "--protocols": protocols = Set(try text(argument).split(separator: ",").map(String.init))
      case "--repeat":
        guard let value = Int(try text(argument)), (1...1000).contains(value) else {
          throw UsageError("--repeat requires 1 to 1000 rounds")
        }
        rounds = value
      default:
        guard !argument.hasPrefix("--") else { throw UsageError("Unknown decoders option \(argument)") }
        paths.append(URL(fileURLWithPath: argument))
      }
    }
    guard paths.count == 2 else { throw UsageError("decoders needs a capture and its truth file") }
    if let unknown = protocols?.subtracting(Self.decoders.keys).sorted().first {
      throw UsageError("No decoder for \(unknown). Known: \(Self.decoders.keys.sorted().joined(separator: ", "))")
    }
    (capture, truth) = (paths[0], paths[1])
  }

  func run() throws -> String {
    let report = try self.report()
    return json ? try jsonString(report) : report.text
  }

  // MARK: Report

  struct Report: Codable {
    struct Row: Codable {
      let name: String
      let flows: Int
      /// Calls to the decoder: TCP segments, whole messages for a decoder without a buffer, or
      /// datagrams.
      let pieces: Int
      let bytes: Int
      /// Values that the decoder returned.
      let messages: Int
      /// The median and the fastest time for all flows.
      let nanoseconds: Double
      let fastestNanoseconds: Double

      var megabytesPerSecond: Double { Double(bytes) * 1000 / max(1, nanoseconds) }
    }
    let swiftPacketVersion: String
    let rounds: Int
    let rows: [Row]
    /// Flows without bytes for their decoder, such as a connection that TLS ends in its handshake.
    let unread: [String: Int]

    var text: String {
      func pad(_ text: String, _ width: Int) -> String {
        String(repeating: " ", count: max(0, width - text.count)) + text
      }
      var lines = [
        "protocol".padding(toLength: 13, withPad: " ", startingAt: 0)
          + ["flows", "pieces", "bytes", "messages", "MB/s", "ns/piece", "ns/message"].map { pad($0, 11) }.joined()
      ]
      for row in rows {
        let numbers = [
          "\(row.flows)", "\(row.pieces)", "\(row.bytes)", "\(row.messages)",
          String(format: "%.1f", row.megabytesPerSecond),
          String(format: "%.0f", row.nanoseconds / Double(row.pieces)),
          String(format: "%.0f", row.nanoseconds / Double(max(1, row.messages))),
        ]
        lines.append(
          row.name.padding(toLength: 13, withPad: " ", startingAt: 0) + numbers.map { pad($0, 11) }.joined())
      }
      for (name, count) in unread.sorted(by: { $0.key < $1.key }) {
        lines.append("\(name): \(count) flows without bytes to decode")
      }
      return lines.joined(separator: "\n")
    }
  }

  func report() throws -> Report {
    let records = try DecodeCoverage.records(truth)
    let traffic = try DecodeCoverage.Traffic(CaptureFileReader(contentsOf: capture), records)
    var flows: [String: [Prepared]] = [:]
    var unread: [String: Int] = [:]
    for (flow, record) in zip(traffic.flows, records) {
      guard let name = record.protocol, protocols?.contains(name) != false, let decoder = Self.decoders[name] else { continue }
      let prepared = Prepared(flow, record, decoder)
      if prepared.pieces.isEmpty { unread[name, default: 0] += 1 } else { flows[name, default: []].append(prepared) }
    }
    var rows = try flows.keys.sorted().map { try measure($0, flows[$0]!) }
    if let export { rows.append(try netFlow(export)) }
    guard !rows.isEmpty else { throw UsageError("The capture has no flow of these protocols") }
    return Report(swiftPacketVersion: SwiftPacket.version, rounds: rounds, rows: rows, unread: unread)
  }

  private func measure(_ name: String, _ flows: [Prepared]) throws -> Report.Row {
    try time(
      name, flows: flows.count, pieces: flows.reduce(0) { $0 + $1.pieces.count },
      bytes: flows.reduce(0) { $0 + $1.pieces.reduce(0) { $0 + $1.bytes.count } }
    ) {
      let tally = Tally()
      for flow in flows {
        let read = flow.start(tally)
        for piece in flow.pieces { _ = read(piece.bytes, piece.fromServer) }
      }
      return tally.messages
    }
  }

  /// Runs `body`, which returns the number of messages, until each round is long enough to time.
  private func time(_ name: String, flows: Int, pieces: Int, bytes: Int, _ body: () throws -> Int) throws -> Report.Row {
    func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }
    // The first call also fills caches.
    let messages = try body()
    guard messages > 0 else { throw ReportError("\(name): the decoder found no messages") }
    var start = now()
    _ = try body()
    let calls = Int(max(1, 20_000_000 / max(1, now() - start)))
    var samples = [Double]()
    for _ in 0..<rounds {
      start = now()
      for _ in 0..<calls {
        guard try body() == messages else { throw ReportError("\(name): the decoder found different messages") }
      }
      samples.append(Double(now() - start) / Double(calls))
    }
    samples.sort()
    return .init(
      name: name, flows: flows, pieces: pieces, bytes: bytes, messages: messages,
      nanoseconds: samples[samples.count / 2], fastestNanoseconds: samples[0])
  }

  /// Flow records, which are not in the capture but in what the exporter wrote about it.
  private func netFlow(_ url: URL) throws -> Report.Row {
    let datagrams = try CaptureFileReader(contentsOf: url).parsedPackets.compactMap { packet in
      packet.decoded(using: .standard).layer(NetFlow.self).map { Data($0.layerContents + $0.layerPayload) }
    }
    guard !datagrams.isEmpty else { throw UsageError("\(url.lastPathComponent) has no NetFlow or IPFIX") }
    return try time(
      "netflow", flows: 1, pieces: datagrams.count, bytes: datagrams.reduce(0) { $0 + $1.count }
    ) {
      var session = NetFlowSession()
      var records = 0
      for datagram in datagrams {
        guard let message = Packet.decode(datagram, startingAt: .netflow, using: .standard).layer(NetFlow.self)
        else { continue }
        records += try session.receive(message).records.count
      }
      return records
    }
  }

  private struct ReportError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
  }

  // MARK: Decoders

  final class Tally { var messages = 0 }
  typealias Step = DecodeCoverage.Step
  /// Reads what follows in the stream of one side.
  typealias Read = (_ bytes: Data, _ fromServer: Bool) -> Step

  /// The input of one decoder for one flow.
  private struct Prepared {
    let start: (Tally) -> Read
    var pieces: [DecodeCoverage.Turn] = []

    init(_ flow: DecodeCoverage.Flow, _ record: ExpectedFlow, _ decoder: Decoder) {
      let start = decoder.start(record)
      self.start = start
      switch decoder.input {
      case .datagrams:
        pieces = flow.datagrams.map { .init(fromServer: $0.fromServer, bytes: Data($0.layer.layerContents + $0.layer.layerPayload)) }
      case .webTurns:
        let flow = flow.inSegments
        pieces = TLSRecord.parse(flow.client) == nil ? flow.turns : DecodeCoverage.opened(flow, record).turns
      case .stream:
        var pieces = pieces
        let read = start(Tally())
        DecodeCoverage.converse(flow.inSegments, record) { bytes, fromServer in
          let step = read(bytes, fromServer)
          switch step {
          case .incomplete: break
          case .took(let count), .secures(let count):
            pieces.append(.init(fromServer: fromServer, bytes: Data(bytes.prefix(count))))
          }
          return step
        }
        self.pieces = pieces
      }
    }
  }

  struct Decoder: Sendable {
    enum Input { case stream, webTurns, datagrams }
    var input = Input.stream
    /// Prepares the keys of a flow. The result starts a connection, which is part of the
    /// measured time.
    let start: @Sendable (ExpectedFlow) -> (Tally) -> Read
  }

  /// A decoder that keeps incomplete messages itself. `receive` also tells if TLS begins.
  static func connection<C>(
    _ make: @escaping @Sendable (ExpectedFlow) -> C,
    _ receive: @escaping @Sendable (inout C, Data, Bool) -> (messages: Int, startsTLS: Bool)
  ) -> Decoder {
    Decoder { record in
      let fresh = make(record)
      return { tally in
        var connection = fresh
        return { bytes, fromServer in
          let (messages, startsTLS) = receive(&connection, bytes, fromServer)
          tally.messages += messages
          return startsTLS ? .secures(bytes.count) : .took(bytes.count)
        }
      }
    }
  }

  /// A decoder without a state, which returns the size of the message at the start of the bytes.
  static func message(_ parse: @escaping @Sendable (Data, Bool) -> Int?) -> Decoder {
    Decoder { _ in
      { tally in
        { bytes, fromServer in
          guard !bytes.isEmpty, let count = parse(bytes, fromServer), count > 0 else { return .incomplete }
          tally.messages += 1
          return .took(count)
        }
      }
    }
  }

  /// The frames in a stream or a datagram, and the objects of the messages that they make.
  private static func dnp3(_ input: Decoder.Input) -> Decoder {
    Decoder(input: input) { _ in
      { tally in
        var sides = [DNP3Reassembler(), DNP3Reassembler()]
        return { bytes, fromServer in
          var read = 0
          while case .frame(let frame) = DNP3Frame.parse(bytes.dropFirst(read)) {
            read += frame.bytesConsumed
            tally.messages += 1
            if let message = sides[fromServer ? 1 : 0].add(frame) { keep(message.objects) }
            if input == .stream { break }
          }
          return read > 0 ? .took(read) : .incomplete
        }
      }
    }
  }

  /// A datagram, with the values that its layer gives on request.
  private static func datagram<L: Layer>(
    _ type: LayerType, _: L.Type, _ contents: @escaping @Sendable (L) -> Void
  ) -> Decoder {
    Decoder(input: .datagrams) { _ in
      { tally in
        { bytes, _ in
          if let layer = Packet.decode(bytes, startingAt: type, using: .standard).layer(L.self) {
            contents(layer)
            tally.messages += 1
          }
          return .took(bytes.count)
        }
      }
    }
  }

  private static func read(_ message: DNS) {
    for record in message.answers + message.authorities + message.additionals where record.type != 41 {
      keep(message.content(of: record))
    }
  }
  private static func read(_ message: SIP) {
    keep(message.sessionDescription)
    keep(message.sequence)
  }
  /// Keeps the optimizer from dropping a value that nobody reads.
  @inline(never) static func keep<T>(_ value: T) { withExtendedLifetime(value) {} }

  private static func keyLog(_ record: ExpectedFlow) -> String { (record.keyLog ?? []).joined(separator: "\n") }

  static let decoders: [String: Decoder] = {
    let managed = Decoder(input: .datagrams) { _ in
      { tally in
        { bytes, _ in
          if let message = SNMPMessage.parse(bytes) {
            keep(message.pdu?.bindings)
            tally.messages += 1
          }
          return .took(bytes.count)
        }
      }
    }
    struct TLS {
      var session: TLSSessionDecryptor
      var readers = [TLSHandshakeReader(), TLSHandshakeReader()]
      var rest = [Data(), Data()]
    }
    struct MySQL {
      var session = MySQLSession()
      var inner = [Data(), Data()]
    }
    let http2 = Decoder(input: .webTurns) { _ in
      { tally in
        var connection = HTTP2Connection()
        return { bytes, fromServer in
          tally.messages += (try? connection.receive(bytes, fromServer: fromServer))?.count ?? 0
          return .took(bytes.count)
        }
      }
    }
    /// Elements up to the start of TLS, and then those inside it.
    let xmpp = Decoder { _ in
      { tally in
        { bytes, _ in
          guard case .token(let token, let size) = XMPPToken.read(bytes) else { return .incomplete }
          tally.messages += 1
          if case .open("proceed", _, _) = token { return .secures(size) }
          return .took(size)
        }
      }
    }
    return [
      "bgp": message { bytes, _ in
        guard let message = BGPMessage.parse(bytes) else { return nil }
        keep(message.open)
        keep(message.update)
        keep(message.notification)
        return message.bytesConsumed
      },
      "coap": datagram(.coap, CoAP.self) { keep($0.options) },
      "dhcp": datagram(.dhcpv4, DHCPv4.self) { for option in $0.options { keep(option.content) } },
      "dns": datagram(.dns, DNS.self) { read($0) },
      "dns-tcp": message { bytes, _ in
        guard case .message(let message, let count)? = try? DNSTCPFramer.parse(bytes) else { return nil }
        read(message)
        return count
      },
      "ftp": connection({ _ in FTPConnection() }) {
        let events = $0.receive($1, fromServer: $2)
        return (events.count, events.contains { if case .startTLS = $0 { true } else { false } })
      },
      "h2": http2,
      "http": connection({ _ in HTTPConnection() }) { ($0.receive($1, fromServer: $2).count, false) },
      "http2": http2,
      "imap": connection({ _ in IMAPConnection() }) {
        let events = $0.receive($1, fromServer: $2)
        return (events.count, events.contains { if case .startTLS = $0 { true } else { false } })
      },
      "kerberos": message { bytes, _ in
        guard bytes.count > 4, let message = KerberosMessage.parse(bytes) else { return nil }
        keep(message.contents)
        return 4 + bytes.prefix(4).reduce(0) { $0 << 8 | Int($1) }
      },
      "kerberos-udp": datagram(.kerberos, Kerberos.self) { keep($0.message.contents) },
      "ldap": Decoder { _ in
        { tally in
          var asked = false
          return { bytes, fromServer in
            guard let first = bytes.first else { return .incomplete }
            guard first == 0x30 else {
              // Messages that SASL signs or seals.
              guard let message = SASLProtectedMessage.parse(bytes) else { return .incomplete }
              tally.messages += 1
              return .took(message.bytesConsumed)
            }
            guard let message = LDAPMessage.parse(bytes) else { return .incomplete }
            tally.messages += 1
            for control in message.controls { keep(control.content) }
            switch message.body {
            case .extended(let oid, _): asked = LDAPMessage.extendedOperationName(oid) == "start-tls"
            case .extendedResult(let result, _, _) where asked && result.code == 0:
              return .secures(message.bytesConsumed)
            default: break
            }
            return .took(message.bytesConsumed)
          }
        }
      },
      "dnp3": dnp3(.stream), "dnp3-udp": dnp3(.datagrams),
      "irc": Decoder { _ in
        { tally in
          { bytes, _ in
            guard let end = bytes.firstIndex(of: 10) else { return .incomplete }
            let message = IRCMessage.parse(String(decoding: bytes[..<end].dropLast(), as: UTF8.self))
            keep(message?.directOffer)
            tally.messages += 1
            let size = bytes.distance(from: bytes.startIndex, to: end) + 1
            return message?.number == 670 ? .secures(size) : .took(size)
          }
        }
      },
      "mqtt": Decoder { _ in
        { tally in
          var version: UInt8 = 4
          return { bytes, _ in
            guard let packet = MQTTPacket.parse(bytes) else { return .incomplete }
            if let connect = packet.connect {
              version = connect.version
              keep(connect)
            }
            keep(packet.publish(version: version))
            keep(packet.subscribe(version: version))
            keep(packet.reason(version: version))
            tally.messages += 1
            return .took(packet.bytesConsumed)
          }
        }
      },
      // Only the start of a session has decoders. Pixels follow.
      "rfb": message { bytes, _ in
        if let version = RFBVersion.parse(bytes) {
          keep(version)
          return RFBVersion.size
        }
        keep(RFBServerInit.parse(bytes))
        return bytes.count
      },
      "xmpp": xmpp, "xmpp-server": xmpp,
      "modbus": message { bytes, fromServer in
        guard let message = ModbusTCPMessage.parse(bytes) else { return nil }
        keep(message.body(isRequest: !fromServer))
        return message.bytesConsumed
      },
      "mysql": Decoder { _ in
        { tally in
          var state = MySQL()
          return { bytes, fromServer in
            if state.session.isCompressed {
              guard let outer = MySQLCompressedPacket.parse(bytes), let contents = outer.contents else { return .incomplete }
              let side = fromServer ? 1 : 0
              state.inner[side] += contents
              while let packet = MySQLPacket.parse(state.inner[side]) {
                state.inner[side] = state.inner[side].dropFirst(packet.bytesConsumed)
                keep(state.session.receive(packet, fromServer: fromServer))
                tally.messages += 1
              }
              return .took(outer.bytesConsumed)
            }
            guard let packet = MySQLPacket.parse(bytes) else { return .incomplete }
            tally.messages += 1
            if case .tlsRequest = state.session.receive(packet, fromServer: fromServer) { return .secures(packet.bytesConsumed) }
            return .took(packet.bytesConsumed)
          }
        }
      },
      "ntp": datagram(.ntp, NTP.self) { message in
        keep(message.control?.variables)
        keep(message.authenticator)
      },
      // HTTP with the files in it.
      "ocsp": connection({ _ in FileExchanges() }) { ($0.receive($1, fromServer: $2) { $0.ocsp(at: $1) }, false) },
      "pe": connection({ _ in FileExchanges() }) { ($0.receive($1, fromServer: $2) { $0.programs(at: $1) }, false) },
      "pop3": connection({ _ in POP3Connection() }) {
        let events = $0.receive($1, fromServer: $2)
        return (events.count, events.contains { if case .startTLS = $0 { true } else { false } })
      },
      "postgres": Decoder { _ in
        { tally in
          var session = PostgreSQLSession()
          return { bytes, fromServer in
            guard let (message, count) = session.receive(bytes, fromServer: fromServer) else { return .incomplete }
            tally.messages += 1
            if case .encryptionReply(true) = message { return .secures(count) }
            return .took(count)
          }
        }
      },
      "rdp": Decoder { _ in
        { tally in
          var reader = DecodeCoverage.DesktopReader()
          return { bytes, fromServer in
            guard let (message, step) = reader.next(bytes, fromServer) else { return .incomplete }
            tally.messages += 1
            if case .rdp(.data(_, true, let data)) = message { keep(RDPClientInfo(data)) }
            return step
          }
        }
      },
      "rdpeudp": Decoder(input: .datagrams) { _ in
        { tally in
          { bytes, _ in
            if RDPEUDPHandshake(bytes) != nil { tally.messages += 1 }
            return .took(bytes.count)
          }
        }
      },
      "quic": Decoder(input: .datagrams) { record in
        let keys = SSLKeyLog.parse(keyLog(record))
        return { tally in
          var connection = QUICConnection(keyLog: keys)
          var web = HTTP3Connection()
          return { bytes, fromServer in
            for packet in connection.receive(bytes, fromServer: fromServer) {
              tally.messages += packet.frames.count
              if packet.handshakeMessages.contains(where: \.refusesEarlyData) { web = HTTP3Connection() }
              // DNS has no frames of its own.
              if connection.applicationProtocol == "doq" { continue }
              for part in packet.streams {
                tally.messages += web.receive(
                  part.bytes, streamID: part.streamID, fromServer: fromServer, isFinal: part.isFinal).count
              }
            }
            return .took(bytes.count)
          }
        }
      },
      "radius": datagram(.radius, RADIUS.self) { keep($0.attributes.map(\.contents)) },
      "radius-accounting": datagram(.radius, RADIUS.self) { keep($0.attributes.map(\.contents)) },
      "redis": message { bytes, fromServer in
        guard case .value(_, let count) = fromServer ? RESPFramer.parse(bytes) : RESPFramer.parseCommand(bytes).0
        else { return nil }
        return count
      },
      "sip": datagram(.sip, SIP.self) { read($0) },
      "sip-tcp": message { bytes, _ in
        switch SIPFramer.parse(bytes) {
        case .message(let message, let count):
          read(message)
          return count
        case .keepAlive(let count): return count
        case .incomplete, .malformed: return nil
        }
      },
      "smb": Decoder { record in
        let keys = DecodeCoverage.smbKeys(record)
        return { tally in
          var connection = SMB2Connection(sessionKeys: keys)
          return { bytes, fromServer in
            guard let frame = SMB2Message.unframeNetBIOS(bytes) else { return .incomplete }
            if case .messages(let list) = connection.receive(frame.payload, fromServer: fromServer) {
              for item in list { keep(item.message.contents) }
              tally.messages += list.count
            }
            return .took(frame.bytesConsumed)
          }
        }
      },
      "smtp": connection({ _ in SMTPConnection() }) {
        let events = $0.receive($1, fromServer: $2)
        return (events.count, events.contains { if case .startTLS = $0 { true } else { false } })
      },
      "snmp": managed, "snmp-trap": managed,
      "ssh": connection({ SSHConnection(keyLog: .parse(keyLog($0))) }) { ($0.receive($1, fromServer: $2).count, false) },
      "syslog": datagram(.syslog, Syslog.self) { keep($0.contents) },
      "syslog-tcp": message { bytes, _ in
        guard case .message(let message, _, let count) = SyslogTCPFramer.parse(bytes) else { return nil }
        keep(message.contents)
        return count
      },
      "tacacs": Decoder { record in
        let secret = DecodeCoverage.tacacsSecret(record)
        return { tally in
          { bytes, _ in
            guard case .packet(let packet, let count) = TACACSPlusPacket.parse(bytes) else { return .incomplete }
            keep(packet.message(secret: secret))
            tally.messages += 1
            return .took(count)
          }
        }
      },
      "tls": connection({ TLS(session: TLSSessionDecryptor(keyLog: .parse(keyLog($0)))) }) { state, bytes, fromServer in
        let side = fromServer ? 1 : 0
        var found = 0
        state.rest[side] += bytes
        while let record = TLSRecord.parse(state.rest[side]) {
          state.rest[side] = state.rest[side].dropFirst(record.wireLength)
          guard let content = state.session.receive(record, fromServer: fromServer) else { continue }
          found += content.contentType == 22 ? state.readers[side].receive(content.bytes).count : 1
        }
        return (found, false)
      },
    ].merging(remote) { $1 }.merging(peers) { $1 }
  }()
}

extension DecodeCoverage.Flow {
  /// The same flow with a turn for each TCP segment.
  fileprivate var inSegments: Self {
    var copy = self
    copy.turns = []
    var sizes = segments.makeIterator()
    for turn in turns {
      var rest = turn.bytes[...]
      while !rest.isEmpty, let segment = sizes.next() {
        copy.turns.append(.init(fromServer: turn.fromServer, bytes: Data(rest.prefix(segment.size))))
        rest = rest.dropFirst(segment.size)
      }
    }
    return copy
  }
}

extension TLSHandshakeMessage {
  /// Whether a server of QUIC does not take early data. There may have been none.
  var refusesEarlyData: Bool {
    guard case .encryptedExtensions(let list) = self else { return false }
    return !list.contains { $0.type == 42 }
  }
}
