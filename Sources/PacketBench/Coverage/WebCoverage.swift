import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for the binary versions of HTTP.
  static let web: [String: Check] = {
    let scope: Set<String> = [
      "connection.error", "connection.shutdown", "cookie", "error", "flag", "flow", "frame", "grpc", "hpack", "method",
      "setting", "settings", "start", "status", "stream", "websocket",
    ]
    let quicScope: Set<String> = [
      "alert", "application", "certificate", "close.CRYPTO_ERROR", "early-data", "group", "h3", "handshake.full",
      "handshake.hello-retry", "handshake.resumed", "header", "key-update", "keys", "packet", "parameter", "path",
      "qpack", "ticket", "tunnel", "version",
    ]
    let closes = [
      "NO_ERROR", "INTERNAL_ERROR", "CONNECTION_REFUSED", "FLOW_CONTROL_ERROR", "STREAM_LIMIT_ERROR", "STREAM_STATE_ERROR",
      "FINAL_SIZE_ERROR", "FRAME_ENCODING_ERROR", "TRANSPORT_PARAMETER_ERROR", "CONNECTION_ID_LIMIT_ERROR",
      "PROTOCOL_VIOLATION", "INVALID_TOKEN", "APPLICATION_ERROR",
    ].map { "close.\($0)" }
    return [
      "http2": Check(scope: scope, observe: http2), "h2": Check(scope: scope, observe: http2),
      // A connection that fails on purpose holds a few things that its case does not mention.
      "quic": Check(
        scope: scope.union(quicScope).union(closes).subtracting(["cookie"]),
        loose: ["application.h3", "h3.MAX_PUSH_ID", "setting.unknown", "stream.push"], observe: quic),
    ]
  }()

  /// The turns inside TLS, and the protocol that both sides agreed on.
  static func opened(_ flow: Flow, _ record: ExpectedFlow) -> (turns: [Turn], application: String?) {
    var session = TLSSessionDecryptor(keyLog: .parse((record.keyLog ?? []).joined(separator: "\n")))
    var rest = [false: Data(), true: Data()]
    var reader = TLSHandshakeReader()
    var turns = [Turn]()
    var application: String?
    for turn in flow.turns {
      let side = turn.fromServer
      rest[side]! += turn.bytes
      while let part = TLSRecord.parse(rest[side]!) {
        rest[side] = rest[side]!.dropFirst(part.wireLength)
        guard let content = session.receive(part, fromServer: side) else { continue }
        if content.contentType == 23 { turns.append(Turn(fromServer: side, bytes: content.bytes)) }
        guard content.contentType == 22, side else { continue }
        for message in reader.receive(content.bytes) {
          let list: [TLSExtension]
          switch message {
          case .serverHello(let hello): list = hello.extensions
          case .encryptedExtensions(let extensions): list = extensions
          default: continue
          }
          for item in list { if case .applicationProtocols(let names) = item.content { application = names.first } }
        }
      }
    }
    return (turns, application)
  }

  /// What HTTP/2 and HTTP/3 have in common: requests and answers on streams.
  struct WebStreams {
    private struct Stream {
      var isGRPC = false, isSocket = false
      var isAnswered = false
      var bytes = [Data(), Data()]
      var messages = [0, 0]
    }
    private var streams: [UInt64: Stream] = [:]
    private(set) var shown = Set<String>()

    mutating func fields(_ id: UInt64, fromServer: Bool, _ fields: [HTTPHeader]) {
      func value(_ name: String) -> String? { fields.first { $0.name == name }?.value }
      if fields.filter({ $0.name == "cookie" }).count > 1 { shown.insert("cookie.crumbs") }
      if !fromServer {
        if let method = value(":method") { shown.insert("method.\(method)") }
        streams[id, default: Stream()].isSocket = value(":protocol") == "websocket"
        streams[id]!.isGRPC = value("content-type")?.hasPrefix("application/grpc") == true
      } else if let status = value(":status") {
        shown.insert("status.\(status)")
        if !status.hasPrefix("1") { streams[id, default: Stream()].isAnswered = true }
      } else if streams[id]?.isAnswered == true {
        shown.insert("stream.trailers")
        if let code = value("grpc-status").flatMap(Int.init), GRPCMessage.statusName(code) != nil, let stream = streams[id] {
          shown.insert(stream.messages == [1, 1] ? "grpc.unary" : "grpc.stream")
        }
      }
    }

    mutating func data(_ id: UInt64, fromServer: Bool, _ bytes: Data) {
      let side = fromServer ? 1 : 0
      guard var stream = streams[id], stream.isGRPC || stream.isSocket else { return }
      stream.bytes[side] += bytes
      if stream.isGRPC {
        while let message = try? GRPCMessage.parse(stream.bytes[side]) {
          stream.bytes[side] = stream.bytes[side].dropFirst(message.wireLength)
          stream.messages[side] += 1
        }
      } else {
        while let frame = try? WebSocketFrame.parse(stream.bytes[side]) {
          stream.bytes[side] = stream.bytes[side].dropFirst(frame.wireLength)
          if frame.isMasked == !fromServer, frame.text == "hello" { stream.messages[side] += 1 }
          if frame.closeCode == 1000, stream.messages[side] == 1, fromServer { shown.insert("websocket") }
        }
      }
      streams[id] = stream
    }
  }

  private static func http2(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    var turns = flow.turns
    if record.protocol == "h2" {
      let (inner, application) = opened(flow, record)
      turns = inner
      if application == "h2" { shown.insert("start.alpn") }
    } else if HTTP2Framer.looksLikeHTTP2Preface(flow.client) {
      shown.insert("start.prior-knowledge")
    }
    var connection = HTTP2Connection()
    var streams = WebStreams()
    var settings = [false: 0, true: 0]
    /// Requests without a complete answer, and what the server has promised.
    var open = Set<UInt32>(), promised = Set<UInt32>()
    for turn in turns {
      let events: [HTTP2Connection.Event]
      do { events = try connection.receive(turn.bytes, fromServer: turn.fromServer) } catch {
        shown.insert("frame.unread")
        continue
      }
      for event in events {
        if event.frame.paddingLength > 0 { shown.insert("flag.padded") }
        let id = event.streamID
        let server = event.fromServer
        let name: String
        switch event.contents {
        case .data(let bytes):
          name = "DATA"
          streams.data(UInt64(id), fromServer: server, bytes)
          let left = min(connection.connectionWindow(fromServer: server), connection.streamWindow(id, fromServer: server))
          if !event.endsStream && left <= event.frame.paddingLength { shown.insert("flow.blocked") }
        case .headers(_, let priority):
          name = "HEADERS"
          if priority != nil { shown.insert("flag.priority") }
          if server, promised.contains(id) { shown.insert("stream.push") }
          if !server {
            open.insert(id)
            if open.count > 1 { shown.insert("stream.concurrent") }
          }
        case .priority: name = "PRIORITY"
        case .resetStream(let error):
          name = "RST_STREAM"
          shown.insert("error.\(error)")
          open.remove(id)
          if promised.contains(id) {
            shown.insert("stream.push-refused")
          } else {
            let names: [UInt32: String] = server ? [0: "early-answer", 7: "refused"] : [8: "cancelled"]
            if let name = names[error.rawValue] { shown.insert("stream.\(name)") }
          }
        case .settings(let list):
          name = "SETTINGS"
          settings[server]! += 1
          if settings[server]! > 1 { shown.insert("settings.changed") }
          for setting in list { shown.insert("setting.\(setting.name ?? "unread")") }
        case .settingsAcknowledgment: name = "SETTINGS"
        case .pushPromise(let stream, _):
          name = "PUSH_PROMISE"
          promised.insert(stream)
        case .ping: name = "PING"
        case .goAway(_, let error, _):
          name = "GOAWAY"
          shown.insert("error.\(error)")
          shown.insert(error.rawValue == 0 ? "connection.shutdown" : "connection.error")
        case .windowUpdate: name = "WINDOW_UPDATE"
        case .continuation: name = "CONTINUATION"
        case .alternativeService(_, let value): name = value.contains("ma=") ? "ALTSVC" : "ALTSVC unread"
        case .origins(let list): name = list.allSatisfy { $0.hasPrefix("https://") } ? "ORIGIN" : "ORIGIN unread"
        case .priorityUpdate(_, let value): name = value == "u=1, i" ? "PRIORITY_UPDATE" : "PRIORITY_UPDATE unread"
        case .other: name = "unknown"
        }
        shown.insert("frame.\(name)")
        if let block = event.block {
          streams.fields(UInt64(event.promisedStreamID ?? id), fromServer: event.promisedStreamID == nil && server, block.headers)
          if !block.sizeUpdates.isEmpty { shown.insert("hpack.resize") }
          if block.evictionCount > 0 { shown.insert("hpack.eviction") }
          for field in block.fields {
            switch field.coding {
            case .indexed: shown.insert(field.index < 62 ? "hpack.static" : "hpack.dynamic")
            case .incremental: shown.insert("hpack.incremental")
            case .withoutIndexing: shown.insert("hpack.without-indexing")
            case .neverIndexed: shown.insert("hpack.never-indexed")
            }
            if field.coding == .indexed { continue }
            shown.insert(field.isValueHuffman ? "hpack.huffman" : "hpack.raw")
            if field.index == 0 { shown.insert(field.isNameHuffman ? "hpack.huffman" : "hpack.raw") }
          }
        }
        if event.endsStream, server { open.remove(id) }
      }
    }
    return shown.union(streams.shown)
  }

  private static func quic(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    var connection = QUICConnection(keyLog: .parse((record.keyLog ?? []).joined(separator: "\n")))
    var web = HTTP3Connection()
    var streams = WebStreams()
    var questions: [UInt64: Data] = [:]
    var open = Set<UInt64>(), relays = Set<UInt64>()
    var hasOffer = false, hasEarly = false, hasRetry = false
    /// IDs of the server that the client did not see in a header.
    var fresh = Set<Data>()

    func note(_ code: UInt64) {
      if connection.applicationProtocol == "h3" { shown.insert("error.\(HTTP3ErrorCode(rawValue: code))") }
    }
    func note(_ parameters: QUICTransportParameters) {
      for id in parameters.parameterIDs {
        let name = QUICTransportParameters.name(of: id) ?? String(id)
        let isRead =
          switch id {
          case 0x02: parameters.statelessResetToken?.count == 16
          case 0x0D: parameters.preferredAddress?.ipv4Port == 443
          case 0x11: parameters.versionInformation?.available.isEmpty == false
          case 0x20: parameters.maxDatagramFrameSize == 65536
          default: true
          }
        shown.insert("parameter.\(name)\(isRead ? "" : " unread")")
      }
    }
    func note(_ message: TLSHandshakeMessage, _ server: Bool) {
      func extensions(_ list: [TLSExtension]) {
        for item in list {
          if case .quicParameters(let parameters) = item.content { note(parameters) }
        }
      }
      switch message {
      case .clientHello(let hello):
        hasEarly = hello[42] != nil || hasEarly
        extensions(hello.extensions)
      case .serverHello(let hello):
        if hello.isRetryRequest {
          hasRetry = true
          return
        }
        if hasRetry { shown.insert("handshake.hello-retry") }
        shown.insert(hello[41] != nil ? "handshake.resumed" : "handshake.full")
        let suites: [UInt16: String] = [0x1301: "aes-128-gcm", 0x1302: "aes-256-gcm", 0x1303: "chacha20"]
        shown.insert("keys.\(suites[hello.cipherSuites[0]] ?? "unread")")
        if case .keyShares(let shares)? = hello[51]?.content { shown.insert("group.\(groupNames[shares[0].group]!)") }
        if connection.version == QUICDecoder.version2 { shown.insert("version.2") }
      case .encryptedExtensions(let list):
        extensions(list)
        if hasEarly { shown.insert(list.contains { $0.type == 42 } ? "early-data.accepted" : "early-data.rejected") }
        // The client sends all of its streams again.
        if message.refusesEarlyData { web = HTTP3Connection() }
      case .certificate(_, let list):
        if !server, list.first?.certificate != nil { shown.insert("certificate.client") }
        for item in list.first?.extensions ?? [] {
          if case .status(let status) = item.content, status.response?.status == 0 { shown.insert("certificate.ocsp-stapling") }
        }
      case .newSessionTicket: shown.insert("ticket.new")
      case .other: shown.insert("handshake.unread")
      default: break
      }
    }
    func note(_ frame: QUICFrame, _ server: Bool) {
      let name: String
      switch frame {
      case .padding: name = "PADDING"
      case .ping: name = "PING"
      case .acknowledgment(let item): name = item.congestion == nil ? "ACK" : "ACK_ECN"
      case .resetStream(let id, let error, _):
        name = "RESET_STREAM"
        note(error)
        if server, error == 0x10B { shown.insert("stream.refused") }
        open.remove(id)
      case .stopSending(_, let error):
        name = "STOP_SENDING"
        note(error)
        if !server, error == 0x10C { shown.insert("stream.cancelled") }
        if server, error == 0x100 { shown.insert("stream.early-answer") }
      case .crypto: name = "CRYPTO"
      case .newToken: name = "NEW_TOKEN"
      case .stream: name = "STREAM"
      case .maxData: name = "MAX_DATA"
      case .maxStreamData: name = "MAX_STREAM_DATA"
      case .maxStreams: name = "MAX_STREAMS"
      case .dataBlocked: name = "DATA_BLOCKED"
      case .streamDataBlocked: name = "STREAM_DATA_BLOCKED"
      case .streamsBlocked: name = "STREAMS_BLOCKED"
      case .newConnectionID(_, _, let id, _):
        name = "NEW_CONNECTION_ID"
        if server { fresh.insert(id) }
      case .retireConnectionID: name = "RETIRE_CONNECTION_ID"
      case .pathChallenge: name = "PATH_CHALLENGE"
      case .pathResponse: name = "PATH_RESPONSE"
      case .connectionClose(let error, _, _):
        name = "CONNECTION_CLOSE"
        shown.insert("close.\(error)")
        if let alert = error.alert { shown.insert("alert.\(alert.descriptionName)") }
      case .applicationClose(let error, _):
        name = "CONNECTION_CLOSE"
        note(error)
      case .handshakeDone: name = "HANDSHAKE_DONE"
      case .datagram(let bytes):
        name = "DATAGRAM"
        if let datagram = try? HTTP3Datagram.parse(bytes), relays.contains(datagram.streamID),
          [40, 90].contains(datagram.proxiedPacket?.count)
        {
          shown.insert("tunnel.udp")
        }
      }
      shown.insert("frame.\(name)")
    }
    func note(_ event: HTTP3Connection.Event) {
      let id = event.streamID
      let server = event.fromServer
      func fields(_ section: QPACKSection) {
        for field in section.fields {
          if field.isNeverIndexed { shown.insert("qpack.never-indexed") }
          switch field.coding {
          case .indexed: shown.insert(field.isStatic ? "qpack.static" : "qpack.dynamic")
          case .indexedPostBase: shown.insert("qpack.post-base")
          case .nameReference, .nameReferencePostBase:
            shown.formUnion(["qpack.name-reference", field.isValueHuffman ? "qpack.huffman" : "qpack.raw"])
          case .literal:
            shown.formUnion([
              "qpack.literal", field.isValueHuffman ? "qpack.huffman" : "qpack.raw",
              field.isNameHuffman ? "qpack.huffman" : "qpack.raw",
            ])
          }
        }
      }
      switch event.content {
      case .opened(let kind):
        switch kind {
        case .control: shown.insert("stream.control")
        case .qpackEncoder: shown.insert("stream.qpack-encoder")
        case .qpackDecoder: shown.insert("stream.qpack-decoder")
        case .push: shown.insert("stream.push")
        case .other: shown.insert("stream.unknown")
        case .request: break
        }
      case .data(let bytes):
        if id & 2 == 0 || id % 4 == 3 { shown.insert("h3.DATA") }
        streams.data(id, fromServer: server, bytes)
      case .encoder(let instruction):
        switch instruction {
        case .setCapacity: shown.insert("qpack.capacity")
        case .insertWithNameReference(_, _, let isHuffman):
          shown.formUnion(["qpack.insert.name-reference", isHuffman ? "qpack.huffman" : "qpack.raw"])
        case .insertWithLiteralName(_, let isName, let isValue):
          shown.formUnion([
            "qpack.insert.literal", isName ? "qpack.huffman" : "qpack.raw", isValue ? "qpack.huffman" : "qpack.raw",
          ])
        case .duplicate: shown.insert("qpack.duplicate")
        }
      case .decoder(let instruction):
        switch instruction {
        case .sectionAcknowledgment: shown.insert("qpack.section-ack")
        case .streamCancellation: shown.insert("qpack.stream-cancellation")
        case .insertCountIncrement: shown.insert("qpack.insert-count")
        }
      case .ended: if server { open.remove(id) }
      case .frame(let frame):
        switch frame {
        case .headers(let section):
          shown.insert("h3.HEADERS")
          fields(section)
          streams.fields(id, fromServer: server, section.headers)
          if !server {
            open.insert(id)
            if open.count > 1 { shown.insert("stream.concurrent") }
            if section[":protocol"] == "connect-udp" { relays.insert(id) }
          }
        case .pushPromise(_, let section):
          shown.insert("h3.PUSH_PROMISE")
          fields(section)
        case .cancelPush: shown.formUnion(["h3.CANCEL_PUSH", "stream.push-refused"])
        case .settings(let list):
          shown.insert("h3.SETTINGS")
          for setting in list { shown.insert("setting.\(setting.name ?? "unknown")") }
        case .goAway: shown.formUnion(["h3.GOAWAY", "connection.shutdown"])
        case .maxPushID: shown.insert("h3.MAX_PUSH_ID")
        case .priorityUpdate(_, _, let value): shown.insert(value == "u=1, i" ? "h3.PRIORITY_UPDATE" : "h3.PRIORITY_UPDATE unread")
        case .other: shown.insert("h3.unknown")
        }
      }
    }

    var target = Data()
    for (place, (server, layer)) in flow.datagrams.enumerated() {
      let packets = connection.receive(layer.layerContents + layer.layerPayload, fromServer: server)
      if packets.count > 1 { shown.insert("packet.coalesced") }
      for packet in packets {
        switch packet.kind {
        case .initial: shown.insert("packet.initial")
        case .zeroRTT: shown.insert("packet.0-rtt")
        case .handshake: shown.insert("packet.handshake")
        case .oneRTT: shown.insert("packet.1-rtt")
        case .statelessReset: shown.insert("packet.stateless-reset")
        case .versionNegotiation: shown.insert(packet.supportedVersions.contains(1) ? "packet.version-negotiation" : "packet.unread")
        case .retry: shown.insert(packet.hasValidRetryTag ? "packet.retry" : "packet.retry unread")
        }
        if [.initial, .zeroRTT, .handshake, .oneRTT].contains(packet.kind), !packet.isOpened { shown.insert("packet.\(packet.kind) sealed") }
        if packet.spinBit { shown.insert("header.spin") }
        if packet.kind == .oneRTT, !server, fresh.contains(packet.destinationConnectionID) { shown.insert("path.new-id") }
        if packet.kind == .oneRTT, !server {
          if place == flow.movedAt { shown.insert(target == packet.destinationConnectionID ? "path.rebinding" : "path.migration") }
          target = packet.destinationConnectionID
        }
        for message in packet.handshakeMessages { note(message, server) }
        if !hasOffer, let name = connection.applicationProtocol {
          shown.insert("application.\(name)")
          hasOffer = true
        }
        for frame in packet.frames { note(frame, server) }
        for part in packet.streams {
          if connection.applicationProtocol == "doq" {
            questions[part.streamID, default: Data()] += part.bytes
          } else {
            for event in web.receive(part.bytes, streamID: part.streamID, fromServer: server, isFinal: part.isFinal) { note(event) }
          }
        }
      }
    }
    if connection.keyUpdateCounts.contains(where: { $0 > 0 }) { shown.insert("key-update") }
    if connection.applicationProtocol == "doq", (try? DNSDecoder().decode((questions[0] ?? Data()).dropFirst(2))) == nil { shown.insert("application.unread") }
    return shown.union(streams.shown)
  }
}
