import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for the services that keep a network running, and for calls.
  static let infrastructure: [String: Check] = [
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
      scope: syslogParts.union(["facility", "severity", "message.long"]),
      observe: { flow, _ in syslog(flow.datagrams.compactMap { $0.layer as? Syslog }) }),
    "syslog-tcp": Check(
      scope: syslogParts.union(["facility", "severity", "message.long", "framing"]),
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
    let secret = record.keyLog?.first { $0.hasPrefix(prefix) }.map { bytes(hex: $0.dropFirst(prefix.count)) }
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
      note(message.contents, &shown)
    }
    return shown
  }

  private static let syslogParts: Set<String> = ["format", "header", "time", "text", "data", "tag", "content"]

  private static func note(_ parts: SyslogContents, _ shown: inout Set<String>) {
    switch parts.format {
    case .bare: shown.insert("format.no-header")
    case .bsd:
      shown.formUnion(["format.bsd", parts.processID == nil ? "tag.plain" : "tag.pid"])
      if parts.time?.year != nil { shown.insert("time.year") }
    case .ietf:
      shown.formUnion(["format.ietf", parts.time?.offset == 0 ? "time.utc" : "time.offset"])
      if parts.time?.fraction != nil { shown.insert("time.fraction") }
      if parts.messageID == nil { shown.insert("header.nil") }
      if parts.isMarkedUTF8 { shown.insert("text.utf-8") }
      if parts.text == nil { shown.insert("text.none") }
      if parts.structuredData.isEmpty { shown.insert("data.none") }
      if parts.structuredData.count > 1 { shown.insert("data.several") }
      for element in parts.structuredData {
        shown.insert("data.\(element.id.contains("@") ? "private" : element.id)")
        if element.parameters.contains(where: { $0.value.contains { "\"\\]".contains($0) } }) {
          shown.insert("data.escaped")
        }
      }
    }
    switch parts.body {
    case .text: break
    case .cef(_, _, _, _, _, _, let fields): shown.insert(fields.isEmpty ? "content.unread" : "content.cef")
    case .leef(_, _, _, _, let fields): shown.insert(fields.isEmpty ? "content.unread" : "content.leef")
    case .json: shown.insert("content.json")
    case .keyValues: shown.insert("content.key-value")
    case .cisco: shown.insert("content.cisco")
    }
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
