import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for messages between devices and people, and for remote desktops.
  static let messaging: [String: Check] = [
    "mqtt": Check(
      scope: ["packet", "version", "connect", "login", "will", "qos", "message", "topic", "reason", "property"],
      observe: mqtt),
    "rfb": Check(scope: ["version", "offer", "security", "result", "access", "desktop", "depth"], observe: rfb),
    "irc": Check(
      scope: [
        "command", "code", "channel", "message", "capability", "auth", "line", "ctcp", "dcc", "file", "session.starttls",
      ],
      // The truth file has the last code of each answer, and only commands that are known.
      loose: ["code", "command.FROB", "capability.fancy-colours"], observe: irc),
    "xmpp": xmppCheck, "xmpp-server": xmppCheck,
  ]
  private static let xmppCheck = Check(
    scope: [
      "stream", "feature", "auth", "starttls", "session.starttls", "condition", "iq", "message", "content", "presence",
      "dialback",
    ], observe: xmpp)

  private static func slug(_ text: String) -> String { text.lowercased().replacingOccurrences(of: " ", with: "-") }

  private static func mqtt(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    var version: UInt8 = 4
    func note(_ properties: [MQTTProperty]) {
      for property in properties { shown.insert("property.\(slug(property.name))") }
    }
    func note(_ code: UInt8) {
      // 0x18 and 0x19 are steps of a login.
      guard code > 2, code & 0xfe != 0x18 else { return }
      shown.insert("reason.\(version < 5 ? "failure" : slug(MQTTPacket.reasonName(code) ?? "unknown"))")
    }
    converse(flow, record) { bytes, fromServer in
      guard let packet = MQTTPacket.parse(bytes) else { return .incomplete }
      switch packet.kind {
      case .connect:
        guard let connect = packet.connect else { return .incomplete }
        version = connect.version
        let names: [UInt8: String] = [3: "3.1", 4: "3.1.1", 5: "5.0"]
        shown.formUnion(["packet.CONNECT", "version.\(names[version] ?? "?")"])
        if connect.startsClean { shown.insert("connect.clean") }
        if connect.clientID.isEmpty { shown.insert("connect.no-id") }
        if connect.userName != nil { shown.insert("login.user") }
        if connect.password != nil { shown.insert("login.password") }
        if let will = connect.will {
          shown.insert("will.message")
          if will.isRetained { shown.insert("will.retain") }
          note(will.properties)
        }
        if connect.properties.contains(where: { $0.identifier == 0x15 }) { shown.insert("login.enhanced") }
        note(connect.properties)
      case .connack:
        guard let answer = packet.connectAnswer(version: version) else { return .incomplete }
        if answer.hasSession { shown.insert("connect.resumed") }
        if answer.code != 0 {
          shown.insert("reason.\(slug(MQTTPacket.connectAnswerName(answer.code, version: version) ?? "unknown"))")
        }
        note(answer.properties)
      case .publish:
        guard let message = packet.publish(version: version) else { return .incomplete }
        shown.formUnion(["packet.PUBLISH", "qos.\(packet.header.qualityOfService)"])
        if packet.header.isRetained { shown.insert("message.retain") }
        if packet.header.isDuplicate { shown.insert("message.duplicate") }
        if fromServer { shown.insert("message.from-server") }
        if message.payload.isEmpty { shown.insert("message.empty") }
        if message.payload.count > 65_536 { shown.insert("message.large") }
        if message.topic.isEmpty { shown.insert("topic.alias") }
        note(message.properties)
      case .puback, .pubrec, .pubrel, .pubcomp:
        guard let answer = packet.acknowledgment(version: version) else { return .incomplete }
        note(answer.code)
        note(answer.properties)
      case .subscribe:
        guard let request = packet.subscribe(version: version) else { return .incomplete }
        let filters = request.subscriptions.map(\.filter)
        shown.insert("packet.SUBSCRIBE")
        if filters.count > 1 { shown.insert("topic.several") }
        if filters.contains(where: { $0.contains("+") || $0.contains("#") }) { shown.insert("topic.wildcard") }
        if filters.contains(where: { $0.hasPrefix("$share/") }) { shown.insert("topic.shared") }
        note(request.properties)
      case .unsubscribe:
        if packet.unsubscribe(version: version)?.filters.isEmpty == false { shown.insert("packet.UNSUBSCRIBE") }
      case .suback, .unsuback:
        guard let answer = packet.subscribeAnswer(version: version) else { return .incomplete }
        for code in answer.codes { note(code) }
        note(answer.properties)
      case .pingreq: shown.insert("packet.PINGREQ")
      case .pingresp: break
      case .disconnect, .auth:
        guard let reason = packet.reason(version: version) else { return .incomplete }
        if packet.kind == .disconnect { shown.insert("packet.DISCONNECT") }
        if reason.code == 0x19 { shown.insert("login.again") }
        note(reason.code)
        note(reason.properties)
      }
      return .took(packet.bytesConsumed)
    }
    return shown
  }

  private static func rfb(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    guard let server = RFBVersion.parse(flow.server), let client = RFBVersion.parse(flow.client) else { return shown }
    for version in [server, client] { shown.insert("version.\(version.major).\(version.minor)") }
    var (rest, answers) = (flow.server.dropFirst(RFBVersion.size), flow.client.dropFirst(RFBVersion.size))
    func number() -> UInt32 {
      defer { rest = rest.dropFirst(4) }
      return rest.prefix(4).reduce(0) { $0 << 8 | UInt32($1) }
    }
    func text() -> Bool { number() == rest.count && !rest.isEmpty }
    let type: RFBSecurityType
    if client.listsSecurityTypes {
      let count = Int(rest.removeFirst())
      rest = rest.dropFirst(count)
      if count > 1 { shown.insert("offer.several") }
      type = count == 0 ? .invalid : RFBSecurityType(rawValue: UInt32(answers.removeFirst()))
    } else {
      type = RFBSecurityType(rawValue: number())
    }
    let names: [RFBSecurityType: String] = [
      .invalid: "invalid", .none: "none", .vnc: "vnc", .tight: "tight", .veNCrypt: "vencrypt", .appleRemoteDesktop: "apple",
    ]
    shown.insert("security.\(names[type] ?? "?")")
    switch type {
    case .invalid:
      shown.insert("result.refused")
      if text() { shown.insert("result.reason") }
      return shown
    case .vnc: (rest, answers) = (rest.dropFirst(16), answers.dropFirst(16))
    case .appleRemoteDesktop:
      guard let challenge = RFBAppleChallenge.parse(Data(rest)) else { return shown }
      rest = rest.dropFirst(challenge.bytesConsumed)
      answers = answers.dropFirst(128 + challenge.publicKey.count)
    case .none: break
    default: return shown
    }
    guard !rest.isEmpty else { return shown }
    if type != .none || client.explainsFailures {
      let result = number()
      if result != 0 {
        shown.insert(result == 2 ? "result.too-many" : "result.failed")
        if client.explainsFailures, text() { shown.insert("result.reason") }
        return shown
      }
    }
    guard let access = answers.first, let desktop = RFBServerInit.parse(Data(rest)), desktop.isComplete else { return shown }
    shown.formUnion([
      access == 0 ? "access.exclusive" : "access.shared", desktop.name.isEmpty ? "desktop.unnamed" : "desktop.named",
      "depth.\(desktop.pixelFormat.depth)",
    ])
    return shown
  }

  private static func irc(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    converse(flow, record) { bytes, fromServer in
      guard let end = bytes.firstIndex(of: 10) else { return .incomplete }
      let count = bytes.distance(from: bytes.startIndex, to: end) + 1
      guard let message = IRCMessage.parse(String(decoding: bytes[..<end].dropLast(), as: UTF8.self)) else { return .took(count) }
      let (command, parameters) = (message.command, message.parameters)
      if !message.tags.isEmpty { shown.insert("line.tags") }
      if let number = message.number {
        shown.insert("code." + (number < 10 ? "00\(number)" : "\(number)"))
        if number == 670 {
          shown.insert("session.starttls")
          return .secures(count)
        }
      } else if !fromServer {
        shown.insert("command.\(command)")
        if command == "JOIN", parameters.count > 1 { shown.insert("channel.key") }
        if command == "AUTHENTICATE", let first = parameters.first {
          if ["PLAIN", "EXTERNAL", "SCRAM-SHA-256"].contains(first) { shown.insert("auth.\(first)") }
          if first == "*" { shown.insert("auth.cancelled") }
        }
      }
      if command == "CAP", let names = parameters.last, parameters.count > 1 {
        for name in names.split(separator: " ") where name != "END" && name != "302" {
          shown.insert("capability.\(name.prefix { $0 != "=" })")
        }
        if parameters.contains("NAK") { shown.insert("capability.refused") }
      }
      if command == "PRIVMSG" || command == "NOTICE", let target = parameters.first {
        if fromServer { shown.insert("message.incoming") } else if !target.hasPrefix("#") { shown.insert("message.private") }
        if let inner = message.clientCommand { shown.insert("ctcp.\(inner.prefix { $0 != " " })") }
        if let offer = message.directOffer {
          shown.insert("dcc.\(offer.kind)")
          if offer.kind == "SEND" { shown.insert(fromServer ? "file.incoming" : "file.outgoing") }
          if offer.kind == "SEND", offer.port == 0, offer.token != nil { shown.insert("file.reverse") }
          if offer.name.contains(" ") { shown.insert("file.quoted-name") }
        }
      }
      return .took(count)
    }
    return shown
  }

  private static func xmpp(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    /// The open elements of each side, from the stanza on.
    var open = [false: [String](), true: [String]()]
    converse(flow, record) { bytes, fromServer in
      guard case .token(let token, let size) = XMPPToken.read(bytes) else { return .incomplete }
      switch token {
      case .text, .other: break
      case .close: _ = open[fromServer]!.popLast()
      case .open(let name, let attributes, let isClosed):
        if name == "stream:stream" {
          if !fromServer { shown.insert("stream.\((attributes["xmlns"] ?? "").dropFirst("jabber:".count))") }
          open[fromServer] = []
          break
        }
        let path = open[fromServer]!
        let isSecure = note(name, attributes, in: path, fromServer: fromServer, &shown)
        if isSecure {
          open = [false: [], true: []]
          return .secures(size)
        }
        if !isClosed { open[fromServer]!.append(name) }
      }
      return .took(size)
    }
    return shown
  }

  /// Notes what one element shows. Returns true if TLS begins after it.
  private static func note(
    _ name: String, _ attributes: [String: String], in path: [String], fromServer: Bool, _ shown: inout Set<String>
  ) -> Bool {
    let type = attributes["type"]
    switch (path.first, path.count) {
    case (nil, _):
      switch name {
      case "stream:features": shown.insert("stream.answered")
      case "proceed":
        shown.insert("session.starttls")
        return true
      case "failure" where attributes["xmlns"]?.hasSuffix("xmpp-tls") == true: shown.insert("starttls.refused")
      case "auth": shown.insert("auth.\(attributes["mechanism"] ?? "?")")
      case "challenge": shown.insert("auth.challenge")
      case "iq": if type == "get" || type == "set" { shown.insert("iq.\(type!)") }
      case "message": if let type { shown.insert("message.\(type)") }
      case "presence": shown.insert("presence.\(type ?? "available")")
      case "db:result", "db:verify": shown.insert("dialback.\(type ?? String(name.dropFirst(3)))")
      default: break
      }
    case ("stream:features", 1): shown.insert("feature.\(name)")
    case ("stream:error", 1), ("failure", 1): shown.insert("condition.\(name)")
    case ("message", 1) where name != "error": shown.insert("content.\(name)")
    case (_, 2) where path[1] == "error": shown.insert("condition.\(name)")
    default: break
    }
    return false
  }
}
