import Foundation

/// MQTT 3.1, 3.1.1 and 5 between devices or services and a broker. Each case is one connection.
struct MQTTModel: ProtocolModel {
  let name = "mqtt"
  let port: UInt16 = 1883
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws {
    try Self.recipes[index].build(&out)
  }

  let behaviours =
    behaviourList([
      "MQTT 3.1": "version.3.1",
      "MQTT 3.1.1":
        "version.3.1.1 packet.CONNECT packet.PUBLISH packet.SUBSCRIBE packet.UNSUBSCRIBE packet.PINGREQ "
        + "packet.DISCONNECT connect.clean connect.resumed connect.no-id login.user login.password "
        + "will.message will.retain qos.0 qos.1 qos.2 message.retain message.duplicate message.empty "
        + "message.large message.from-server topic.several topic.wildcard session.unanswered "
        + "session.split session.combined session.tls session.websocket reason.unacceptable-protocol-version "
        + "reason.identifier-rejected reason.failure",
      "MQTT 5": "version.5.0 login.enhanced login.again topic.shared topic.alias",
    ])
    + reasons.values.sorted().map { Behaviour(name: "reason.\($0.slug)", source: "MQTT 5 section 2.4") }
    + propertyNames.values.sorted().map { Behaviour(name: "property.\($0.slug)", source: "MQTT 5 section 2.2.2.2") }

  // MARK: Codes

  /// The codes of MQTT 5 that say more than success.
  private static let reasons: [UInt8: String] = [
    0x04: "Disconnect with Will Message", 0x10: "No matching subscribers", 0x11: "No subscription existed",
    0x80: "Unspecified error", 0x81: "Malformed Packet", 0x82: "Protocol Error",
    0x83: "Implementation specific error", 0x84: "Unsupported Protocol Version",
    0x85: "Client Identifier not valid", 0x86: "Bad User Name or Password", 0x87: "Not authorized",
    0x88: "Server unavailable", 0x89: "Server busy", 0x8a: "Banned", 0x8b: "Server shutting down",
    0x8c: "Bad authentication method", 0x8d: "Keep Alive timeout", 0x8e: "Session taken over",
    0x8f: "Topic Filter invalid", 0x90: "Topic Name invalid", 0x91: "Packet Identifier in use",
    0x92: "Packet Identifier not found", 0x93: "Receive Maximum exceeded", 0x94: "Topic Alias invalid",
    0x95: "Packet too large", 0x96: "Message rate too high", 0x97: "Quota exceeded",
    0x98: "Administrative action", 0x99: "Payload format invalid", 0x9a: "Retain not supported",
    0x9b: "QoS not supported", 0x9c: "Use another server", 0x9d: "Server moved",
    0x9e: "Shared Subscriptions not supported", 0x9f: "Connection rate exceeded", 0xa0: "Maximum connect time",
    0xa1: "Subscription Identifiers not supported", 0xa2: "Wildcard Subscriptions not supported",
  ]
  /// The codes of a CONNACK before MQTT 5.
  private static let oldReasons: [UInt8: String] = [
    1: "Unacceptable protocol version", 2: "Identifier rejected", 3: "Server unavailable",
    4: "Bad user name or password", 5: "Not authorized",
  ]

  private static let propertyNames: [UInt8: String] = [
    1: "Payload Format Indicator", 2: "Message Expiry Interval", 3: "Content Type", 8: "Response Topic",
    9: "Correlation Data", 11: "Subscription Identifier", 17: "Session Expiry Interval",
    18: "Assigned Client Identifier", 19: "Server Keep Alive", 21: "Authentication Method",
    22: "Authentication Data", 23: "Request Problem Information", 24: "Will Delay Interval",
    25: "Request Response Information", 26: "Response Information", 28: "Server Reference", 31: "Reason String",
    33: "Receive Maximum", 34: "Topic Alias Maximum", 35: "Topic Alias", 36: "Maximum QoS",
    37: "Retain Available", 38: "User Property", 39: "Maximum Packet Size",
    40: "Wildcard Subscription Available", 41: "Subscription Identifier Available",
    42: "Shared Subscription Available",
  ]

  // MARK: Packets

  private struct Property {
    let id: UInt8
    let bytes: [UInt8]
    static func byte(_ id: UInt8, _ value: UInt8) -> Self { .init(id: id, bytes: [value]) }
    static func short(_ id: UInt8, _ value: UInt16) -> Self { .init(id: id, bytes: be(value)) }
    static func long(_ id: UInt8, _ value: UInt32) -> Self { .init(id: id, bytes: be(value)) }
    static func text(_ id: UInt8, _ value: String) -> Self { .init(id: id, bytes: MQTTModel.text(value)) }
    static func data(_ id: UInt8, _ value: [UInt8]) -> Self { .init(id: id, bytes: vector16(value)) }
    static func user(_ name: String, _ value: String) -> Self {
      .init(id: 38, bytes: MQTTModel.text(name) + MQTTModel.text(value))
    }
    static func subscription(_ number: Int) -> Self { .init(id: 11, bytes: MQTTModel.number(number)) }
    static func reason(_ text: String) -> Self { .text(31, text) }
  }

  private static func text(_ text: String) -> [UInt8] { vector16(Array(text.utf8)) }

  /// Seven bits in each byte, the lowest first. The top bit tells that more follow.
  private static func number(_ value: Int) -> [UInt8] {
    var (rest, bytes) = (value, [UInt8]())
    repeat {
      bytes.append(UInt8(rest & 127) | (rest > 127 ? 128 : 0))
      rest >>= 7
    } while rest > 0
    return bytes
  }

  private static func packet(_ kind: UInt8, flags: UInt8 = 0, _ body: [UInt8], _ payload: Content = Content()) -> Content {
    Content([kind << 4 | flags] + number(body.count + payload.count) + body) + payload
  }

  private struct Will {
    var topic: String
    var payload: String
    var qos: UInt8 = 0
    var isRetained = false
    var properties: [Property] = []
  }

  /// One connection.
  private struct Session {
    var out: ConversationBuilder
    var version: UInt8 = 4
    private var lastID: [Bool: UInt16] = [:]
    init(_ out: ConversationBuilder, _ version: UInt8) { (self.out, self.version) = (out, version) }

    /// Each side numbers its own messages.
    mutating func nextID(fromServer: Bool = false) -> UInt16 {
      lastID[fromServer, default: 0] += 1
      return lastID[fromServer]!
    }

    mutating func list(_ properties: [Property]) -> [UInt8] {
      guard version == 5 else { return [] }
      for property in properties { out.cover("property.\(MQTTModel.propertyNames[property.id]!.slug)") }
      let bytes = properties.flatMap { [$0.id] + $0.bytes }
      return MQTTModel.number(bytes.count) + bytes
    }

    mutating func send(_ content: Content, fromServer: Bool = false, pause: UInt64 = 0) {
      if fromServer { out.server(content, pause: pause) } else { out.client(content, pause: pause) }
    }

    /// The name of a code, which is a behaviour unless it says success.
    mutating func reason(_ code: UInt8) -> String {
      guard let name = MQTTModel.reasons[code] else { return "Success" }
      out.cover("reason.\(name.slug)")
      return name
    }

    // MARK: Connect

    /// A CONNECT without an answer. Returns what belongs in its record.
    mutating func open(
      _ id: String, user: String? = nil, password: String? = nil, isClean: Bool = true, will: Will? = nil,
      _ properties: [Property] = []
    ) -> [String: String]? {
      let flags: UInt8 =
        (user == nil ? 0 : 0x80) | (password == nil ? 0 : 0x40) | (isClean ? 2 : 0)
        | (will.map { 4 | $0.qos << 3 | ($0.isRetained ? 0x20 : 0) } ?? 0)
      var body = MQTTModel.text(version == 3 ? "MQIsdp" : "MQTT") + [version, flags] + be(UInt16(60))
      body += list(properties) + MQTTModel.text(id)
      if let will {
        body += list(will.properties) + MQTTModel.text(will.topic) + MQTTModel.text(will.payload)
        out.cover("will.message")
        if will.isRetained { out.cover("will.retain") }
      }
      for text in [user, password].compactMap({ $0 }) { body += MQTTModel.text(text) }
      send(MQTTModel.packet(1, body))
      let name = version == 5 ? "5.0" : version == 3 ? "3.1" : "3.1.1"
      out.cover("packet.CONNECT", "version.\(name)")
      if isClean { out.cover("connect.clean") }
      if id.isEmpty { out.cover("connect.no-id") }
      if user != nil { out.cover("login.user") }
      if password != nil { out.cover("login.password") }
      if properties.contains(where: { $0.id == 21 }) { out.cover("login.enhanced") }
      return details(["client_id": id, "user": user, "version": name])
    }

    mutating func answer(
      _ id: String, _ fields: [String: String]?, _ code: UInt8 = 0, hasSession: Bool = false,
      _ properties: [Property] = [], pause: UInt64 = 0
    ) {
      send(MQTTModel.packet(2, [hasSession ? 1 : 0, code] + list(properties)), fromServer: true, pause: pause)
      var text = version == 5 ? "Success" : "Connection Accepted"
      if code != 0 {
        text = version == 5 ? reason(code) : MQTTModel.oldReasons[code]!
        out.cover("reason.\(text.slug)")
        out.conversation.ending = .closedByServer
      }
      if hasSession { out.cover("connect.resumed") }
      note("CONNECT" + (id.isEmpty ? "" : " \(id)"), text, code == 0 ? .ok : .error, fields)
    }

    mutating func connect(
      _ id: String? = nil, user: String? = nil, password: String? = nil, isClean: Bool = true, will: Will? = nil,
      with properties: [Property] = [], code: UInt8 = 0, hasSession: Bool = false, answer: [Property] = []
    ) {
      let id = id ?? "sensor-\(out.number(100..<1000))"
      let fields = open(id, user: user, password: password, isClean: isClean, will: will, properties)
      self.answer(id, fields, code, hasSession: hasSession, answer, pause: 200)
    }

    mutating func note(
      _ request: String, _ response: String?, _ outcome: ExpectedTransaction.Outcome, _ fields: [String: String]?
    ) {
      out.expect(ExpectedTransaction("mqtt", request: request, response: response, outcome, fields: fields))
    }

    // MARK: Messages

    /// The answer to a message. Without a reason and properties it has only its number.
    private mutating func acknowledge(
      _ kind: UInt8, _ id: UInt16, _ code: UInt8 = 0, _ properties: [Property] = [], fromServer: Bool
    ) {
      var body = be(id)
      if version == 5, code != 0 || !properties.isEmpty { body += [code] + list(properties) }
      send(MQTTModel.packet(kind, flags: kind == 6 ? 2 : 0, body), fromServer: fromServer, pause: 50)
    }

    /// One message with all that follows from its quality of service. `code` is that of the first answer.
    mutating func publish(
      _ topic: String, _ payload: Content, qos: UInt8 = 0, isRetained: Bool = false, isDuplicate: Bool = false,
      fromServer: Bool = false, _ properties: [Property] = [], alias: Bool = false, code: UInt8 = 0,
      lastCode: UInt8 = 0, answer: [Property] = [], isAnswered: Bool = true, pause: UInt64 = 0
    ) {
      let id = qos > 0 ? nextID(fromServer: fromServer) : 0
      let head = MQTTModel.text(alias ? "" : topic) + (qos > 0 ? be(id) : []) + list(properties)
      let flags = (isDuplicate ? 8 : 0) | qos << 1 | (isRetained ? 1 : 0)
      send(MQTTModel.packet(3, flags: flags, head, payload), fromServer: fromServer, pause: pause)
      var text: String?
      if qos > 0, isAnswered {
        acknowledge(qos == 1 ? 4 : 5, id, code, answer, fromServer: !fromServer)
        text = reason(code)
        if qos == 2, code < 0x80 {
          acknowledge(6, id, fromServer: fromServer)
          acknowledge(7, id, lastCode, fromServer: !fromServer)
          text = reason(lastCode)
        }
      }
      out.cover("packet.PUBLISH", "qos.\(qos)")
      if isRetained { out.cover("message.retain") }
      if isDuplicate { out.cover("message.duplicate") }
      if fromServer { out.cover("message.from-server") }
      if payload.count == 0 { out.cover("message.empty") }
      if payload.count > 65_536 { out.cover("message.large") }
      if alias { out.cover("topic.alias") }
      if qos > 0, !isAnswered { out.cover("session.unanswered") }
      note(
        "PUBLISH \(topic)", text, qos > 0 && !isAnswered ? .unanswered : max(code, lastCode) >= 0x80 ? .error : .ok,
        ["topic": topic])
    }

    /// Topic filters with the greatest quality of service and the code of the answer for each.
    mutating func subscribe(
      _ topics: [(filter: String, qos: UInt8, code: UInt8)], _ properties: [Property] = [], answer: [Property] = []
    ) {
      let id = nextID()
      // The options of MQTT 5: no message of one's own, and retained ones only with a new subscription.
      let options: UInt8 = version == 5 ? 0x14 : 0
      let body = be(id) + list(properties) + topics.flatMap { MQTTModel.text($0.filter) + [$0.qos | options] }
      send(MQTTModel.packet(8, flags: 2, body))
      send(MQTTModel.packet(9, be(id) + list(answer) + topics.map(\.code)), fromServer: true, pause: 100)
      let filters = topics.map(\.filter)
      let texts = topics.map { topic in
        guard topic.code >= 0x80 else { return "QoS \(topic.code)" }
        if version == 5 { return reason(topic.code) }
        out.cover("reason.failure")
        return "Failure"
      }
      out.cover("packet.SUBSCRIBE")
      if topics.count > 1 { out.cover("topic.several") }
      if filters.contains(where: { $0.contains("+") || $0.contains("#") }) { out.cover("topic.wildcard") }
      if filters.contains(where: { $0.hasPrefix("$share/") }) { out.cover("topic.shared") }
      note(
        "SUBSCRIBE " + filters.joined(separator: ", "), texts.joined(separator: ", "),
        topics.contains { $0.code >= 0x80 } ? .error : .ok, ["topic": filters.joined(separator: ",")])
    }
    mutating func subscribe(_ filter: String, qos: UInt8 = 1) { subscribe([(filter, qos, qos)]) }

    mutating func unsubscribe(_ topics: [(filter: String, code: UInt8)]) {
      let id = nextID()
      send(MQTTModel.packet(10, flags: 2, be(id) + list([]) + topics.flatMap { MQTTModel.text($0.filter) }))
      let codes = version == 5 ? topics.map(\.code) : []
      send(MQTTModel.packet(11, be(id) + list([]) + codes), fromServer: true, pause: 100)
      out.cover("packet.UNSUBSCRIBE")
      let filters = topics.map(\.filter)
      let texts = version == 5 ? topics.map { reason($0.code) } : ["Success"]
      note(
        "UNSUBSCRIBE " + filters.joined(separator: ", "), texts.joined(separator: ", "), .ok,
        ["topic": filters.joined(separator: ",")])
    }

    mutating func ping(isAnswered: Bool = true) {
      send(MQTTModel.packet(12, []), pause: out.pause())
      if isAnswered { send(MQTTModel.packet(13, []), fromServer: true) }
      out.cover("packet.PINGREQ")
      note("PINGREQ", isAnswered ? "PINGRESP" : nil, isAnswered ? .ok : .unanswered, nil)
    }

    /// The client leaves. That alone is not in the records, unless it gives a reason.
    mutating func disconnect(_ code: UInt8 = 0, _ properties: [Property] = []) {
      let body = version == 5 && (code != 0 || !properties.isEmpty) ? [code] + list(properties) : []
      send(MQTTModel.packet(14, body), pause: 100)
      out.cover("packet.DISCONNECT")
      if code != 0 { note("DISCONNECT \(reason(code))", nil, .ok, nil) }
    }

    /// The server ends the connection, which only MQTT 5 lets it say.
    mutating func expel(_ code: UInt8, _ properties: [Property] = []) {
      send(MQTTModel.packet(14, [code] + list(properties)), fromServer: true, pause: 300)
      out.cover("packet.DISCONNECT")
      note("DISCONNECT \(reason(code))", nil, .error, nil)
      out.conversation.ending = .closedByServer
    }

    /// What a device measures, filled up to the size that the profile asks for.
    mutating func reading(_ size: Int? = nil) -> Content {
      let head = "{\"time\":\(1_700_000_000 + out.number(0..<100_000)),\"value\":\(out.number(100..<400)),\"note\":\""
      var content = Content(head)
      content.append(fill: 0x2e, count: max(0, (size ?? min(out.upSize(), 65_000)) - head.utf8.count - 2))
      content.append("\"}")
      return content
    }
  }

  // MARK: Cases

  private static func recipe(
    _ name: String, _ weight: UInt64, _ version: UInt8 = 4, _ body: @escaping @Sendable (inout Session) -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in
      var session = Session(out, version)
      body(&session)
      out = session.out
    }
  }

  private static func telemetry(_ name: String, _ weight: UInt64, _ version: UInt8, qos: UInt8) -> Recipe {
    recipe(name, weight, version) { session in
      session.connect(user: qos > 0 ? "device" : nil, password: qos > 0 ? "secret" : nil)
      let room = session.out.number(1..<40)
      for _ in 0..<min(session.out.exchanges(), 200) {
        session.publish("site/room\(room)/temperature", session.reading(), qos: qos, pause: session.out.pause())
      }
      session.disconnect()
    }
  }

  private static let refusals: [Recipe] =
    oldReasons.sorted { $0.key < $1.key }.map { code, name in
      // A server for 3.1.1 turns away clients of 3.1.
      recipe("refused.3.\(code)", 3, code == 1 ? 3 : 4) {
        $0.connect(code == 2 ? "bad id!" : nil, user: "device", password: "guess", code: code)
      }
    }
    + ([0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8c, 0x95, 0x97, 0x9c, 0x9d, 0x9f] as [UInt8])
    .map { code in
      recipe("refused.5.\(String(code, radix: 16))", 2, 5) {
        let isMoved = code == 0x9c || code == 0x9d
        $0.connect(
          user: "device", password: "guess", with: code == 0x8c ? [.text(21, "UNKNOWN-1")] : [], code: code,
          answer: isMoved ? [.text(28, "broker2.example.test:1883")] : [.reason("refused")])
      }
    }
    + ([0x99, 0x9a, 0x9b, 0x90] as [UInt8]).map { code in
      // The server refuses the will, and with it the connection.
      recipe("refused.5.\(String(code, radix: 16))", 2, 5) {
        $0.connect(
          will: Will(topic: code == 0x90 ? "$SYS/state" : "state/device", payload: "gone", qos: code == 0x9b ? 2 : 0,
            isRetained: code == 0x9a, properties: code == 0x99 ? [.byte(1, 1)] : []),
          code: code)
      }
    }

  /// Reasons for which a server ends a session that had begun.
  private static let expulsions: [Recipe] =
    ([0x82, 0x8b, 0x8d, 0x8e, 0x93, 0x94, 0x96, 0x98, 0xa0] as [UInt8]).map { code in
      recipe("expelled.\(String(code, radix: 16))", 2, 5) { session in
        session.connect()
        session.subscribe("command/#")
        if code == 0x94 {
          // The server had not allowed any numbers for topics.
          session.publish("site/meter", Content("1"), [.short(35, 1)])
        } else if code == 0x93 || code == 0x96 {
          for _ in 0..<5 { session.publish("site/meter", Content("1")) }
        }
        session.expel(code, [.reason("closing")])
      }
    }

  private static let recipes: [Recipe] =
    [
      telemetry("telemetry", 400, 4, qos: 0), telemetry("telemetry.acknowledged", 200, 4, qos: 1),
      telemetry("telemetry.once", 40, 4, qos: 2), telemetry("telemetry.3.1", 40, 3, qos: 1),
      telemetry("telemetry.5", 150, 5, qos: 1),
      recipe("subscriber", 300) { session in
        session.connect("dashboard-\(session.out.number(1..<20))", user: "viewer", password: "secret")
        session.subscribe([("site/+/temperature", 1, 1), ("alarm/#", 2, 2), ("site/door", 0, 0)])
        let count = min(session.out.exchanges(), 200)
        for number in 0..<count {
          let size = min(session.out.downSize(), 65_000)
          let (topic, qos): (String, UInt8) =
            number % 3 == 0 ? ("site/room7/temperature", 1) : number % 3 == 1 ? ("alarm/fire", 2) : ("site/door", 0)
          session.publish(
            topic, session.reading(size), qos: qos, isRetained: number == 0, fromServer: true,
            pause: session.out.pause())
        }
        session.ping()
        session.unsubscribe([("alarm/#", 0), ("site/door", 0)])
        session.disconnect()
      },
      recipe("idle", 100) { session in
        session.connect()
        session.subscribe("command/valve")
        for _ in 0..<min(session.out.exchanges(), 100) { session.ping() }
        session.disconnect()
      },
      recipe("resumed", 50) { session in
        session.connect("meter-17", isClean: false, hasSession: true)
        session.publish("meter/17", Content("{\"total\":18211}"), qos: 1, isDuplicate: true)
        session.publish("command/meter/17", Content("read"), qos: 2, isDuplicate: true, fromServer: true)
        session.disconnect()
      },
      recipe("no-id", 20) { session in
        session.connect("")
        session.publish("site/door", Content("open"))
        session.disconnect()
      },
      recipe("user-only", 10) { session in
        session.connect(user: "guest")
        session.publish("site/door", Content("shut"))
        session.disconnect()
      },
      recipe("will", 60) { session in
        session.connect(will: Will(topic: "state/pump", payload: "offline", qos: 1, isRetained: true))
        session.publish("state/pump", Content("online"), qos: 1, isRetained: true)
        // The device loses its power, and the broker sends the will to the others.
        session.out.conversation.ending = .reset
      },
      recipe("clear-retained", 10) { session in
        session.connect()
        session.publish("state/old", Content(), isRetained: true)
        session.disconnect()
      },
      recipe("firmware", 5) { session in
        session.connect("gateway-3")
        session.subscribe("firmware/gateway", qos: 1)
        session.publish(
          "firmware/gateway", Content(fill: 0x46, count: 150_000), qos: 1, fromServer: true, pause: 2000)
        session.disconnect()
      },
      recipe("denied", 20) { session in
        session.connect()
        session.subscribe([("site/#", 1, 1), ("admin/#", 1, 0x80)])
        session.disconnect()
      },
      recipe("dropped", 10) { session in
        let id = "sensor-\(session.out.number(100..<1000))"
        session.note("CONNECT \(id)", nil, .unanswered, session.open(id))
        session.out.cover("session.unanswered")
        session.out.conversation.ending = .closedByServer
      },
      recipe("lost-answer", 10) { session in
        session.connect()
        session.publish("site/door", Content("open"), qos: 1, isAnswered: false)
        session.ping(isAnswered: false)
        session.out.conversation.ending = .reset
      },
      recipe("combined", 20) { session in
        session.connect()
        let first = session.out.conversation.messages.count
        for number in 0..<3 { session.publish("site/meter\(number)", Content("{\"value\":\(number)}")) }
        // All of them leave the device at once.
        let messages = session.out.conversation.messages[first...]
        session.out.conversation.messages.removeSubrange(first...)
        session.send(messages.reduce(into: Content()) { $0.append($1.content) })
        session.out.cover("session.combined")
        session.disconnect()
      },
      recipe("split", 20) { session in
        session.connect()
        let first = session.out.conversation.messages.count
        session.publish("site/camera", session.reading(3000))
        // The first segment ends inside the length of the topic.
        session.out.conversation.messages[first].segments = [4, 1]
        session.out.cover("session.split")
        session.disconnect()
      },
      recipe("5.settings", 40, 5) { session in
        let fields = session.open(
          "", [.long(17, 3600), .short(33, 20), .long(39, 262_144), .short(34, 10), .byte(25, 1), .byte(23, 1),
            .user("site", "north")])
        session.answer(
          "", fields, 0, [
            .long(17, 1800), .short(33, 10), .byte(36, 1), .byte(37, 1), .long(39, 131_072), .text(18, "auto-51fc"),
            .short(34, 5), .reason("welcome"), .user("node", "broker1"), .byte(40, 1), .byte(41, 1), .byte(42, 1),
            .short(19, 30), .text(26, "reply/auto-51fc"),
          ])
        session.publish("site/door", Content("open"))
        session.disconnect(0, [.long(17, 0)])
      },
      recipe("5.request", 40, 5) { session in
        session.connect("panel-2")
        session.subscribe([("reply/panel-2", 1, 1)], [.subscription(300)])
        let number = session.out.rng.bytes(8)
        session.publish(
          "request/status", Content("{\"all\":true}"), qos: 1,
          [.byte(1, 1), .long(2, 30), .text(3, "application/json"), .text(8, "reply/panel-2"), .data(9, number)],
          answer: [.user("queue", "7")])
        session.publish(
          "reply/panel-2", session.reading(min(session.out.downSize(), 65_000)), qos: 1, fromServer: true,
          [.text(3, "application/json"), .data(9, number), .subscription(300)], pause: 1500)
        session.disconnect()
      },
      recipe("5.alias", 60, 5) { session in
        session.connect(with: [.short(34, 8)], answer: [.short(34, 8)])
        let topic = "plant/line4/robot2/joint1/angle"
        session.publish(topic, Content("10"), [.short(35, 1)])
        for _ in 0..<min(session.out.exchanges(), 200) {
          session.publish(topic, session.reading(), [.short(35, 1)], alias: true, pause: session.out.pause())
        }
        session.disconnect()
      },
      recipe("5.will", 20, 5) { session in
        session.connect(
          will: Will(topic: "state/pump", payload: "offline", properties: [.long(24, 10), .long(2, 600), .text(3, "text/plain")]))
        session.publish("state/pump", Content("stopping"))
        session.disconnect(4)
      },
      recipe("5.shared", 30, 5) { session in
        session.connect("worker-\(session.out.number(1..<9))")
        session.subscribe([("$share/workers/job/#", 2, 2)])
        for _ in 0..<min(session.out.exchanges(), 100) {
          session.publish(
            "job/resize", session.reading(min(session.out.downSize(), 65_000)), qos: 2, fromServer: true,
            pause: session.out.pause())
        }
        session.unsubscribe([("$share/workers/job/#", 0), ("job/other", 0x11)])
        session.disconnect()
      },
      recipe("5.enhanced-login", 10, 5) { session in
        let method = Property.text(21, "SCRAM-SHA-256")
        let (client, server) = (session.out.rng.bytes(12).base64, session.out.rng.bytes(12).base64)
        func auth(_ code: UInt8, _ text: String, fromServer: Bool) {
          session.send(
            packet(15, [code] + session.list([method, .data(22, Array(text.utf8))])), fromServer: fromServer, pause: 100)
        }
        let first = "r=\(client)\(server),s=\(session.out.rng.bytes(16).base64),i=4096"
        let proof = "c=biws,r=\(client)\(server),p=\(session.out.rng.bytes(32).base64)"
        let fields = session.open("console", [method, .data(22, Array("n,,n=alice,r=\(client)".utf8))])
        auth(0x18, first, fromServer: true)
        auth(0x18, proof, fromServer: false)
        session.answer(
          "console", fields, 0, [method, .data(22, Array("v=\(session.out.rng.bytes(32).base64)".utf8))])
        session.publish("console/hello", Content("1"))
        // The same once more, before the login gets too old.
        auth(0x19, "n,,n=alice,r=\(client)", fromServer: false)
        auth(0x18, first, fromServer: true)
        auth(0x18, proof, fromServer: false)
        auth(0, "v=\(session.out.rng.bytes(32).base64)", fromServer: true)
        session.note("AUTH", "Success", .ok, nil)
        session.out.cover("login.again")
        session.disconnect()
      },
      recipe("5.publish-refused", 20, 5) { session in
        session.connect("tester")
        for (number, code) in ([0x10, 0x80, 0x83, 0x87, 0x90, 0x91, 0x97, 0x99] as [UInt8]).enumerated() {
          session.publish(
            "test/\(number)", Content("x"), qos: code == 0x10 || number % 2 == 0 ? 1 : 2, code: code,
            answer: number == 3 ? [.reason("no rights")] : [])
        }
        session.publish("test/lost", Content("x"), qos: 2, lastCode: 0x92)
        session.disconnect()
      },
      recipe("5.subscribe-refused", 20, 5) { session in
        session.connect("tester")
        session.subscribe([("admin/#", 1, 0x87), ("site/door", 1, 0), ("a/#/b", 0, 0x8f)], answer: [.reason("see codes")])
        session.subscribe([("x", 1, 0x80), ("y", 1, 0x83), ("z", 1, 0x97)])
        session.subscribe([("$share/g/x", 1, 0x9e), ("x/+", 1, 0xa2)])
        session.subscribe([("x", 1, 0xa1)], [.subscription(1)])
        session.disconnect()
      },
    ] + refusals + expulsions
}

extension String {
  /// As the names of behaviours write a phrase.
  var slug: String { lowercased().replacingOccurrences(of: " ", with: "-") }
}
extension [UInt8] {
  var base64: String { Data(self).base64EncodedString() }
}
