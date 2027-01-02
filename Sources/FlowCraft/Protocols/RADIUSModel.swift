import Foundation

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// RADIUS: who may use a network, and with `accounting`, for how long somebody did. The shared secret is in the key log.
struct RADIUSModel: ProtocolModel {
  var accounting = false
  var name: String { accounting ? "radius-accounting" : "radius" }
  var port: UInt16 { accounting ? 1813 : 1812 }
  let transport = Conversation.Transport.udp
  private var recipes: [Recipe] { accounting ? Self.sessions : Self.logins }
  var cases: [ProtocolCase] { recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try recipes[index].build(&out) }

  var behaviours: [Behaviour] { accounting ? Self.accountingBehaviours : Self.accessBehaviours }

  private static let accessBehaviours = behaviourList([
    "RFC 2865 section 4": "message.Access-Request message.Access-Accept message.Access-Reject message.Access-Challenge",
    "RFC 5997": "message.Status-Server",
    "RFC 5176": "message.Disconnect-Request message.CoA-Request",
    "RFC 2865 section 2": "login.PAP login.CHAP exchange.unanswered exchange.retransmission",
    "RFC 2548": "login.MS-CHAPv2",
    "RFC 3579": "login.EAP message-authenticator",
    "IEEE 802.1X": "login.mac",
    "RFC 2865 section 5": "attribute.user attribute.station attribute.address attribute.message attribute.vendor",
    "RFC 2868": "attribute.tunnel attribute.vlan",
    "RFC 2869": "attribute.connect-info",
    "RFC 3162": "attribute.ipv6-nas",
    "RFC 6911": "attribute.ipv6-address",
    "RFC 6613": "session.tcp", "RFC 6614": "session.tls",
  ])
  private static let causes: [UInt32: String] = [
    1: "User-Request", 2: "Lost-Carrier", 3: "Lost-Service", 4: "Idle-Timeout", 5: "Session-Timeout", 6: "Admin-Reset",
    7: "Admin-Reboot", 8: "Port-Error", 9: "NAS-Error", 10: "NAS-Request", 11: "NAS-Reboot", 12: "Port-Unneeded",
    13: "Port-Preempted", 14: "Port-Suspended", 15: "Service-Unavailable", 16: "Callback", 17: "User-Error",
    18: "Host-Request",
  ]
  private static let accountingBehaviours = behaviourList([
    "RFC 2866 section 4": "message.Accounting-Request message.Accounting-Response exchange.unanswered exchange.retransmission",
    "RFC 2866 section 5.1":
      "status.Start status.Stop status.Interim-Update status.Accounting-On status.Accounting-Off status.Failed",
    "RFC 2866 section 5.10": causes.sorted { $0.key < $1.key }.map { "cause.\($0.value)" }.joined(separator: " "),
    "RFC 2869 section 5.1": "counter.gigawords",
  ])

  // MARK: Messages

  static let secret = Array("bench-radius".utf8)

  private static func attribute(_ type: UInt8, _ value: [UInt8]) -> [UInt8] { [type, UInt8(value.count + 2)] + value }
  private static func attribute(_ type: UInt8, _ text: String) -> [UInt8] { attribute(type, Array(text.utf8)) }
  private static func attribute(_ type: UInt8, _ number: UInt32) -> [UInt8] { attribute(type, be(number)) }
  private static func vendor(_ id: UInt32, _ type: UInt8, _ value: [UInt8]) -> [UInt8] {
    attribute(26, be(id) + attribute(type, value))
  }

  private static func md5(_ data: [UInt8]) -> [UInt8] { Array(Insecure.MD5.hash(data: data)) }

  /// A message with its authenticator. `random` is that of the request, and nil in a request of accounting.
  private static func message(
    _ code: UInt8, _ id: UInt8, _ attributes: [[UInt8]], random: [UInt8]?, isReply: Bool, signs: Bool = false
  ) -> [UInt8] {
    var body = attributes.flatMap { $0 }
    let size = be(UInt16(20 + body.count + (signs ? 18 : 0)))
    if signs {
      // The code covers the message with zeros in its own place (RFC 3579 section 3.2).
      let blank = [code, id] + size + random! + body + attribute(80, [UInt8](repeating: 0, count: 16))
      body += attribute(80, Array(HMAC<Insecure.MD5>.authenticationCode(for: blank, using: SymmetricKey(data: secret))))
    }
    let start = [code, id] + size
    guard isReply || random == nil else { return start + random! + body }
    return start + md5(start + (random ?? [UInt8](repeating: 0, count: 16)) + body + secret) + body
  }

  /// A device that asks for its clients.
  private struct Device {
    var out: ConversationBuilder
    var user = "alice"
    /// The fields that a monitor should show.
    var shown: [String: String] = [:]
    private var attributes: [[UInt8]] = []
    private let isAccounting: Bool
    private(set) var mac: [UInt8] = []
    private var signs = false
    private var number: UInt8 = 0

    init(_ out: ConversationBuilder, accounting: Bool = false) {
      self.out = out
      isAccounting = accounting
      let line = "RADIUS_SECRET \(hex(RADIUSModel.secret))"
      if !out.conversation.keyLog.contains(line) { self.out.logKey(line) }
      number = UInt8(out.turn % 32 * 8)
      mac = [0x3c, 0x22, 0xfb] + self.out.rng.bytes(3)
      user = self.out.pick(["alice", "bob", "carol@example.test", "EXAMPLE\\dave", "host/ws01.example.test"])
    }

    /// Forgets the attributes of the last message, except those that name the device.
    mutating func begin(named: Bool = true) {
      attributes = [RADIUSModel.attribute(4, [10, 9, 0, 1])]
      shown = ["nas": "10.9.0.1"]
      if named { add(32, "ap-7", "nas") }
      signs = false
    }
    mutating func add(_ type: UInt8, _ text: String, _ field: String? = nil) {
      attributes.append(RADIUSModel.attribute(type, text))
      if let field { shown[field] = text }
    }
    mutating func add(_ type: UInt8, _ number: UInt32) { attributes.append(RADIUSModel.attribute(type, number)) }
    mutating func add(raw: [UInt8]) { attributes.append(raw) }
    mutating func identify(as name: String? = nil) {
      add(1, name ?? user, "user")
      if !isAccounting { out.cover("attribute.user") }
    }
    /// Devices write the address of a client in several ways.
    mutating func station() {
      let digits = mac.map { hex([$0]) }
      let text =
        switch out.number(0..<4) {
        case 0: digits.joined(separator: ":")
        case 1: digits.joined(separator: "-").uppercased()
        case 2: digits.joined()
        default: [digits[0...1], digits[2...3], digits[4...5]].map { $0.joined() }.joined(separator: ".")
        }
      add(31, text)
      shown["station"] = digits.joined(separator: ":")
      if !isAccounting { out.cover("attribute.station") }
    }
    mutating func sign() {
      signs = true
      out.cover("message-authenticator")
    }

    /// How the server answers.
    struct Answer {
      var code: UInt8
      var attributes: [[UInt8]] = []
      var shown: [String: String] = [:]
    }

    /// Sends the request, which `proof` completes with what depends on its random number.
    mutating func ask(
      _ code: UInt8, _ text: String, copies: Int = 1, pause: UInt64 = 0, _ answer: Answer?,
      proof: (_ random: [UInt8]) -> [[UInt8]] = { _ in [] }
    ) {
      number &+= 1
      let names: [UInt8: String] = [
        1: "Access-Request", 2: "Access-Accept", 3: "Access-Reject", 4: "Accounting-Request", 5: "Accounting-Response",
        11: "Access-Challenge", 12: "Status-Server",
      ]
      let drawn = out.rng.bytes(16)
      let request = RADIUSModel.message(
        code, number, attributes + proof(drawn), random: isAccounting ? nil : drawn, isReply: false, signs: signs)
      for copy in 0..<copies { out.client(Content(request), pause: copy == 0 ? pause : 3_000_000) }
      if copies > 1 { out.cover("exchange.retransmission") }
      out.cover("message.\(names[code]!)")
      let words = [names[code]!, text].filter { !$0.isEmpty }.joined(separator: " ")
      guard let answer else {
        out.cover("exchange.unanswered")
        return out.expect(ExpectedTransaction("radius", request: words, .unanswered, fields: details(shown)))
      }
      let reply = RADIUSModel.message(
        answer.code, number, answer.attributes, random: Array(request[4..<20]), isReply: true, signs: signs)
      out.server(Content(reply), pause: out.number(200..<9000))
      out.cover("message.\(names[answer.code]!)")
      out.expect(
        ExpectedTransaction(
          "radius", request: words, response: names[answer.code]!, answer.code == 3 ? .error : .ok,
          fields: details(shown.merging(answer.shown) { $1 })))
    }
  }

  // MARK: Access

  /// Hides a password with the secret (RFC 2865 section 5.2).
  private static func hidden(_ password: String, _ random: [UInt8]) -> [UInt8] {
    var text = Array(password.utf8)
    text += [UInt8](repeating: 0, count: (16 - text.count % 16) % 16)
    var (result, last) = ([UInt8](), random)
    for start in stride(from: 0, to: text.count, by: 16) {
      last = zip(text[start..<start + 16], md5(secret + last)).map { $0 ^ $1 }
      result += last
    }
    return result
  }

  private static func accepted(_ device: inout Device, address: Bool = true) -> Device.Answer {
    var answer = Device.Answer(code: 2, attributes: [attribute(6, UInt32(2)), attribute(27, UInt32(28_800))])
    if address {
      let host = UInt8(device.out.number(2..<250))
      answer.attributes.append(attribute(8, [10, 77, 0, host]))
      answer.shown["framed_addr"] = "10.77.0.\(host)"
      device.out.cover("attribute.address")
    }
    answer.attributes.append(attribute(25, device.out.rng.bytes(12)))
    return answer
  }
  private static func refused(_ text: String = "", _ device: inout Device) -> Device.Answer {
    if text.isEmpty { return Device.Answer(code: 3) }
    device.out.cover("attribute.message")
    return Device.Answer(code: 3, attributes: [attribute(18, text)], shown: ["reply_msg": text])
  }

  private static func access(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Device) -> Void
  ) -> Recipe {
    Recipe(name, weight, ends: false) { out in
      var device = Device(out)
      device.begin()
      body(&device)
      out = device.out
    }
  }

  private static func password(
    _ device: inout Device, _ password: String = "secret", copies: Int = 1, answer: Device.Answer?
  ) {
    device.identify()
    device.station()
    device.add(61, 15)
    device.add(5, UInt32(device.out.number(1..<48)))
    device.ask(1, device.user, copies: copies, answer) { [attribute(2, hidden(password, $0))] }
    device.out.cover("login.PAP")
  }

  /// A packet of EAP (RFC 3748).
  private static func eap(_ code: UInt8, _ id: UInt8, _ data: [UInt8] = []) -> [[UInt8]] {
    let packet = [code, id] + be(UInt16(4 + data.count)) + data
    return stride(from: 0, to: packet.count, by: 253).map {
      attribute(79, Array(packet[$0..<min($0 + 253, packet.count)]))
    }
  }

  /// 802.1X: an identity, rounds of EAP-TLS or PEAP, and the result.
  private static func wireless(_ device: inout Device, rounds: Int, accepted isAccepted: Bool) {
    device.out.cover("login.EAP")
    var state: [UInt8]?
    for round in 0...rounds {
      let id = UInt8(round + 1)
      let data: [UInt8] =
        round == 0 ? [1] + Array(device.user.utf8)
        : [25, 0] + device.out.rng.bytes(Int(device.out.number(20..<700)))
      device.begin()
      device.sign()
      device.identify()
      device.station()
      device.add(30, "02-00-00-00-00-01:bench")
      device.add(61, 19)
      device.add(77, "CONNECT 54Mbps 802.11g", "connect_info")
      device.out.cover("attribute.connect-info")
      for part in eap(2, id, data) { device.add(raw: part) }
      if let state { device.add(raw: attribute(24, state)) }
      let answer: Device.Answer
      if round < rounds {
        state = device.out.rng.bytes(16)
        let size = Int(device.out.number(6..<900))
        answer = Device.Answer(code: 11, attributes: eap(1, id + 1, [25, 0x20] + device.out.rng.bytes(size)) + [attribute(24, state!)])
      } else if isAccepted {
        var last = accepted(&device, address: false)
        // The keys for the radio link, which the secret hides.
        last.attributes += [16, 17].map { vendor(311, $0, device.out.rng.bytes(50)) } + eap(3, id)
        // A network for the client (RFC 3580 section 3.31).
        last.attributes += [attribute(64, UInt32(13)), attribute(65, UInt32(6)), attribute(81, "120")]
        device.out.cover("attribute.vendor", "attribute.vlan")
        answer = last
      } else {
        answer = Device.Answer(code: 3, attributes: eap(4, id))
      }
      device.ask(1, device.user, pause: round == 0 ? 0 : 5_000, answer)
    }
  }

  private static let logins: [Recipe] = [
    access("eap", 300) { wireless(&$0, rounds: Int($0.out.number(4..<9)), accepted: true) },
    access("eap.refused", 20) { wireless(&$0, rounds: 5, accepted: false) },
    access("pap", 200) { password(&$0, answer: accepted(&$0)) },
    access("pap.refused", 30) { password(&$0, "wrong", answer: refused("Wrong password", &$0)) },
    access("pap.long", 5) { password(&$0, "a much longer password than usual", answer: accepted(&$0)) },
    access("pap.repeated", 10) { password(&$0, copies: 2, answer: accepted(&$0)) },
    access("unanswered", 10) { password(&$0, copies: 3, answer: nil) },
    access("chap", 20) { device in
      device.identify()
      let (id, challenge) = (UInt8(device.out.number(0..<256)), device.out.rng.bytes(16))
      device.add(raw: attribute(3, [id] + md5([id] + Array("secret".utf8) + challenge)))
      device.add(raw: attribute(60, challenge))
      device.add(7, 1)
      device.out.cover("login.CHAP")
      device.ask(1, device.user, accepted(&device))
    },
    access("mschapv2", 30) { device in
      device.identify()
      device.add(raw: vendor(311, 11, device.out.rng.bytes(16)))
      device.add(raw: vendor(311, 25, [0, 0] + device.out.rng.bytes(48)))
      device.out.cover("login.MS-CHAPv2", "attribute.vendor")
      var answer = accepted(&device)
      answer.attributes.append(vendor(311, 26, [0] + Array("S=0123456789ABCDEF0123456789ABCDEF01234567".utf8)))
      device.ask(1, device.user, answer)
    },
    access("mac", 60) { device in
      // Devices without a login, such as printers.
      let name = hex(device.mac)
      device.identify(as: name)
      device.station()
      device.add(6, 10)
      device.out.cover("login.mac")
      let isKnown = device.out.number(0..<5) > 0
      let answer = isKnown ? accepted(&device, address: false) : refused("", &device)
      device.ask(1, name, answer) { [attribute(2, hidden(name, $0))] }
    },
    access("token", 15) { device in
      device.identify()
      let state = device.out.rng.bytes(8)
      let question = "Enter the code of your token"
      device.ask(
        1, device.user,
        Device.Answer(code: 11, attributes: [attribute(18, question), attribute(24, state)], shown: ["reply_msg": question])
      ) { [attribute(2, hidden("secret", $0))] }
      device.out.cover("login.PAP", "attribute.message")
      device.begin()
      device.identify()
      device.add(raw: attribute(24, state))
      device.ask(1, device.user, pause: device.out.number(2_000_000..<9_000_000), accepted(&device)) {
        [attribute(2, hidden("287082", $0))]
      }
    },
    access("vpn", 25) { device in
      device.identify()
      // The first byte tells which tunnel the attribute is about.
      device.add(raw: attribute(66, [1] + Array("198.51.100.44".utf8)))
      device.shown["tunnel_client"] = "198.51.100.44"
      device.add(61, 5)
      device.out.cover("attribute.tunnel", "login.PAP")
      device.ask(1, device.user, accepted(&device)) { [attribute(2, hidden("secret", $0))] }
    },
    access("ipv6", 10) { device in
      let nas: [UInt8] = [0x20, 1, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [9]
      device.add(raw: attribute(95, nas))
      device.identify()
      var answer = Device.Answer(code: 2)
      answer.attributes = [attribute(168, [0x20, 1, 0x0d, 0xb8, 0, 1] + [UInt8](repeating: 0, count: 9) + [7])]
      answer.shown["framed_addr"] = "2001:db8:1::7"
      device.out.cover("attribute.ipv6-nas", "attribute.ipv6-address", "login.PAP")
      device.ask(1, device.user, answer) { [attribute(2, hidden("secret", $0))] }
    },
    access("status", 10) { device in
      device.sign()
      device.ask(12, "", Device.Answer(code: 2))
    },
  ]

  // MARK: Accounting

  private static func account(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Device) -> Void
  ) -> Recipe {
    Recipe(name, weight, ends: false) { out in
      var device = Device(out, accounting: true)
      body(&device)
      out = device.out
    }
  }

  private static func report(
    _ device: inout Device, _ status: UInt32, session: String, seconds: UInt32 = 0, cause: UInt32? = nil,
    gigawords: UInt32 = 0, copies: Int = 1, answered: Bool = true, pause: UInt64 = 0
  ) {
    let name = [1: "Start", 2: "Stop", 3: "Interim-Update", 7: "Accounting-On", 8: "Accounting-Off", 15: "Failed"][status]!
    device.begin()
    device.add(40, status)
    device.add(44, session, "session")
    let hasUser = status < 7 || status == 15
    if hasUser {
      device.identify()
      device.station()
      device.add(raw: attribute(8, [10, 77, 0, 9]))
      device.shown["framed_addr"] = "10.77.0.9"
      if status != 1 {
        device.add(46, seconds)
        device.add(42, UInt32(truncatingIfNeeded: device.out.rng.next()))
        device.add(43, UInt32(truncatingIfNeeded: device.out.rng.next()))
        device.add(47, seconds * 9)
        device.add(48, seconds * 12)
        if gigawords > 0 {
          device.add(52, gigawords)
          device.add(53, gigawords * 3)
          device.out.cover("counter.gigawords")
        }
      }
      if let cause {
        device.add(49, cause)
        device.out.cover("cause.\(causes[cause]!)")
      }
    }
    device.out.cover("status.\(name)")
    device.ask(
      4, name + (hasUser ? " \(device.user)" : ""), copies: copies, pause: pause,
      answered ? Device.Answer(code: 5) : nil)
  }
  private static func session(_ device: inout Device) -> String { hex(device.out.rng.bytes(4)).uppercased() }

  private static let sessions: [Recipe] =
    [
      account("session", 300) { device in
        let id = session(&device)
        report(&device, 1, session: id)
        for turn in 1..<UInt32(device.out.number(2..<5)) {
          report(&device, 3, session: id, seconds: turn * 8, pause: 8_000_000)
        }
        report(&device, 2, session: id, seconds: 40, cause: 1, pause: 8_000_000)
      },
      account("start", 200) { report(&$0, 1, session: session(&$0)) },
      account("update", 200) { report(&$0, 3, session: session(&$0), seconds: 600) },
      account("update.large", 20) { report(&$0, 3, session: session(&$0), seconds: 86_400, gigawords: 2) },
      account("repeated", 10) { report(&$0, 1, session: session(&$0), copies: 2) },
      account("unanswered", 10) { report(&$0, 1, session: session(&$0), copies: 3, answered: false) },
      account("device.on", 5) { report(&$0, 7, session: session(&$0)) },
      account("device.off", 5) { report(&$0, 8, session: session(&$0)) },
      account("failed", 3) { report(&$0, 15, session: session(&$0), cause: 9) },
    ]
    + causes.sorted { $0.key < $1.key }.map { cause, name in
      account("stop.\(name)", [1: 100, 2: 40, 4: 60, 5: 20][cause] ?? 3) {
        report(&$0, 2, session: session(&$0), seconds: UInt32($0.out.number(10..<30_000)), cause: cause)
      }
    }
}
