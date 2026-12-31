import Foundation
import PacketCraft

/// Kerberos exchanges with a key distribution center, over TCP or UDP. The encrypted parts are
/// random bytes of the usual length.
struct KerberosModel: ProtocolModel {
  let transport: Conversation.Transport
  let name: String
  let port: UInt16 = 88
  private let recipes: [Recipe]

  init(transport: Conversation.Transport = .tcp) {
    self.transport = transport
    name = transport == .tcp ? "kerberos" : "kerberos-udp"
    recipes = Self.common + (transport == .tcp ? Self.streamOnly : Self.datagramOnly)
  }

  var cases: [ProtocolCase] { recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try recipes[index].build(&out) }

  var behaviours: [Behaviour] {
    Self.shared
      + behaviourList(
        transport == .tcp
          ? [
            "RFC 4120 section 7.2.2": "stream.reuse stream.dropped",
            "RFC 4556": "padata.pk-as-req padata.pk-as-rep",
          ]
          : ["RFC 4120 section 7.2.1": "error.52 datagram.retransmitted datagram.unanswered"])
  }

  private static let shared = behaviourList([
    "RFC 4120 section 5.4": "message.AS-REQ message.AS-REP message.TGS-REQ message.TGS-REP",
    "RFC 4120 section 5.9.1":
      "message.KRB-ERROR error.6 error.7 error.12 error.14 error.18 error.23 error.24 error.25 error.29 "
      + "error.31 error.32 error.37",
    "RFC 6806": "error.68 option.canonicalize name.enterprise ticket.referral",
    "RFC 4120 section 5.2.7":
      "padata.pa-tgs-req padata.enc-timestamp padata.etype-info2 padata.etype-info padata.pw-salt",
    "RFC 4120 section 5.4.1":
      "option.forwardable option.renewable option.proxiable option.renew option.forwarded "
      + "option.enc-tkt-in-skey option.validate address.client",
    "RFC 4120 section 6.2": "name.principal name.service-instance name.service-host",
    "RFC 3962": "etype.17 etype.18", "RFC 8009": "etype.19 etype.20", "RFC 4757": "etype.23",
    "RFC 6803": "etype.25 etype.26",
    "RFC 6113": "padata.fx-fast padata.fx-cookie padata.fx-error", "RFC 9588": "padata.spake",
    "MS-KILE": "padata.pac-request padata.supported-enctypes",
    "MS-SFU": "padata.for-user option.cname-in-addl-tkt padata.pac-options",
  ])

  // MARK: Encoding

  static let realm = "EXAMPLE.TEST"

  struct Name {
    var kind = 1
    var parts: [String]
    var text: String { parts.joined(separator: "/") }
    static func user(_ name: String) -> Name { Name(parts: [name]) }
    static func service(_ parts: String...) -> Name { Name(kind: 2, parts: parts) }
    static let ticketGranter = service("krbtgt", realm)

    var encoded: [UInt8] {
      DER.sequence(
        DER.context(0, DER.integer(kind)),
        DER.context(1, DER.tlv(0x30, parts.flatMap { DER.text($0, 0x1b) })))
    }
    var behaviour: String {
      kind == 1 ? "name.principal" : kind == 10 ? "name.enterprise" : kind == 3 ? "name.service-host" : "name.service-instance"
    }
  }

  static func encrypted(_ type: Int, _ size: Int, _ rng: inout FixtureRandom) -> [UInt8] {
    DER.sequence(
      DER.context(0, DER.integer(type)), DER.context(1, DER.integer(2)),
      DER.context(2, DER.tlv(4, rng.bytes(size))))
  }

  static func ticket(
    _ name: Name, realm: String = realm, type: Int = 18, size: Int = 1040, _ rng: inout FixtureRandom
  ) -> [UInt8] {
    DER.tlv(
      0x61,
      DER.sequence(
        DER.context(0, DER.integer(5)), DER.context(1, DER.text(realm, 0x1b)),
        DER.context(2, name.encoded), DER.context(3, encrypted(type, size, &rng))))
  }

  /// Messages must fit into one datagram, since clients turn to TCP for larger ones.
  private static func ticketSize(_ out: ConversationBuilder) -> Int {
    out.conversation.transport == .tcp ? 1040 : 400
  }

  /// A ticket with the proof that the client knows its key.
  static func request(
    _ name: Name, realm: String = realm, type: Int = 18, mutual: Bool = false, size: Int = 1040,
    _ rng: inout FixtureRandom
  ) -> [UInt8] {
    DER.tlv(
      0x6e,
      DER.sequence(
        DER.context(0, DER.integer(5)), DER.context(1, DER.integer(14)),
        DER.context(2, [3, 5, 0, mutual ? 0x20 : 0, 0, 0, 0]),
        DER.context(3, ticket(name, realm: realm, type: type, size: size, &rng)),
        DER.context(4, encrypted(type, 190, &rng))))
  }

  /// The answer that proves the service's own identity, as a GSS-API token.
  static func reply(_ rng: inout FixtureRandom) -> [UInt8] {
    DER.tlv(
      0x60,
      SPNEGO.kerberosID + [2, 0]
        + DER.tlv(
          0x6f,
          DER.sequence(
            DER.context(0, DER.integer(5)), DER.context(1, DER.integer(15)),
            DER.context(2, encrypted(18, 100, &rng)))))
  }

  /// A signed but readable token of RFC 4121 with the security layers of one side.
  static func wrapped(_ layers: [UInt8], fromServer: Bool, _ rng: inout FixtureRandom) -> [UInt8] {
    [5, 4, fromServer ? 1 : 0, 0xff, 0, 12, 0, 0] + Array(repeating: 0, count: 8) + layers + rng.bytes(12)
  }

  private enum Option {
    static let forwardable: UInt32 = 1 << 30
    static let forwarded: UInt32 = 1 << 29
    static let proxiable: UInt32 = 1 << 28
    static let renewable: UInt32 = 1 << 23
    static let addressTicket: UInt32 = 1 << 17
    static let canonicalize: UInt32 = 1 << 16
    static let sessionKeyTicket: UInt32 = 1 << 3
    static let renew: UInt32 = 1 << 1
    static let names: [(UInt32, String)] = [
      (forwardable, "forwardable"), (forwarded, "forwarded"), (proxiable, "proxiable"),
      (renewable, "renewable"), (addressTicket, "cname-in-addl-tkt"), (canonicalize, "canonicalize"),
      (sessionKeyTicket, "enc-tkt-in-skey"), (renew, "renew"),
    ]
  }

  private static let padata: [Int: String] = [
    1: "pa-tgs-req", 2: "enc-timestamp", 3: "pw-salt", 11: "etype-info", 16: "pk-as-req", 17: "pk-as-rep",
    19: "etype-info2", 128: "pac-request", 129: "for-user", 133: "fx-cookie", 136: "fx-fast", 137: "fx-error",
    165: "supported-enctypes", 167: "pac-options",
  ]

  private typealias Extra = (type: Int, value: [UInt8])
  private static func extras(_ items: [Extra], _ out: inout ConversationBuilder) -> [UInt8] {
    for item in items { out.cover("padata.\(padata[item.type]!)") }
    return DER.tlv(
      0x30,
      items.flatMap {
        DER.sequence(DER.context(1, DER.integer($0.type)), DER.context(2, DER.tlv(4, $0.value)))
      })
  }

  private struct Ask {
    var client: Name? = .user("alice")
    var service = Name.ticketGranter
    var realm = KerberosModel.realm
    var types = [18, 17, 23]
    var options = Option.forwardable | Option.renewable | Option.canonicalize
    var extras: [Extra] = [(128, DER.sequence(DER.context(0, [1, 1, 0xff])))]
    var address: [UInt8]?
    var tickets: [[UInt8]] = []
    /// A request for a service ticket.
    var grants = false
  }

  private static func note(_ name: Name, _ out: inout ConversationBuilder) { out.cover(name.behaviour) }

  private static func message(_ ask: Ask, _ out: inout ConversationBuilder) -> [UInt8] {
    var body = DER.context(0, [3, 5, 0] + be(ask.options))
    if let client = ask.client {
      body += DER.context(1, client.encoded)
      note(client, &out)
    }
    body += DER.context(2, DER.text(ask.realm, 0x1b)) + DER.context(3, ask.service.encoded)
    note(ask.service, &out)
    body += DER.context(5, DER.text("20370913024805Z", 0x18))
    body += DER.context(7, DER.integer(Int(out.rng.next() & 0x7fff_ffff)))
    body += DER.context(8, DER.tlv(0x30, ask.types.flatMap { DER.integer($0) }))
    if let address = ask.address {
      body += DER.context(
        9, DER.sequence(DER.sequence(
          DER.context(0, DER.integer(address.count == 4 ? 2 : 24)), DER.context(1, DER.tlv(4, address)))))
      out.cover("address.client")
    }
    if !ask.tickets.isEmpty { body += DER.context(11, DER.tlv(0x30, ask.tickets.flatMap { $0 })) }
    for (bit, name) in Option.names where ask.options & bit != 0 { out.cover("option.\(name)") }
    var items = ask.extras
    if ask.grants {
      items.insert((1, request(.ticketGranter, size: ticketSize(out), &out.rng)), at: 0)
    }
    let label = ask.grants ? 12 : 10
    out.cover(ask.grants ? "message.TGS-REQ" : "message.AS-REQ")
    let list = items.isEmpty ? [] : DER.context(3, extras(items, &out))
    return DER.tlv(
      0x60 | UInt8(label),
      DER.sequence(
        DER.context(1, DER.integer(5)), DER.context(2, DER.integer(label)), list,
        DER.context(4, DER.tlv(0x30, body))))
  }

  private struct Answer {
    var client = Name.user("alice")
    var service: Name?
    var type = 18
    /// The cipher of the part for the client.
    var ownType: Int?
    var extras: [Extra] = []
  }

  private static func message(_ answer: Answer, to ask: Ask, _ out: inout ConversationBuilder) -> [UInt8] {
    let label = ask.grants ? 13 : 11
    out.cover(ask.grants ? "message.TGS-REP" : "message.AS-REP", "etype.\(answer.type)")
    if let own = answer.ownType { out.cover("etype.\(own)") }
    let items = answer.extras.isEmpty ? [] : DER.context(2, extras(answer.extras, &out))
    let service = answer.service ?? ask.service
    note(service, &out)
    if ask.service.parts[0] != "krbtgt" && service.parts[0] == "krbtgt" { out.cover("ticket.referral") }
    return DER.tlv(
      0x60 | UInt8(label),
      DER.sequence(
        DER.context(0, DER.integer(5)), DER.context(1, DER.integer(label)), items,
        DER.context(3, DER.text(realm, 0x1b)), DER.context(4, answer.client.encoded),
        DER.context(5, ticket(service, type: answer.type, size: ticketSize(out), &out.rng)),
        DER.context(6, encrypted(answer.ownType ?? answer.type, 260, &out.rng))))
  }

  private static func failure(
    _ code: Int, _ ask: Ask, text: String? = nil, data: [UInt8]? = nil, _ out: inout ConversationBuilder
  ) -> [UInt8] {
    out.cover("message.KRB-ERROR", "error.\(code)")
    return DER.tlv(
      0x7e,
      DER.sequence(
        DER.context(0, DER.integer(5)), DER.context(1, DER.integer(30)),
        DER.context(4, DER.text("20231114221320Z", 0x18)), DER.context(5, DER.integer(Int(out.rng.next() % 1_000_000))),
        DER.context(6, DER.integer(code)), DER.context(9, DER.text(realm, 0x1b)),
        DER.context(10, ask.service.encoded), text.map { DER.context(11, DER.text($0, 0x1b)) } ?? [],
        data.map { DER.context(12, DER.tlv(4, $0)) } ?? []))
  }

  // MARK: Exchanges

  private static func framed(_ bytes: [UInt8], _ out: ConversationBuilder) -> Content {
    Content(out.conversation.transport == .tcp ? vector32(bytes) : bytes)
  }

  private static func expect(
    _ ask: Ask, client: Name?, response: String?, fields: [String: String], failed: Bool,
    _ out: inout ConversationBuilder
  ) {
    let principal = [client?.text, realm].compactMap { $0 }.joined(separator: "@")
    out.expect(
      ExpectedTransaction(
        "krb5", request: "\(ask.grants ? "TGS-REQ" : "AS-REQ") \(principal)", response: response,
        response == nil ? .unanswered : failed ? .error : .ok, fields: fields))
  }

  private static func succeed(_ ask: Ask, _ answer: Answer = Answer(), _ out: inout ConversationBuilder) {
    out.client(framed(message(ask, &out), out))
    out.server(framed(message(answer, to: ask, &out), out))
    expect(
      ask, client: answer.client, response: ask.grants ? "TGS-REP" : "AS-REP",
      fields: ["service": (answer.service ?? ask.service).text, "cipher": String(answer.type)],
      failed: false, &out)
  }

  private static func fail(
    _ ask: Ask, _ code: Int, text: String? = nil, extras items: [Extra] = [], _ out: inout ConversationBuilder
  ) {
    out.client(framed(message(ask, &out), out))
    let data = items.isEmpty ? nil : extras(items, &out)
    out.server(framed(failure(code, ask, text: text, data: data, &out), out))
    expect(
      ask, client: ask.client, response: "KRB-ERROR(\(code)\(text.map { ": \($0)" } ?? ""))",
      fields: ["service": ask.service.text, "error_code": String(code)], failed: true, &out)
  }

  private static func hint(_ type: Int = 18) -> Extra {
    (19, DER.sequence(DER.sequence(
      DER.context(0, DER.integer(type)), DER.context(1, DER.text("\(realm)alice", 0x1b)))))
  }
  private static func proof(_ out: inout ConversationBuilder, type: Int = 18) -> Extra {
    (2, encrypted(type, 56, &out.rng))
  }

  /// The two steps of a normal login.
  private static func login(_ out: inout ConversationBuilder, types: [Int] = [18, 17, 23]) {
    var ask = Ask()
    ask.types = types
    fail(ask, 25, extras: [hint(types[0]), (2, [])], &out)
    ask.extras.append(proof(&out, type: types[0]))
    var answer = Answer()
    answer.type = types[0]
    answer.extras = [hint(types[0])]
    succeed(ask, answer, &out)
  }

  /// A login of any user that the server refuses. A user that exists gets as far as the password.
  static func refuse(_ user: String, exists: Bool, _ out: inout ConversationBuilder) {
    var ask = Ask()
    ask.client = .user(user)
    if exists { ask.extras.append(proof(&out)) }
    fail(ask, exists ? 24 : 6, &out)
  }

  /// A ticket with an old cipher, whose key comes from the password of an account. The ticket is for
  /// a service, or for the login of a user who needs no proof.
  static func weakTicket(service name: String? = nil, user: String? = nil, _ out: inout ConversationBuilder) {
    var ask = name.map { service(.service("MSSQLSvc", "\($0).example.test:1433")) } ?? Ask()
    if let user { ask.client = .user(user) }
    ask.types = [23]
    var answer = Answer()
    answer.type = name == nil ? 18 : 23
    if let user {
      answer.ownType = 23
      answer.client = .user(user)
    }
    succeed(ask, answer, &out)
  }

  private static func service(_ name: Name = .service("cifs", "files.example.test")) -> Ask {
    var ask = Ask()
    ask.client = nil
    ask.service = name
    ask.extras = [(167, DER.sequence(DER.context(0, [3, 5, 0, 0x10, 0, 0, 0])))]
    ask.options = Option.forwardable | Option.renewable | Option.canonicalize
    ask.grants = true
    return ask
  }

  private static func refusal(
    _ name: String, _ weight: UInt64, _ code: Int, grants: Bool = false, text: String? = nil
  ) -> Recipe {
    Recipe(name, weight, ends: false) { out in
      var ask = grants ? service() : Ask()
      if code == 24 || code == 37 { ask.extras.append(proof(&out)) }
      if code == 14 { ask.types = [3] }
      if code == 6 { ask.client = .user("nobody") }
      fail(ask, code, text: text, &out)
    }
  }

  private static let common: [Recipe] = [
    Recipe("login", 200, ends: false) { login(&$0) },
    Recipe("service", 600, ends: false) { out in
      let hosts = ["files", "web", "mail", "sql"]
      let kind = out.pick(["cifs", "HTTP", "ldap", "host"])
      succeed(service(.service(kind, "\(out.pick(hosts)).example.test")), Answer(), &out)
    },
    Recipe("login.aes128", 20, ends: false) { login(&$0, types: [17, 23]) },
    Recipe("login.sha2", 10, ends: false) { login(&$0, types: [20, 19]) },
    Recipe("login.sha2-128", 5, ends: false) { login(&$0, types: [19]) },
    Recipe("login.camellia", 1, ends: false) { login(&$0, types: [26, 25]) },
    Recipe("login.camellia-128", 1, ends: false) { login(&$0, types: [25]) },
    Recipe("login.without-proof", 5, ends: false) { out in
      // Accounts without preauthentication can be attacked offline.
      var ask = Ask()
      ask.types = [23]
      var answer = Answer()
      answer.ownType = 23
      answer.extras = [
        (3, Array("\(realm)alice".utf8)), (11, DER.sequence(DER.sequence(DER.context(0, DER.integer(23))))),
      ]
      succeed(ask, answer, &out)
    },
    Recipe("login.enterprise", 20, ends: false) { out in
      var ask = Ask()
      ask.client = Name(kind: 10, parts: ["alice@example.test"])
      ask.extras.append(proof(&out))
      succeed(ask, Answer(), &out)
    },
    Recipe("login.armored", 20, ends: false) { out in
      func armor(_ out: inout ConversationBuilder) -> [UInt8] {
        // The proof with the ticket of the machine, whose key protects the login of the user.
        let machine = DER.sequence(
          DER.context(0, DER.integer(1)),
          DER.context(1, DER.tlv(4, request(.ticketGranter, size: ticketSize(out), &out.rng))))
        return DER.context(0, DER.sequence(
          DER.context(0, machine),
          DER.context(1, DER.sequence(DER.context(0, DER.integer(16)), DER.context(1, DER.tlv(4, out.rng.bytes(12))))),
          DER.context(2, encrypted(18, 300, &out.rng))))
      }
      var ask = Ask()
      ask.extras = [(136, armor(&out)), (133, out.rng.bytes(40))]
      var answer = Answer()
      answer.extras = [(136, DER.context(0, DER.sequence(DER.context(0, encrypted(18, 240, &out.rng)))))]
      succeed(ask, answer, &out)
    },
    Recipe("login.machine", 100, ends: false) { out in
      var ask = Ask()
      ask.client = .user("WS01$")
      ask.address = out.client.contains(":") ? [0x20, 1, 0xd, 0xb8] + Array(repeating: 0, count: 12) : [10, 1, 0, 1]
      ask.options |= Option.proxiable
      ask.extras.append(proof(&out))
      var answer = Answer()
      answer.client = .user("WS01$")
      answer.extras = [(165, [31, 0, 0, 0])]
      succeed(ask, answer, &out)
    },
    Recipe("service.rc4", 10, ends: false) { out in
      var ask = service(.service("MSSQLSvc", "sql.example.test:1433"))
      ask.types = [23]
      var answer = Answer()
      answer.type = 23
      succeed(ask, answer, &out)
    },
    Recipe("service.host-based", 20, ends: false) { out in
      succeed(service(Name(kind: 3, parts: ["host", "ws01.example.test"])), Answer(), &out)
    },
    Recipe("service.referral", 30, ends: false) { out in
      var answer = Answer()
      answer.service = .service("krbtgt", "PARTNER.TEST")
      succeed(service(.service("cifs", "files.partner.test")), answer, &out)
    },
    Recipe("renew", 40, ends: false) { out in
      var ask = service(.ticketGranter)
      ask.options = Option.renewable | Option.renew
      ask.extras = []
      succeed(ask, Answer(), &out)
    },
    Recipe("forward", 20, ends: false) { out in
      var ask = service(.ticketGranter)
      ask.options = Option.forwardable | Option.forwarded
      ask.extras = []
      succeed(ask, Answer(), &out)
    },
    Recipe("user-to-user", 5, ends: false) { out in
      var ask = service(.user("bob"))
      ask.options |= Option.sessionKeyTicket
      ask.tickets = [ticket(.ticketGranter, size: ticketSize(out), &out.rng)]
      succeed(ask, Answer(), &out)
    },
    Recipe("impersonate", 5, ends: false) { out in
      var ask = service(.service("HTTP", "web.example.test"))
      let checksum = DER.sequence(DER.context(0, DER.integer(-138)), DER.context(1, DER.tlv(4, out.rng.bytes(16))))
      ask.extras.append(
        (129, DER.sequence(
          DER.context(0, Name.user("carol").encoded), DER.context(1, DER.text(realm, 0x1b)),
          DER.context(2, checksum), DER.context(3, DER.text("Kerberos", 0x1b)))))
      var answer = Answer()
      answer.client = .user("carol")
      succeed(ask, answer, &out)
    },
    Recipe("delegate", 10, ends: false) { out in
      var ask = service(.service("cifs", "files.example.test"))
      ask.options |= Option.addressTicket
      ask.tickets = [ticket(.service("HTTP", "web.example.test"), size: ticketSize(out), &out.rng)]
      var answer = Answer()
      answer.client = .user("carol")
      succeed(ask, answer, &out)
    },
    refusal("unknown-user", 30, 6), refusal("unknown-service", 40, 7, grants: true),
    refusal("policy", 5, 12), refusal("no-common-cipher", 5, 14), refusal("disabled", 10, 18),
    refusal("expired-password", 10, 23, text: "Password has expired"), refusal("wrong-password", 60, 24),
    refusal("unavailable", 3, 29, grants: true), refusal("bad-ticket", 3, 31, grants: true),
    refusal("expired-ticket", 20, 32, grants: true), refusal("clock-skew", 10, 37, text: "Clock skew too great"),
    refusal("wrong-realm", 5, 68),
  ]

  private static let streamOnly: [Recipe] = [
    Recipe("login.smart-card", 10, ends: false) { out in
      var ask = Ask()
      // The signed parts are random. Only the outer fields have a layout.
      ask.extras = [(16, DER.sequence(DER.tlv(0x80, out.rng.bytes(1800))))]
      var answer = Answer()
      answer.extras = [(17, DER.tlv(0xa0, DER.sequence(DER.tlv(0x80, out.rng.bytes(1200)))))]
      succeed(ask, answer, &out)
    },
    Recipe("session", 100, ends: true) { out in
      login(&out)
      succeed(service(), Answer(), &out)
      out.cover("stream.reuse")
    },
    Recipe("dropped", 10, ends: true) { out in
      let ask = Ask()
      out.client(framed(message(ask, &out), out))
      expect(ask, client: ask.client, response: nil, fields: ["service": ask.service.text], failed: false, &out)
      out.cover("stream.dropped")
      out.conversation.ending = .resetByServer
    },
  ]

  private static let datagramOnly: [Recipe] = [
    Recipe("retransmitted", 10, ends: true) { out in
      let ask = Ask()
      let bytes = framed(message(ask, &out), out)
      out.client(bytes)
      out.client(bytes, pause: 1_000_000)
      out.server(framed(message(Answer(), to: ask, &out), out))
      expect(
        ask, client: ask.client, response: "AS-REP", fields: ["service": ask.service.text, "cipher": "18"],
        failed: false, &out)
      out.cover("datagram.retransmitted")
    },
    Recipe("unanswered", 10, ends: true) { out in
      let ask = Ask()
      let bytes = framed(message(ask, &out), out)
      out.client(bytes)
      out.client(bytes, pause: 1_000_000)
      expect(ask, client: ask.client, response: nil, fields: ["service": ask.service.text], failed: false, &out)
      out.cover("datagram.retransmitted", "datagram.unanswered")
    },
    Recipe("too-big", 100, ends: true) { out in
      // The answer has no room in a datagram, so the client asks again over TCP.
      let ask = service()
      fail(ask, 52, &out)
      var retry = ConversationBuilder(
        KerberosModel(), rng: out.rng, client: out.client, server: out.server, shape: out.shape,
        roundTrip: out.roundTrip)
      succeed(ask, Answer(), &retry)
      out.rng = retry.rng
      // The behaviour belongs to the service that asked first.
      retry.conversation.behaviours = []
      out.followUps.append(.init(message: out.lastMessage, conversation: retry.conversation))
    },
  ]
}
