import Foundation

/// XMPP between a client and its server, or between two servers. Each case is one connection.
struct XMPPModel: ProtocolModel {
  private let isBetweenServers: Bool
  let name: String
  let port: UInt16
  let transport = Conversation.Transport.tcp
  let behaviours: [Behaviour]
  private var recipes: [Recipe] { isBetweenServers ? Self.serverRecipes : Self.clientRecipes }
  var cases: [ProtocolCase] { recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try recipes[index].build(&out) }

  init(betweenServers: Bool = false) {
    isBetweenServers = betweenServers
    name = betweenServers ? "xmpp-server" : "xmpp"
    port = betweenServers ? 5269 : 5222
    behaviours = behaviourList(betweenServers ? [
      "RFC 6120 section 4":
        "stream.server stream.answered session.dropped " + Self.list("condition", Self.serverConditions),
      "RFC 6120 section 5": "feature.starttls session.starttls",
      "RFC 6120 section 6": "feature.mechanisms auth.EXTERNAL",
      "RFC 6120 section 8": "iq.get iq.set message.chat content.body presence.available",
      "XEP-0220": "feature.dialback dialback.result dialback.verify dialback.valid dialback.invalid",
      "XEP-0198": "feature.sm",
      "XEP-0368": "session.implicit-tls",
    ] : [
      "RFC 6120 section 4":
        "stream.client stream.answered session.dropped " + Self.list("condition", Self.streamConditions),
      "RFC 6120 section 5": "feature.starttls session.starttls starttls.refused",
      "RFC 6120 section 6":
        "feature.mechanisms auth.PLAIN auth.SCRAM-SHA-1 auth.EXTERNAL auth.DIGEST-MD5 auth.challenge "
        + Self.list("condition", Self.loginConditions.filter { !Self.streamConditions.contains($0) }),
      "RFC 7677": "auth.SCRAM-SHA-256",
      "RFC 6120 section 7": "feature.bind iq.set",
      "RFC 6120 section 8":
        "iq.get " + Self.list("condition", Self.stanzaConditions.filter { !(Self.streamConditions + Self.loginConditions).contains($0) }),
      "RFC 6120 section 11": "xml.entities xml.whitespace xml.split",
      "RFC 6121":
        "feature.session message.chat message.groupchat message.headline message.normal message.error content.body "
        + "content.subject content.thread presence.available presence.unavailable presence.subscribe "
        + "presence.subscribed presence.unsubscribe presence.unsubscribed presence.probe presence.error",
      "XEP-0085": "content.composing content.active",
      "XEP-0198": "feature.sm",
      "XEP-0138": "session.compression",
      "XEP-0368": "session.implicit-tls",
    ])
  }

  private static func list(_ group: String, _ names: [String]) -> String {
    names.map { "\(group).\($0)" }.joined(separator: " ")
  }

  // MARK: Errors

  /// Why a server ends a stream.
  private static let streamConditions = [
    "bad-format", "bad-namespace-prefix", "conflict", "connection-timeout", "host-gone", "host-unknown",
    "improper-addressing", "internal-server-error", "invalid-from", "invalid-namespace", "invalid-xml",
    "not-authorized", "not-well-formed", "policy-violation", "reset", "resource-constraint", "restricted-xml",
    "see-other-host", "system-shutdown", "undefined-condition", "unsupported-encoding", "unsupported-feature",
    "unsupported-stanza-type", "unsupported-version",
  ]
  private static let serverConditions = ["host-unknown", "remote-connection-failed", "not-authorized"]
  /// Why a login fails.
  private static let loginConditions = [
    "aborted", "account-disabled", "credentials-expired", "encryption-required", "incorrect-encoding",
    "invalid-authzid", "invalid-mechanism", "malformed-request", "mechanism-too-weak", "not-authorized",
    "temporary-auth-failure",
  ]
  /// Why a request fails.
  private static let stanzaConditions = [
    "bad-request", "conflict", "feature-not-implemented", "forbidden", "gone", "internal-server-error",
    "item-not-found", "jid-malformed", "not-acceptable", "not-allowed", "not-authorized", "policy-violation",
    "recipient-unavailable", "redirect", "registration-required", "remote-server-not-found",
    "remote-server-timeout", "resource-constraint", "service-unavailable", "subscription-required",
    "undefined-condition", "unexpected-request",
  ]

  private static let domain = "example.test"
  private static let peer = "partner.test"

  // MARK: One connection

  private struct Session {
    var out: ConversationBuilder
    let isServer: Bool
    private var number = 0
    private var account = "alice"
    init(_ out: ConversationBuilder, isServer: Bool) { (self.out, self.isServer) = (out, isServer) }

    mutating func say(_ text: String, pause: UInt64 = 0) { out.client(Content(text), pause: pause) }
    mutating func answer(_ text: String, pause: UInt64 = 0) { out.server(Content(text), pause: pause) }
    mutating func note(
      _ request: String, _ response: String?, _ outcome: ExpectedTransaction.Outcome = .ok, _ fields: [String: String?] = [:]
    ) {
      out.expect(ExpectedTransaction("xmpp", request: request, response: response, outcome, fields: details(fields)))
      if outcome == .unanswered { out.cover("session.dropped") }
    }

    // MARK: Streams

    private var namespace: String { isServer ? "jabber:server" : "jabber:client" }
    private func header(_ names: String) -> String {
      "<?xml version='1.0'?><stream:stream \(names) version='1.0' xmlns='\(namespace)'"
        + (isServer ? " xmlns:db='jabber:server:dialback'" : "")
        + " xmlns:stream='http://etherx.jabber.org/streams'>"
    }
    /// The first tag of the client.
    mutating func open() {
      say(header((isServer ? "from='\(XMPPModel.peer)' " : "") + "to='\(XMPPModel.domain)'"))
      out.cover("stream.\(isServer ? "server" : "client")")
    }
    mutating func accept() {
      answer(header("from='\(XMPPModel.domain)' id='\(hex(out.rng.bytes(8)))'"), pause: 200)
    }
    var fields: [String: String?] { ["from": XMPPModel.domain, "to": XMPPModel.domain] }

    /// A stream with the features of the server.
    mutating func start(_ features: [(name: String, text: String)]) {
      open()
      accept()
      answer("<stream:features>" + features.map(\.text).joined() + "</stream:features>")
      for feature in features { out.cover("feature.\(feature.name)") }
      note("STREAM \(XMPPModel.domain)", "stream", .ok, fields)
      out.cover("stream.answered")
    }

    static let starttls = (name: "starttls", text: "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>")
    static func mechanisms(_ names: String) -> (name: String, text: String) {
      ("mechanisms", "<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>"
        + names.split(separator: " ").map { "<mechanism>\($0)</mechanism>" }.joined() + "</mechanisms>")
    }
    static let logins = mechanisms("SCRAM-SHA-256 SCRAM-SHA-1 DIGEST-MD5 PLAIN EXTERNAL")
    static let ready = [
      (name: "bind", text: "<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/>"),
      (name: "session", text: "<session xmlns='urn:ietf:params:xml:ns:xmpp-session'><optional/></session>"),
      (name: "sm", text: "<sm xmlns='urn:xmpp:sm:3'/>"),
    ]
    static let dialback = (name: "dialback", text: "<dialback xmlns='urn:xmpp:features:dialback'/>")

    mutating func end() {
      say("</stream:stream>", pause: 100)
      answer("</stream:stream>")
    }

    /// The server gives up, which ends what the client waits for.
    mutating func fail(_ condition: String, of request: String? = nil, _ fields: [String: String?] = [:]) {
      answer(
        "<stream:error><\(condition) xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error></stream:stream>", pause: 200)
      if let request { note(request, condition, .error, fields) } else { note("STREAM-ERROR \(condition)", nil, .error) }
      out.cover("condition.\(condition)")
      out.conversation.ending = .closedByServer
    }

    // MARK: Login

    mutating func secure(_ body: (inout Session) throws -> Void) throws {
      say("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
      answer("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
      note("STARTTLS", "proceed")
      out.cover("session.starttls")
      var inner = self
      try out.secure(ConversationBuilder.upgrade(modern: out.number(0..<4) > 0)) { out in
        inner.out = out
        try body(&inner)
        out = inner.out
      }
    }

    /// Each step is a challenge and its answer.
    mutating func authenticate(
      _ mechanism: String, _ initial: String?, _ steps: [(String, String)] = [], last: String? = nil, failure: String? = nil
    ) {
      let space = "xmlns='urn:ietf:params:xml:ns:xmpp-sasl'"
      say("<auth \(space) mechanism='\(mechanism)'" + (initial.map { ">\($0.isEmpty ? "=" : $0.base64)</auth>" } ?? "/>"))
      for (challenge, response) in steps {
        answer("<challenge \(space)>\(challenge.base64)</challenge>")
        say("<response \(space)>\(response.base64)</response>")
        out.cover("auth.challenge")
      }
      out.cover("auth.\(mechanism)")
      if let failure {
        answer("<failure \(space)><\(failure)/></failure>", pause: 500)
        note("AUTH \(mechanism)", failure, .error)
        out.cover("condition.\(failure)")
      } else {
        answer(last.map { "<success \(space)>\($0.base64)</success>" } ?? "<success \(space)/>")
        note("AUTH \(mechanism)", "success")
      }
    }
    mutating func scram(_ mechanism: String = "SCRAM-SHA-256") {
      let (client, server) = (out.rng.bytes(12).base64, out.rng.bytes(12).base64)
      let size = mechanism == "SCRAM-SHA-1" ? 20 : 32
      authenticate(
        mechanism, "n,,n=alice,r=\(client)",
        [(
          "r=\(client)\(server),s=\(out.rng.bytes(16).base64),i=4096",
          "c=biws,r=\(client)\(server),p=\(out.rng.bytes(size).base64)"
        )], last: "v=\(out.rng.bytes(size).base64)")
    }

    /// The address of this client, its contacts, and its presence.
    mutating func bind() {
      start(Self.ready)
      let address = "\(account)@\(XMPPModel.domain)/laptop"
      ask(
        "set", "<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>laptop</resource></bind>", "bind",
        "<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>\(address)</jid></bind>", ["to": address])
      ask(
        "get", "<query xmlns='jabber:iq:roster'/>", "query",
        "<query xmlns='jabber:iq:roster'><item jid='bob@\(XMPPModel.domain)' name='Bob' subscription='both'/></query>")
      presence()
    }
    /// A session of a client over TLS, which ends well.
    mutating func connected(_ body: (inout Session) -> Void) throws {
      start([Self.starttls])
      try secure { session in
        session.start([Self.logins])
        session.scram()
        session.bind()
        body(&session)
        session.end()
      }
    }

    // MARK: Stanzas

    private mutating func nextID() -> String {
      number += 1
      return "q\(number)"
    }

    /// A request with its answer, or with the condition of an error.
    mutating func ask(
      _ type: String, _ child: String, _ name: String, _ result: String = "", _ fields: [String: String?] = [:],
      to: String? = nil, from: String? = nil, condition: String? = nil, fromServer: Bool = false, pause: UInt64 = 0
    ) {
      let id = nextID()
      func names(_ type: String, _ from: String?, _ to: String?) -> String {
        "id='\(id)' type='\(type)'" + (from.map { " from='\($0)'" } ?? "") + (to.map { " to='\($0)'" } ?? "")
      }
      out.send(Message(fromServer: fromServer, Content("<iq \(names(type, from, to))>\(child)</iq>"), pause: pause))
      let error = condition.map {
        "<error type='cancel'><\($0) xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
      }
      let body = error ?? result
      let head = "<iq \(names(error == nil ? "result" : "error", to, from))"
      out.send(Message(fromServer: !fromServer, Content(head + (body.isEmpty ? "/>" : ">\(body)</iq>")), pause: 300))
      out.cover("iq.\(type)")
      if let condition { out.cover("condition.\(condition)") }
      note(
        "IQ \(type) \(name)", condition ?? "result", condition == nil ? .ok : .error,
        ["from": from, "to": to].merging(fields) { $1 })
    }
    mutating func ping(to: String? = nil, condition: String? = nil) {
      ask("get", "<ping xmlns='urn:xmpp:ping'/>", "ping", to: to, condition: condition)
    }

    mutating func message(
      _ children: [(name: String, text: String)], type: String? = "chat", from: String? = nil, to: String,
      fromServer: Bool = false, condition: String? = nil, pause: UInt64 = 0
    ) {
      var text = "<message" + (from.map { " from='\($0)'" } ?? "") + " to='\(to)'" + (type.map { " type='\($0)'" } ?? "") + ">"
      for child in children { text += child.text }
      if let condition {
        text += "<error type='cancel'><\(condition) xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"
        out.cover("condition.\(condition)")
      }
      out.send(Message(fromServer: fromServer, Content(text + "</message>"), pause: pause))
      if let type { out.cover("message.\(type)") }
      for child in children { out.cover("content.\(child.name)") }
      note("MESSAGE \(to)", nil, condition == nil ? .ok : .error, ["from": from, "to": to])
    }
    static func text(_ text: String) -> (name: String, text: String) { ("body", "<body>\(text)</body>") }
    static let composing = (name: "composing", text: "<composing xmlns='http://jabber.org/protocol/chatstates'/>")
    static let active = (name: "active", text: "<active xmlns='http://jabber.org/protocol/chatstates'/>")
    /// Words, as long as the profile asks for.
    mutating func words(_ size: Int) -> (name: String, text: String) {
      ("body", "<body>" + String(repeating: "lorem ipsum ", count: max(1, min(size, 60_000) / 12)) + "</body>")
    }

    mutating func presence(
      _ type: String? = nil, from: String? = nil, to: String? = nil, fromServer: Bool = false, condition: String? = nil
    ) {
      var head = "<presence"
      for (name, value) in [("type", type), ("from", from), ("to", to)] { head += value.map { " \(name)='\($0)'" } ?? "" }
      let body = condition.map { "<error type='cancel'><\($0) xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>" }
        ?? (type == nil && !fromServer ? "<show>chat</show>" : "")
      out.send(
        Message(fromServer: fromServer, Content(head + (body.isEmpty ? "/>" : ">\(body)</presence>")), pause: 100))
      out.cover("presence.\(type ?? "available")")
      if let condition { out.cover("condition.\(condition)") }
      note("PRESENCE \(type ?? "available")", nil, condition == nil ? .ok : .error, ["from": from, "to": to])
    }

    // MARK: Servers

    /// One server asks whether another may speak for its domain, or answers that for a third one.
    mutating func dialback(_ kind: String, isValid: Bool = true) {
      let key = hex(out.rng.bytes(32))
      let (from, to) = (XMPPModel.peer, XMPPModel.domain)
      let id = kind == "verify" ? " id='\(hex(out.rng.bytes(8)))'" : ""
      say("<db:\(kind) from='\(from)' to='\(to)'\(id)>\(key)</db:\(kind)>")
      let type = isValid ? "valid" : "invalid"
      answer("<db:\(kind) from='\(to)' to='\(from)'\(id) type='\(type)'/>", pause: 2000)
      out.cover("dialback.\(kind)", "dialback.\(type)")
      note("DIALBACK \(kind) \(from)", type, isValid ? .ok : .error, ["from": from, "to": to])
    }

    /// What servers pass on for their users.
    mutating func relay() {
      let (bob, alice) = ("bob@partner.test", "alice@example.test")
      for _ in 0..<min(out.exchanges(), 100) {
        let text = words(out.upSize())
        message([text], from: "\(bob)/home", to: alice, pause: out.pause())
      }
      presence(from: "\(bob)/home", to: alice)
      ask("get", "<vCard xmlns='vcard-temp'/>", "vCard", "<vCard xmlns='vcard-temp'><FN>Alice</FN></vCard>", to: alice, from: "\(bob)/home")
      ask("set", "<session xmlns='urn:ietf:params:xml:ns:xmpp-session'/>", "session", to: "example.test", from: "partner.test")
    }
  }

  // MARK: Cases

  private static func recipe(
    _ name: String, _ weight: UInt64, server: Bool = false, _ body: @escaping @Sendable (inout Session) throws -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in
      var session = Session(out, isServer: server)
      try body(&session)
      out = session.out
    }
  }

  /// Conditions with which a server answers the first tag, without a stream that works.
  private static let early: Set = [
    "bad-namespace-prefix", "host-gone", "host-unknown", "improper-addressing", "invalid-namespace", "see-other-host",
    "unsupported-encoding", "unsupported-version", "internal-server-error", "resource-constraint",
  ]

  private static let clientRecipes: [Recipe] =
    [
      recipe("chat", 400) { session in
        try session.connected { session in
          let bob = "bob@\(domain)/phone"
          for _ in 0..<min(session.out.exchanges(), 100) {
            session.message([Session.composing], to: bob, pause: session.out.pause())
            let text = session.words(session.out.upSize())
            session.message([text, Session.active], to: bob, pause: 3000)
            let answer = session.words(session.out.downSize())
            session.message([answer], from: bob, to: "alice@\(domain)/laptop", fromServer: true, pause: session.out.pause())
          }
          session.presence("unavailable")
        }
      },
      recipe("chat.open", 60) { session in
        // A server inside a building, without TLS.
        session.start([Session.logins])
        session.authenticate("PLAIN", "\0alice\0secret")
        session.bind()
        session.message(
          [(name: "subject", text: "<subject>Lunch</subject>"), Session.text("At noon? &lt;3 &amp; more"),
            (name: "thread", text: "<thread>e0ffe42b</thread>")],
          type: "normal", to: "bob@\(domain)")
        session.out.cover("xml.entities")
        session.say(" ", pause: 5000)
        session.out.cover("xml.whitespace")
        session.ping()
        session.end()
      },
      recipe("room", 60) { session in
        session.start([Session.logins])
        session.scram("SCRAM-SHA-1")
        session.bind()
        let room = "team@rooms.\(domain)"
        session.presence(to: "\(room)/alice")
        session.presence(from: "\(room)/bob", to: "alice@\(domain)/laptop", fromServer: true)
        session.message([Session.text("Hello, everybody")], type: "groupchat", to: room)
        session.message(
          [Session.text("Hello, Alice")], type: "groupchat", from: "\(room)/bob", to: "alice@\(domain)/laptop", fromServer: true)
        session.message([Session.text("Build 117 passed")], type: "headline", from: domain, to: "alice@\(domain)", fromServer: true)
        session.presence("unavailable", to: "\(room)/alice")
        session.end()
      },
      recipe("contacts", 30) { session in
        session.start([Session.logins])
        session.authenticate(
          "DIGEST-MD5", nil,
          [
            ("realm=\"\(domain)\",nonce=\"OA6MG9tEQGm2hh\",qop=\"auth\",charset=utf-8,algorithm=md5-sess",
              "username=\"alice\",realm=\"\(domain)\",nonce=\"OA6MG9tEQGm2hh\",cnonce=\"OA6MHXh6VqTrRk\",nc=00000001,qop=auth,"
                + "digest-uri=\"xmpp/\(domain)\",response=\(hex(session.out.rng.bytes(16))),charset=utf-8"),
            ("rspauth=\(hex(session.out.rng.bytes(16)))", ""),
          ])
        session.bind()
        let (carol, alice) = ("carol@\(domain)", "alice@\(domain)")
        session.ask(
          "set", "<query xmlns='jabber:iq:roster'><item jid='\(carol)' name='Carol'/></query>", "query")
        // The server sends the changed list to every client of the account.
        session.ask(
          "set", "<query xmlns='jabber:iq:roster'><item jid='\(carol)' name='Carol' subscription='none'/></query>", "query",
          to: "\(alice)/laptop", fromServer: true)
        session.presence("subscribe", to: carol)
        session.presence("subscribed", from: carol, to: alice, fromServer: true)
        session.presence("unsubscribe", to: carol)
        session.presence("unsubscribed", from: carol, to: alice, fromServer: true)
        session.presence("probe", from: alice, to: carol)
        session.presence("error", from: "eve@gone.test", to: alice, fromServer: true, condition: "remote-server-not-found")
        session.message(
          [Session.text("Are you there?")], type: "error", from: "eve@gone.test", to: alice, fromServer: true,
          condition: "remote-server-not-found")
        session.end()
      },
      recipe("certificate", 10) { session in
        session.start([Session.starttls])
        try session.secure { session in
          session.start([Session.mechanisms("EXTERNAL")])
          session.authenticate("EXTERNAL", "")
          session.bind()
          session.end()
        }
      },
      recipe("login.failed", 40) { session in
        session.start([Session.starttls])
        try session.secure { session in
          session.start([Session.logins])
          session.authenticate("PLAIN", "\0alice\0guess", failure: "not-authorized")
          session.end()
        }
      },
      recipe("login.conditions", 5) { session in
        session.start([Session.logins])
        for (number, condition) in loginConditions.enumerated() {
          session.authenticate(
            number % 2 == 0 ? "PLAIN" : "SCRAM-SHA-1", number % 2 == 0 ? "\0alice\0guess" : "n,,n=alice,r=\(number)",
            failure: condition)
        }
        session.end()
      },
      recipe("starttls.refused", 5) { session in
        session.start([Session.starttls])
        session.say("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
        session.answer("<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:stream>", pause: 200)
        session.note("STARTTLS", "failure", .error)
        session.out.cover("starttls.refused")
        session.out.conversation.ending = .closedByServer
      },
      recipe("split", 20) { session in
        session.start([Session.logins])
        session.authenticate("PLAIN", "\0alice\0secret")
        session.bind()
        let first = session.out.conversation.messages.count
        session.message([Session.text("In three parts")], to: "bob@\(domain)")
        session.out.conversation.messages[first].segments = [5, 20]
        session.out.cover("xml.split")
        session.end()
      },
      recipe("dropped", 10) { session in
        session.open()
        session.note("STREAM \(domain)", nil, .unanswered, ["to": domain])
        session.out.conversation.ending = .resetByServer
      },
    ]
    // Three connections have every condition of a stanza.
    + (0..<3).map { part in
      recipe("conditions.\(part + 1)", 5) { session in
        session.start([Session.logins])
        session.authenticate("PLAIN", "\0alice\0secret")
        session.bind()
        for (number, condition) in stanzaConditions.enumerated() where number % 3 == part {
          session.ping(to: "service\(number).\(domain)", condition: condition)
        }
        session.end()
      }
    }
    + streamConditions.map { condition in
      recipe("ended.\(condition)", 2) { session in
        guard early.contains(condition) else {
          session.start([Session.logins])
          session.authenticate("PLAIN", "\0alice\0secret")
          session.bind()
          if condition == "not-well-formed" { session.say("<presence><show>away</presence>") }
          session.fail(condition)
          return
        }
        session.open()
        session.accept()
        session.fail(condition, of: "STREAM \(domain)", session.fields)
      }
    }

  private static let serverRecipes: [Recipe] = [
    recipe("dialback", 100, server: true) { session in
      session.start([Session.dialback])
      session.dialback("result")
      session.relay()
      session.end()
    },
    recipe("dialback.starttls", 200, server: true) { session in
      session.start([Session.starttls, Session.dialback])
      try session.secure { session in
        session.start([Session.dialback])
        session.dialback("result")
        session.relay()
        session.end()
      }
    },
    recipe("certificate", 300, server: true) { session in
      session.start([Session.starttls])
      try session.secure { session in
        session.start([Session.mechanisms("EXTERNAL"), Session.dialback])
        session.authenticate("EXTERNAL", peer)
        session.start([Session.ready[2]])
        session.relay()
        session.end()
      }
    },
    recipe("verify", 60, server: true) { session in
      session.start([Session.dialback])
      session.dialback("verify")
      session.end()
    },
    recipe("dialback.invalid", 10, server: true) { session in
      session.start([Session.dialback])
      session.dialback("result", isValid: false)
      session.out.conversation.ending = .closedByServer
    },
    recipe("unknown-host", 10, server: true) { session in
      session.open()
      session.accept()
      session.fail("host-unknown", of: "STREAM \(domain)", session.fields)
    },
    recipe("unverified", 5, server: true) { session in
      session.start([Session.dialback])
      session.fail("not-authorized")
    },
    recipe("unreachable", 5, server: true) { session in
      // The other server could not ask the one that this domain belongs to.
      session.start([Session.dialback])
      session.fail("remote-connection-failed")
    },
    recipe("dropped", 10, server: true) { session in
      session.open()
      session.note("STREAM \(domain)", nil, .unanswered, ["to": domain])
      session.out.conversation.ending = .resetByServer
    },
  ]
}
