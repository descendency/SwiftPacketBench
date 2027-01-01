import Foundation

/// Calls, registrations, presence and messages with the Session Initiation Protocol.
struct SIPModel: ProtocolModel {
  let transport: Conversation.Transport
  let name: String
  let port: UInt16 = 5060
  let cases: [ProtocolCase]
  let behaviours: [Behaviour]
  private let recipes: [Recipe]

  init(transport: Conversation.Transport = .udp) {
    self.transport = transport
    let tcp = transport == .tcp
    name = tcp ? "sip-tcp" : "sip"
    // Only datagrams are sent again.
    recipes = Self.common + (tcp ? [] : Self.datagramOnly)
    cases = recipes.map(\.info)
    behaviours =
      Self.known
      + behaviourList(
        tcp
          ? ["RFC 3261 section 26.2": "session.tls", "RFC 7118": "session.websocket"]
          : ["RFC 3261 section 17": "transaction.retransmission transaction.unanswered"])
  }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try recipes[index].build(&out) }

  private static let reasons: [Int: String] = [
    100: "Trying", 180: "Ringing", 181: "Call Is Being Forwarded", 182: "Queued", 183: "Session Progress",
    199: "Early Dialog Terminated", 200: "OK", 202: "Accepted", 204: "No Notification", 300: "Multiple Choices",
    301: "Moved Permanently", 302: "Moved Temporarily", 305: "Use Proxy", 380: "Alternative Service",
    400: "Bad Request", 401: "Unauthorized", 402: "Payment Required", 403: "Forbidden", 404: "Not Found",
    405: "Method Not Allowed", 406: "Not Acceptable", 407: "Proxy Authentication Required", 408: "Request Timeout",
    410: "Gone", 412: "Conditional Request Failed", 413: "Request Entity Too Large", 414: "Request-URI Too Long",
    415: "Unsupported Media Type", 416: "Unsupported URI Scheme", 417: "Unknown Resource-Priority",
    420: "Bad Extension", 421: "Extension Required", 422: "Session Interval Too Small", 423: "Interval Too Brief",
    424: "Bad Location Information", 428: "Use Identity Header", 429: "Provide Referrer Identity",
    430: "Flow Failed", 433: "Anonymity Disallowed", 436: "Bad Identity-Info", 437: "Unsupported Credential",
    438: "Invalid Identity Header", 439: "First Hop Lacks Outbound Support", 440: "Max-Breadth Exceeded",
    469: "Bad Info Package", 470: "Consent Needed", 480: "Temporarily Unavailable",
    481: "Call/Transaction Does Not Exist", 482: "Loop Detected", 483: "Too Many Hops", 484: "Address Incomplete",
    485: "Ambiguous", 486: "Busy Here", 487: "Request Terminated", 488: "Not Acceptable Here", 489: "Bad Event",
    491: "Request Pending", 493: "Undecipherable", 494: "Security Agreement Required", 500: "Server Internal Error",
    501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Server Time-out",
    505: "Version Not Supported", 513: "Message Too Large", 555: "Push Notification Service Not Supported",
    580: "Precondition Failure", 600: "Busy Everywhere", 603: "Decline", 604: "Does Not Exist Anywhere",
    606: "Not Acceptable", 607: "Unwanted", 608: "Rejected",
  ]
  private static let headers: Set<String> = [
    "Accept", "Accept-Encoding", "Accept-Language", "Alert-Info", "Allow", "Allow-Events", "Authentication-Info",
    "Authorization", "Call-Info", "Content-Disposition", "Content-Encoding", "Content-Language", "Date", "Diversion",
    "Error-Info", "Event", "Expires", "Geolocation", "History-Info", "Identity", "In-Reply-To", "Join",
    "MIME-Version", "Min-Expires", "Min-SE", "Organization", "P-Access-Network-Info", "P-Asserted-Identity",
    "P-Associated-URI", "P-Called-Party-ID", "P-Charging-Vector", "P-Preferred-Identity", "Path", "Priority",
    "Privacy", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Require", "RAck", "RSeq", "Reason", "Record-Route",
    "Refer-To", "Referred-By", "Replaces", "Reply-To", "Require", "Retry-After", "Route", "SIP-ETag", "SIP-If-Match",
    "Security-Client", "Security-Server", "Security-Verify", "Server", "Service-Route", "Session-Expires", "Subject",
    "Subscription-State", "Supported", "Timestamp", "Unsupported", "User-Agent", "User-to-User", "WWW-Authenticate",
    "Warning",
  ]

  private static let known = behaviourList([
    "RFC 3261 and the documents that extend it":
      "method.INVITE method.ACK method.BYE method.CANCEL method.OPTIONS method.REGISTER method.PRACK "
      + "method.SUBSCRIBE method.NOTIFY method.PUBLISH method.INFO method.REFER method.MESSAGE method.UPDATE",
    "IANA SIP response codes": reasons.keys.sorted().map { "code.\($0)" }.joined(separator: " "),
    "IANA SIP header fields": headers.sorted().map { "header.\($0)" }.joined(separator: " "),
    "RFC 3261 section 7.3": "form.compact form.folded",
    "RFC 3261 sections 12 to 15":
      "call.answered call.cancelled call.refused call.modified call.ended-by-callee call.early-media call.late-offer",
    "RFC 3261 section 16": "path.several-hops",
    "RFC 3261 section 10": "registration.bindings registration.refresh registration.removal registration.query",
    "RFC 3261 section 22 and RFC 8760": "auth.MD5 auth.SHA-256 auth.wrong-password auth.AKAv1-MD5",
    "RFC 3264": "sdp.offer sdp.answer sdp.hold sdp.rejected-stream sdp.video",
    "RFC 4566 and the documents that extend it": "sdp.srtp sdp.ice sdp.dtls sdp.dtmf",
    "RFC 5626": "keepalive.crlf",
    "RFC 6665": "event.presence event.message-summary event.refer event.dialog event.reg event.terminated",
    "RFC 3515": "call.transferred",
    "Media types in SIP":
      "content.sdp content.text content.pidf content.sipfrag content.dtmf-relay content.multipart content.isup "
      + "content.smime",
    "RFC 3261 section 16.7": "call.forked",
  ])

  private static let password = "bench-password"

  /// The parts of a request that its answers repeat.
  private struct Asked {
    var method, uri, via, from, to: String
    var sequence: Int
    /// What a monitor reads from the request.
    var fields: [String: String?] = [:]
  }

  /// One call or other exchange between a phone and a server.
  private struct Dialog {
    var out: ConversationBuilder
    let id: String
    let tags: [String]
    var known = false
    var sequence = [1, 1]
    var asked: [Asked?] = [nil, nil]
    var user = "bob"
    var compact = false
    var domain = "example.test"
    /// Hops before the phone, for calls through proxies.
    var hops: [String] = []

    init(_ out: ConversationBuilder) {
      self.out = out
      id = hex(self.out.rng.bytes(8)) + "@" + (out.client.contains(":") ? "[\(out.client)]" : out.client)
      tags = [hex(self.out.rng.bytes(4)), hex(self.out.rng.bytes(4))]
      sequence[0] = Int(self.out.number(1..<9000))
    }

    var phone: String { host(false) }
    func host(_ server: Bool) -> String {
      let text = server ? out.server : out.client
      return text.contains(":") ? "[\(text)]" : text
    }
    var target: String { "sip:\(user)@\(domain)" }

    private static let short = [
      "Via": "v", "From": "f", "To": "t", "Call-ID": "i", "Contact": "m", "Content-Length": "l", "Content-Type": "c",
      "Subject": "s", "Supported": "k", "Event": "o", "Refer-To": "r", "Session-Expires": "x",
    ]
    mutating func write(
      _ server: Bool, _ first: String, _ lines: [(String, String)], _ type: String?, _ body: String, pause: UInt64
    ) {
      var lines = lines
      if let type { lines.append(("Content-Type", type)) }
      lines.append(("Content-Length", String(body.utf8.count)))
      var text = first + "\r\n"
      for (name, value) in lines {
        text += (compact ? Self.short[name] ?? name : name) + ": " + value + "\r\n"
        if headers.contains(name) { out.cover("header.\(name)") }
      }
      if compact { out.cover("form.compact") }
      if text.contains("\r\n ") { out.cover("form.folded") }
      let content = Content(text + "\r\n" + body)
      if server { out.server(content, pause: pause) } else { out.client(content, pause: pause) }
      if let type { note(type, body) }
    }
    mutating func note(_ type: String, _ body: String) {
      let names = [
        "application/sdp": "sdp", "text/plain": "text", "application/pidf+xml": "pidf", "message/sipfrag": "sipfrag",
        "application/dtmf-relay": "dtmf-relay", "multipart/mixed": "multipart", "application/isup": "isup",
      ]
      let kind = String(type.prefix { $0 != ";" })
      if let name = names[kind] { out.cover("content.\(name)") }
      for (mark, name) in [
        ("a=sendonly", "hold"), ("m=video", "video"), ("m=video 0 ", "rejected-stream"), ("a=crypto:", "srtp"),
        ("a=candidate:", "ice"), ("a=fingerprint:", "dtls"), ("telephone-event/8000", "dtmf"),
      ] where body.contains(mark) { out.cover("sdp.\(name)") }
      if kind == "multipart/mixed" { out.cover("content.sdp", "content.isup") }
    }

    @discardableResult
    mutating func ask(
      _ method: String, uri: String? = nil, _ lines: [(String, String)] = [], _ type: String? = nil,
      _ body: String = "",
      server: Bool = false, contact: Bool = true, pause: UInt64 = 0
    ) -> Int {
      let side = server ? 1 : 0
      let old = asked[side]
      // These two belong to the INVITE before them.
      let repeats = method == "CANCEL" || (method == "ACK" && !known)
      if !repeats, method != "ACK" { sequence[side] += 1 }
      let word = out.model.transport == .tcp ? "TCP" : "UDP"
      let via =
        repeats && old != nil
        ? old!.via
        : (["SIP/2.0/\(word) \(host(server)):5060;branch=z9hG4bK\(hex(out.rng.bytes(6)));rport"] + (server ? [] : hops))
          .joined(separator: "\r\nVia: ")
      let own = "\"Alice\" <sip:alice@\(domain)>;tag=\(tags[0])"
      let other = "<\(target)>" + (known || server ? ";tag=\(tags[1])" : "")
      var item = Asked(
        method: method, uri: uri ?? (repeats ? old!.uri : server ? "sip:alice@\(phone):5060" : target), via: via,
        from: server ? other : own, to: server ? own : other, sequence: sequence[side])
      func plain(_ address: String) -> String {
        String(address.split(separator: "<")[address.hasPrefix("<") ? 0 : 1].prefix { $0 != ">" })
      }
      item.fields = [
        "call_id": id, "from": plain(item.from), "to": plain(item.to),
        "user_agent": lines.first { $0.0 == "User-Agent" }?.1,
        "user": lines.contains { $0.0.hasSuffix("uthorization") } ? "alice" : nil,
      ]
      if method != "ACK" && method != "CANCEL" { asked[side] = item }
      var all = [
        ("Via", via), ("Max-Forwards", hops.isEmpty || server ? "70" : "68"), ("From", item.from), ("To", item.to),
        ("Call-ID", id),
        ("CSeq", "\(item.sequence) \(method)"),
      ]
      if contact, ["INVITE", "REGISTER", "SUBSCRIBE", "NOTIFY", "REFER", "UPDATE", "OPTIONS"].contains(method),
        !lines.contains(where: { $0.0 == "Contact" })
      {
        all.append(("Contact", server ? "<sip:\(user)@\(host(true)):5060>" : "<sip:alice@\(phone):5060>"))
      }
      write(server, "\(method) \(item.uri) SIP/2.0", all + lines, type, body, pause: pause)
      out.cover("method.\(method)")
      if !hops.isEmpty && !server { out.cover("path.several-hops") }
      return item.sequence
    }

    /// Answers the last request. A final answer ends its transaction.
    mutating func reply(
      _ code: Int, _ lines: [(String, String)] = [], _ type: String? = nil, _ body: String = "", server: Bool = true,
      method: String? = nil, pause: UInt64 = 800
    ) {
      guard let item = asked[server ? 0 : 1] else { return }
      let method = method ?? item.method
      let tag = tags[server ? 1 : 0]
      let to = item.to.contains(";tag=") || code == 100 ? item.to : item.to + ";tag=\(tag)"
      var all = [
        ("Via", item.via), ("From", item.from), ("To", to), ("Call-ID", id), ("CSeq", "\(item.sequence) \(method)"),
      ]
      if ["INVITE", "SUBSCRIBE"].contains(method), (101..<300).contains(code) {
        all.append(("Contact", server ? "<sip:\(user)@\(host(true)):5060>" : "<sip:alice@\(phone):5060>"))
      }
      write(server, "SIP/2.0 \(code) \(reasons[code]!)", all + lines, type, body, pause: pause)
      out.cover("code.\(code)")
      guard code >= 200 else { return }
      if code < 300, ["INVITE", "SUBSCRIBE", "REFER"].contains(method) { known = true }
      var fields = item.fields
      fields["server"] = lines.first { $0.0 == "Server" }?.1
      // The credentials belong to the request itself.
      if method == "CANCEL" { fields["user"] = nil }
      finish("\(method) \(item.uri)", code, fields)
    }
    mutating func finish(_ request: String, _ code: Int?, _ fields: [String: String?]? = nil) {
      let fields = details(fields ?? asked[0]?.fields ?? [:])
      guard let code else {
        return out.expect(ExpectedTransaction("sip", request: request, .unanswered, fields: fields))
      }
      out.expect(
        ExpectedTransaction("sip", request: request, response: "\(code) \(reasons[code]!)", code < 400 ? .ok : .error, fields: fields))
    }

    /// Sends the last message once more.
    mutating func again(pause: UInt64) {
      guard let last = out.conversation.messages.last else { return }
      out.client(last.content, pause: pause)
    }

    // MARK: Media

    /// Offers and answers for the media of a call.
    func media(
      _ server: Bool, _ direction: String = "sendrecv", more: [String] = [], profile: String = "RTP/AVP",
      version: Int = 1
    ) -> String {
      let address = "IN IP\(out.client.contains(":") ? 6 : 4) \(server ? out.server : out.client)"
      return
        ([
          "v=0", "o=\(server ? user : "alice") 1700000000 \(1_700_000_000 + version) \(address)", "s=-", "c=\(address)",
          "t=0 0",
          "m=audio \(server ? 30000 : 40000) \(profile) 0 8 101", "a=rtpmap:0 PCMU/8000", "a=rtpmap:8 PCMA/8000",
          "a=rtpmap:101 telephone-event/8000", "a=fmtp:101 0-16", "a=\(direction)",
        ] + more).joined(separator: "\r\n") + "\r\n"
    }

    /// A call up to its answer.
    mutating func call(
      _ lines: [(String, String)] = [], _ answer: [(String, String)] = [], more: [String] = [],
      profile: String = "RTP/AVP", progress: Bool = true
    ) {
      ask("INVITE", lines, "application/sdp", media(false, more: more, profile: profile))
      if progress {
        reply(100)
        reply(180, pause: 90_000)
      }
      reply(
        200, answer, "application/sdp", media(true, more: more.filter { !$0.hasPrefix("m=") }, profile: profile),
        pause: 2_500_000)
      ask("ACK", pause: 500)
      out.cover("call.answered", "sdp.offer", "sdp.answer")
    }
    mutating func hangUp(server: Bool = false, _ lines: [(String, String)] = []) {
      ask("BYE", lines, server: server, pause: 8_000_000)
      reply(200, server: !server)
      if server { out.cover("call.ended-by-callee") }
    }

    // MARK: Logins

    func digest(_ method: String, _ uri: String, _ nonce: String, sha: Bool, password: String = SIPModel.password)
      -> String
    {
      func hash(_ text: String) -> String { sha ? hex(Fingerprint.sha256(Array(text.utf8))) : Fingerprint.md5(text) }
      let inner = hash("\(method):\(uri)")
      let proof = hash("\(hash("alice:\(domain):\(password)")):\(nonce):00000001:0a4f113b:auth:\(inner)")
      return
        "Digest username=\"alice\", realm=\"\(domain)\", nonce=\"\(nonce)\", uri=\"\(uri)\", response=\"\(proof)\", "
        + "algorithm=\(sha ? "SHA-256" : "MD5"), cnonce=\"0a4f113b\", qop=auth, nc=00000001"
    }
    mutating func login(
      _ method: String, uri: String, _ lines: [(String, String)] = [], _ type: String? = nil, _ body: String = "",
      proxy: Bool = false, sha: Bool = false, wrong: Bool = false
    ) {
      let nonce = hex(out.rng.bytes(12))
      let algorithm = sha ? "SHA-256" : "MD5"
      ask(method, uri: uri, lines, type, body)
      reply(
        proxy ? 407 : 401,
        [
          (
            proxy ? "Proxy-Authenticate" : "WWW-Authenticate",
            "Digest realm=\"\(domain)\", nonce=\"\(nonce)\", algorithm=\(algorithm), qop=\"auth\""
          )
        ])
      if method == "INVITE" { ask("ACK") }
      out.logKey("SIP_PASSWORD alice \(SIPModel.password)")
      let proof = digest(method, uri, nonce, sha: sha, password: wrong ? "guess" : SIPModel.password)
      ask(method, uri: uri, lines + [(proxy ? "Proxy-Authorization" : "Authorization", proof)], type, body, pause: 2000)
      out.cover(wrong ? "auth.wrong-password" : "auth.\(algorithm)")
    }
  }

  private static func recipe(_ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Dialog) -> Void)
    -> Recipe
  {
    Recipe(name, weight, ends: false) { out in
      var dialog = Dialog(out)
      body(&dialog)
      out = dialog.out
    }
  }
  /// A request that the server refuses, or answers in an unusual way.
  private static func answer(
    _ code: Int, _ method: String = "INVITE", uri: String? = nil, ask: [(String, String)] = [],
    reply: [(String, String)] = [], weight: UInt64 = 2
  ) -> Recipe {
    recipe("code.\(code)", weight) { dialog in
      let offer = method == "INVITE"
      dialog.ask(method, uri: uri, ask, offer ? "application/sdp" : nil, offer ? dialog.media(false) : "")
      if offer { dialog.out.cover("sdp.offer") }
      dialog.reply(code, reply)
      if offer { dialog.ask("ACK") }
      if offer, code >= 400 { dialog.out.cover("call.refused") }
    }
  }

  private static let allowed = "INVITE, ACK, BYE, CANCEL, OPTIONS, REFER, NOTIFY, INFO, UPDATE, PRACK"
  private static let presence =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<presence xmlns=\"urn:ietf:params:xml:ns:pidf\" entity=\"sip:bob@example.test\">"
    + "<tuple id=\"t1\"><status><basic>open</basic></status></tuple></presence>\r\n"

  /// A subscription with one report about it.
  private static func subscribe(
    _ event: String, _ weight: UInt64, accept: String, _ type: String, _ body: String, ends: Bool = false
  ) -> Recipe {
    recipe("subscribe.\(event)", weight) { dialog in
      dialog.ask("SUBSCRIBE", [("Event", event), ("Accept", accept), ("Expires", "3600")])
      dialog.reply(200, [("Expires", "3600")])
      dialog.ask(
        "NOTIFY", [("Event", event), ("Subscription-State", "active;expires=3599")], type, body, server: true,
        pause: 2000)
      dialog.reply(200, server: false)
      dialog.out.cover("event.\(event)")
      if ends {
        dialog.ask("SUBSCRIBE", [("Event", event), ("Expires", "0")], pause: 5_000_000)
        dialog.reply(202, [("Expires", "0")])
        dialog.ask(
          "NOTIFY", [("Event", event), ("Subscription-State", "terminated;reason=timeout")], server: true, pause: 2000)
        dialog.reply(200, server: false)
        dialog.out.cover("event.terminated")
      }
    }
  }

  private static let common: [Recipe] = [
    recipe("call", 200) { dialog in
      dialog.call(
        [("Allow", allowed), ("Supported", "replaces, timer"), ("User-Agent", "Bench Phone 1.0")],
        [("Server", "Bench PBX 2")])
      dialog.hangUp()
    },
    recipe("call.ended-by-callee", 100) { dialog in
      dialog.call()
      dialog.hangUp(server: true, [("Reason", "Q.850;cause=16;text=\"Normal call clearing\"")])
    },
    recipe("call.login", 60) { dialog in
      dialog.login("INVITE", uri: dialog.target, [], "application/sdp", dialog.media(false), proxy: true)
      dialog.reply(100)
      dialog.reply(200, [], "application/sdp", dialog.media(true), pause: 3_000_000)
      dialog.ask("ACK")
      dialog.out.cover("call.answered", "sdp.offer", "sdp.answer")
      dialog.hangUp()
    },
    recipe("call.cancelled", 40) { dialog in
      dialog.ask("INVITE", [], "application/sdp", dialog.media(false))
      dialog.reply(100)
      dialog.reply(180, pause: 90_000)
      dialog.ask("CANCEL", [("Reason", "SIP;cause=200;text=\"Call completed elsewhere\"")], pause: 6_000_000)
      dialog.reply(200, method: "CANCEL")
      dialog.reply(487, pause: 200)
      dialog.ask("ACK")
      dialog.out.cover("call.cancelled", "sdp.offer")
    },
    recipe("call.hold", 20) { dialog in
      dialog.call()
      for (direction, answer, version) in [("sendonly", "recvonly", 2), ("sendrecv", "sendrecv", 3)] {
        dialog.ask("INVITE", [], "application/sdp", dialog.media(false, direction, version: version), pause: 4_000_000)
        dialog.reply(200, [], "application/sdp", dialog.media(true, answer, version: version))
        dialog.ask("ACK")
      }
      dialog.out.cover("call.modified")
      dialog.hangUp()
    },
    recipe("call.reliable", 15) { dialog in
      let number = dialog.ask(
        "INVITE", [("Supported", "100rel, precondition"), ("Require", "100rel")], "application/sdp", dialog.media(false)
      )
      let first = dialog.asked[0]
      dialog.reply(183, [("Require", "100rel"), ("RSeq", "813520")], "application/sdp", dialog.media(true))
      dialog.known = true
      dialog.ask("PRACK", [("RAck", "813520 \(number) INVITE")])
      dialog.reply(200)
      dialog.ask("UPDATE", [], "application/sdp", dialog.media(false, version: 2), pause: 20_000)
      dialog.reply(200, [], "application/sdp", dialog.media(true, version: 2))
      dialog.asked[0] = first
      dialog.reply(200, pause: 3_000_000)
      // The acknowledgment has the number of the INVITE.
      (dialog.sequence[0], dialog.known) = (number, true)
      dialog.ask("ACK")
      dialog.sequence[0] = number + 2
      dialog.out.cover("call.answered", "call.early-media", "sdp.offer", "sdp.answer")
      dialog.hangUp()
    },
    recipe("call.late-offer", 8) { dialog in
      dialog.ask("INVITE")
      dialog.reply(200, [], "application/sdp", dialog.media(true), pause: 2_000_000)
      dialog.ask("ACK", [], "application/sdp", dialog.media(false))
      dialog.out.cover("call.answered", "call.late-offer", "sdp.offer", "sdp.answer")
      dialog.hangUp()
    },
    recipe("call.video", 15) { dialog in
      let video = [
        "m=video 40002 RTP/AVP 96", "a=rtpmap:96 H264/90000", "a=fmtp:96 profile-level-id=42e01f;packetization-mode=1",
      ]
      dialog.ask("INVITE", [], "application/sdp", dialog.media(false, more: video))
      dialog.reply(180)
      dialog.reply(200, [], "application/sdp", dialog.media(true, more: ["m=video 0 RTP/AVP 96"]), pause: 2_000_000)
      dialog.ask("ACK")
      dialog.out.cover("call.answered", "sdp.offer", "sdp.answer")
      dialog.hangUp()
    },
    recipe("call.secure-media", 15) { dialog in
      let key = Data(dialog.out.rng.bytes(30)).base64EncodedString()
      dialog.call(more: ["a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:\(key)"], profile: "RTP/SAVP")
      dialog.hangUp()
    },
    recipe("call.web", 8) { dialog in
      let print = Fingerprint.sha256(dialog.out.rng.bytes(8)).map { hex([$0]).uppercased() }.joined(separator: ":")
      dialog.call(
        more: [
          "a=ice-ufrag:8hhY", "a=ice-pwd:asd88fgpdd777uzjYhagZg",
          "a=candidate:1 1 UDP 2130706431 \(dialog.out.client) 40000 typ host",
          "a=fingerprint:sha-256 \(print)", "a=setup:actpass", "a=rtcp-mux",
        ], profile: "UDP/TLS/RTP/SAVPF")
      dialog.hangUp()
    },
    recipe("call.transfer", 12) { dialog in
      dialog.call()
      dialog.ask(
        "REFER", [("Refer-To", "<sip:carol@example.test>"), ("Referred-By", "<sip:alice@example.test>")],
        pause: 5_000_000)
      dialog.reply(202)
      for (state, line) in [
        ("active;expires=60", "SIP/2.0 100 Trying"), ("terminated;reason=noresource", "SIP/2.0 200 OK"),
      ] {
        dialog.ask(
          "NOTIFY", [("Event", "refer"), ("Subscription-State", state)], "message/sipfrag;version=2.0", line + "\r\n",
          server: true, pause: 900_000)
        dialog.reply(200, server: false)
      }
      dialog.out.cover("call.transferred", "event.refer", "event.terminated")
      dialog.hangUp()
    },
    recipe("call.replaces", 5) { dialog in
      dialog.call([
        ("Replaces", "98732@example.test;to-tag=r33th4x0r;from-tag=ff87ff"), ("Require", "replaces"),
        ("Referred-By", "<sip:carol@example.test>"),
      ])
      dialog.hangUp()
    },
    recipe("call.join", 2) { dialog in
      dialog.call([("Join", "12adf2f34456gs5;to-tag=12345;from-tag=54321"), ("Require", "join")])
      dialog.hangUp()
    },
    recipe("call.keys", 15) { dialog in
      dialog.call()
      for key in ["1", "7", "#"] {
        dialog.ask("INFO", [], "application/dtmf-relay", "Signal=\(key)\r\nDuration=160\r\n", pause: 700_000)
        dialog.reply(200)
      }
      dialog.hangUp()
    },
    recipe("call.timer", 15) { dialog in
      dialog.call(
        [("Supported", "timer"), ("Session-Expires", "90;refresher=uac"), ("Min-SE", "90")],
        [("Require", "timer"), ("Session-Expires", "90;refresher=uac")])
      dialog.ask("UPDATE", [("Supported", "timer"), ("Session-Expires", "90;refresher=uac")], pause: 45_000_000)
      dialog.reply(200, [("Session-Expires", "90;refresher=uac")])
      dialog.hangUp()
    },
    recipe("call.trunk", 40) { dialog in
      dialog.hops = [
        "SIP/2.0/UDP 203.0.113.10:5060;branch=z9hG4bK87asdks7;received=203.0.113.10",
        "SIP/2.0/UDP 203.0.113.99:5060;branch=z9hG4bK776asdhds",
      ]
      dialog.user = "+15550100"
      dialog.call(
        [
          ("Record-Route", "<sip:203.0.113.10;lr>"), ("P-Asserted-Identity", "\"Alice\" <sip:+15550199@example.test>"),
          ("Privacy", "none"),
          ("P-Charging-Vector", "icid-value=1234bc9876e;icid-generated-at=203.0.113.10"),
          ("Diversion", "<sip:+15550111@example.test>;reason=no-answer;counter=1"),
          ("History-Info", "<sip:+15550111@example.test>;index=1, <sip:+15550100@example.test>;index=1.1"),
          ("User-to-User", "56a390f3d2b7310023a2;encoding=hex"),
        ], [("Record-Route", "<sip:203.0.113.10;lr>")])
      dialog.hangUp([("Route", "<sip:203.0.113.10;lr>")])
    },
    recipe("call.isup", 5) { dialog in
      let body =
        "--unique\r\nContent-Type: application/sdp\r\n\r\n" + dialog.media(false)
        + "\r\n--unique\r\nContent-Type: application/ISUP;version=itu-t92+\r\nContent-Disposition: signal;handling=optional\r\nContent-Transfer-Encoding: base64\r\n\r\nAQAAAAoAAgkHA5AQVQEAAAA=\r\n--unique--\r\n"
      dialog.ask("INVITE", [("MIME-Version", "1.0")], "multipart/mixed;boundary=unique", body)
      dialog.reply(183)
      dialog.reply(200, [], "application/sdp", dialog.media(true), pause: 2_000_000)
      dialog.ask("ACK")
      dialog.out.cover("call.answered", "sdp.offer", "sdp.answer")
      dialog.hangUp()
    },
    recipe("call.verified", 10) { dialog in
      let parts = [
        #"{"alg":"ES256","ppt":"shaken","typ":"passport","x5u":"https://cert.example.test/a.pem"}"#,
        #"{"attest":"A","dest":{"tn":["15550100"]},"iat":1700000000,"orig":{"tn":"15550199"},"origid":"123e4567-e89b-12d3-a456-426655440000"}"#,
      ].map(\.base64)
      let proof = Data(dialog.out.rng.bytes(64)).base64EncodedString()
      let token = (parts + [proof]).joined(separator: ".").replacingOccurrences(of: "=", with: "").replacingOccurrences(
        of: "+", with: "-"
      ).replacingOccurrences(of: "/", with: "_")
      dialog.call([
        ("Date", "Tue, 14 Nov 2023 22:13:20 GMT"),
        ("Identity", "\(token);info=<https://cert.example.test/a.pem>;alg=ES256;ppt=shaken"),
      ])
      dialog.hangUp()
    },
    recipe("call.details", 10) { dialog in
      dialog.call(
        [
          ("Subject", "Weekly meeting,\r\n on the usual bridge"), ("Priority", "urgent"), ("Organization", "Example"),
          ("Call-Info", "<https://example.test/alice.jpg>;purpose=icon"),
          ("Accept", "application/sdp"), ("Accept-Encoding", "identity"), ("Accept-Language", "en, de;q=0.5"),
          ("Reply-To", "<sip:alice@example.test>"), ("In-Reply-To", "70710@example.test"),
          ("Content-Language", "en"), ("Content-Encoding", "identity"), ("Content-Disposition", "session"),
          ("Timestamp", "54.21"), ("Geolocation", "<cid:alice@example.test>"),
        ], [("Alert-Info", "<urn:alert:service:call-waiting>")])
      dialog.hangUp()
    },
    recipe("call.compact", 10) { dialog in
      dialog.compact = true
      dialog.call([("Subject", "lunch"), ("Supported", "timer")])
      dialog.hangUp()
    },
    recipe("call.mobile", 15) { dialog in
      dialog.domain = "ims.example.test"
      dialog.call([
        ("P-Preferred-Identity", "<sip:alice@ims.example.test>"),
        ("P-Access-Network-Info", "3GPP-E-UTRAN-FDD; utran-cell-id-3gpp=2620100000001"),
        ("Security-Verify", "ipsec-3gpp; alg=hmac-sha-1-96; spi-c=98765; spi-s=87654; port-c=8642; port-s=7531"),
        ("Proxy-Require", "sec-agree"), ("Require", "sec-agree"),
        ("P-Called-Party-ID", "<sip:bob@ims.example.test>"),
      ])
      dialog.hangUp()
    },
    recipe("options", 200) { dialog in
      dialog.ask("OPTIONS", [("Accept", "application/sdp")])
      dialog.reply(
        200,
        [
          ("Allow", allowed), ("Accept", "application/sdp"), ("Supported", "replaces, timer"),
          ("Allow-Events", "presence, message-summary, refer"),
        ])
    },
    recipe("register", 250) { dialog in
      dialog.user = "alice"
      dialog.login(
        "REGISTER", uri: "sip:example.test",
        [("Contact", "<sip:alice@\(dialog.phone):5060>;expires=3600"), ("Supported", "path, outbound")])
      dialog.reply(
        200, [("Contact", "<sip:alice@\(dialog.phone):5060>;expires=3600"), ("Date", "Tue, 14 Nov 2023 22:13:20 GMT")])
      dialog.out.cover("registration.bindings")
    },
    recipe("register.sha-256", 10) { dialog in
      dialog.user = "alice"
      dialog.login(
        "REGISTER", uri: "sip:example.test", [("Contact", "<sip:alice@\(dialog.phone):5060>;expires=600")], sha: true)
      dialog.reply(
        200,
        [
          ("Contact", "<sip:alice@\(dialog.phone):5060>;expires=600"),
          ("Authentication-Info", "qop=auth, nextnonce=\"47364c23\""),
        ])
      dialog.out.cover("registration.bindings")
    },
    recipe("register.wrong-password", 20) { dialog in
      dialog.user = "alice"
      dialog.login(
        "REGISTER", uri: "sip:example.test", [("Contact", "<sip:alice@\(dialog.phone):5060>;expires=3600")], wrong: true
      )
      dialog.reply(403)
    },
    recipe("register.refresh", 80) { dialog in
      dialog.user = "alice"
      for _ in 0..<2 {
        dialog.ask(
          "REGISTER", uri: "sip:example.test", [("Contact", "<sip:alice@\(dialog.phone):5060>;expires=60")],
          pause: 25_000_000)
        dialog.reply(200, [("Contact", "<sip:alice@\(dialog.phone):5060>;expires=60")])
      }
      dialog.out.cover("registration.bindings", "registration.refresh")
    },
    recipe("register.removal", 20) { dialog in
      dialog.user = "alice"
      dialog.ask("REGISTER", uri: "sip:example.test", [("Contact", "*"), ("Expires", "0")])
      dialog.reply(200)
      dialog.out.cover("registration.removal")
    },
    recipe("register.query", 5) { dialog in
      dialog.user = "alice"
      // Without a Contact field, the answer lists the bindings.
      dialog.ask("REGISTER", uri: "sip:example.test", contact: false)
      dialog.reply(
        200, [("Contact", "<sip:alice@\(dialog.phone):5060>;expires=1800, <sip:alice@198.51.100.20:5060>;expires=600")])
      dialog.out.cover("registration.query")
    },
    recipe("register.mobile", 15) { dialog in
      (dialog.user, dialog.domain) = ("alice", "ims.example.test")
      dialog.ask(
        "REGISTER", uri: "sip:ims.example.test",
        [
          ("Contact", "<sip:alice@\(dialog.phone):5060>;expires=600000"), ("Path", "<sip:term@pcscf.example.test;lr>"),
          ("Require", "path"),
          ("Security-Client", "ipsec-3gpp; alg=hmac-sha-1-96; spi-c=23456; spi-s=12345; port-c=2468; port-s=1357"),
        ])
      dialog.reply(
        200,
        [
          ("Contact", "<sip:alice@\(dialog.phone):5060>;expires=600000"), ("Path", "<sip:term@pcscf.example.test;lr>"),
          ("Service-Route", "<sip:orig@scscf.example.test;lr>"),
          ("P-Associated-URI", "<sip:alice@ims.example.test>, <tel:+15550199>"),
        ])
      dialog.out.cover("registration.bindings")
    },
    recipe("message", 40) { dialog in
      dialog.ask("MESSAGE", [], "text/plain", "Watson, come here.")
      dialog.reply(200)
    },
    recipe("publish", 15) { dialog in
      dialog.ask("PUBLISH", [("Event", "presence"), ("Expires", "3600")], "application/pidf+xml", presence)
      dialog.reply(200, [("SIP-ETag", "dx200xyz"), ("Expires", "1800")])
      dialog.ask(
        "PUBLISH", [("Event", "presence"), ("Expires", "3600"), ("SIP-If-Match", "dx200xyz")], pause: 3_000_000)
      dialog.reply(200, [("SIP-ETag", "kwj449x"), ("Expires", "1800")])
    },
    subscribe("presence", 25, accept: "application/pidf+xml", "application/pidf+xml", presence, ends: true),
    subscribe(
      "message-summary", 40, accept: "application/simple-message-summary", "application/simple-message-summary",
      "Messages-Waiting: yes\r\nMessage-Account: sip:alice@example.test\r\nVoice-Message: 2/8 (0/2)\r\n"),
    subscribe(
      "dialog", 20, accept: "application/dialog-info+xml", "application/dialog-info+xml",
      "<?xml version=\"1.0\"?>\r\n<dialog-info xmlns=\"urn:ietf:params:xml:ns:dialog-info\" version=\"0\" state=\"full\" entity=\"sip:bob@example.test\"/>\r\n"
    ),
    subscribe(
      "reg", 5, accept: "application/reginfo+xml", "application/reginfo+xml",
      "<?xml version=\"1.0\"?>\r\n<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"0\" state=\"full\"/>\r\n"),
    recipe("keepalive", 60) { dialog in
      dialog.ask("OPTIONS")
      dialog.reply(200)
      dialog.out.client(Content("\r\n\r\n"), pause: 15_000_000)
      if dialog.out.model.transport == .tcp { dialog.out.server(Content("\r\n")) }
      dialog.out.cover("keepalive.crlf")
    },
    recipe("code.18x", 5) { dialog in
      dialog.ask("INVITE", [], "application/sdp", dialog.media(false))
      for code in [100, 181, 182, 199] {
        dialog.reply(code, code == 199 ? [("Reason", "SIP;cause=486")] : [], pause: 200_000)
      }
      dialog.reply(600)
      dialog.ask("ACK")
      dialog.out.cover("sdp.offer", "call.refused")
    },
    answer(204, "SUBSCRIBE", ask: [("Event", "presence"), ("Expires", "0")]),
    answer(300, reply: [("Contact", "<sip:bob@office.example.test>, <sip:bob@home.example.test>")]),
    answer(301, reply: [("Contact", "<sip:bob@new.example.test>")]),
    answer(302, reply: [("Contact", "<sip:bob@192.0.2.44>"), ("Expires", "120")], weight: 6),
    answer(305, reply: [("Contact", "<sip:proxy.example.test>")]), answer(380),
    answer(400, reply: [("Warning", "399 example.test \"Malformed Contact\"")]),
    answer(402), answer(403, weight: 4),
    answer(404, reply: [("Error-Info", "<sip:not-in-service@example.test>")], weight: 15),
    answer(405, "PUBLISH", ask: [("Event", "presence")], reply: [("Allow", "INVITE, ACK, BYE")]),
    answer(406, ask: [("Accept", "text/html")]), answer(408, weight: 4),
    answer(410), answer(412, "PUBLISH", ask: [("Event", "presence"), ("SIP-If-Match", "old")]),
    answer(413, reply: [("Retry-After", "60")]),
    answer(414), answer(415, reply: [("Accept", "application/isup")]), answer(416, uri: "mms:bob@example.test"),
    answer(417),
    answer(420, ask: [("Require", "telepathy")], reply: [("Unsupported", "telepathy")]),
    answer(421, reply: [("Require", "100rel")]),
    answer(422, ask: [("Supported", "timer"), ("Session-Expires", "50")], reply: [("Min-SE", "90")]),
    answer(423, "REGISTER", ask: [("Expires", "5")], reply: [("Min-Expires", "60")]),
    answer(424), answer(428), answer(429, "REFER", ask: [("Refer-To", "<sip:carol@example.test>")]), answer(430),
    answer(433, ask: [("Privacy", "id")]),
    answer(436), answer(437), answer(438), answer(439, "REGISTER", ask: [("Require", "outbound")]), answer(440),
    answer(469, "INFO"), answer(470, "MESSAGE"),
    answer(480, reply: [("Retry-After", "30")], weight: 15), answer(481, "BYE", weight: 5), answer(482), answer(483),
    answer(484, uri: "sip:555@example.test"),
    answer(485, reply: [("Contact", "<sip:bob.brown@example.test>, <sip:bob.green@example.test>")]),
    answer(486, weight: 25),
    answer(488, reply: [("Warning", "304 example.test \"Media type not available\"")], weight: 5),
    answer(489, "SUBSCRIBE", ask: [("Event", "weather")], reply: [("Allow-Events", "presence")]),
    answer(491), answer(493, "MESSAGE"),
    answer(
      494, "REGISTER", ask: [("Security-Client", "digest")], reply: [("Security-Server", "ipsec-ike;q=0.1, tls;q=0.2")]),
    answer(500, weight: 4), answer(501, "INFO"), answer(502), answer(503, reply: [("Retry-After", "120")], weight: 8),
    answer(504, weight: 3), answer(505),
    answer(513, "MESSAGE"), answer(555, "REGISTER"), answer(580), answer(603, weight: 8), answer(604), answer(606),
    answer(607), answer(608, reply: [("Call-Info", "<https://blocker.example.test/complaints.json>;purpose=jwscard")]),
  ]

  private static let datagramOnly: [Recipe] = [
    recipe("retransmitted", 15) { dialog in
      dialog.ask("OPTIONS")
      dialog.again(pause: 500_000)
      dialog.reply(200)
      dialog.out.cover("transaction.retransmission")
    },
    recipe("unanswered", 30) { dialog in
      dialog.ask("OPTIONS")
      for wait: UInt64 in [500_000, 1_000_000, 2_000_000, 4_000_000] { dialog.again(pause: wait) }
      dialog.finish("OPTIONS \(dialog.target)", nil)
      dialog.out.cover("transaction.retransmission", "transaction.unanswered")
    },
  ]
}
