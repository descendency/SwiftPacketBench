/// Requests to small devices with the Constrained Application Protocol over UDP.
struct CoAPModel: ProtocolModel {
  let name = "coap"
  let port: UInt16 = 5683
  let transport = Conversation.Transport.udp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "RFC 7252 section 4":
      "type.CON type.NON type.ACK type.RST response.piggybacked response.separate response.non-confirmable "
      + "message.ping message.retransmission message.duplicate message.unanswered",
    "RFC 7252 section 5.8": "method.GET method.POST method.PUT method.DELETE",
    "RFC 8132": "method.FETCH method.PATCH method.iPATCH code.4.09 code.4.22",
    "RFC 7252 section 5.9":
      "code.2.01 code.2.02 code.2.03 code.2.04 code.2.05 code.4.00 code.4.01 code.4.02 code.4.03 code.4.04 "
      + "code.4.05 code.4.06 code.4.12 code.4.13 code.4.15 code.5.00 code.5.01 code.5.02 code.5.03 code.5.04 "
      + "code.5.05",
    "RFC 7959": "code.2.31 code.4.08 option.Block1 option.Block2 option.Size1 option.Size2 block.early-size",
    "RFC 8516": "code.4.29",
    "RFC 8768": "code.5.08 option.Hop-Limit",
    "RFC 7252 section 5.10":
      "option.If-Match option.Uri-Host option.ETag option.If-None-Match option.Uri-Port option.Location-Path "
      + "option.Uri-Path option.Content-Format option.Max-Age option.Uri-Query option.Accept "
      + "option.Location-Query option.Proxy-Uri option.Proxy-Scheme",
    "RFC 7641": "option.Observe observe.register observe.notify observe.cancel observe.reset",
    "RFC 7967": "option.No-Response",
    "RFC 9175": "option.Echo option.Request-Tag",
    "RFC 9177": "option.Q-Block1 option.Q-Block2",
    "RFC 6690": "discovery.core",
    "RFC 7252 section 12.3":
      "format.text format.link-format format.xml format.octet-stream format.exi format.json",
    "RFC 8949": "format.cbor",
    "RFC 8428": "format.senml+json format.senml+cbor",
    "RFC 8132 section 5": "format.json-patch format.merge-patch",
    "RFC 7252 section 8": "session.multicast",
    "RFC 7252 section 9": "session.dtls",
    "RFC 8613": "option.OSCORE",
    "RFC 8974": "token.extended",
    "RFC 7252 section 5.3.1": "token.empty token.long",
  ])

  private static let options: [UInt16: String] = [
    1: "If-Match", 3: "Uri-Host", 4: "ETag", 5: "If-None-Match", 6: "Observe", 7: "Uri-Port", 8: "Location-Path",
    11: "Uri-Path", 12: "Content-Format", 14: "Max-Age", 15: "Uri-Query", 16: "Hop-Limit", 17: "Accept",
    20: "Location-Query", 23: "Block2", 27: "Block1", 28: "Size2", 35: "Proxy-Uri", 39: "Proxy-Scheme",
    60: "Size1", 252: "Echo", 258: "No-Response", 292: "Request-Tag",
  ]
  private static let methods: [UInt8: String] = [
    1: "GET", 2: "POST", 3: "PUT", 4: "DELETE", 5: "FETCH", 6: "PATCH", 7: "iPATCH",
  ]
  private static let codes: [UInt8: String] = [
    0x41: "Created", 0x42: "Deleted", 0x43: "Valid", 0x44: "Changed", 0x45: "Content", 0x5f: "Continue",
    0x80: "Bad Request", 0x81: "Unauthorized", 0x82: "Bad Option", 0x83: "Forbidden", 0x84: "Not Found",
    0x85: "Method Not Allowed", 0x86: "Not Acceptable", 0x88: "Request Entity Incomplete", 0x89: "Conflict",
    0x8c: "Precondition Failed", 0x8d: "Request Entity Too Large", 0x8f: "Unsupported Content-Format",
    0x96: "Unprocessable Entity", 0x9d: "Too Many Requests", 0xa0: "Internal Server Error", 0xa1: "Not Implemented",
    0xa2: "Bad Gateway", 0xa3: "Service Unavailable", 0xa4: "Gateway Timeout", 0xa5: "Proxying Not Supported",
    0xa8: "Hop Limit Reached",
  ]
  private static let formats: [UInt16: String] = [
    0: "text", 40: "link-format", 41: "xml", 42: "octet-stream", 47: "exi", 50: "json", 51: "json-patch",
    52: "merge-patch", 60: "cbor", 110: "senml+json", 112: "senml+cbor",
  ]

  /// The names in the IANA registry.
  private static let mediaTypes: [UInt16: String] = [
    0: "text/plain; charset=utf-8", 40: "application/link-format", 41: "application/xml",
    42: "application/octet-stream", 47: "application/exi", 50: "application/json",
    51: "application/json-patch+json", 52: "application/merge-patch+json", 60: "application/cbor",
    110: "application/senml+json", 112: "application/senml+cbor",
  ]

  private enum Kind: UInt8 { case con, non, ack, rst }
  private typealias Option = (UInt16, [UInt8])

  private static func number(_ value: Int) -> [UInt8] { Array(be(UInt32(value)).drop { $0 == 0 }) }
  private static func path(_ text: String) -> [Option] { text.split(separator: "/").map { (11, Array($0.utf8)) } }
  private static func format(_ code: Int) -> Option { (12, number(code)) }
  private static func block(_ number: Int, more: Bool, _ size: UInt8 = 6) -> [UInt8] {
    self.number(number << 4 | (more ? 8 : 0) | Int(size))
  }

  private static func shown(_ code: UInt8) -> String {
    "\(code >> 5).\(code & 31 < 10 ? "0" : "")\(code & 31)"
  }

  /// One client that talks to one device.
  private struct Session {
    var out: ConversationBuilder
    var id: UInt16
    var serverID: UInt16
    var token: [UInt8]
    /// The host that the last request names, and the format of the last answer.
    private var host, format: String?

    init(_ out: ConversationBuilder) {
      self.out = out
      (id, serverID, token) = (0, 0, [])
      id = UInt16(truncatingIfNeeded: self.out.rng.next())
      serverID = UInt16(truncatingIfNeeded: self.out.rng.next())
      token = self.out.rng.bytes(4)
    }

    func bytes(_ kind: Kind, _ code: UInt8, _ id: UInt16, _ options: [Option] = [], _ body: [UInt8] = []) -> [UInt8] {
      // An empty message has nothing after its header.
      let token = code == 0 ? [] : self.token
      var bytes = [0x40 | kind.rawValue << 4 | UInt8(token.count), code] + be(id) + token
      var last: UInt16 = 0
      func part(_ value: Int) -> (UInt8, [UInt8]) {
        value < 13 ? (UInt8(value), []) : value < 269 ? (13, [UInt8(value - 13)]) : (14, be(UInt16(value - 269)))
      }
      for (number, value) in options.enumerated().sorted(by: { ($0.element.0, $0.offset) < ($1.element.0, $1.offset) })
        .map(\.element)
      {
        let (delta, more) = part(Int(number - last))
        let (length, rest) = part(value.count)
        bytes += [delta << 4 | length] + more + rest + value
        last = number
      }
      return bytes + (body.isEmpty ? [] : [0xff] + body)
    }

    mutating func note(_ kind: Kind, _ options: [Option]) {
      out.cover("type.\(["CON", "NON", "ACK", "RST"][Int(kind.rawValue)])")
      for (number, value) in options {
        out.cover("option.\(CoAPModel.options[number]!)")
        if number == 12 { out.cover("format.\(formats[value.reduce(0) { $0 << 8 | UInt16($1) }]!)") }
      }
    }

    mutating func ask(
      _ method: UInt8, _ options: [Option], _ body: [UInt8] = [], kind: Kind = .con, pause: UInt64 = 0
    ) {
      id &+= 1
      out.client(Content(bytes(kind, method, id, options, body)), pause: pause)
      note(kind, options)
      out.cover("method.\(methods[method]!)")
      host = options.first { $0.0 == 3 }.map { String(decoding: $0.1, as: UTF8.self) }
      if token.isEmpty { out.cover("token.empty") } else if token.count == 8 { out.cover("token.long") }
    }

    /// An answer in the acknowledgment, or alone after a request that needs none.
    mutating func reply(
      _ code: UInt8, _ options: [Option] = [], _ body: [UInt8] = [], kind: Kind = .ack, pause: UInt64 = 300
    ) {
      if kind != .ack { serverID &+= 1 }
      format = options.first { $0.0 == 12 }.map { mediaTypes[$0.1.reduce(0) { $0 << 8 | UInt16($1) }]! }
      out.server(Content(bytes(kind, code, kind == .ack ? id : serverID, options, body)), pause: pause)
      note(kind, options)
      out.cover("code.\(shown(code))")
      if kind != .con { out.cover(kind == .ack ? "response.piggybacked" : "response.non-confirmable") }
    }
    mutating func empty(_ kind: Kind, fromServer: Bool, id: UInt16, pause: UInt64 = 50) {
      let content = Content(bytes(kind, 0, id))
      if fromServer { out.server(content, pause: pause) } else { out.client(content, pause: pause) }
      note(kind, [])
    }

    mutating func finish(_ request: String, _ code: UInt8?) {
      guard let code else { return out.expect(ExpectedTransaction("coap", request: request, .unanswered, fields: details(["host": host]))) }
      out.expect(
        ExpectedTransaction(
          "coap", request: request, response: "\(shown(code)) \(codes[code]!)", code < 0x80 ? .ok : .error,
          fields: details(["host": host, "content_format": format])))
    }

    /// The common exchange of two messages.
    mutating func exchange(
      _ method: UInt8, _ path: String, _ options: [Option] = [], _ body: [UInt8] = [], code: UInt8,
      _ answer: [Option] = [], _ content: [UInt8] = [], kind: Kind = .con
    ) {
      ask(method, CoAPModel.path(path) + options, body, kind: kind)
      reply(code, answer, content, kind: kind == .con ? .ack : .non)
      let query = options.filter { $0.0 == 15 }.map { String(decoding: $0.1, as: UTF8.self) }
      finish("\(methods[method]!) \(path)" + (query.isEmpty ? "" : "?" + query.joined(separator: "&")), code)
    }
  }

  private static func recipe(_ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Session) -> Void)
    -> Recipe
  {
    Recipe(name, weight, ends: false) { out in
      var session = Session(out)
      body(&session)
      out = session.out
    }
  }

  private static func text(_ value: String) -> [UInt8] { Array(value.utf8) }
  private static let small: [UInt8] = [0xa2, 0x61, 0x74, 0x15, 0x61, 0x68, 0x18, 0x28]  // {"t": 21, "h": 40}
  private static let table: [UInt8] = [0x81, 0xa3, 0, 0x64, 0x74, 0x65, 0x6d, 0x70, 1, 0x63, 0x43, 0x65, 0x6c, 2, 0x15]

  /// A read in one of the common formats.
  private static func read(_ name: String, _ weight: UInt64, _ path: String, _ code: Int, _ content: [UInt8]) -> Recipe
  {
    recipe("read.\(name)", weight) {
      $0.exchange(1, path, [(17, number(code))], code: 0x45, [format(code), (14, number(30))], content)
    }
  }
  private static func refusal(
    _ code: UInt8, _ method: UInt8 = 1, _ options: [Option] = [], _ body: [UInt8] = [], answer: [Option] = [],
    weight: UInt64 = 3
  ) -> Recipe {
    recipe("code.\(shown(code))", weight) {
      $0.exchange(
        method, "/lights/1", options, body, code: code, answer, code == 0xa8 ? text("192.0.2.1") : text(codes[code]!))
    }
  }

  private static let recipes: [Recipe] = [
    recipe("read", 400) { $0.exchange(1, "/sensors/temp", code: 0x45, [format(0)], text("21.5 C")) },
    recipe("read.non-confirmable", 80) {
      $0.exchange(1, "/sensors/temp", code: 0x45, [format(0)], text("21.5 C"), kind: .non)
    },
    recipe("read.query", 40) { session in
      session.exchange(
        1, "/sensors/temp", [(3, text("node1.example.test")), (7, number(5683)), (15, text("u=c")), (15, text("n=1"))],
        code: 0x45, [format(0)], text("21.5"))
    },
    recipe("read.no-token", 20) {
      $0.token = []
      $0.exchange(1, "/time", code: 0x45, [format(0)], text("22:13:20"))
    },
    recipe("read.long-token", 60) {
      $0.token = $0.out.rng.bytes(8)
      $0.exchange(1, "/time", code: 0x45, [format(0)], text("22:13:20"))
    },
    read("xml", 5, "/config", 41, text("<config><rate>30</rate></config>")),
    read("octets", 10, "/firmware/hash", 42, [1, 2, 3, 0xff]),
    read("exi", 2, "/config", 47, [0x80, 0x41, 0x02]),
    read("json", 60, "/status", 50, text(#"{"up":true,"rssi":-61}"#)),
    read("cbor", 80, "/status", 60, small),
    read("senml-json", 15, "/history", 110, text(#"[{"n":"temp","u":"Cel","v":21.5}]"#)),
    read("senml-cbor", 25, "/history", 112, table),
    recipe("discover", 30) {
      $0.exchange(
        1, "/.well-known/core", code: 0x45, [format(40)],
        text("</sensors/temp>;rt=\"temperature-c\";if=\"sensor\";obs,</lights/1>;rt=\"light\";ct=\"0 60\""))
      $0.out.cover("discovery.core")
    },
    recipe("validate", 15) { session in
      let tag = session.out.rng.bytes(4)
      session.exchange(1, "/config", code: 0x45, [(4, tag), format(60)], small)
      session.exchange(1, "/config", [(4, tag)], code: 0x43, [(4, tag), (14, number(60))])
    },
    recipe("create", 25) {
      $0.exchange(
        2, "/rules", [format(60)], small, code: 0x41, [(8, text("rules")), (8, text("7")), (20, text("v=1"))])
    },
    recipe("act", 40) { $0.exchange(2, "/lights/1", [format(0)], text("toggle"), code: 0x44) },
    recipe("write", 60) { $0.exchange(3, "/lights/1", [format(50)], text(#"{"on":true}"#), code: 0x44) },
    recipe("write.new-only", 5) { $0.exchange(3, "/rules/8", [(5, []), format(60)], small, code: 0x41) },
    recipe("write.matching", 5) { session in
      let tag = session.out.rng.bytes(4)
      session.exchange(3, "/config", [(1, tag), format(60)], small, code: 0x44)
    },
    recipe("delete", 15) { $0.exchange(4, "/rules/7", code: 0x42) },
    recipe("fetch", 6) {
      $0.exchange(5, "/status", [format(60)], [0x81, 0x61, 0x74], code: 0x45, [format(60)], small)
    },
    recipe("patch", 4) {
      $0.exchange(6, "/config", [format(51)], text(#"[{"op":"replace","path":"/rate","value":60}]"#), code: 0x44)
    },
    recipe("patch.idempotent", 5) { $0.exchange(7, "/config", [format(52)], text(#"{"rate":60}"#), code: 0x44) },
    recipe("separate", 40) { session in
      session.ask(1, path("/slow"))
      session.empty(.ack, fromServer: true, id: session.id)
      session.reply(0x45, [format(0)], text("done"), kind: .con, pause: 1_200_000)
      session.empty(.ack, fromServer: false, id: session.serverID)
      session.out.cover("response.separate")
      session.finish("GET /slow", 0x45)
    },
    recipe("ping", 20) { session in
      session.id &+= 1
      session.empty(.con, fromServer: false, id: session.id)
      session.empty(.rst, fromServer: true, id: session.id)
      session.out.cover("message.ping")
      session.out.expect(ExpectedTransaction("coap", request: "PING", response: "RST", .ok))
    },
    recipe("retransmitted", 15) { session in
      session.ask(1, path("/sensors/temp"))
      // The first copy got lost after the monitor.
      session.id &-= 1
      session.ask(1, path("/sensors/temp"), pause: 2_600_000)
      session.reply(0x45, [format(0)], text("20.9 C"))
      session.out.cover("message.retransmission")
      session.finish("GET /sensors/temp", 0x45)
    },
    recipe("answered-twice", 5) { session in
      session.ask(1, path("/sensors/temp"))
      session.reply(0x45, [format(0)], text("20.9 C"), pause: 1_000_000)
      session.id &-= 1
      session.ask(1, path("/sensors/temp"), pause: 1_300_000)
      session.reply(0x45, [format(0)], text("20.9 C"), pause: 100)
      session.out.cover("message.retransmission", "message.duplicate")
      session.finish("GET /sensors/temp", 0x45)
    },
    recipe("unanswered", 10) { session in
      session.ask(1, path("/sensors/temp"))
      for wait: UInt64 in [2_500_000, 5_000_000, 10_000_000, 20_000_000] {
        session.id &-= 1
        session.ask(1, path("/sensors/temp"), pause: wait)
      }
      session.out.cover("message.retransmission", "message.unanswered")
      session.finish("GET /sensors/temp", nil)
    },
    recipe("no-response", 5) { session in
      session.ask(3, path("/lights/1") + [format(0), (258, [26])], text("on"), kind: .non)
      session.out.cover("message.unanswered")
      session.finish("PUT /lights/1", nil)
    },
    recipe("observe", 40) { session in
      session.ask(1, path("/sensors/temp") + [(6, [])])
      session.reply(0x45, [(6, number(12)), format(0)], text("20.0 C"))
      session.finish("GET /sensors/temp", 0x45)
      for step in 1...Int(session.out.number(2..<7)) {
        let kind: Kind = step % 3 == 0 ? .con : .non
        session.reply(0x45, [(6, number(12 + step)), format(0)], text("20.\(step) C"), kind: kind, pause: 3_000_000)
        if kind == .con { session.empty(.ack, fromServer: false, id: session.serverID) }
        session.finish("NOTIFY /sensors/temp", 0x45)
      }
      session.ask(1, path("/sensors/temp") + [(6, [1])], pause: 1_000_000)
      session.reply(0x45, [format(0)], text("20.9 C"))
      session.finish("GET /sensors/temp", 0x45)
      session.out.cover("observe.register", "observe.notify", "observe.cancel")
    },
    recipe("observe.reset", 6) { session in
      session.ask(1, path("/door") + [(6, [])])
      session.reply(0x45, [(6, number(3)), format(0)], text("closed"))
      session.finish("GET /door", 0x45)
      session.reply(0x45, [(6, number(4)), format(0)], text("open"), kind: .con, pause: 2_000_000)
      session.empty(.rst, fromServer: false, id: session.serverID)
      session.finish("NOTIFY /door", 0x45)
      session.out.cover("observe.register", "observe.notify", "observe.reset")
    },
    recipe("blocks.download", 30) { session in
      let blocks = Int(session.out.number(2..<12))
      let tag = session.out.rng.bytes(2)
      for index in 0..<blocks {
        let last = index == blocks - 1
        let wish: Option = index == 0 ? (28, []) : (23, block(index, more: false))
        session.ask(1, path("/firmware") + [wish])
        var size: [Option] = []
        if index == 0 { size = [(28, number(blocks * 1024 - 100))] }
        session.reply(
          0x45, [(23, block(index, more: !last)), (4, tag), format(42)] + size,
          session.out.rng.bytes(last ? 924 : 1024))
        session.finish("GET /firmware", 0x45)
      }
    },
    recipe("blocks.small", 10) { session in
      // The client asks for blocks of 64 bytes before it sees the size.
      for index in 0..<4 {
        session.ask(1, path("/.well-known/core") + [(23, block(index, more: false, 2))])
        session.reply(
          0x45, [(23, block(index, more: index < 3, 2)), format(40)],
          session.out.rng.bytes(32).flatMap { [0x61 + $0 % 16, 0x61] })
        session.finish("GET /.well-known/core", 0x45)
      }
      session.out.cover("block.early-size", "discovery.core")
    },
    recipe("blocks.upload", 20) { session in
      let blocks = Int(session.out.number(2..<12))
      let tag = session.out.rng.bytes(2)
      for index in 0..<blocks {
        let last = index == blocks - 1
        var size: [Option] = []
        if index == 0 { size = [(60, number(blocks * 1024 - 100))] }
        session.ask(
          3, path("/firmware") + [(27, block(index, more: !last)), format(42), (292, tag)] + size,
          session.out.rng.bytes(last ? 924 : 1024))
        session.reply(last ? 0x44 : 0x5f, [(27, block(index, more: !last))])
        session.finish("PUT /firmware", last ? 0x44 : 0x5f)
      }
    },
    recipe("blocks.incomplete", 3) { session in
      session.ask(3, path("/firmware") + [(27, block(3, more: true)), format(42)], session.out.rng.bytes(1024))
      session.reply(0x88)
      session.finish("PUT /firmware", 0x88)
    },
    recipe("echo", 6) { session in
      let echo = session.out.rng.bytes(8)
      session.exchange(3, "/lock", [format(0)], text("open"), code: 0x81, [(252, echo)])
      session.exchange(3, "/lock", [format(0), (252, echo)], text("open"), code: 0x44)
    },
    recipe("proxy", 10) { session in
      session.ask(1, [(35, text("http://weather.example.net/today"))])
      session.reply(0x45, [format(50), (14, number(600))], text(#"{"sky":"clear"}"#))
      session.finish("GET http://weather.example.net/today", 0x45)
    },
    recipe("proxy.scheme", 4) { session in
      session.exchange(
        1, "/today", [(3, text("weather.example.net")), (39, text("http")), (16, [8])], code: 0x45, [format(50)],
        text("{}"))
    },
    refusal(0x80, 2, [format(60)], [0xff]), refusal(0x81, 3, [format(0)], text("on")),
    refusal(0x82, 1, [(3, text("other.example.test"))]),
    refusal(0x83, 4), refusal(0x84), refusal(0x85, 4), refusal(0x86, 1, [(17, number(41))]),
    refusal(0x89, 6, [format(51)], text("[]")), refusal(0x8c, 3, [(1, [1, 2]), format(0)], text("on")),
    refusal(0x8d, 3, [format(42)], [UInt8](repeating: 7, count: 900), answer: [(60, number(512))]),
    refusal(0x8f, 3, [format(41)], text("<on/>")), refusal(0x96, 7, [format(52)], text(#"{"rate":-1}"#)),
    refusal(0x9d, 1, answer: [(14, number(60))]), refusal(0xa0), refusal(0xa1, 5, [format(60)], small), refusal(0xa2),
    refusal(0xa3, answer: [(14, number(120))]), refusal(0xa4), refusal(0xa5, 1, [(39, text("http"))]),
    refusal(0xa8, 1, [(16, [1])]),
  ]
}
