import PacketCraft

/// One request with its answer, for HTTP/2 and HTTP/3.
struct Web {
  var method = "GET"
  var path = "/"
  var host = Web.host
  var fields: [HeaderField] = []
  var upload: Int?
  var status = 200
  var answer: [HeaderField] = []
  var download: Int?
  var trailers: [HeaderField] = []
  /// Interim answers before the last one.
  var interim: [Int] = []
  /// The protocol of an extended CONNECT (RFC 8441 and RFC 9220).
  var tunnel: String?

  static let host = "www.example.test"
  static let agent = "Mozilla/5.0 (X11; Linux x86_64) Bench/1.0"

  init(_ method: String = "GET", _ path: String = "/", up: Int? = nil, _ status: Int = 200, down: Int? = nil) {
    (self.method, self.path, upload, self.status, download) = (method, path, up, status, down)
  }

  func request(scheme: String) -> [HeaderField] {
    var list = [HeaderField(":method", method)]
    if method == "CONNECT" && tunnel == nil {
      list.append(HeaderField(":authority", host))
    } else {
      list += [HeaderField(":scheme", scheme), HeaderField(":authority", host), HeaderField(":path", path)]
    }
    if let tunnel { list.append(HeaderField(":protocol", tunnel)) }
    list += [HeaderField("user-agent", Self.agent), HeaderField("accept", "*/*")]
    if let upload { list.append(HeaderField("content-length", String(upload))) }
    return list + fields
  }

  /// What an analyzer should report for this request.
  func expected(_ kind: String, _ status: Int?, _ outcome: ExpectedTransaction.Outcome?) -> ExpectedTransaction {
    ExpectedTransaction(
      kind, request: method == "CONNECT" && tunnel == nil ? "CONNECT" : "\(method) \(path)",
      response: status.map(String.init), outcome ?? ((status ?? 0) >= 400 ? .error : .ok),
      fields: ["host": host, "user_agent": Self.agent])
  }

  var response: [HeaderField] {
    var list = [HeaderField(":status", String(status)), HeaderField("server", "bench")]
    if let download { list += [HeaderField("content-type", "text/html; charset=utf-8"), HeaderField("content-length", String(download))] }
    return list + answer
  }
}

/// A connection that carries web requests.
protocol WebSession {
  var out: ConversationBuilder { get set }
  /// Sends the requests, together or one after the other.
  mutating func run(_ items: [Web], together: Bool, pause: UInt64) throws
  /// Bytes in both directions on one stream after a CONNECT.
  mutating func tunnel(_ web: Web, _ parts: [(server: Bool, bytes: [UInt8])]) throws
}

extension WebSession {
  mutating func run(_ item: Web) throws { try run([item], together: false, pause: 0) }
  mutating func run(_ items: [Web]) throws { try run(items, together: false, pause: 0) }

  /// The request with the name that the client looked up, and with cookies up to a measured size.
  mutating func adapted(_ web: Web) -> Web {
    var web = web
    if let site = out.site, web.host == Web.host { web.host = site }
    if out.fit != nil, web.upload == nil, web.method == "GET" {
      let size = min(out.upSize(), 4000) - 12
      if size > 0 { web.fields.append(HeaderField("cookie", String(repeating: "c", count: size))) }
    }
    return web
  }
}

enum WebTraffic {
  static let largest = 1 << 22

  static let behaviours: KeyValuePairs<String, String> = [
    "RFC 9110 section 9.3":
      "method.GET method.HEAD method.POST method.PUT method.DELETE method.CONNECT method.OPTIONS method.TRACE",
    "RFC 5789": "method.PATCH",
    "RFC 9110 section 15":
      "status.100 status.200 status.201 status.202 status.204 status.206 status.301 status.302 status.303 "
      + "status.304 status.307 status.308 status.400 status.401 status.403 status.404 status.405 status.408 "
      + "status.409 status.410 status.413 status.421 status.500 status.501 status.502 status.503 status.504",
    "RFC 8297": "status.103", "RFC 6585": "status.429 status.431",
    "RFC 9110 section 6.5": "stream.trailers",
    "gRPC over HTTP/2": "grpc.unary grpc.stream",
    "RFC 6455": "websocket",
  ]

  /// A message of gRPC: no compression, length and content.
  private static func call(_ count: Int) -> [UInt8] { [0] + be(UInt32(count)) + Array(repeating: 0x0a, count: count) }

  /// Connections that both versions of HTTP can have. `wrap` opens the session and closes it.
  static func recipes<S: WebSession>(
    _ wrap: @escaping @Sendable (inout ConversationBuilder, (inout S) throws -> Void) throws -> Void
  ) -> [Recipe] {
    func recipe(_ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout S) throws -> Void) -> Recipe {
      Recipe(name, weight) { out in try wrap(&out, body) }
    }
    func statuses(_ name: String, _ weight: UInt64, _ codes: [Int]) -> Recipe {
      recipe("status.\(name)", weight) { session in
        try session.run(
          codes.map { code in
            var web = Web(code == 201 ? "PUT" : code == 413 ? "POST" : "GET", "/status/\(code)", code)
            if code == 201 || code == 413 { web.upload = 400 }
            if (300..<309).contains(code) && code != 304 { web.answer = [HeaderField("location", "/other")] }
            if code == 304 { web.fields = [HeaderField("if-none-match", "\"a1\"")] }
            if code == 206 {
              web.fields = [HeaderField("range", "bytes=0-99")]
              web.answer = [HeaderField("content-range", "bytes 0-99/5000")]
              web.download = 100
            }
            if code == 401 { web.answer = [HeaderField("www-authenticate", "Bearer")] }
            if code == 405 { web.answer = [HeaderField("allow", "GET, HEAD")] }
            if code == 429 || code == 503 { web.answer = [HeaderField("retry-after", "30")] }
            if code >= 400 { web.download = 120 }
            return web
          })
      }
    }
    return [
      recipe("browse", 500) { session in
        // A page first, and then what it needs all at once.
        for number in 0..<min(session.out.exchanges(), 100) {
          let size = min(session.out.downSize(), largest)
          let page = Web("GET", "/page/\(session.out.number(1..<100_000))", down: size)
          try session.run([page], together: false, pause: number == 0 ? 0 : session.out.pause())
          var parts = ["style.css", "app.js", "logo.png"].map { Web("GET", "/static/\($0)", down: max(1, size / 4)) }
          for index in parts.indices { parts[index].fields = [HeaderField("referer", "https://\(Web.host)\(page.path)")] }
          if number == 0 { try session.run(parts, together: true, pause: 0) }
        }
      },
      recipe("api", 300) { session in
        let count = min(session.out.exchanges(), 100)
        for number in 0..<count {
          var web = Web(
            "POST", "/api/items", up: min(max(1, session.out.upSize()), largest),
            down: min(session.out.downSize(), largest))
          web.fields = [
            HeaderField("content-type", "application/json"),
            HeaderField("authorization", "Bearer \(hex(session.out.rng.bytes(24)))", secret: true),
          ]
          try session.run([web], together: false, pause: number == 0 ? 0 : session.out.pause())
        }
      },
      recipe("methods", 20) { session in
        var patch = Web("PATCH", "/api/items/7", up: 80, down: 90)
        patch.fields = [HeaderField("content-type", "application/merge-patch+json")]
        var options = Web("OPTIONS", "/api/items", 204)
        options.answer = [HeaderField("allow", "GET, POST, PUT, PATCH, DELETE")]
        var head = Web("HEAD", "/file.zip")
        head.answer = [HeaderField("content-length", "123456")]
        try session.run([head, options, Web("PUT", "/api/items/7", up: 120, down: 90), patch, Web("DELETE", "/api/items/7", 204)])
      },
      statuses("success", 30, [201, 202, 204, 206]), statuses("redirect", 30, [301, 302, 303, 304, 307, 308]),
      statuses("refused", 30, [400, 401, 403, 404, 405, 408, 409, 410, 413, 421, 429, 431]),
      statuses("failed", 10, [500, 501, 502, 503, 504]),
      recipe("interim", 20) { session in
        var page = Web("GET", "/page", down: 3000)
        page.interim = [103]
        page.answer = [HeaderField("link", "</style.css>; rel=preload; as=style")]
        var upload = Web("POST", "/upload", up: 5000, down: 40)
        upload.fields = [HeaderField("expect", "100-continue")]
        upload.interim = [100]
        try session.run([page, upload])
      },
      recipe("cookies", 40) { session in
        // Each cookie has its own field, so that the encoder can reuse the ones that stay.
        let cookies = [HeaderField("cookie", "session=\(hex(session.out.rng.bytes(16)))", secret: true), HeaderField("cookie", "theme=dark")]
        var first = Web("GET", "/", down: 1500)
        first.answer = [HeaderField("set-cookie", "session=1; Secure; HttpOnly", secret: true)]
        var second = Web("GET", "/account", down: 2500)
        second.fields = cookies
        try session.run([first, second])
      },
      recipe("grpc", 60) { session in
        func method(_ name: String, up: Int, down: Int) -> Web {
          var web = Web("POST", "/bench.Echo/\(name)")
          web.fields = [HeaderField("content-type", "application/grpc"), HeaderField("te", "trailers")]
          web.answer = [HeaderField("content-type", "application/grpc")]
          web.trailers = [HeaderField("grpc-status", "0"), HeaderField("grpc-message", "")]
          return web
        }
        try session.tunnel(method("Get", up: 1, down: 1), [(false, call(30)), (true, call(200))])
        try session.tunnel(
          method("Chat", up: 3, down: 3),
          [(false, call(20)), (true, call(40)), (false, call(25)), (true, call(45)), (false, call(12)), (true, call(9))])
        session.out.cover("grpc.unary", "grpc.stream")
      },
      recipe("proxy", 20) { session in
        var web = Web("CONNECT")
        web.host = "mail.example.test:993"
        try session.tunnel(web, [(true, Array("* OK ready\r\n".utf8)), (false, Array("a LOGOUT\r\n".utf8))])
      },
    ]
  }

  /// Text frames of RFC 6455. Only the client masks.
  static func websocket(_ out: inout ConversationBuilder) -> [(server: Bool, bytes: [UInt8])] {
    let text = Array("hello".utf8)
    let mask = out.rng.bytes(4)
    let close: [UInt8] = [3, 0xe8]
    return [
      (false, [0x81, 0x85] + mask + text.indices.map { text[$0] ^ mask[$0 % 4] }), (true, [0x81, 5] + text),
      (false, [0x88, 0x82] + mask + close.indices.map { close[$0] ^ mask[$0] }), (true, [0x88, 2] + close),
    ]
  }
  /// The record of the frames above.
  static let socketRecord = ExpectedTransaction(
    "websocket", request: "/chat", response: "close 1000 normal closure", .ok, fields: nil)
  static let socket: Web = {
    var web = Web("CONNECT", "/chat")
    web.tunnel = "websocket"
    web.fields = [HeaderField("sec-websocket-version", "13"), HeaderField("origin", "https://\(Web.host)")]
    return web
  }()
}
