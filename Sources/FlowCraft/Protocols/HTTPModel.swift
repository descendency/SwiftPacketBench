import Foundation

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// HTTP/1.1 as RFC 9110 and RFC 9112 define it, with the common extensions.
struct HTTPModel: ProtocolModel {
  let name = "http"
  let port: UInt16 = 80
  let transport = Conversation.Transport.tcp

  typealias Header = (String, String)

  enum Body {
    /// No length field, for answers that never have a body.
    case none
    case length(Content)
    /// A length without the bytes, as in the answer to HEAD.
    case announced(Int)
    case chunked(Content, extensions: Bool = false, trailers: [Header] = [])
    /// The end of the connection ends the body.
    case untilClose(Content)
  }

  private struct Recipe {
    let info: ProtocolCase
    let build: @Sendable (inout ConversationBuilder) throws -> Void
  }

  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws {
    try Self.recipes[index].build(&out)
  }

  // MARK: Behaviours

  private static let statuses: [(Int, String, String)] = [
    (100, "Continue", "RFC 9110"), (101, "Switching Protocols", "RFC 9110"),
    (103, "Early Hints", "RFC 8297"),
    (200, "OK", "RFC 9110"), (201, "Created", "RFC 9110"), (202, "Accepted", "RFC 9110"),
    (203, "Non-Authoritative Information", "RFC 9110"), (204, "No Content", "RFC 9110"),
    (205, "Reset Content", "RFC 9110"), (206, "Partial Content", "RFC 9110"),
    (300, "Multiple Choices", "RFC 9110"), (301, "Moved Permanently", "RFC 9110"),
    (302, "Found", "RFC 9110"), (303, "See Other", "RFC 9110"), (304, "Not Modified", "RFC 9110"),
    (305, "Use Proxy", "RFC 9110"), (307, "Temporary Redirect", "RFC 9110"),
    (308, "Permanent Redirect", "RFC 9110"),
    (400, "Bad Request", "RFC 9110"), (401, "Unauthorized", "RFC 9110"),
    (402, "Payment Required", "RFC 9110"), (403, "Forbidden", "RFC 9110"),
    (404, "Not Found", "RFC 9110"), (405, "Method Not Allowed", "RFC 9110"),
    (406, "Not Acceptable", "RFC 9110"), (407, "Proxy Authentication Required", "RFC 9110"),
    (408, "Request Timeout", "RFC 9110"), (409, "Conflict", "RFC 9110"), (410, "Gone", "RFC 9110"),
    (411, "Length Required", "RFC 9110"), (412, "Precondition Failed", "RFC 9110"),
    (413, "Content Too Large", "RFC 9110"), (414, "URI Too Long", "RFC 9110"),
    (415, "Unsupported Media Type", "RFC 9110"), (416, "Range Not Satisfiable", "RFC 9110"),
    (417, "Expectation Failed", "RFC 9110"), (421, "Misdirected Request", "RFC 9110"),
    (422, "Unprocessable Content", "RFC 9110"), (426, "Upgrade Required", "RFC 9110"),
    (428, "Precondition Required", "RFC 6585"), (429, "Too Many Requests", "RFC 6585"),
    (431, "Request Header Fields Too Large", "RFC 6585"),
    (451, "Unavailable For Legal Reasons", "RFC 7725"),
    (500, "Internal Server Error", "RFC 9110"), (501, "Not Implemented", "RFC 9110"),
    (502, "Bad Gateway", "RFC 9110"), (503, "Service Unavailable", "RFC 9110"),
    (504, "Gateway Timeout", "RFC 9110"), (505, "HTTP Version Not Supported", "RFC 9110"),
    (511, "Network Authentication Required", "RFC 6585"),
  ]
  private static let reasons = Dictionary(uniqueKeysWithValues: statuses.map { ($0.0, $0.1) })

  let behaviours: [Behaviour] =
    ["GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE"].map {
      Behaviour(name: "method.\($0)", source: "RFC 9110 section 9.3")
    } + [Behaviour(name: "method.PATCH", source: "RFC 5789")]
    + statuses.map { Behaviour(name: "status.\($0.0)", source: $0.2) }
    + [
      ("target.origin", "RFC 9112 section 3.2.1"), ("target.absolute", "RFC 9112 section 3.2.2"),
      ("target.authority", "RFC 9112 section 3.2.3"), ("target.asterisk", "RFC 9112 section 3.2.4"),
      ("body.request.length", "RFC 9112 section 6.2"),
      ("body.request.chunked", "RFC 9112 section 7.1"),
      ("body.response.length", "RFC 9112 section 6.2"),
      ("body.response.chunked", "RFC 9112 section 7.1"),
      ("body.response.close", "RFC 9112 section 6.3"),
      ("chunk.extension", "RFC 9112 section 7.1.1"), ("chunk.trailer", "RFC 9112 section 7.1.2"),
      ("transfer.gzip", "RFC 9112 section 7.2"), ("header.folded", "RFC 9112 section 5.2"),
      ("connection.reuse", "RFC 9112 section 9.3"), ("connection.pipelining", "RFC 9112 section 9.3.2"),
      ("connection.close", "RFC 9112 section 9.6"), ("version.1.0", "RFC 9112 section 2.3"),
      ("expect.continue", "RFC 9110 section 10.1.1"),
      ("range.single", "RFC 9110 section 14"), ("range.multiple", "RFC 9110 section 14.6"),
      ("conditional.etag", "RFC 9110 section 13"), ("conditional.date", "RFC 9110 section 13"),
      ("coding.gzip", "RFC 9110 section 8.4.1"), ("coding.deflate", "RFC 9110 section 8.4.1"),
      ("coding.br", "RFC 7932"), ("coding.zstd", "RFC 8878"),
      ("negotiation", "RFC 9110 section 12"), ("cookies", "RFC 6265"),
      ("auth.basic", "RFC 7617"), ("auth.bearer", "RFC 6750"), ("auth.digest", "RFC 7616"),
      ("auth.ntlm", "MS-NTHT"), ("auth.negotiate", "RFC 4559"), ("auth.proxy", "MS-NTHT"),
      ("form.urlencoded", "WHATWG URL"), ("form.multipart", "RFC 7578"),
      ("cors.preflight", "WHATWG Fetch"), ("events.stream", "WHATWG HTML"),
      ("websocket", "RFC 6455"), ("webdav", "RFC 4918"),
    ].map { Behaviour(name: $0.0, source: $0.1) }

  // MARK: Message building

  private static let date: Header = ("Date", "Tue, 14 Nov 2023 22:13:20 GMT")
  private static let host = "www.example.test"

  private static func head(_ first: String, _ headers: [Header]) -> String {
    first + "\r\n" + headers.map { "\($0.0): \($0.1)\r\n" }.joined() + "\r\n"
  }

  /// Adds the framing fields and returns the bytes after the header block.
  private static func frame(_ body: Body, _ headers: inout [Header]) -> Content {
    switch body {
    case .none: return Content()
    case .announced(let size):
      headers.append(("Content-Length", String(size)))
      return Content()
    case .length(let content):
      headers.append(("Content-Length", String(content.count)))
      return content
    case .untilClose(let content): return content
    case .chunked(let content, let extensions, let trailers):
      headers.append(("Transfer-Encoding", "chunked"))
      if !trailers.isEmpty {
        headers.append(("Trailer", trailers.map(\.0).joined(separator: ", ")))
      }
      var result = Content()
      var sent = 0
      while sent < content.count {
        // Servers often send a short first chunk and then fill their buffers.
        let size = min(content.count - sent, sent == 0 ? 512 : 16_384)
        result.append(String(size, radix: 16) + (extensions && sent == 0 ? ";note=\"first\"" : "") + "\r\n")
        result.append(content.slice(sent, size))
        result.append("\r\n")
        sent += size
      }
      result.append("0\r\n" + trailers.map { "\($0.0): \($0.1)\r\n" }.joined() + "\r\n")
      return result
    }
  }

  /// A request, with `path` made unique for the connection.
  private struct Request {
    var method: String
    var target: String
    var version = "HTTP/1.1"
    var headers: [Header] = []
    var body = Body.none
  }

  private static func agent(_ out: ConversationBuilder) -> String {
    out.server.contains(":") ? "curl/8.4.0" : "Mozilla/5.0 (bench)"
  }

  private static func send(_ request: Request, _ out: inout ConversationBuilder) {
    var headers: [Header] = [("Host", request.method == "CONNECT" ? request.target : out.site ?? host)]
    if !request.headers.contains(where: { $0.0 == "User-Agent" }) {
      headers.append(("User-Agent", agent(out)))
    }
    headers += request.headers
    if out.fit != nil, case .none = request.body {
      // Browsers fill most of a request with cookies.
      let size = min(out.upSize(), 8000) - 14
      if size > 0 { headers.append(("Cookie", "id=" + String(repeating: "c", count: size))) }
    }
    let body = frame(request.body, &headers)
    out.client(Content(head("\(request.method) \(request.target) \(request.version)", headers)) + body)
    out.cover("method.\(request.method)")
    switch request.method {
    case "CONNECT": out.cover("target.authority")
    case _ where request.target == "*": out.cover("target.asterisk")
    case _ where request.target.hasPrefix("http://"): out.cover("target.absolute")
    default: out.cover("target.origin")
    }
    switch request.body {
    case .length: out.cover("body.request.length")
    case .chunked: out.cover("body.request.chunked")
    default: break
    }
    if out.turn > 0 { out.cover("connection.reuse") }
  }

  private static func reply(
    _ status: Int, _ extra: [Header] = [], _ body: Body, version: String = "HTTP/1.1",
    to out: inout ConversationBuilder
  ) {
    let reason = reasons[status]!
    var headers = status < 200 ? extra : [date, ("Server", "bench/1.0")] + extra
    let bytes = frame(body, &headers)
    // Server processing time.
    out.server(
      Content(head("\(version) \(status) \(reason)", headers)) + bytes,
      pause: out.number(200..<20_000))
    out.cover("status.\(status)")
    switch body {
    case .length: out.cover("body.response.length")
    case .chunked: out.cover("body.response.chunked")
    case .untilClose: out.cover("body.response.close")
    case .none, .announced: break
    }
  }

  private static func finish(
    _ request: Request, _ status: Int, _ out: inout ConversationBuilder
  ) {
    func own(_ name: String) -> String? { request.headers.first { $0.0 == name }?.1 }
    out.expect(
      ExpectedTransaction(
        "http", request: "\(request.method) \(request.target)",
        response: "\(status) \(reasons[status]!)", status >= 400 ? .error : .ok,
        fields: details([
          "host": request.method == "CONNECT" ? request.target : out.site ?? host,
          "user_agent": own("User-Agent") ?? agent(out),
        ])))
  }

  private static func exchange(
    _ request: Request, _ status: Int, _ headers: [Header] = [], _ body: Body,
    _ out: inout ConversationBuilder
  ) {
    send(request, &out)
    reply(status, headers, body, to: &out)
    finish(request, status, &out)
  }

  /// One request with its answer, for traffic that no case describes.
  static func visit(
    _ method: String, _ target: String, _ headers: [(String, String)] = [], body: Content? = nil, status: Int = 200,
    type: String = "text/html", answer: Content, _ out: inout ConversationBuilder
  ) {
    exchange(
      Request(method: method, target: target, headers: headers, body: body.map { .length($0) } ?? .none), status,
      [("Content-Type", type)], .length(answer), &out)
  }

  private static func page(_ size: Int, _ out: inout ConversationBuilder) -> (String, Content) {
    let fill = UInt8(97 + out.number(0..<26))
    let kind = out.pick([
      ("text/html; charset=utf-8", "<!doctype html><html><body><p>", "</p></body></html>\n"),
      ("application/json", "{\"items\":\"", "\"}\n"), ("text/css", "/* ", " */\n"),
      ("text/plain", "", "\n"),
    ])
    var content = Content(kind.1)
    content.append(fill: fill, count: max(0, size - kind.1.utf8.count - kind.2.utf8.count))
    content.append(kind.2)
    return (kind.0, content)
  }

  private static func path(_ stem: String, _ out: inout ConversationBuilder) -> String {
    "/\(stem)/\(out.number(0..<100_000))"
  }

  private static func short(_ text: String) -> Body { .length(Content(text + "\n")) }

  // MARK: Codings

  /// RFC 1951 stored blocks. They need no compressor and any decoder accepts them.
  private static func stored(_ bytes: [UInt8]) -> [UInt8] {
    var result = [UInt8]()
    var start = 0
    repeat {
      let size = min(65535, bytes.count - start)
      let length = UInt16(size)
      result.append(start + size == bytes.count ? 1 : 0)
      for value in [length, ~length] {
        result += [UInt8(truncatingIfNeeded: value), UInt8(value >> 8)]
      }
      result += bytes[start..<start + size]
      start += size
    } while start < bytes.count
    return result
  }

  static func gzip(_ bytes: [UInt8]) -> [UInt8] {
    var crc: UInt32 = 0xffff_ffff
    for byte in bytes {
      crc ^= UInt32(byte)
      for _ in 0..<8 { crc = crc & 1 == 1 ? crc >> 1 ^ 0xedb8_8320 : crc >> 1 }
    }
    let tail = [~crc, UInt32(truncatingIfNeeded: bytes.count)]
    return [31, 139, 8, 0, 0, 0, 0, 0, 0, 255] + stored(bytes)
      + tail.flatMap { value in (0..<4).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) } }
  }

  static func zlib(_ bytes: [UInt8]) -> [UInt8] {
    var a: UInt32 = 1
    var b: UInt32 = 0
    for byte in bytes {
      a = (a + UInt32(byte)) % 65521
      b = (b + a) % 65521
    }
    return [0x78, 1] + stored(bytes)
      + [UInt8(b >> 8), UInt8(b & 255), UInt8(a >> 8), UInt8(a & 255)]
  }

  /// A login with NTLM, which belongs to the connection and takes three requests.
  private static func login(_ scheme: String, accepted: Bool = true, proxy: Bool = false, _ out: inout ConversationBuilder) {
    let steps = NTLMSteps(scheme, &out)
    let (status, ask, answer) =
      proxy ? (407, "Proxy-Authenticate", "Proxy-Authorization") : (401, "WWW-Authenticate", "Authorization")
    let target = proxy ? "http://\(host)\(path("page", &out))" : path("intranet", &out)
    func request(_ token: String?) -> Request {
      Request(method: "GET", target: target, headers: token.map { [(answer, $0)] } ?? [])
    }
    exchange(request(nil), status, [(ask, scheme)], short("sign in"), &out)
    exchange(request(steps.offer), status, [(ask, steps.challenge)], short("sign in"), &out)
    if accepted {
      let result = scheme == "Negotiate" ? [(ask, "Negotiate \(Data(SPNEGO.accepted()).base64EncodedString())")] : []
      exchange(request(steps.proof), 200, [("Content-Type", "text/html")] + result, short("<p>Welcome</p>"), &out)
    } else {
      exchange(request(steps.proof), status, [(ask, scheme)], short("sign in"), &out)
    }
    out.cover(proxy ? "auth.proxy" : "auth.\(scheme.lowercased())", "connection.reuse")
    out.expect(steps.login.expected(accepted: accepted))
  }

  // MARK: Cases

  private static func recipe(
    _ name: String, _ weight: UInt64, ends: Bool = false,
    _ build: @escaping @Sendable (inout ConversationBuilder) throws -> Void
  ) -> Recipe {
    Recipe(info: ProtocolCase(name, weight, ends: ends), build: build)
  }

  /// An error or redirect that needs only a request, a few fields and a short body.
  private static func simple(
    _ status: Int, _ weight: UInt64, method: String = "GET", request: [Header] = [],
    headers: [Header] = [], ends: Bool = false
  ) -> Recipe {
    recipe("status.\(status)", weight, ends: ends) { out in
      let body: Body = ["POST", "PUT", "PATCH"].contains(method) ? short("{\"value\":1}") : .none
      let query = Request(
        method: method, target: path("item", &out), headers: request, body: body)
      exchange(query, status, headers, short("\(status) \(reasons[status]!)"), &out)
      if ends {
        out.cover("connection.close")
        out.conversation.ending = .closedByServer
      }
    }
  }

  private static let recipes: [Recipe] = successes + redirects + errors + connections

  private static let successes: [Recipe] = [
    recipe("get", 5000) { out in
      let (type, content) = page(out.downSize(), &out)
      let request = Request(method: "GET", target: path("page", &out), headers: [("Accept", "*/*")])
      exchange(request, 200, [("Content-Type", type)], .length(content), &out)
    },
    recipe("get.chunked", 1500) { out in
      let (type, content) = page(out.downSize(), &out)
      let request = Request(method: "GET", target: path("live", &out))
      exchange(request, 200, [("Content-Type", type)], .chunked(content), &out)
    },
    recipe("get.trailer", 5) { out in
      let (type, content) = page(out.downSize(), &out)
      let request = Request(method: "GET", target: path("live", &out), headers: [("TE", "trailers")])
      out.cover("chunk.extension", "chunk.trailer")
      exchange(
        request, 200, [("Content-Type", type)],
        .chunked(content, extensions: true, trailers: [("X-Checksum", "9f2c")]), &out)
    },
    recipe("get.gzip", 900) { out in
      let (type, content) = page(min(out.downSize(), 100_000), &out)
      let request = Request(
        method: "GET", target: path("page", &out), headers: [("Accept-Encoding", "gzip, deflate")])
      out.cover("coding.gzip")
      exchange(
        request, 200,
        [("Content-Type", type), ("Content-Encoding", "gzip"), ("Vary", "Accept-Encoding")],
        .length(Content(gzip(content.bytes))), &out)
    },
    recipe("get.deflate", 10) { out in
      let (type, content) = page(min(out.downSize(), 100_000), &out)
      let request = Request(
        method: "GET", target: path("page", &out), headers: [("Accept-Encoding", "deflate")])
      out.cover("coding.deflate")
      exchange(
        request, 200, [("Content-Type", type), ("Content-Encoding", "deflate")],
        .length(Content(zlib(content.bytes))), &out)
    },
    recipe("get.negotiated", 100) { out in
      let request = Request(
        method: "GET", target: path("report", &out),
        headers: [("Accept", "application/json;q=0.9, text/html"), ("Accept-Language", "fr, en;q=0.5")])
      out.cover("negotiation")
      exchange(
        request, 200,
        [("Content-Type", "text/html"), ("Content-Language", "fr"), ("Vary", "Accept, Accept-Language")],
        short("<p>Bonjour</p>"), &out)
    },
    recipe("get.cookies", 600) { out in
      let request = Request(
        method: "GET", target: path("account", &out), headers: [("Cookie", "theme=dark; id=\(out.turn)")])
      out.cover("cookies")
      exchange(
        request, 200,
        [
          ("Content-Type", "text/html"), ("Set-Cookie", "id=\(out.turn + 1); Path=/; HttpOnly"),
          ("Set-Cookie", "seen=1; Max-Age=3600; SameSite=Lax"),
        ], short("<p>Account</p>"), &out)
    },
    recipe("get.bearer", 500) { out in
      let request = Request(
        method: "GET", target: path("api/v1/users", &out),
        headers: [("Authorization", "Bearer ZXhhbXBsZS10b2tlbg==")])
      out.cover("auth.bearer")
      exchange(request, 200, [("Content-Type", "application/json")], short("{\"ok\":true}"), &out)
    },
    recipe("head", 150) { out in
      let request = Request(method: "HEAD", target: path("page", &out))
      exchange(request, 200, [("Content-Type", "text/html")], .announced(out.downSize()), &out)
    },
    recipe("post.form", 500) { out in
      var form = Content("name=example&comment=")
      form.append(fill: 97, count: out.upSize())
      let request = Request(
        method: "POST", target: "/form",
        headers: [("Content-Type", "application/x-www-form-urlencoded")], body: .length(form))
      out.cover("form.urlencoded")
      exchange(request, 200, [("Content-Type", "text/html")], short("<p>Thank you</p>"), &out)
    },
    recipe("post.json", 900) { out in
      var json = Content("{\"data\":\"")
      json.append(fill: 98, count: out.upSize())
      json.append("\"}")
      let request = Request(
        method: "POST", target: "/api/v1/items", headers: [("Content-Type", "application/json")],
        body: .length(json))
      let id = out.number(1..<100_000)
      exchange(
        request, 201, [("Location", "/api/v1/items/\(id)"), ("Content-Type", "application/json")],
        short("{\"id\":\(id)}"), &out)
    },
    recipe("post.multipart", 100) { out in
      let boundary = "----bench7MA4YWxk"
      var form = Content(
        "--\(boundary)\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n"
          + "--\(boundary)\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.txt\"\r\n"
          + "Content-Type: text/plain\r\n\r\n")
      form.append(fill: 99, count: out.upSize())
      form.append("\r\n--\(boundary)--\r\n")
      let request = Request(
        method: "POST", target: "/upload",
        headers: [("Content-Type", "multipart/form-data; boundary=\(boundary)")], body: .length(form))
      out.cover("form.multipart")
      exchange(request, 201, [("Location", "/files/notes.txt")], short("stored"), &out)
    },
    recipe("post.chunked", 40) { out in
      let request = Request(
        method: "POST", target: "/ingest", headers: [("Content-Type", "application/octet-stream")],
        body: .chunked(Content(fill: 100, count: max(1, out.upSize()))))
      exchange(request, 202, [], short("queued"), &out)
    },
    recipe("post.expect", 60) { out in
      let request = Request(method: "POST", target: "/upload")
      let body = Content(fill: 101, count: max(1, out.upSize()))
      var headers: [Header] = [
        ("Host", out.site ?? host), ("User-Agent", agent(out)), ("Content-Type", "application/octet-stream"),
        ("Expect", "100-continue"),
      ]
      _ = frame(.length(body), &headers)
      out.client(Content(head("POST /upload HTTP/1.1", headers)))
      out.cover("method.POST", "target.origin", "body.request.length", "expect.continue")
      if out.turn > 0 { out.cover("connection.reuse") }
      reply(100, [], .none, to: &out)
      out.client(body)
      reply(201, [("Location", "/files/upload.bin")], short("stored"), to: &out)
      finish(request, 201, &out)
    },
    recipe("put", 80) { out in
      let request = Request(
        method: "PUT", target: path("files", &out), headers: [("Content-Type", "text/plain")],
        body: .length(Content(fill: 102, count: max(1, out.upSize()))))
      exchange(request, 204, [("ETag", "\"v2\"")], .none, &out)
    },
    recipe("patch", 60) { out in
      let request = Request(
        method: "PATCH", target: path("api/v1/items", &out),
        headers: [("Content-Type", "application/merge-patch+json"), ("If-Match", "\"v1\"")],
        body: short("{\"title\":\"new\"}"))
      out.cover("conditional.etag")
      exchange(request, 200, [("ETag", "\"v2\"")], short("{\"title\":\"new\"}"), &out)
    },
    recipe("delete", 60) { out in
      exchange(Request(method: "DELETE", target: path("files", &out)), 204, [], .none, &out)
    },
    recipe("options.server", 5) { out in
      exchange(
        Request(method: "OPTIONS", target: "*"), 204, [("Allow", "GET, HEAD, POST, OPTIONS")], .none, &out)
    },
    recipe("options.preflight", 200) { out in
      let request = Request(
        method: "OPTIONS", target: "/api/v1/items",
        headers: [
          ("Origin", "https://app.example.test"), ("Access-Control-Request-Method", "PUT"),
          ("Access-Control-Request-Headers", "content-type"),
        ])
      out.cover("cors.preflight")
      exchange(
        request, 204,
        [
          ("Access-Control-Allow-Origin", "https://app.example.test"),
          ("Access-Control-Allow-Methods", "GET, PUT"), ("Access-Control-Max-Age", "600"),
        ], .none, &out)
    },
    recipe("trace", 1) { out in
      let request = Request(method: "TRACE", target: "/", headers: [("Max-Forwards", "0")])
      send(request, &out)
      let echo = out.conversation.messages[out.conversation.messages.count - 1].content
      reply(200, [("Content-Type", "message/http")], .length(echo), to: &out)
      finish(request, 200, &out)
    },
    recipe("range.single", 150) { out in
      let request = Request(
        method: "GET", target: path("video", &out), headers: [("Range", "bytes=1000-1999")])
      out.cover("range.single")
      exchange(
        request, 206, [("Content-Type", "video/mp4"), ("Content-Range", "bytes 1000-1999/500000")],
        .length(Content(fill: 7, count: 1000)), &out)
    },
    recipe("range.multiple", 5) { out in
      let request = Request(
        method: "GET", target: path("document", &out), headers: [("Range", "bytes=0-99,900-999")])
      var parts = Content()
      for (range, byte) in [("0-99", UInt8(65)), ("900-999", UInt8(66))] {
        parts.append("--PART\r\nContent-Type: text/plain\r\nContent-Range: bytes \(range)/1000\r\n\r\n")
        parts.append(fill: byte, count: 100)
        parts.append("\r\n")
      }
      parts.append("--PART--\r\n")
      out.cover("range.multiple")
      exchange(
        request, 206, [("Content-Type", "multipart/byteranges; boundary=PART")], .length(parts), &out)
    },
    recipe("status.103", 20) { out in
      let request = Request(method: "GET", target: path("page", &out))
      send(request, &out)
      reply(103, [("Link", "</style.css>; rel=preload; as=style")], .none, to: &out)
      reply(200, [("Content-Type", "text/html")], short("<p>Ready</p>"), to: &out)
      finish(request, 200, &out)
    },
    recipe("status.203", 5) { out in
      exchange(
        Request(method: "GET", target: path("page", &out)), 203, [("Via", "1.1 proxy.example.test")],
        short("changed by a proxy"), &out)
    },
    recipe("status.205", 2) { out in
      let request = Request(method: "POST", target: "/form/reset", body: short("reset=1"))
      exchange(request, 205, [], .announced(0), &out)
    },
  ]

  private static let redirects: [Recipe] = [
    simple(300, 1, headers: [("Link", "</a>; rel=alternate, </b>; rel=alternate")]),
    simple(301, 150, headers: [("Location", "/new")]),
    simple(302, 300, headers: [("Location", "/login")]),
    simple(303, 60, method: "POST", headers: [("Location", "/done")]),
    simple(305, 1, headers: [("Location", "http://proxy.example.test/")]),
    simple(307, 40, method: "POST", headers: [("Location", "/retry")]),
    simple(308, 40, headers: [("Location", "/moved")]),
    recipe("not.modified.etag", 500) { out in
      let request = Request(
        method: "GET", target: path("asset", &out), headers: [("If-None-Match", "\"v1\"")])
      out.cover("conditional.etag")
      exchange(request, 304, [("ETag", "\"v1\""), ("Cache-Control", "max-age=60")], .none, &out)
    },
    recipe("not.modified.date", 200) { out in
      let request = Request(
        method: "GET", target: path("asset", &out),
        headers: [("If-Modified-Since", "Mon, 13 Nov 2023 08:00:00 GMT")])
      out.cover("conditional.date")
      exchange(request, 304, [("Last-Modified", "Mon, 13 Nov 2023 08:00:00 GMT")], .none, &out)
    },
  ]

  private static let errors: [Recipe] = [
    simple(400, 20), simple(402, 1), simple(403, 80), simple(404, 300),
    simple(405, 10, method: "DELETE", headers: [("Allow", "GET, HEAD")]),
    simple(406, 5, request: [("Accept", "image/webp")]),
    simple(409, 10, method: "PUT"), simple(410, 5),
    simple(412, 10, method: "PUT", request: [("If-Match", "\"old\"")]),
    simple(413, 5, method: "POST", headers: [("Connection", "close")], ends: true),
    simple(415, 5, method: "POST", request: [("Content-Type", "text/x-unknown")]),
    simple(416, 5, request: [("Range", "bytes=900000-")], headers: [("Content-Range", "bytes */5000")]),
    simple(421, 1), simple(422, 20, method: "POST"),
    simple(426, 1, headers: [("Upgrade", "h2c"), ("Connection", "Upgrade")]),
    simple(428, 1, method: "PUT"), simple(429, 40, headers: [("Retry-After", "30")]),
    simple(451, 1, headers: [("Link", "<https://law.example.test/>; rel=blocked-by")]),
    simple(500, 60), simple(502, 30), simple(503, 40, headers: [("Retry-After", "120")]),
    simple(504, 20), simple(505, 1),
    simple(511, 2, headers: [("Cache-Control", "no-store")]),
    recipe("auth.basic", 60) { out in
      let target = path("private", &out)
      let first = Request(method: "GET", target: target)
      exchange(
        first, 401, [("WWW-Authenticate", "Basic realm=\"bench\"")], short("sign in"), &out)
      let second = Request(
        method: "GET", target: target, headers: [("Authorization", "Basic dXNlcjpleGFtcGxl")])
      out.cover("auth.basic", "connection.reuse")
      exchange(second, 200, [("Content-Type", "text/plain")], short("welcome"), &out)
    },
    recipe("proxy", 30) { out in
      let request = Request(method: "GET", target: "http://\(out.site ?? host)\(path("page", &out))")
      exchange(
        request, 407, [("Proxy-Authenticate", "Basic realm=\"proxy\"")], short("sign in"), &out)
    },
    recipe("login.ntlm", 30) { login("NTLM", &$0) },
    recipe("login.ntlm.refused", 5) { login("NTLM", accepted: false, &$0) },
    recipe("login.negotiate", 20) { login("Negotiate", &$0) },
    recipe("login.negotiate.refused", 3) { login("Negotiate", accepted: false, &$0) },
    recipe("login.proxy", 10) { login("NTLM", proxy: true, &$0) },
    recipe("status.411", 2) { out in
      let request = Request(method: "POST", target: "/form", body: .chunked(Content("a=1")))
      exchange(request, 411, [], short("send a length"), &out)
    },
    recipe("status.414", 2) { out in
      let request = Request(method: "GET", target: "/search?q=" + String(repeating: "a", count: 8200))
      exchange(request, 414, [], short("too long"), &out)
    },
    recipe("status.431", 2) { out in
      let request = Request(
        method: "GET", target: path("page", &out),
        headers: [("Cookie", "big=" + String(repeating: "c", count: 8200))])
      exchange(request, 431, [], short("too large"), &out)
    },
    recipe("status.501", 2) { out in
      let request = Request(method: "TRACE", target: path("item", &out))
      exchange(request, 501, [], short("not available"), &out)
    },
  ]

  private static let connections: [Recipe] = [
    recipe("pipelining", 20) { out in
      // The client sends every request before the first answer.
      var requests = [Request]()
      for _ in 0..<3 {
        let request = Request(method: "GET", target: path("asset", &out))
        requests.append(request)
        send(request, &out)
      }
      for request in requests {
        reply(200, [("Content-Type", "text/plain")], short("asset"), to: &out)
        finish(request, 200, &out)
      }
      out.cover("connection.pipelining", "connection.reuse")
    },
    recipe("events", 30) { out in
      let request = Request(method: "GET", target: "/events", headers: [("Accept", "text/event-stream")])
      send(request, &out)
      var headers = [date, ("Content-Type", "text/event-stream"), ("Transfer-Encoding", "chunked")]
      headers.append(("Cache-Control", "no-cache"))
      out.server(Content(head("HTTP/1.1 200 OK", headers)))
      for number in 1...4 {
        let event = "id: \(number)\ndata: tick \(number)\n\n"
        out.server(
          Content(String(event.utf8.count, radix: 16) + "\r\n" + event + "\r\n"),
          pause: out.number(100_000..<2_000_000))
      }
      out.server(Content("0\r\n\r\n"))
      out.cover("status.200", "body.response.chunked", "events.stream")
      finish(request, 200, &out)
    },
    recipe("close.header", 100, ends: true) { out in
      let (type, content) = page(out.downSize(), &out)
      let request = Request(
        method: "GET", target: path("page", &out), headers: [("Connection", "close")])
      exchange(
        request, 200, [("Content-Type", type), ("Connection", "close")], .length(content), &out)
      out.cover("connection.close")
      out.conversation.ending = .closedByServer
    },
    recipe("version.1.0", 30, ends: true) { out in
      let (type, content) = page(out.downSize(), &out)
      let request = Request(method: "GET", target: path("page", &out), version: "HTTP/1.0")
      send(request, &out)
      reply(200, [("Content-Type", type)], .untilClose(content), version: "HTTP/1.0", to: &out)
      finish(request, 200, &out)
      out.cover("version.1.0")
      out.conversation.ending = .closedByServer
    },
    recipe("status.408", 5, ends: true) { out in
      // The client stops in the middle of its body.
      let request = Request(method: "POST", target: "/slow")
      var content = Content(head("POST /slow HTTP/1.1", [("Host", out.site ?? host), ("User-Agent", agent(out)), ("Content-Length", "1000")]))
      content.append(fill: 115, count: 400)
      out.client(content)
      out.cover("method.POST", "target.origin", "body.request.length", "connection.close")
      reply(408, [("Connection", "close")], short("too slow"), to: &out)
      out.conversation.messages[out.conversation.messages.count - 1].pauseMicroseconds = 10_000_000
      finish(request, 408, &out)
      out.conversation.ending = .closedByServer
    },
    recipe("status.417", 2, ends: true) { out in
      // The server refuses before the client sends the body.
      let request = Request(method: "PUT", target: "/large")
      out.client(
        Content(
          head(
            "PUT /large HTTP/1.1",
            [("Host", out.site ?? host), ("User-Agent", agent(out)), ("Content-Length", "5000000"), ("Expect", "100-continue")])))
      out.cover("method.PUT", "target.origin", "connection.close")
      reply(417, [("Connection", "close")], short("no"), to: &out)
      finish(request, 417, &out)
      out.conversation.ending = .closedByServer
    },
    recipe("connect", 100, ends: true) { out in
      let request = Request(method: "CONNECT", target: "mail.example.test:443")
      send(request, &out)
      reply(200, [], .none, to: &out)
      finish(request, 200, &out)
      // Tunnel bytes belong to another protocol. These are arbitrary.
      out.client(Content(fill: 0, count: 300))
      out.server(Content(fill: 0, count: out.downSize()))
    },
    recipe("websocket", 40, ends: true) { out in
      let key = "dGhlIHNhbXBsZSBub25jZQ=="
      let request = Request(
        method: "GET", target: "/chat",
        headers: [
          ("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Key", key),
          ("Sec-WebSocket-Version", "13"),
        ])
      send(request, &out)
      let accept = Data(
        Insecure.SHA1.hash(data: Data((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").utf8))
      ).base64EncodedString()
      reply(
        101, [("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Accept", accept)],
        .none, to: &out)
      finish(request, 101, &out)
      func frame(_ code: UInt8, _ text: String, masked: Bool) -> Content {
        let mask: [UInt8] = [1, 2, 3, 4]
        let body = Array(text.utf8)
        return Content(
          [0x80 | code, UInt8(body.count) | (masked ? 0x80 : 0)]
            + (masked ? mask + body.enumerated().map { $0.element ^ mask[$0.offset % 4] } : body))
      }
      out.client(frame(1, "hello", masked: true))
      out.server(frame(1, "hello", masked: false))
      out.server(frame(9, "ping", masked: false), pause: 1_000_000)
      out.client(frame(10, "ping", masked: true))
      // Close with status 1000, which is not valid text.
      out.client(Content([0x88, 0x82, 1, 2, 3, 4, 3 ^ 1, 0xe8 ^ 2]))
      out.server(Content([0x88, 2, 3, 0xe8]))
      out.expect(WebTraffic.socketRecord)
      out.cover("websocket")
    },
  ]
}
