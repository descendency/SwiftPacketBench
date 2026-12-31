import PacketCraft

/// HTTP/2 in clear text with prior knowledge, or inside TLS after ALPN. Each case is one connection.
struct HTTP2Model: ProtocolModel {
  let isSecure: Bool
  let name: String
  let port: UInt16
  let transport = Conversation.Transport.tcp
  let behaviours: [Behaviour]
  private let recipes: [Recipe]

  init(secure: Bool = false) {
    isSecure = secure
    name = secure ? "h2" : "http2"
    port = secure ? 443 : 50051
    behaviours =
      Self.frames + behaviourList(WebTraffic.behaviours)
      + behaviourList(
        secure ? ["RFC 9113 section 3.2": "start.alpn"] : ["RFC 9113 section 3.3": "start.prior-knowledge", "RFC 7540 section 3.2": "start.upgrade"])
    recipes = WebTraffic.recipes { try Self.wrap(&$0, secure: secure, $1) } + Self.own(secure)
  }

  var cases: [ProtocolCase] { recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try recipes[index].build(&out) }

  private static let frames = behaviourList([
    "RFC 9113 section 6":
      "frame.DATA frame.HEADERS frame.PRIORITY frame.RST_STREAM frame.SETTINGS frame.PUSH_PROMISE frame.PING "
      + "frame.GOAWAY frame.WINDOW_UPDATE frame.CONTINUATION flag.padded flag.priority",
    "RFC 7838": "frame.ALTSVC", "RFC 8336": "frame.ORIGIN", "RFC 9218": "frame.PRIORITY_UPDATE setting.NO_RFC7540_PRIORITIES",
    "RFC 9113 section 5.5": "frame.unknown",
    "RFC 9113 section 6.5.2":
      "setting.HEADER_TABLE_SIZE setting.ENABLE_PUSH setting.MAX_CONCURRENT_STREAMS setting.INITIAL_WINDOW_SIZE "
      + "setting.MAX_FRAME_SIZE setting.MAX_HEADER_LIST_SIZE",
    "RFC 8441": "setting.ENABLE_CONNECT_PROTOCOL",
    "RFC 9113 section 7": errors.map { "error.\($0)" }.joined(separator: " "),
    "RFC 7541":
      "hpack.static hpack.dynamic hpack.incremental hpack.without-indexing hpack.never-indexed hpack.huffman "
      + "hpack.raw hpack.resize hpack.eviction",
    "RFC 9113 section 5":
      "stream.concurrent stream.cancelled stream.refused stream.early-answer stream.push stream.push-refused "
      + "flow.blocked settings.changed",
    "RFC 9113 section 8.2.3": "cookie.crumbs",
    "RFC 9113 section 5.4": "connection.shutdown connection.error connection.dropped",
  ])

  static let errors = [
    "NO_ERROR", "PROTOCOL_ERROR", "INTERNAL_ERROR", "FLOW_CONTROL_ERROR", "SETTINGS_TIMEOUT", "STREAM_CLOSED",
    "FRAME_SIZE_ERROR", "REFUSED_STREAM", "CANCEL", "COMPRESSION_ERROR", "CONNECT_ERROR", "ENHANCE_YOUR_CALM",
    "INADEQUATE_SECURITY", "HTTP_1_1_REQUIRED",
  ]

  private static func wrap(
    _ out: inout ConversationBuilder, secure: Bool, settings: HTTP2Session.Settings = .init(),
    _ body: (inout HTTP2Session) throws -> Void
  ) throws {
    func run(_ out: inout ConversationBuilder) throws {
      var session = HTTP2Session(out, secure: secure, settings)
      try body(&session)
      session.finish()
      out = session.out
    }
    guard secure else {
      try run(&out)
      return out.cover("start.prior-knowledge")
    }
    var options = TLSOptions()
    options.suite = out.pick([.aes128, .aes128, .aes256, .chacha])
    try out.secure(options, run)
    out.cover("start.alpn")
  }

  private static func own(_ secure: Bool) -> [Recipe] {
    func recipe(
      _ name: String, _ weight: UInt64, _ change: @escaping @Sendable (inout HTTP2Session.Settings) -> Void = { _ in },
      _ body: @escaping @Sendable (inout HTTP2Session) throws -> Void
    ) -> Recipe {
      Recipe(name, weight) { out in
        var settings = HTTP2Session.Settings()
        change(&settings)
        try wrap(&out, secure: secure, settings: settings, body)
      }
    }
    /// The server gives up the connection after the first request.
    func failure(_ code: Int, _ text: String) -> Recipe {
      recipe("error.\(errors[code])", 2) { session in
        try session.run(Web("GET", "/", down: 200))
        let stream = session.ask(Web("GET", "/late"))
        session.put(true, 7, 0, 0, be(UInt32(stream - 2)) + be(UInt32(code)) + Array(text.utf8))
        session.note(Web("GET", "/late"), nil, .unanswered)
        session.out.cover("error.\(errors[code])", "connection.error")
        session.out.conversation.ending = .closedByServer
      }
    }
    return [
      recipe("websocket", 30, { $0.server.append((8, 1)) }) { session in
        // The page comes first. By then the client knows that the server allows this.
        try session.run(Web("GET", "/", down: 900))
        let parts = WebTraffic.websocket(&session.out)
        try session.tunnel(WebTraffic.socket, parts)
        session.out.cover("websocket")
      },
      recipe("priority", 40) { session in
        // The tree of older browsers, and then the later scheme.
        for (stream, weight) in [(UInt32(101), UInt8(200)), (103, 100)] {
          session.put(false, 2, 0, stream, be(UInt32(0)) + [weight])
        }
        session.options.priority = true
        try session.run([Web("GET", "/a.css", down: 900), Web("GET", "/b.js", down: 1900)], together: true, pause: 0)
        session.options.priority = false
        session.put(false, 16, 0, 0, be(UInt32(session.nextStream)) + Array("u=1, i".utf8))
        try session.run(Web("GET", "/c.png", down: 2900))
      },
      recipe("no-priority", 10, { $0.server.append((9, 1)); $0.client.append((9, 1)) }) {
        try $0.run(Web("GET", "/", down: 500))
      },
      recipe("padded", 10) { session in
        session.options.padding = 37
        try session.run(Web("POST", "/form", up: 300, down: 700))
      },
      recipe("large-header", 20) { session in
        var web = Web("GET", "/", down: 300)
        web.fields = (0..<5).map { HeaderField("cookie", "part\($0)=" + hex(session.out.rng.bytes(3000))) }
        try session.run(web)
      },
      recipe("small-table", 10, { $0.client[0] = (1, 256) }) { session in
        try session.run(
          (0..<8).map { number in
            var web = Web("GET", "/\(number)", down: 100 + number)
            web.answer = [HeaderField("x-request", "number-\(number)")]
            return web
          })
      },
      recipe("small-window", 10, { $0.client = [(4, 1000)]; $0.grows = false }) { session in
        try session.run([Web("GET", "/slow", down: 5000), Web("POST", "/upload", up: 100_000, down: 10)])
      },
      recipe("push", 5, { $0.client = [(2, 1), (3, 100), (4, 6_291_456)] }) { session in
        try session.push(Web("GET", "/", down: 2000), Web("GET", "/style.css", down: 700))
        try session.push(Web("GET", "/", down: 2000), Web("GET", "/style.css", down: 700), refused: true)
      },
      recipe("services", 10) { session in
        // The server names another address and its other origins.
        let service = Array("h3=\":443\"; ma=86400".utf8)
        let origins = ["https://www.example.test", "https://img.example.test"]
        try session.run(Web("GET", "/", down: 100))
        session.put(true, 12, 0, 0, origins.flatMap { vector16(Array($0.utf8)) })
        session.put(true, 10, 0, 0, vector16(Array(origins[0].utf8)) + service)
        // Frame types that nobody has defined must be ignored.
        session.put(true, 0x0b, 0, 0, session.out.rng.bytes(8))
        session.ping(false)
        try session.run(Web("GET", "/again", down: 100))
      },
      recipe("new-settings", 10) { session in
        try session.run(Web("GET", "/", down: 100))
        session.put(false, 4, 0, 0, be(UInt16(5)) + be(UInt32(32768)))
        session.put(true, 4, 1, 0, [])
        session.options.frameSize = 32768
        session.out.cover("setting.MAX_FRAME_SIZE", "settings.changed")
        try session.run(Web("GET", "/large", down: 100_000))
      },
      recipe("cancelled", 40) { session in
        try session.run(Web("GET", "/", down: 100))
        let web = Web("GET", "/video", down: 1_000_000)
        let stream = session.ask(web)
        session.fields(true, stream, web.response, end: false)
        session.data(true, stream, 50_000, end: false)
        session.reset(false, stream, 8)
        session.note(web, 200, .error)
        session.out.cover("stream.cancelled", "status.200")
      },
      recipe("refused", 10) { session in
        try session.run(Web("GET", "/", down: 100))
        let stream = session.ask(Web("GET", "/busy"))
        session.reset(true, stream, 7)
        session.note(Web("GET", "/busy"), nil, .error)
        session.out.cover("stream.refused")
        try session.run(Web("GET", "/busy", down: 100))
      },
      recipe("early-answer", 5) { session in
        // The server has seen enough of the upload.
        let web = Web("POST", "/upload", up: 1_000_000, 413)
        let stream = session.ask(web, sending: 20_000)
        session.fields(true, stream, web.response, end: true)
        session.reset(true, stream, 0)
        session.note(web, 413, .error)
        session.out.cover("stream.early-answer", "status.413")
      },
      recipe("stream-errors", 5) { session in
        for (code, path) in [(1, "/malformed"), (2, "/broken"), (5, "/late"), (10, "/tunnel"), (13, "/old-login")] {
          let web = Web(code == 10 ? "CONNECT" : "GET", path)
          let stream = session.ask(web)
          session.reset(true, stream, code)
          session.note(web, nil, .error)
        }
        // The window grows past its limit.
        let web = Web("GET", "/window")
        let stream = session.ask(web)
        session.put(false, 8, 0, stream, be(UInt32(0x7fff_ffff)))
        session.reset(true, stream, 3)
        session.note(web, nil, .error)
      },
      recipe("shutdown", 60) { session in
        try session.run(Web("GET", "/", down: 100))
        // A first notice, one round trip for late requests, and then the last stream.
        session.put(true, 7, 0, 0, be(UInt32(0x7fff_ffff)) + be(UInt32(0)))
        session.ping(true)
        try session.run(Web("GET", "/last", down: 100))
        session.put(true, 7, 0, 0, be(UInt32(session.nextStream - 2)) + be(UInt32(0)))
        session.out.cover("connection.shutdown", "error.NO_ERROR")
        session.out.conversation.ending = .closedByServer
      },
      recipe("dropped", 10) { session in
        try session.run(Web("GET", "/", down: 100))
        _ = session.ask(Web("GET", "/lost"))
        session.note(Web("GET", "/lost"), nil, .unanswered)
        session.out.cover("connection.dropped")
        session.out.conversation.ending = .resetByServer
      },
      failure(4, "no acknowledgment"), failure(6, "frame too large"), failure(9, "bad index"),
      failure(11, "too many requests"), failure(12, "weak cipher"),
    ]
  }
}

/// Writes the frames of one HTTP/2 connection.
struct HTTP2Session: WebSession {
  struct Settings {
    /// The first settings of a browser.
    var client: [(UInt16, UInt32)] = [(1, 65536), (2, 0), (4, 6_291_456), (6, 262_144)]
    var server: [(UInt16, UInt32)] = [(3, 128), (4, 65536), (5, 16_777_215)]
    /// Whether the client opens the window of the connection at once.
    var grows = true
  }
  struct Options {
    var priority = false
    var padding = 0
    var frameSize = 16384
  }

  var out: ConversationBuilder
  var options = Options()
  private let isSecure: Bool
  private let settings: Settings
  private var encoders = [HPACK(), HPACK()]
  private(set) var nextStream: UInt32 = 1
  private var nextPush: UInt32 = 2
  /// Bytes that each side may still send, on the connection and on its streams.
  private var window = [65535, 65535]
  private var windows: [UInt32: [Int]] = [:]
  private var first = [65535, 65535]
  private var pending = Content()
  private var pendingSide = false
  private var pause: UInt64 = 0
  private var isGreeted = false
  private var owesAnswer = false
  private static let connectionWindow = 15_728_640

  private static let types = [
    "DATA", "HEADERS", "PRIORITY", "RST_STREAM", "SETTINGS", "PUSH_PROMISE", "PING", "GOAWAY", "WINDOW_UPDATE",
    "CONTINUATION", "ALTSVC", "unknown", "ORIGIN", "", "", "", "PRIORITY_UPDATE",
  ]
  private static let names = [
    "", "HEADER_TABLE_SIZE", "ENABLE_PUSH", "MAX_CONCURRENT_STREAMS", "INITIAL_WINDOW_SIZE", "MAX_FRAME_SIZE",
    "MAX_HEADER_LIST_SIZE", "", "ENABLE_CONNECT_PROTOCOL", "NO_RFC7540_PRIORITIES",
  ]

  init(_ out: ConversationBuilder, secure: Bool, _ settings: Settings) {
    self.out = out
    isSecure = secure
    self.settings = settings
    pending = Content("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    announce(false, settings.client)
    if settings.grows {
      put(false, 8, 0, 0, be(UInt32(Self.connectionWindow - 65535)))
      window[1] = Self.connectionWindow
    }
  }

  // MARK: Frames

  private mutating func flush() {
    guard pending.count > 0 else { return }
    if pendingSide { out.server(pending, pause: pause) } else { out.client(pending, pause: pause) }
    pending = Content()
    pause = 0
  }

  /// Lets one side speak. Its first words answer the settings of the other side.
  private mutating func turn(_ server: Bool) {
    guard server != pendingSide else { return }
    flush()
    pendingSide = server
    if server && !isGreeted { greet() }
    if !server && owesAnswer {
      owesAnswer = false
      put(false, 4, 1, 0, [])
    }
  }

  mutating func put(_ server: Bool, _ type: UInt8, _ flags: UInt8, _ stream: UInt32, _ body: Content) {
    turn(server)
    out.cover("frame.\(Self.types[Int(type)])")
    pending.append(Content(Self.size(body.count) + [type, flags] + be(stream)))
    pending.append(body)
  }
  mutating func put(_ server: Bool, _ type: UInt8, _ flags: UInt8, _ stream: UInt32, _ body: [UInt8]) {
    put(server, type, flags, stream, Content(body))
  }
  private static func size(_ count: Int) -> [UInt8] { Array(be(UInt32(count))[1...]) }

  private mutating func announce(_ server: Bool, _ list: [(UInt16, UInt32)]) {
    put(server, 4, 0, 0, list.flatMap { be($0.0) + be($0.1) })
    for (id, value) in list {
      out.cover("setting.\(Self.names[Int(id)])")
      if id == 4 { first[server ? 0 : 1] = Int(value) }
      if id == 1, !server, value < 4096 { encoders[1].resize(Int(value)) }
    }
  }

  private mutating func greet() {
    isGreeted = true
    // Streams that are already open get the new window too.
    let old = first[0]
    announce(true, settings.server)
    for stream in windows.keys { windows[stream]![0] += first[0] - old }
    put(true, 4, 1, 0, [])
    owesAnswer = true
  }

  mutating func ping(_ server: Bool) {
    let value = out.rng.bytes(8)
    put(server, 6, 0, 0, value)
    put(!server, 6, 1, 0, value)
  }

  mutating func reset(_ server: Bool, _ stream: UInt32, _ code: Int) {
    put(server, 3, 0, stream, be(UInt32(code)))
    out.cover("error.\(HTTP2Model.errors[code])")
  }

  /// A header block. What does not fit into one frame continues in others.
  mutating func fields(_ server: Bool, _ stream: UInt32, _ list: [HeaderField], end: Bool, promise: UInt32? = nil) {
    // The block depends on everything before it, which includes the settings.
    turn(server)
    let side = server ? 1 : 0
    let block = encoders[side].encode(list)
    out.cover(Array(encoders[side].take()))
    if list.filter({ $0.name == "cookie" }).count > 1 { out.cover("cookie.crumbs") }
    var head = [UInt8]()
    var flags: UInt8 = end ? 1 : 0
    if options.padding > 0 {
      head.append(UInt8(options.padding))
      flags |= 8
      out.cover("flag.padded")
    }
    if options.priority && !server {
      head += be(UInt32(101)) + [109]
      flags |= 32
      out.cover("flag.priority")
    }
    if let promise { head += be(promise) }
    var place = min(block.count, options.frameSize - head.count - options.padding)
    if place == block.count { flags |= 4 }
    put(
      server, promise == nil ? 1 : 5, flags, stream,
      head + block[..<place] + Array(repeating: 0, count: options.padding))
    while place < block.count {
      let size = min(options.frameSize, block.count - place)
      put(server, 9, place + size == block.count ? 4 : 0, stream, Array(block[place..<place + size]))
      place += size
    }
  }

  /// The receiver returns what it has read once the sender has to wait.
  private mutating func grant(_ side: Int, _ stream: UInt32) {
    out.cover("flow.blocked")
    let server = side == 1
    if side == 0 && !isGreeted {
      put(true, 8, 0, 0, be(UInt32(65535 - window[0])))
      window[0] = 65535
      return
    }
    let full = side == 1 && settings.grows ? Self.connectionWindow : 65535
    if window[side] < full {
      put(!server, 8, 0, 0, be(UInt32(full - window[side])))
      window[side] = full
    }
    if windows[stream]![side] < first[side] {
      put(!server, 8, 0, stream, be(UInt32(first[side] - windows[stream]![side])))
      windows[stream]![side] = first[side]
    }
  }

  mutating func data(_ server: Bool, _ stream: UInt32, _ content: Content, end: Bool) {
    let side = server ? 1 : 0
    var place = 0
    let extra = options.padding > 0 ? options.padding + 1 : 0
    repeat {
      if content.count > 0 && min(window[side], windows[stream]![side]) <= extra { grant(side, stream) }
      let size = min(content.count - place, options.frameSize - extra, window[side] - extra, windows[stream]![side] - extra)
      var body = extra > 0 ? Content([UInt8(options.padding)]) : Content()
      body.append(content.slice(place, max(size, 0)))
      if extra > 0 { body.append(fill: 0, count: options.padding) }
      place += max(size, 0)
      window[side] -= body.count
      windows[stream]![side] -= body.count
      put(server, 0, (end && place == content.count ? 1 : 0) | (extra > 0 ? 8 : 0), stream, body)
    } while place < content.count
  }
  mutating func data(_ server: Bool, _ stream: UInt32, _ size: Int, end: Bool) {
    data(server, stream, Content(fill: server ? 0x64 : 0x75, count: size), end: end)
  }

  // MARK: Requests

  /// Sends a request with all of its body, or only the first bytes. Returns its stream.
  mutating func ask(_ web: Web, sending size: Int? = nil) -> UInt32 {
    let stream = open()
    fields(false, stream, web.request(scheme: isSecure ? "https" : "http"), end: web.upload == nil && web.method != "CONNECT")
    out.cover("method.\(web.method)")
    if let upload = web.upload, web.interim != [100] { data(false, stream, size ?? upload, end: size == nil) }
    return stream
  }

  private mutating func open() -> UInt32 {
    defer { nextStream += 2 }
    windows[nextStream] = first
    return nextStream
  }

  mutating func note(_ web: Web, _ status: Int?, _ outcome: ExpectedTransaction.Outcome? = nil) {
    let result = outcome ?? ((status ?? 0) >= 400 ? .error : .ok)
    let target = web.method == "CONNECT" && web.tunnel == nil ? "CONNECT" : "\(web.method) \(web.path)"
    out.expect(
      ExpectedTransaction(
        "http2", request: target, response: status.map(String.init), result,
        fields: ["host": web.host, "user_agent": Web.agent]))
  }

  mutating func run(_ items: [Web], together: Bool, pause: UInt64) throws {
    let items = items.map { adapted($0) }
    guard together && items.count > 1 else {
      for (index, item) in items.enumerated() { answer([(item, start(item, index == 0 ? pause : 0))]) }
      return
    }
    var open: [(Web, UInt32)] = []
    for (index, item) in items.enumerated() { open.append((item, start(item, index == 0 ? pause : 0))) }
    answer(open)
    out.cover("stream.concurrent")
  }

  private mutating func start(_ web: Web, _ pause: UInt64) -> UInt32 {
    if pause > 0 {
      flush()
      self.pause = pause
    }
    return ask(web)
  }

  private mutating func answer(_ open: [(Web, UInt32)]) {
    for (web, stream) in open {
      for code in web.interim {
        fields(true, stream, [HeaderField(":status", String(code))] + (code == 103 ? web.answer : []), end: false)
        out.cover("status.\(code)")
        if code == 100 { data(false, stream, web.upload!, end: true) }
      }
      fields(true, stream, web.response, end: (web.download ?? 0) == 0 && web.trailers.isEmpty)
      out.cover("status.\(web.status)")
    }
    // The bodies take turns.
    var left = open.map { ($0.0.download ?? 0, $0.1) }
    while left.contains(where: { $0.0 > 0 }) {
      for index in left.indices where left[index].0 > 0 {
        let size = left.count == 1 ? left[index].0 : min(left[index].0, options.frameSize)
        left[index].0 -= size
        data(true, left[index].1, size, end: left[index].0 == 0)
      }
    }
    for (web, _) in open { note(web, web.status) }
    // The client returns the window before half of it is gone.
    if settings.grows, window[1] < Self.connectionWindow / 2 {
      put(false, 8, 0, 0, be(UInt32(Self.connectionWindow - window[1])))
      window[1] = Self.connectionWindow
    }
  }

  mutating func tunnel(_ web: Web, _ parts: [(server: Bool, bytes: [UInt8])]) throws {
    let stream = open()
    fields(false, stream, web.request(scheme: isSecure ? "https" : "http"), end: false)
    out.cover("method.\(web.method)")
    var isAnswered = false
    // A gRPC server may wait for the first message, but a tunnel must open first.
    if web.method == "CONNECT" {
      fields(true, stream, web.response, end: false)
      isAnswered = true
    }
    let last = parts.lastIndex { !$0.server }!
    for (index, part) in parts.enumerated() {
      if part.server && !isAnswered {
        fields(true, stream, web.response, end: false)
        isAnswered = true
      }
      let ends = part.server ? index == parts.count - 1 && web.trailers.isEmpty : index == last
      data(part.server, stream, Content(part.bytes), end: ends)
    }
    if !web.trailers.isEmpty {
      fields(true, stream, web.trailers, end: true)
      out.cover("stream.trailers")
    } else if !parts.last!.server {
      data(true, stream, 0, end: true)
    }
    out.cover("status.200")
    note(web, 200)
  }

  /// The server sends a second answer that nobody has asked for yet.
  mutating func push(_ web: Web, _ other: Web, refused: Bool = false) throws {
    let stream = ask(web)
    let promised = nextPush
    nextPush += 2
    windows[promised] = first
    fields(true, stream, Array(other.request(scheme: isSecure ? "https" : "http").prefix(4)), end: false, promise: promised)
    fields(true, stream, web.response, end: false)
    data(true, stream, web.download!, end: true)
    note(web, 200)
    out.cover("status.200", refused ? "stream.push-refused" : "stream.push")
    var known = ["host": other.host]
    if refused {
      reset(false, promised, 8)
    } else {
      fields(true, promised, other.response, end: false)
      data(true, promised, other.download!, end: true)
    }
    known["user_agent"] = nil
    out.expect(
      ExpectedTransaction(
        "http2", request: "\(other.method) \(other.path)", response: refused ? nil : "200", refused ? .error : .ok, fields: known))
  }

  mutating func finish() {
    if owesAnswer && out.conversation.ending != .resetByServer { turn(false) }
    flush()
  }
}
