import PacketCraft

/// QUIC with HTTP/3, or with DNS in one case. Each case is one connection.
struct QUICModel: ProtocolModel {
  let name = "quic"
  let port: UInt16 = 443
  let transport = Conversation.Transport.udp
  let behaviours = Self.known + behaviourList(WebTraffic.behaviours)
  private let recipes: [Recipe] =
    WebTraffic.recipes { (out, body: (inout HTTP3Session) throws -> Void) in try Self.wrap(&out, body) } + Self.handshakes + Self.own + Self.failures

  var cases: [ProtocolCase] { recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try recipes[index].build(&out) }

  static let transportErrors = [
    "NO_ERROR", "INTERNAL_ERROR", "CONNECTION_REFUSED", "FLOW_CONTROL_ERROR", "STREAM_LIMIT_ERROR",
    "STREAM_STATE_ERROR", "FINAL_SIZE_ERROR", "FRAME_ENCODING_ERROR", "TRANSPORT_PARAMETER_ERROR",
    "CONNECTION_ID_LIMIT_ERROR", "PROTOCOL_VIOLATION", "INVALID_TOKEN", "APPLICATION_ERROR",
    "CRYPTO_BUFFER_EXCEEDED", "KEY_UPDATE_ERROR", "AEAD_LIMIT_REACHED", "NO_VIABLE_PATH",
  ]
  /// From 0x100. The errors of QPACK start at 0x200.
  static let webErrors = [
    "H3_NO_ERROR", "H3_GENERAL_PROTOCOL_ERROR", "H3_INTERNAL_ERROR", "H3_STREAM_CREATION_ERROR",
    "H3_CLOSED_CRITICAL_STREAM", "H3_FRAME_UNEXPECTED", "H3_FRAME_ERROR", "H3_EXCESSIVE_LOAD", "H3_ID_ERROR",
    "H3_SETTINGS_ERROR", "H3_MISSING_SETTINGS", "H3_REQUEST_REJECTED", "H3_REQUEST_CANCELLED",
    "H3_REQUEST_INCOMPLETE", "H3_MESSAGE_ERROR", "H3_CONNECT_ERROR", "H3_VERSION_FALLBACK",
  ]
  private static let headerErrors = [
    "QPACK_DECOMPRESSION_FAILED", "QPACK_ENCODER_STREAM_ERROR", "QPACK_DECODER_STREAM_ERROR",
  ]
  static func webError(_ code: Int) -> String {
    "error." + (code >= 0x200 ? headerErrors[code - 0x200] : webErrors[code - 0x100])
  }

  private static func names(_ prefix: String, _ names: [String]) -> String {
    names.map { "\(prefix).\($0)" }.joined(separator: " ")
  }

  private static let known = behaviourList([
    "RFC 9000 section 17":
      "packet.initial packet.0-rtt packet.handshake packet.retry packet.version-negotiation packet.1-rtt header.spin",
    "RFC 9000 section 10.3": "packet.stateless-reset", "RFC 9000 section 12.2": "packet.coalesced",
    "RFC 9000 section 19":
      "frame.PADDING frame.PING frame.ACK frame.ACK_ECN frame.RESET_STREAM frame.STOP_SENDING frame.CRYPTO "
      + "frame.NEW_TOKEN frame.STREAM frame.MAX_DATA frame.MAX_STREAM_DATA frame.MAX_STREAMS frame.DATA_BLOCKED "
      + "frame.STREAM_DATA_BLOCKED frame.STREAMS_BLOCKED frame.NEW_CONNECTION_ID frame.RETIRE_CONNECTION_ID "
      + "frame.PATH_CHALLENGE frame.PATH_RESPONSE frame.CONNECTION_CLOSE frame.HANDSHAKE_DONE",
    "RFC 9221": "frame.DATAGRAM parameter.max_datagram_frame_size",
    "RFC 9000 section 18.2":
      "parameter.original_destination_connection_id parameter.max_idle_timeout parameter.stateless_reset_token "
      + "parameter.max_udp_payload_size parameter.initial_max_data parameter.initial_max_stream_data_bidi_local "
      + "parameter.initial_max_stream_data_bidi_remote parameter.initial_max_stream_data_uni "
      + "parameter.initial_max_streams_bidi parameter.initial_max_streams_uni parameter.ack_delay_exponent "
      + "parameter.max_ack_delay parameter.disable_active_migration parameter.preferred_address "
      + "parameter.active_connection_id_limit parameter.initial_source_connection_id "
      + "parameter.retry_source_connection_id parameter.reserved",
    "RFC 9368": "parameter.version_information", "RFC 9287": "parameter.grease_quic_bit", "RFC 9369": "version.2",
    "RFC 9000 section 20": names("close", transportErrors + ["CRYPTO_ERROR"]),
    "RFC 9000 section 10.1": "close.idle",
    "RFC 9001":
      "keys.aes-128-gcm keys.aes-256-gcm keys.chacha20 key-update handshake.full handshake.resumed "
      + "handshake.hello-retry handshake.unanswered early-data.accepted early-data.rejected certificate.client "
      + "certificate.ocsp-stapling ticket.new alert.handshake_failure alert.no_application_protocol alert.bad_certificate",
    "RFC 8446 section 4.2.7": "group.x25519 group.secp256r1 group.secp384r1 group.x25519-mlkem768",
    "RFC 9002": "loss.probe loss.retransmission", "RFC 9000 section 9": "path.new-id path.rebinding path.migration path.preferred-address",
    "RFC 9114": "application.h3 stream.concurrent stream.cancelled stream.refused stream.early-answer connection.shutdown",
    "RFC 9114 section 6.2": "stream.control stream.push stream.push-refused stream.unknown",
    "RFC 9114 section 7.2":
      "h3.DATA h3.HEADERS h3.CANCEL_PUSH h3.SETTINGS h3.PUSH_PROMISE h3.GOAWAY h3.MAX_PUSH_ID h3.unknown "
      + "setting.MAX_FIELD_SECTION_SIZE setting.unknown",
    "RFC 9218": "h3.PRIORITY_UPDATE", "RFC 9220": "setting.ENABLE_CONNECT_PROTOCOL",
    "RFC 9297": "setting.H3_DATAGRAM", "RFC 9298": "tunnel.udp",
    "RFC 9114 section 8": names("error", webErrors), "RFC 9204 section 6": names("error", headerErrors),
    "RFC 9204":
      "stream.qpack-encoder stream.qpack-decoder setting.QPACK_MAX_TABLE_CAPACITY setting.QPACK_BLOCKED_STREAMS "
      + "qpack.static qpack.dynamic qpack.post-base qpack.name-reference qpack.literal qpack.never-indexed "
      + "qpack.capacity qpack.insert.name-reference qpack.insert.literal qpack.duplicate qpack.huffman qpack.raw "
      + "qpack.section-ack qpack.insert-count qpack.stream-cancellation",
    "RFC 9250": "application.doq",
  ])

  typealias Change = @Sendable (inout QUICOptions, inout HTTP3Session.Settings) -> Void

  private static func options(_ out: inout ConversationBuilder) -> QUICOptions {
    var options = QUICOptions()
    options.suite = out.pick([.aes128, .aes128, .aes128, .aes256, .chacha])
    options.group = out.pick([.x25519, .x25519, .hybrid, .hybrid, .p256])
    options.clientID = out.pick([0, 0, 8])
    options.key = out.pick([.p256, .p256, .rsa(2048)])
    return options
  }

  private static func wrap(
    _ out: inout ConversationBuilder, change: Change = { _, _ in }, _ body: (inout HTTP3Session) throws -> Void
  ) throws {
    var options = options(&out)
    var settings = HTTP3Session.Settings()
    change(&options, &settings)
    var session = HTTP3Session(out, options, settings)
    try session.start()
    if session.quic.isOpen {
      try body(&session)
      try session.finish()
    }
    out = session.out
  }

  private static func recipe(
    _ name: String, _ weight: UInt64, _ change: @escaping Change = { _, _ in },
    _ body: @escaping @Sendable (inout HTTP3Session) throws -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in try wrap(&out, change: change, body) }
  }
  /// A special handshake and then one plain request.
  private static func handshake(_ name: String, _ weight: UInt64, _ change: @escaping Change) -> Recipe {
    recipe(name, weight, change) { session in
      let size = min(session.out.downSize(), WebTraffic.largest)
      try session.run(Web("GET", "/", down: size))
    }
  }

  private static func refusal(_ name: String, _ code: Int, _ change: @escaping Change = { _, _ in }) -> Recipe {
    handshake("refused.\(name)", 2) {
      $0.refusal = (code, name)
      change(&$0, &$1)
    }
  }

  private static let handshakes: [Recipe] = [
    handshake("resumed", 150) { options, _ in options.resumes = true },
    handshake("early-data", 100, { $0.resumes = true; $0.early = true; $1.early = Web("GET", "/early", down: 4000) }),
    handshake("early-data-rejected", 5, { $0.resumes = true; $0.early = false; $1.early = Web("GET", "/early", down: 4000) }),
    handshake("retry", 20, { options, _ in options.retry = true }),
    handshake("version-negotiation", 5, { options, _ in options.negotiatesVersion = true }),
    handshake("version-2", 20, { options, _ in options.version = QUICSession.version2 }),
    handshake("version-2-retry", 3, { options, _ in (options.version, options.retry) = (QUICSession.version2, true) }),
    recipe("version-2-update", 3, { options, _ in options.version = QUICSession.version2 }) { session in
      try session.run(Web("GET", "/", down: 200))
      try session.quic.updateKeys()
      try session.run(Web("GET", "/later", down: 200))
    },
    handshake("hello-retry", 5, { options, _ in (options.helloRetry, options.group) = (true, .p256) }),
    handshake("hello-retry-384", 5, { options, _ in (options.helloRetry, options.group) = (true, .p384) }),
    handshake("client-certificate", 10, { options, _ in options.clientCertificate = true }),
    handshake("stapled", 10, { options, _ in options.stapled = true }),
    handshake("unanswered", 30, { options, _ in options.silent = true }),
    refusal("CONNECTION_REFUSED", 2), refusal("APPLICATION_ERROR", 12), refusal("handshake_failure", 0x128),
    refusal("no_application_protocol", 0x178) { options, _ in options.alpn = "h3-29" },
    refusal("TRANSPORT_PARAMETER_ERROR", 8) { options, _ in options.badParameter = true },
    refusal("INVALID_TOKEN", 11) { options, _ in options.badToken = true },
    handshake("rejected-certificate", 5, { options, _ in options.rejection = 42 }),
  ]

  private static let own: [Recipe] = [
    recipe("websocket", 20, { $1.server.append((8, 1)) }) { session in
      try session.run(Web("GET", "/", down: 900))
      let parts = WebTraffic.websocket(&session.out)
      try session.tunnel(WebTraffic.socket, parts)
      session.out.expectInside(WebTraffic.socketRecord)
      session.out.cover("websocket")
    },
    recipe("connect-udp", 20, {
      $0.datagrams = true
      $1.server += [(8, 1), (0x33, 1)]
      $1.client.append((0x33, 1))
    }) { session in
      try session.run(Web("GET", "/", down: 900))
      try session.relay()
    },
    recipe("priority", 40) { session in
      session.control(false, 0xf0700, varint(session.nextRequest) + Array("u=1, i".utf8), "PRIORITY_UPDATE")
      try session.run([Web("GET", "/c.png", down: 2900), Web("GET", "/b.js", down: 1900)], together: true, pause: 0)
    },
    recipe("no-table", 20, { $1.client.removeAll { $0.0 == 1 }; $1.server.removeAll { $0.0 == 1 } }) { session in
      try session.run([Web("GET", "/", down: 300), Web("GET", "/2", down: 300)])
    },
    recipe("duplicate", 5) { session in
      try session.run(Web("GET", "/", down: 300))
      try session.duplicate()
      try session.run(Web("GET", "/2", down: 300))
    },
    recipe("small-window", 10, { options, _ in (options.data, options.streamData) = (40_000, 16_000) }) { session in
      try session.run([Web("POST", "/upload", up: 100_000, down: 10), Web("GET", "/", down: 100)])
    },
    recipe("few-streams", 10, { options, _ in options.streams = 2 }) { session in
      try session.run((0..<5).map { Web("GET", "/\($0)", down: 100) })
    },
    recipe("key-update", 20) { session in
      try session.run(Web("GET", "/", down: 5000))
      try session.quic.updateKeys()
      try session.run(Web("GET", "/later", down: 5000))
      try session.quic.updateKeys()
      try session.run(Web("GET", "/last", down: 500))
    },
    recipe("keep-alive", 40) { session in
      try session.run(Web("GET", "/", down: 500))
      session.quic.queue(false, [1], "PING")
      try session.quic.flush(false, pause: 15_000_000)
      try session.quic.acknowledge(true)
      let value = session.out.rng.bytes(8)
      try session.quic.probe(true, [0x1a] + value, "PATH_CHALLENGE")
      try session.quic.probe(false, [0x1b] + value, "PATH_RESPONSE")
      try session.run(Web("GET", "/again", down: 500))
    },
    recipe("new-id", 40, { options, _ in (options.clientID, options.preferredAddress) = (8, true) }) { session in
      _ = session.quic.newIdentifier(false)
      try session.quic.flush(false)
      let new = session.quic.newIdentifier(true)
      try session.quic.flush(true)
      session.quic.change(to: new, from: 0)
      session.out.cover("path.new-id")
      try session.run(Web("GET", "/", down: 500))
    },
    recipe("rebinding", 20, { options, _ in options.canMove = true }) { session in
      try session.run(Web("GET", "/", down: 3000))
      // A router on the way forgets the quiet client and then gives it another port.
      try session.quic.move(pause: 25_000_000)
      let news = Web("GET", "/news", down: 20_000)
      let stream = try session.ask(news)
      try session.quic.flush(false)
      let value = session.out.rng.bytes(8)
      try session.quic.probe(true, [0x1a] + value, "PATH_CHALLENGE")
      try session.quic.probe(false, [0x1b] + value, "PATH_RESPONSE")
      try session.answer([(news, stream)])
      session.out.cover("path.rebinding")
    },
    recipe("migration", 20, { options, _ in (options.clientID, options.canMove) = (8, true) }) { session in
      let client = session.quic.newIdentifier(false)
      try session.quic.flush(false)
      let server = session.quic.newIdentifier(true)
      try session.quic.flush(true)
      try session.run(Web("GET", "/", down: 5000))
      // The client changes the network, and nobody can link the two paths by their IDs.
      try session.quic.move(pause: 200_000)
      session.quic.change(to: server, from: 0)
      session.quic.change(client: client, from: 0)
      let (first, second) = (session.out.rng.bytes(8), session.out.rng.bytes(8))
      try session.quic.probe(false, [0x1a] + first, "PATH_CHALLENGE")
      try session.quic.probe(true, [0x1b] + first + [0x1a] + second, "PATH_RESPONSE")
      try session.quic.probe(false, [0x1b] + second, "PATH_RESPONSE")
      session.out.cover("path.new-id", "path.migration")
      try session.run(Web("POST", "/save", up: 30_000, down: 5000))
    },
    recipe("stateless-reset", 5) { session in
      try session.run(Web("GET", "/", down: 500))
      _ = try session.ask(Web("GET", "/lost"))
      session.note(Web("GET", "/lost"), nil, .unanswered)
      try session.quic.flush(false, pause: 5_000_000)
      session.quic.forget()
      session.isEnded = true
    },
    recipe("push", 5) { session in
      session.control(false, 0x0d, varint(4), "MAX_PUSH_ID")
      try session.push(Web("GET", "/", down: 2000), Web("GET", "/style.css", down: 700))
      try session.push(Web("GET", "/", down: 2000), Web("GET", "/style.css", down: 700), refused: true)
    },
    recipe("unknown", 10) { session in
      // Streams, frames and settings of unknown types must be ignored.
      session.quic.write(false, 14, varint(0x21 + 0x1f * 9) + session.out.rng.bytes(8), end: true)
      session.control(true, 0x21 + 0x1f * 3, session.out.rng.bytes(8), "unknown")
      session.out.cover("stream.unknown")
      try session.run(Web("GET", "/", down: 100))
    },
    recipe("cancelled", 40) { session in
      try session.run(Web("GET", "/", down: 100))
      let web = Web("GET", "/video", down: 1_000_000)
      let stream = try session.ask(web)
      try session.quic.flush(false)
      session.read(true)
      session.head(true, stream, web.response)
      session.data(true, stream, 50_000)
      try session.quic.flush(true)
      session.quic.stop(false, stream, 0x10c)
      session.cancel(false, stream)
      try session.quic.flush(false)
      session.quic.reset(true, stream, 0x10c)
      try session.quic.flush(true)
      session.note(web, 200, .error)
      session.out.cover("stream.cancelled", "error.H3_REQUEST_CANCELLED", "status.200")
    },
    recipe("early-answer", 5) { session in
      try session.run(Web("GET", "/", down: 100))
      // The server has seen enough of the upload.
      let web = Web("POST", "/upload", up: 1_000_000, 413)
      let stream = try session.ask(web, sending: 20_000)
      try session.quic.flush(false)
      session.read(true)
      session.head(true, stream, web.response, end: true)
      session.quic.stop(true, stream, 0x100)
      try session.quic.flush(true)
      session.quic.reset(false, stream, 0x100)
      session.read(false)
      try session.quic.flush(false)
      session.note(web, 413, .error)
      session.out.cover("stream.early-answer", "status.413", "error.H3_NO_ERROR")
    },
    recipe("stream-errors", 5) { session in
      func fail(_ code: Int, _ web: Web, sending size: Int? = nil, then body: [UInt8] = []) throws {
        let stream = try session.ask(web, sending: size)
        if !body.isEmpty { session.quic.write(false, stream, body, end: true) }
        session.note(web, nil, .error)
        try session.quic.flush(false)
        session.quic.reset(true, stream, code)
        session.quic.stop(true, stream, code)
        session.cancel(true, stream)
        try session.quic.flush(true)
        session.out.cover(webError(code))
      }
      try session.run(Web("GET", "/", down: 100))
      try fail(0x10b, Web("GET", "/busy"))
      session.out.cover("stream.refused")
      try fail(0x102, Web("GET", "/broken"))
      try fail(0x110, Web("GET", "/old-login"))
      var tunnel = Web("CONNECT")
      tunnel.host = "mail.example.test:993"
      try fail(0x10f, tunnel)
      // A request with an upper-case field, and one that ends inside its body.
      var bad = Web("GET", "/malformed")
      bad.fields = [HeaderField("X-Bad", "1", secret: true)]
      try fail(0x10e, bad)
      try fail(0x10d, Web("POST", "/short", up: 500), sending: 0, then: [0] + varint(500) + [1, 2, 3])
    },
    recipe("shutdown", 60) { session in
      try session.run(Web("GET", "/", down: 100))
      // A first notice, one more request, and then the last stream.
      session.control(true, 7, varint((1 << 62) - 4), "GOAWAY")
      try session.quic.flush(true)
      try session.run(Web("GET", "/last", down: 100))
      session.control(true, 7, varint(session.nextRequest), "GOAWAY")
      try session.quic.flush(true)
      try session.quic.acknowledge(false)
      session.out.cover("connection.shutdown")
      try session.close(true, 0x100)
    },
    Recipe("dns", 60) { out in
      // DNS over QUIC. Each question has a stream of its own, and all of them have the number zero.
      var options = options(&out)
      options.alpn = "doq"
      var session = QUICSession(out, options)
      try session.connect()
      for (index, name) in ["www", "mail", "img"].enumerated() {
        let question = vector8(Array(name.utf8)) + vector8(Array("example".utf8)) + vector8(Array("test".utf8)) + [0, 0, 1, 0, 1]
        let stream = try session.open()
        session.write(false, stream, vector16([0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0] + question), end: true)
        try session.flush(false)
        if index == 0 { try session.confirm() }
        let answer: [UInt8] = [0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 198, 18, 0, UInt8(index + 1)]
        session.out.expectInside(
          ExpectedTransaction("dns", request: "A \(name).example.test", response: "NOERROR, 1 answer(s)", .ok))
        session.write(true, stream, vector16([0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0] + question + answer), end: true)
        try session.flush(true)
      }
      try session.end(false, 0, frame: nil)
      session.out.cover("application.doq")
      out = session.out
    },
  ]

  /// The client breaks a rule after its first request, and the server closes the connection.
  private static func failure(
    _ code: Int, transport frame: Int? = nil, _ change: @escaping Change = { _, _ in },
    _ cause: @escaping @Sendable (inout HTTP3Session) throws -> Void
  ) -> Recipe {
    let name = frame == nil ? webError(code) : "close.\(transportErrors[code])"
    return recipe(name, 2, change) { session in
      if code == 0x109 || code == 0x10a {
        // The first words of the client are already wrong, so its request gets no answer.
        _ = try session.ask(Web("GET", "/", down: 200))
        session.note(Web("GET", "/"), nil, .unanswered)
        try session.quic.flush(false)
        try session.confirm()
        return try session.close(true, code)
      }
      try session.run(Web("GET", "/", down: 200))
      try cause(&session)
      try session.quic.flush(false)
      try session.close(true, code, frame: frame)
    }
  }

  private static let failures: [Recipe] = [
    failure(0, transport: 0) { _ in }, failure(1, transport: 0) { _ in },
    failure(3, transport: 0x0e) { $0.raw([0x0e] + varint(4) + varint(1 << 27) + varint(3) + [1, 2, 3]) },
    failure(4, transport: 0x0a) { $0.raw([0x0a] + varint(4000) + varint(3) + [1, 2, 3]) },
    failure(5, transport: 0x0a) { $0.raw([0x0a] + varint(3) + varint(3) + [1, 2, 3]) },
    failure(6, transport: 0x0e) { $0.raw([0x0e] + varint(0) + varint($0.quic.size(false, 0) + 10) + varint(3) + [1, 2, 3]) },
    failure(7, transport: 0x21) { $0.raw([0x21, 1, 2, 3]) },
    failure(9, transport: 0x18, { options, _ in options.clientID = 8 }) { session in
      for _ in 0..<4 { _ = session.quic.newIdentifier(false) }
    },
    failure(10, transport: 0x1e) { $0.raw([0x1e]) },
    failure(0x101) { _ in }, failure(0x102) { _ in }, failure(0x107) { _ in },
    failure(0x103) { $0.quic.write(false, 14, [0, 4, 0]) },
    failure(0x104) { $0.quic.write(false, 2, [], end: true) },
    failure(0x105) { $0.quic.write(false, 2, [0, 2, 1, 2]) },
    failure(0x106) { $0.quic.write(false, 2, [0x0d, 2, 1, 1]) },
    failure(0x108) { $0.quic.write(false, 2, [0x0d, 1, 9, 0x0d, 1, 3]) },
    // A setting of HTTP/2 that must not come here, and a control stream without settings.
    failure(0x109, { $1.start = [4, 2, 4, 1] }) { _ in }, failure(0x10a, { $1.start = [0x0d, 1, 3] }) { _ in },
    // An index beyond the static table, a table that is too large, and an increment of nothing.
    failure(0x200) { session in
      let stream = try session.quic.open()
      session.quic.write(false, stream, [1, 4, 0, 0, 0xff, 57], end: true)
    },
    failure(0x201) { $0.quic.write(false, 6, HeaderCoding.integer(1_000_000, prefix: 5, 0x20)) },
    failure(0x202) { $0.quic.write(false, 10, [0]) },
  ]
}

/// The frames of one HTTP/3 connection.
struct HTTP3Session: WebSession {
  struct Settings {
    var client: [(Int, Int)] = [(1, 65536), (7, 100), (6, 262_144), (0x21 + 0x1f * 5, 7)]
    var server: [(Int, Int)] = [(1, 4096), (7, 100), (6, 65536)]
    /// The first frame of the client in place of its settings.
    var start: [UInt8]?
    /// A request that goes out before the server has answered.
    var early: Web?
  }

  var quic: QUICSession
  var out: ConversationBuilder {
    get { quic.out }
    _modify { yield &quic.out }
  }
  var isEnded = false
  private let settings: Settings
  private var encoders = [QPACK(), QPACK()]
  /// Entries that an encoder has added since the last answer, and sections without one.
  private var unread: [[Int]] = [[], []]
  private(set) var nextRequest = 0
  private var isConfirmed = false
  private var pushes = 0

  private static let names = [
    1: "QPACK_MAX_TABLE_CAPACITY", 6: "MAX_FIELD_SECTION_SIZE", 7: "QPACK_BLOCKED_STREAMS",
    8: "ENABLE_CONNECT_PROTOCOL", 0x33: "H3_DATAGRAM",
  ]

  init(_ out: ConversationBuilder, _ options: QUICOptions, _ settings: Settings) {
    quic = QUICSession(out, options)
    self.settings = settings
  }

  private static func frame(_ type: Int, _ body: [UInt8]) -> [UInt8] { varint(type) + varint(body.count) + body }

  /// The three streams that each side opens first.
  private func greeting(_ server: Bool) -> [(Int, [UInt8])] {
    let list = server ? settings.server : settings.client
    let first = Self.frame(4, list.flatMap { varint($0.0) + varint($0.1) })
    let start = server ? 3 : 2
    return [(start, [0] + (server ? first : settings.start ?? first)), (start + 4, [2]), (start + 8, [3])]
  }

  mutating func start() throws {
    let greetings = [greeting(false), greeting(true)]
    var first = [UInt8]()
    if let web = settings.early { first = Self.frame(1, encoders[0].encode(web.request(scheme: "https")).section) }
    let hasEarly = settings.early != nil
    try quic.connect(
      early: { quic in
        for (stream, bytes) in greetings[0] { quic.write(false, stream, bytes) }
        quic.write(false, try quic.open(), first, end: true)
      },
      greeting: { quic in for (stream, bytes) in greetings[1] { quic.write(true, stream, bytes) } })
    guard quic.isOpen else { return }
    if !hasEarly { for (stream, bytes) in greetings[0] { quic.write(false, stream, bytes) } }
    out.cover(Array(encoders[0].take()))
    for list in [settings.start == nil ? settings.client : [], settings.server] {
      for (id, _) in list { out.cover("setting.\(Self.names[id] ?? "unknown")") }
    }
    out.cover("application.h3", "stream.control", "stream.qpack-encoder", "stream.qpack-decoder", "h3.SETTINGS")
    encoders[0].capacity = settings.server.first { $0.0 == 1 }?.1 ?? 0
    encoders[1].capacity = settings.client.first { $0.0 == 1 }?.1 ?? 0
    if let web = settings.early {
      out.cover("method.\(web.method)")
      nextRequest = 4
      try quic.flush(false)
      try answer([(web, 0)])
    }
  }

  // MARK: Frames

  mutating func raw(_ frame: [UInt8]) { quic.queues[0].append(.frame(frame)) }

  mutating func control(_ server: Bool, _ type: Int, _ body: [UInt8], _ name: String) {
    quic.write(server, server ? 3 : 2, Self.frame(type, body))
    out.cover("h3.\(name)")
  }

  /// A field section. New table entries travel first on their own stream.
  private mutating func section(_ server: Bool, _ stream: Int, _ fields: [HeaderField]) -> [UInt8] {
    let side = server ? 1 : 0
    let result = encoders[side].encode(fields)
    out.cover(Array(encoders[side].take()))
    if !result.instructions.isEmpty { quic.write(server, server ? 7 : 6, result.instructions) }
    if result.isDynamic { unread[side].append(stream) }
    return result.section
  }

  mutating func head(_ server: Bool, _ stream: Int, _ fields: [HeaderField], end: Bool = false) {
    let section = section(server, stream, fields)
    quic.write(server, stream, Self.frame(1, section), end: end)
    out.cover("h3.HEADERS")
  }

  mutating func data(_ server: Bool, _ stream: Int, _ bytes: [UInt8], end: Bool = false) {
    quic.write(server, stream, Self.frame(0, bytes), end: end)
    out.cover("h3.DATA")
  }
  mutating func data(_ server: Bool, _ stream: Int, _ size: Int, end: Bool = false) {
    data(server, stream, Array(repeating: server ? 0x64 : 0x75, count: size), end: end)
  }

  /// One side tells the encoder of the other which sections it has read.
  mutating func read(_ server: Bool) {
    let side = server ? 0 : 1
    for stream in unread[side] {
      quic.write(server, server ? 11 : 10, HeaderCoding.integer(stream, prefix: 7, 0x80))
      out.cover("qpack.section-ack")
    }
    unread[side] = []
  }

  /// One side does not want the rest of a stream, so its sections stay unread.
  mutating func cancel(_ server: Bool, _ stream: Int) {
    unread[server ? 0 : 1].removeAll { $0 == stream }
    quic.write(server, server ? 11 : 10, HeaderCoding.integer(stream, prefix: 6, 0x40))
    out.cover("qpack.stream-cancellation")
  }

  mutating func duplicate() throws {
    quic.write(false, 6, encoders[0].duplicate())
    out.cover(Array(encoders[0].take()))
    try quic.flush(false)
    quic.write(true, 11, [1])
    out.cover("qpack.insert-count")
    try quic.flush(true)
  }

  // MARK: Requests

  mutating func ask(_ web: Web, sending size: Int? = nil, isOpen: Bool = false) throws -> Int {
    let stream = try quic.open()
    nextRequest = stream + 4
    out.cover("method.\(web.method)")
    let isOpen = isOpen || web.upload != nil || web.method == "CONNECT"
    head(false, stream, web.request(scheme: "https"), end: !isOpen)
    if let upload = web.upload, web.interim != [100], size != 0 { data(false, stream, size ?? upload, end: size == nil) }
    return stream
  }

  /// What a monitor with the secrets should report for a request.
  mutating func note(_ web: Web, _ status: Int?, _ outcome: ExpectedTransaction.Outcome? = nil) {
    out.expectInside(web.expected("http3", status, outcome))
  }

  /// The first answer of the server also ends the handshake.
  mutating func confirm() throws {
    guard !isConfirmed else { return }
    isConfirmed = true
    try quic.confirm()
  }

  mutating func run(_ items: [Web], together: Bool, pause: UInt64) throws {
    let items = items.map { adapted($0) }
    guard together && items.count > 1 else {
      for (index, item) in items.enumerated() {
        let stream = try ask(item)
        try quic.flush(false, pause: index == 0 ? pause : 0)
        try answer([(item, stream)])
      }
      return
    }
    let open = try items.map { ($0, try ask($0)) }
    try quic.flush(false, pause: pause)
    try answer(open)
    out.cover("stream.concurrent")
  }

  mutating func answer(_ open: [(Web, Int)]) throws {
    try confirm()
    read(true)
    for (web, stream) in open {
      for code in web.interim {
        head(true, stream, [HeaderField(":status", String(code))] + (code == 103 ? web.answer : []))
        out.cover("status.\(code)")
        if code == 100 {
          try quic.flush(true)
          data(false, stream, web.upload!, end: true)
          try quic.flush(false)
        }
      }
      head(true, stream, web.response, end: (web.download ?? 0) == 0 && web.trailers.isEmpty)
      out.cover("status.\(web.status)")
    }
    // The bodies take turns.
    var left = open.map { ($0.0.download ?? 0, $0.1) }
    while left.contains(where: { $0.0 > 0 }) {
      for index in left.indices where left[index].0 > 0 {
        let size = min(left[index].0, 16384)
        left[index].0 -= size
        data(true, left[index].1, size, end: left[index].0 == 0)
      }
    }
    for (web, _) in open { note(web, web.status) }
    try settle()
  }

  /// The server sends what it has, and the client confirms it.
  private mutating func settle() throws {
    try quic.flush(true)
    read(false)
    if quic.queues[0].isEmpty { try quic.acknowledge(false) } else { try quic.flush(false) }
  }

  mutating func tunnel(_ web: Web, _ parts: [(server: Bool, bytes: [UInt8])]) throws {
    let stream = try ask(web, isOpen: true)
    var isAnswered = false
    func greet() throws {
      guard !isAnswered else { return }
      isAnswered = true
      try quic.flush(false)
      try confirm()
      read(true)
      head(true, stream, web.response)
    }
    // A gRPC server may wait for the first message, but a tunnel must open first.
    if web.method == "CONNECT" {
      try greet()
      try quic.flush(true)
    }
    let last = parts.lastIndex { !$0.server }!
    for (index, part) in parts.enumerated() {
      if part.server { try greet() }
      let ends = part.server ? index == parts.count - 1 && web.trailers.isEmpty : index == last
      data(part.server, stream, part.bytes, end: ends)
      if !part.server || index < parts.count - 1 { try quic.flush(part.server) }
    }
    if !web.trailers.isEmpty {
      head(true, stream, web.trailers, end: true)
      out.cover("stream.trailers")
    } else if !parts.last!.server {
      quic.write(true, stream, [], end: true)
    }
    out.cover("status.200")
    note(web, 200)
    try settle()
  }

  /// UDP through a proxy. Each packet travels in one DATAGRAM frame.
  mutating func relay() throws {
    var web = Web("CONNECT", "/.well-known/masque/udp/192.0.2.6/53/")
    web.tunnel = "connect-udp"
    web.fields = [HeaderField("capsule-protocol", "?1")]
    web.answer = [HeaderField("capsule-protocol", "?1")]
    let stream = try ask(web)
    try quic.flush(false)
    read(true)
    head(true, stream, web.response)
    try quic.flush(true)
    for _ in 0..<3 {
      for (server, size) in [(false, 40), (true, 90)] {
        // The number of the stream, and then the context for whole packets.
        let bytes = varint(stream / 4) + [0] + out.rng.bytes(size)
        quic.queue(server, [0x31] + varint(bytes.count) + bytes, "DATAGRAM")
        try quic.flush(server)
      }
    }
    quic.write(false, stream, [], end: true)
    try quic.flush(false)
    quic.write(true, stream, [], end: true)
    out.cover("tunnel.udp", "status.200")
    note(web, 200)
    try settle()
  }

  /// The server promises a second answer that nobody has asked for yet.
  mutating func push(_ web: Web, _ other: Web, refused: Bool = false) throws {
    let stream = try ask(web)
    try quic.flush(false)
    try confirm()
    read(true)
    let number = pushes
    pushes += 1
    let promise = section(true, stream, Array(other.request(scheme: "https").prefix(4)))
    quic.write(true, stream, Self.frame(5, varint(number) + promise))
    head(true, stream, web.response)
    data(true, stream, web.download!, end: true)
    note(web, 200)
    var promised = other.expected("http3", refused ? nil : 200, refused ? .error : .ok)
    promised.fields?["user_agent"] = nil
    out.expectInside(promised)
    if refused {
      try settle()
      control(false, 3, varint(number), "CANCEL_PUSH")
      try quic.flush(false)
      try quic.acknowledge(true)
    } else {
      let pushed = 15 + 4 * number
      quic.write(true, pushed, [1] + varint(number))
      head(true, pushed, other.response)
      data(true, pushed, other.download!, end: true)
      try settle()
    }
    out.cover("h3.PUSH_PROMISE", "status.200", refused ? "stream.push-refused" : "stream.push")
  }

  mutating func close(_ server: Bool, _ code: Int, frame: Int? = nil) throws {
    isEnded = true
    out.cover(frame == nil ? QUICModel.webError(code) : "close.\(QUICModel.transportErrors[code])")
    try quic.end(server, code, frame: frame)
  }

  /// Many clients say nothing at the end, and the connection times out.
  mutating func finish() throws {
    guard !isEnded else { return }
    if out.number(0..<2) == 0 { try close(false, 0x100) } else { out.cover("close.idle") }
  }
}
