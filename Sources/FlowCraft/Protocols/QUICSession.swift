import PacketCraft

/// The variable-length integers of RFC 9000 section 16.
func varint(_ value: Int) -> [UInt8] {
  switch value {
  case ..<64: [UInt8(value)]
  case ..<16384: be(UInt16(value) | 0x4000)
  case ..<(1 << 30): be(UInt32(value) | 0x8000_0000)
  default: be(UInt64(value) | 0xc000_0000_0000_0000)
  }
}
private func sized(_ bytes: [UInt8]) -> [UInt8] { varint(bytes.count) + bytes }

struct QUICOptions {
  var version: UInt32 = QUICSession.version1
  var suite = CipherSuite.aes128
  var group = KeyGroup.x25519
  /// The server first checks the address of the client.
  var retry = false
  /// The server does not know the version of the first packet.
  var negotiatesVersion = false
  /// The server wants another group.
  var helloRetry = false
  var resumes = false
  /// Whether the server takes the early data, or nil without any.
  var early: Bool?
  var clientCertificate = false
  var clientID = 0
  var alpn = "h3"
  var key = Certificate.Key.p256
  var stapled = false
  var datagrams = false
  /// The limits that the server gives.
  var data = 1_048_576
  var streamData = 262_144
  var streams = 100
  var preferredAddress = false
  /// The server lets the client take another path.
  var canMove = false
  /// A value that no client may send.
  var badParameter = false
  var silent = false
  /// The server refuses with this error.
  var refusal: (code: Int, name: String)?
  var badToken = false
  /// The client refuses the certificate with this alert.
  var rejection: UInt8?
}

/// One QUIC connection with real packet protection. No packet gets lost.
struct QUICSession {
  static let version1: UInt32 = 1
  static let version2: UInt32 = 0x6b33_43cf
  static let datagramSize = 1200

  enum Level: Int { case initial, early, handshake, application
    /// Packets with early data and later ones share their numbers.
    var space: Int { self == .initial ? 0 : self == .handshake ? 1 : 2 }
  }

  private struct Keys {
    enum Header { case aes(BlockCipher), chacha([UInt8]) }
    var sealer: Sealer
    var iv: [UInt8]
    let header: Header
  }

  /// What one side has ready for the application level.
  enum Item {
    case frame([UInt8])
    case stream(Int, [UInt8], end: Bool)
  }

  var out: ConversationBuilder
  let options: QUICOptions
  private var version: UInt32
  private let host: String
  private var keys: [[Keys?]] = Array(repeating: [nil, nil], count: 4)
  private var secrets = [[UInt8](), [UInt8]()]
  private var phase = false
  private var spin = false
  private var speaker = false
  /// The next packet number, the first one that counts, and whether an answer is due.
  private var next = [[0, 0], [0, 0], [0, 0]]
  private var lowest = [[0, 0], [0, 0], [0, 0]]
  private var owed = [[false, false], [false, false], [false, false]]
  private var cryptoOffset = [[0, 0], [0, 0], [0, 0], [0, 0]]
  private var clientID = [UInt8]()
  private var serverID = [UInt8]()
  private var originalID = [UInt8]()
  private var retryID: [UInt8]?
  private var token = [UInt8]()
  private var resetToken = [UInt8]()
  private var transcript = [UInt8]()
  private var clientRandom = [UInt8]()
  private var fields = [String: String]()
  var queues: [[Item]] = [[], []]
  private var sent: [[Int: Int]] = [[:], [:]]
  private var total = [0, 0]
  private var limit = [0, 15_728_640]
  private var streamLimit: [[Int: Int]] = [[:], [:]]
  private var round = 10
  private(set) var isOpen = false
  private var requests = 0
  private var requestLimit = 0
  /// The last sequence number of the connection IDs of each side.
  private var identifiers = [0, 0]

  init(_ out: ConversationBuilder, _ options: QUICOptions) {
    self.out = out
    self.options = options
    version = options.negotiatesVersion ? Self.version2 : options.version
    host = out.site ?? "host-\(self.out.number(1..<200)).example.test"
    limit[0] = options.data
    requestLimit = options.streams
  }

  // MARK: Keys

  private var hash: HashKind { options.suite.hash }
  private var prefix: String { version == Self.version2 ? "quicv2" : "quic" }

  private func makeKeys(_ secret: [UInt8], _ suite: CipherSuite) -> Keys {
    let hash = suite.hash
    let key = hash.expand(secret, "\(prefix) key", count: suite.cipher.keySize)
    let header = hash.expand(secret, "\(prefix) hp", count: suite.cipher.keySize)
    let isChaCha = suite.id == CipherSuite.chacha.id
    return Keys(
      sealer: Sealer(isChaCha ? .chacha : .gcm, key: key), iv: hash.expand(secret, "\(prefix) iv", count: 12),
      header: isChaCha ? .chacha(header) : .aes(BlockCipher(header)))
  }

  /// Everyone can derive the first keys from the first connection ID.
  private mutating func deriveInitial(_ identifier: [UInt8]) {
    let salt: [UInt8] =
      version == Self.version2
      ? [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9]
      : [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a]
    let secret = HashKind.sha256.hmac(salt, identifier)
    for (side, label) in ["client in", "server in"].enumerated() {
      keys[Level.initial.rawValue][side] = makeKeys(HashKind.sha256.expand(secret, label, count: 32), .aes128)
    }
  }

  private mutating func log(_ label: String, _ secret: [UInt8]) {
    out.logKey("\(label) \(hex(clientRandom)) \(hex(secret))")
  }

  /// Both sides move on to the next keys. The header keys stay.
  mutating func updateKeys() {
    for side in 0..<2 {
      secrets[side] = hash.expand(secrets[side], "\(prefix) ku", count: hash.size)
      let new = makeKeys(secrets[side], options.suite)
      keys[Level.application.rawValue][side]!.sealer = new.sealer
      keys[Level.application.rawValue][side]!.iv = new.iv
    }
    phase.toggle()
    out.cover("key-update")
  }

  // MARK: Packets

  private func overhead(_ server: Bool, _ level: Level) -> Int {
    if level == .application { return 1 + (server ? clientID : serverID).count + 2 + 16 }
    let base = 1 + 4 + 1 + (server ? clientID : destination).count + 1 + (server ? serverID : clientID).count + 2 + 2 + 16
    return base + (level != .initial ? 0 : server ? 1 : varint(token.count).count + token.count)
  }
  /// Before the server answers, the client addresses an ID of its own choice.
  private var destination: [UInt8] { serverID.isEmpty ? originalID : serverID }

  private mutating func packet(_ server: Bool, _ level: Level, _ frames: [UInt8]) throws -> [UInt8] {
    let side = server ? 1 : 0
    let number = next[level.space][side]
    next[level.space][side] += 1
    // The sample for the header needs four bytes after the start of the number.
    let frames = frames + Array(repeating: 0, count: max(0, 2 - frames.count))
    var head: [UInt8]
    if level == .application {
      // The client inverts the bit that comes back, so that it changes once in a round trip.
      if !server && speaker { spin.toggle() }
      if spin { out.cover("header.spin") }
      head = [0x41 | (spin ? 0x20 : 0) | (phase ? 4 : 0)] + (server ? clientID : serverID)
      out.cover("packet.1-rtt")
    } else {
      let type: UInt8 = [0, 1, 2][level.rawValue]
      head = [0xc1 | (version == Self.version2 ? type + 1 : type) << 4] + be(version)
      head += vector8(server ? clientID : destination) + vector8(server ? serverID : clientID)
      if level == .initial { head += server ? [0] : varint(token.count) + token }
      head += be(UInt16(frames.count + 18) | 0x4000)
      out.cover(["packet.initial", "packet.0-rtt", "packet.handshake"][level.rawValue])
    }
    let start = head.count
    head += be(UInt16(truncatingIfNeeded: number))
    let keys = self.keys[level.rawValue][side]!
    let count = be(UInt64(number))
    let nonce = keys.iv.indices.map { $0 < 4 ? keys.iv[$0] : keys.iv[$0] ^ count[$0 - 4] }
    var bytes = head + (try keys.sealer.seal(frames, nonce: nonce, authenticating: head))
    var sample = Array(bytes[start + 4..<start + 20])
    switch keys.header {
    case .aes(let cipher): cipher.encrypt(&sample)
    case .chacha(let key): sample = chachaMask(key, sample: sample)
    }
    bytes[0] ^= sample[0] & (level == .application ? 0x1f : 0x0f)
    for place in 0..<2 { bytes[start + place] ^= sample[place + 1] }
    return bytes
  }

  /// Acknowledges everything that the other side has sent so far.
  private mutating func acknowledgment(_ server: Bool, _ space: Int) -> [UInt8] {
    let peer = server ? 0 : 1
    guard owed[space][peer] else { return [] }
    owed[space][peer] = false
    out.cover("frame.ACK")
    let largest = next[space][peer] - 1
    return [2] + varint(largest) + varint(Int(out.number(1..<60))) + [0] + varint(largest - lowest[space][peer])
  }

  /// A pause before the next packet.
  private var quiet: UInt64 = 0

  private mutating func ship(_ server: Bool, _ bytes: [UInt8], pause: UInt64) {
    let pause = pause + quiet
    quiet = 0
    if server { out.server(Content(bytes), pause: pause) } else { out.client(Content(bytes), pause: pause) }
    speaker = server
  }

  /// Sends handshake data and frames of several levels in as few datagrams as possible.
  private mutating func transmit(
    _ server: Bool, _ items: [(level: Level, crypto: [UInt8], frames: [UInt8])], pause: UInt64 = 0
  ) throws {
    var pause = pause
    let side = server ? 1 : 0
    var parts: [(level: Level, frames: [UInt8], asks: Bool)] = []
    var used = 0
    func finish() throws {
      guard !parts.isEmpty else { return }
      // Datagrams with Initial packets fill up, so that the path proves its size.
      if parts[0].level == .initial, !server || parts.contains(where: \.asks) {
        let missing = Self.datagramSize - used
        parts[parts.count - 1].frames += Array(repeating: 0, count: max(0, missing))
        if missing > 0 { out.cover("frame.PADDING") }
      }
      if parts.count > 1 { out.cover("packet.coalesced") }
      var bytes = [UInt8]()
      for part in parts {
        bytes += try packet(server, part.level, part.frames)
        if part.asks { owed[part.level.space][side] = true }
      }
      ship(server, bytes, pause: pause)
      pause = 0
      parts = []
      used = 0
    }
    func room(_ level: Level) throws -> Int {
      if parts.last?.level != level {
        let cost = overhead(server, level)
        if used + cost + 60 > Self.datagramSize { try finish() }
        let start = level == .early ? [] : acknowledgment(server, level.space)
        parts.append((level, start, false))
        used += cost + start.count
      }
      return Self.datagramSize - used
    }
    func add(_ bytes: [UInt8], asks: Bool) {
      parts[parts.count - 1].frames += bytes
      if asks { parts[parts.count - 1].asks = true }
      used += bytes.count
    }
    for item in items {
      var place = 0
      while place < item.crypto.count {
        var space = try room(item.level) - 8
        if space < 40 {
          try finish()
          space = try room(item.level) - 8
        }
        let size = min(space, item.crypto.count - place)
        let offset = cryptoOffset[item.level.rawValue][side]
        add([6] + varint(offset) + sized(Array(item.crypto[place..<place + size])), asks: true)
        cryptoOffset[item.level.rawValue][side] += size
        place += size
        out.cover("frame.CRYPTO")
      }
      if !item.frames.isEmpty || item.crypto.isEmpty {
        if try room(item.level) < item.frames.count {
          try finish()
          _ = try room(item.level)
        }
        let isClose = item.frames.first == 0x1c || item.frames.first == 0x1d
        add(item.frames, asks: !item.frames.isEmpty && !isClose)
      }
    }
    try finish()
  }

  // MARK: Streams

  mutating func queue(_ server: Bool, _ frame: [UInt8], _ name: String) {
    queues[server ? 1 : 0].append(.frame(frame))
    out.cover("frame.\(name)")
  }
  mutating func write(_ server: Bool, _ stream: Int, _ bytes: [UInt8], end: Bool = false) {
    queues[server ? 1 : 0].append(.stream(stream, bytes, end: end))
  }

  private func allowance(_ side: Int, _ stream: Int) -> Int { streamLimit[side][stream] ?? (side == 0 ? options.streamData : 6_291_456) }

  /// Sends all that one side has queued. The other side acknowledges in growing steps.
  mutating func flush(_ server: Bool, level: Level = .application, pause: UInt64 = 0) throws {
    let side = server ? 1 : 0
    var pause = pause
    var count = 0
    let capacity = Self.datagramSize - overhead(server, level)
    var items = queues[side][...]
    queues[side] = []
    var place = 0
    while !items.isEmpty {
      var payload = level == .early ? [] : acknowledgment(server, 2)
      var blocked: (server: [UInt8], peer: [UInt8])?
      filling: while let item = items.first {
        switch item {
        case .frame(let bytes):
          if payload.count + bytes.count > capacity { break filling }
          payload += bytes
          items.removeFirst()
        case .stream(let stream, let bytes, let end):
          let offset = sent[side][stream] ?? 0
          let space = capacity - payload.count - 1 - varint(stream).count - varint(offset).count - 2
          if space < 20 { break filling }
          var size = min(space, bytes.count - place)
          let credit = min(limit[side] - total[side], allowance(side, stream) - offset)
          if size > 0 && credit == 0 {
            // The sender says why it stops, and the receiver opens the window again.
            if limit[side] == total[side] {
              let more = limit[side] + (server ? 15_728_640 : options.data)
              blocked = ([0x14] + varint(limit[side]), [0x10] + varint(more))
              limit[side] = more
              out.cover("frame.DATA_BLOCKED", "frame.MAX_DATA")
            } else {
              let more = offset + (server ? 6_291_456 : options.streamData)
              blocked = ([0x15] + varint(stream) + varint(offset), [0x11] + varint(stream) + varint(more))
              streamLimit[side][stream] = more
              out.cover("frame.STREAM_DATA_BLOCKED", "frame.MAX_STREAM_DATA")
            }
            break filling
          }
          size = min(size, credit)
          let isLast = place + size == bytes.count
          let type: UInt8 = 0x0a | (offset > 0 ? 4 : 0) | (isLast && end ? 1 : 0)
          payload += [type] + varint(stream) + (offset > 0 ? varint(offset) : []) + be(UInt16(size) | 0x4000)
          payload += bytes[place..<place + size]
          out.cover("frame.STREAM")
          sent[side][stream] = offset + size
          total[side] += size
          place += size
          if isLast {
            items.removeFirst()
            place = 0
          }
        }
      }
      if let blocked {
        if payload.count + blocked.server.count > capacity {
          try emit(server, level, payload, &pause)
          payload = []
        }
        try emit(server, level, payload + blocked.server, &pause)
        try emit(!server, .application, acknowledgment(!server, 2) + blocked.peer, &pause)
        continue
      }
      try emit(server, level, payload, &pause)
      count += 1
      if count == round && !items.isEmpty {
        count = 0
        round = min(round * 2, 512)
        if level == .application { try acknowledge(!server) }
      }
    }
    // The receiver raises the limit before half of it is gone.
    if server && limit[1] - total[1] < 7_864_320 {
      limit[1] = total[1] + 15_728_640
      queue(false, [0x10] + varint(limit[1]), "MAX_DATA")
    }
  }

  private mutating func emit(_ server: Bool, _ level: Level, _ payload: [UInt8], _ pause: inout UInt64) throws {
    ship(server, try packet(server, level, payload), pause: pause)
    owed[level.space][server ? 1 : 0] = true
    pause = 0
  }

  /// A packet with nothing but an acknowledgment, which asks for none in return.
  mutating func acknowledge(_ server: Bool) throws {
    let frame = acknowledgment(server, 2)
    guard !frame.isEmpty else { return }
    ship(server, try packet(server, .application, frame), pause: 0)
  }

  /// Early data again after the server has refused it.
  private mutating func rewind() {
    sent[0] = [:]
    total[0] = 0
  }

  // MARK: Handshake

  private func parameter(_ id: Int, _ value: [UInt8]) -> [UInt8] { varint(id) + sized(value) }

  private static let parameterNames: [Int: String] = [
    0: "original_destination_connection_id", 1: "max_idle_timeout", 2: "stateless_reset_token",
    3: "max_udp_payload_size", 4: "initial_max_data", 5: "initial_max_stream_data_bidi_local",
    6: "initial_max_stream_data_bidi_remote", 7: "initial_max_stream_data_uni", 8: "initial_max_streams_bidi",
    9: "initial_max_streams_uni", 10: "ack_delay_exponent", 11: "max_ack_delay", 12: "disable_active_migration",
    13: "preferred_address", 14: "active_connection_id_limit", 15: "initial_source_connection_id",
    16: "retry_source_connection_id", 17: "version_information", 32: "max_datagram_frame_size",
    0x2ab2: "grease_quic_bit", 27 + 31 * 5: "reserved",
  ]

  private mutating func parameters(server: Bool) -> [UInt8] {
    var list: [(Int, [UInt8])]
    let versions = be(version) + be(version) + (server || version == Self.version2 ? [] : be(Self.version2))
    if server {
      list = [
        (0, originalID), (1, varint(30000)), (2, resetToken), (3, varint(1472)), (4, varint(options.data)),
        (5, varint(options.streamData)), (6, varint(options.streamData)), (7, varint(options.streamData)),
        (8, varint(options.streams)), (9, varint(100)), (10, varint(3)), (11, varint(25)), (12, []),
        (14, varint(4)), (15, serverID), (17, versions),
      ]
      if let retryID { list.append((16, retryID)) }
      if options.canMove { list.removeAll { $0.0 == 12 } }
      if options.preferredAddress {
        let addresses: [UInt8] = [198, 18, 0, 5] + be(UInt16(443)) + [0x20, 1, 0xd, 0xb8] + Array(repeating: 0, count: 11) + [5] + be(UInt16(443))
        list.removeAll { $0.0 == 12 }
        identifiers[1] = 1
        list.append((13, addresses + vector8(out.rng.bytes(8)) + out.rng.bytes(16)))
      }
    } else {
      list = [
        (1, varint(30000)), (3, varint(1472)), (4, varint(limit[1])), (5, varint(6_291_456)),
        (6, varint(6_291_456)), (7, varint(6_291_456)), (8, varint(100)), (9, varint(103)),
        (15, clientID), (17, versions), (0x2ab2, []), (27 + 31 * 5, out.rng.bytes(4)),
      ]
      if options.badParameter { list.append((10, varint(21))) }
      if !clientID.isEmpty { list.append((14, varint(4))) }
    }
    if options.datagrams { list.append((32, varint(65536))) }
    for (id, _) in list { out.cover("parameter.\(Self.parameterNames[id]!)") }
    return list.flatMap { parameter($0.0, $0.1) }
  }

  private static func ext(_ id: UInt16, _ body: [UInt8]) -> [UInt8] { be(id) + vector16(body) }
  private static func message(_ type: UInt8, _ body: [UInt8]) -> [UInt8] { [type] + vector24(body) }

  private mutating func hello(
    _ shares: [(KeyGroup, [UInt8])], parameters: [UInt8], cookie: [UInt8]? = nil, ticket: [UInt8]? = nil
  ) -> [UInt8] {
    let suites: [CipherSuite] = [.aes128, .aes256, .chacha]
    var groups: [KeyGroup] = [.x25519, .p256, .p384]
    if options.group == .hybrid { groups.insert(.hybrid, at: 0) }
    var list: [(UInt16, [UInt8])] = [
      (0, vector16([0] + vector16(Array(host.utf8)))), (10, vector16(groups.flatMap { be($0.rawValue) })),
      (13, vector16([4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1])),
      (16, vector16(vector8(Array(options.alpn.utf8)))),
      (51, vector16(shares.flatMap { be($0.0.rawValue) + vector16($0.1) })), (45, [1, 1]), (43, [2, 3, 4]),
      (57, parameters),
    ]
    if let cookie { list.append((44, vector16(cookie))) }
    if options.early != nil && cookie == nil { list.append((42, [])) }
    if let ticket {
      // The proof that the client knows the key covers all bytes before it.
      let age = be(UInt32(truncatingIfNeeded: out.rng.next()))
      let binder = Array(repeating: UInt8(0), count: hash.size)
      list.append((41, vector16(vector16(ticket) + age) + vector16(vector8(binder))))
    }
    if fields["ja3"] == nil {
      func plain(_ values: [UInt16]) -> String { values.map(String.init).joined(separator: "-") }
      fields["ja3"] = Fingerprint.md5(
        "771,\(plain(suites.map(\.id))),\(plain(list.map(\.0))),\(plain(groups.map(\.rawValue))),")
    }
    let body =
      [3, 3] + clientRandom + [0] + vector16(suites.flatMap { be($0.id) }) + [1, 0]
      + vector16(list.flatMap { Self.ext($0.0, $0.1) })
    return Self.message(1, body)
  }

  /// The server's certificate, which only the secrets show.
  private var hidden = [String: String]()

  private mutating func expect(_ outcome: ExpectedTransaction.Outcome, _ error: String? = nil, answered: Bool = true) {
    let name = version == Self.version2 ? "QUIC v2" : "QUIC v1"
    fields["version"] = name
    fields["server_name"] = host
    fields["next_protocol"] = options.alpn
    if outcome == .ok { fields["cipher"] = options.suite.name }
    let response = error ?? ([name, options.alpn] + (outcome == .ok ? [options.suite.name] : [])).joined(separator: ", ")
    let clear = ExpectedTransaction("quic", request: host, response: answered ? response : nil, outcome, fields: fields)
    var opened = clear
    opened.fields?.merge(hidden) { $1 }
    if let alert = options.rejection, outcome == .ok {
      (opened.outcome, opened.response) = (.error, [42: "bad_certificate"][alert])
    }
    out.expect(clear, opened: opened)
  }

  static func close(_ code: Int, frame: Int? = 0, _ reason: String = "") -> [UInt8] {
    [frame == nil ? 0x1d : 0x1c] + varint(code) + (frame.map(varint) ?? []) + sized(Array(reason.utf8))
  }

  /// Runs the handshake. `early` fills the client's queue before the server has answered.
  mutating func connect(early: (inout Self) throws -> Void = { _ in }, greeting: (inout Self) throws -> Void = { _ in }) throws {
    clientRandom = out.rng.bytes(32)
    originalID = out.rng.bytes(8)
    clientID = out.rng.bytes(options.clientID)
    deriveInitial(originalID)
    let zeros = Array(repeating: UInt8(0), count: hash.size)
    let psk = options.resumes ? out.rng.bytes(hash.size) : zeros
    let earlySecret = hash.hmac(zeros, psk)
    let firstGroup = options.helloRetry ? .x25519 : options.group
    let share = firstGroup.share(server: false, &out.rng)
    var secretSize = share.secret
    var shares = [(firstGroup, share.bytes)]
    if firstGroup == .hybrid { shares.append((.x25519, Array(share.bytes.suffix(32)))) }
    func makeHello() -> [UInt8] {
      var hello = self.hello(
        shares, parameters: parameters(server: false), ticket: options.resumes ? out.rng.bytes(180) : nil)
      if options.resumes {
        let key = hash.expand(hash.derive(earlySecret, "res binder", []), "finished", count: hash.size)
        let digest = hash.digest(Array(hello.dropLast(hash.size + 3)))
        hello = hello.dropLast(hash.size) + hash.hmac(key, digest)
      }
      return hello
    }
    if options.badToken { token = out.rng.bytes(64) }
    var hello = makeHello()
    try transmit(false, [(.initial, hello, [])])

    if options.silent {
      // The client tries again with doubled pauses.
      for number in 0..<2 {
        cryptoOffset[0][0] = 0
        try transmit(false, [(.initial, hello, [])], pause: 1_000_000 << number)
      }
      out.cover("handshake.unanswered", "loss.probe")
      return expect(.unanswered, answered: false)
    }
    if options.negotiatesVersion {
      // Both IDs change places, and the versions follow. The reserved one must be ignored.
      let versions = be(Self.version1) + be(UInt32(0x1a2a_3a4a))
      ship(true, [0xc0 | UInt8(out.number(0..<64))] + be(UInt32(0)) + vector8(clientID) + vector8(originalID) + versions, pause: 0)
      out.cover("packet.version-negotiation")
      version = Self.version1
      originalID = out.rng.bytes(8)
      clientRandom = out.rng.bytes(32)
      deriveInitial(originalID)
      (next, lowest) = ([[0, 0], [0, 0], [0, 0]], [[0, 0], [0, 0], [0, 0]])
      owed[0] = [false, false]
      cryptoOffset[0] = [0, 0]
      hello = makeHello()
      try transmit(false, [(.initial, hello, [])])
    }
    if options.retry {
      let new = out.rng.bytes(8)
      token = out.rng.bytes(64)
      let type: UInt8 = version == Self.version2 ? 0 : 3
      let bytes = [0xc0 | type << 4 | UInt8(out.number(0..<16))] + be(version) + vector8(clientID) + vector8(new) + token
      let key: [UInt8]
      let nonce: [UInt8]
      if version == Self.version2 {
        key = [0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92]
        nonce = [0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a]
      } else {
        key = [0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e]
        nonce = [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb]
      }
      let tag = try Sealer(.gcm, key: key).seal([], nonce: nonce, authenticating: vector8(originalID) + bytes)
      ship(true, bytes + tag, pause: 0)
      out.cover("packet.retry")
      retryID = new
      serverID = new
      deriveInitial(new)
      // The server has not kept the first packets.
      lowest[0][0] = next[0][0]
      owed[0][0] = false
      cryptoOffset[0][0] = 0
      try transmit(false, [(.initial, hello, [])])
    }
    serverID = out.rng.bytes(8)
    resetToken = out.rng.bytes(16)
    if let refusal = options.refusal {
      try transmit(true, [(.initial, [], Self.close(refusal.code, frame: options.badToken ? 0 : 6))])
      out.cover("frame.CONNECTION_CLOSE", refusal.code >= 0x100 ? "alert.\(refusal.name)" : "close.\(refusal.name)")
      if refusal.code >= 0x100 { out.cover("close.CRYPTO_ERROR") }
      return expect(.error, refusal.name)
    }
    transcript = hello
    if let accepted = options.early {
      let secret = hash.derive(earlySecret, "c e traffic", transcript)
      log("CLIENT_EARLY_TRAFFIC_SECRET", secret)
      keys[Level.early.rawValue][0] = makeKeys(secret, options.suite)
      // The client does not know the new ID of the server yet.
      let new = serverID
      serverID = []
      try early(&self)
      let again = queues[0]
      try flush(false, level: .early)
      serverID = new
      out.cover(accepted ? "early-data.accepted" : "early-data.rejected")
      if !accepted {
        rewind()
        queues[0] = again
        lowest[2][0] = next[2][0]
        owed[2][0] = false
      }
    }
    if options.helloRetry {
      transcript = [254, 0, 0, UInt8(hash.size)] + hash.digest(transcript)
      let cookie = out.rng.bytes(48)
      let random = HashKind.sha256.digest(Array("HelloRetryRequest".utf8))
      let request = Self.message(
        2, [3, 3] + random + [0] + be(options.suite.id) + [0]
          + vector16(Self.ext(51, be(options.group.rawValue)) + Self.ext(44, vector16(cookie)) + Self.ext(43, [3, 4])))
      transcript += request
      try transmit(true, [(.initial, request, [])])
      let new = options.group.share(server: false, &out.rng)
      secretSize = new.secret
      let known = fields
      let second = self.hello([(options.group, new.bytes)], parameters: parameters(server: false), cookie: cookie)
      fields = known
      transcript += second
      try transmit(false, [(.initial, second, [])])
      out.cover("handshake.hello-retry")
    }
    var selected: [(UInt16, [UInt8])] = [
      (43, [3, 4]), (51, be(options.group.rawValue) + vector16(options.group.share(server: true, &out.rng).bytes)),
    ]
    if options.resumes { selected.append((41, [0, 0])) }
    let answer = Self.message(
      2, [3, 3] + out.rng.bytes(32) + [0] + be(options.suite.id) + [0]
        + vector16(selected.flatMap { Self.ext($0.0, $0.1) }))
    fields["ja3s"] = Fingerprint.md5("771,\(options.suite.id),\(selected.map { String($0.0) }.joined(separator: "-"))")
    transcript += answer
    let shared = out.rng.bytes(secretSize)
    let handshake = hash.hmac(hash.derive(earlySecret, "derived", []), shared)
    let traffic = [hash.derive(handshake, "c hs traffic", transcript), hash.derive(handshake, "s hs traffic", transcript)]
    log("CLIENT_HANDSHAKE_TRAFFIC_SECRET", traffic[0])
    log("SERVER_HANDSHAKE_TRAFFIC_SECRET", traffic[1])
    for side in 0..<2 { keys[Level.handshake.rawValue][side] = makeKeys(traffic[side], options.suite) }
    func finished(_ side: Int) -> [UInt8] {
      Self.message(20, hash.hmac(hash.expand(traffic[side], "finished", count: hash.size), hash.digest(transcript)))
    }
    var flight = Self.message(
      8, vector16(
        Self.ext(16, vector16(vector8(Array(options.alpn.utf8)))) + Self.ext(57, parameters(server: true))
          + (options.early == true ? Self.ext(42, []) : [])))
    if options.clientCertificate { flight += Self.message(13, [0] + vector16(Self.ext(13, vector16([4, 3, 8, 4])))) }
    if !options.resumes {
      // A server keeps its certificates, so they follow from its name.
      var rng = FixtureRandom(seed: host.utf8.reduce(0xcbf2_9ce4_8422_2325) { ($0 ^ UInt64($1)) &* 0x100_0000_01b3 })
      var leaf = Certificate(subject: host, issuer: "Bench Issuing CA 1", key: options.key)
      leaf.names = [.dns(host)]
      var parent = Certificate(subject: "Bench Issuing CA 1", issuer: "Bench Root CA", key: options.key)
      parent.authority = true
      let chain = [leaf.encoded(&rng), parent.encoded(&rng)]
      hidden = [
        "certificate": hex(Fingerprint.sha256(chain[0])), "subject": "CN=\(host)", "issuer": "CN=\(leaf.issuer)",
      ]
      var extra = [UInt8]()
      if options.stapled {
        let (bytes, truth) = Certificate.staple(chain, issuer: leaf.issuer, &out.rng)
        extra = Self.ext(5, [1] + vector24(bytes))
        hidden["ocsp"] = truth
        out.cover("certificate.ocsp-stapling")
      }
      flight += Self.message(
        11, [0] + vector24(chain.enumerated().flatMap { vector24($1) + vector16($0 == 0 ? extra : []) }))
      let scheme: [UInt8] = options.key == .p256 ? [4, 3] : [8, 4]
      flight += Self.message(15, scheme + vector16(Certificate.signature(options.key, &out.rng)))
    }
    transcript += flight
    let end = finished(1)
    transcript += end
    let master = hash.hmac(hash.derive(handshake, "derived", []), zeros)
    secrets = [hash.derive(master, "c ap traffic", transcript), hash.derive(master, "s ap traffic", transcript)]
    for side in 0..<2 { keys[Level.application.rawValue][side] = makeKeys(secrets[side], options.suite) }
    out.cover(
      "keys." + [0x1301: "aes-128-gcm", 0x1302: "aes-256-gcm", 0x1303: "chacha20"][Int(options.suite.id)]!,
      options.group.behaviour, options.resumes ? "handshake.resumed" : "handshake.full")
    if version == Self.version2 { out.cover("version.2") }
    try transmit(true, [(.initial, answer, []), (.handshake, flight + end, [])])
    expect(.ok)

    if let alert = options.rejection {
      try transmit(false, [(.initial, [], []), (.handshake, [], Self.close(0x100 + Int(alert), frame: 6))])
      out.cover("close.CRYPTO_ERROR", "alert.bad_certificate", "frame.CONNECTION_CLOSE")
      return
    }
    log("CLIENT_TRAFFIC_SECRET_0", secrets[0])
    log("SERVER_TRAFFIC_SECRET_0", secrets[1])
    // The server may already use the last keys, although it does not know the client yet.
    try greeting(&self)
    try flush(true)
    var reply = [UInt8]()
    if options.clientCertificate {
      var certificate = Certificate(subject: "bench-user", issuer: "Bench Client CA", key: .p256)
      certificate.names = []
      let own = Self.message(11, [0] + vector24(vector24(certificate.encoded(&out.rng)) + [0, 0]))
      let proof = Self.message(15, [4, 3] + vector16(Certificate.signature(.p256, &out.rng)))
      transcript += own + proof
      reply += own + proof
      out.cover("certificate.client")
    }
    reply += finished(0)
    try transmit(false, [(.initial, [], []), (.handshake, reply, [])])
    isOpen = true
  }

  /// What the server sends once it knows the client: the end of the handshake, a ticket and a token.
  mutating func confirm() throws {
    let ticket = Self.message(
      4, be(UInt32(7200)) + out.rng.bytes(4) + [1, 0] + vector16(out.rng.bytes(180))
        + vector16(Self.ext(42, be(UInt32.max))))
    try transmit(true, [(.handshake, [], []), (.application, ticket, [0x1e, 7] + sized(out.rng.bytes(32)))])
    out.cover("frame.HANDSHAKE_DONE", "frame.NEW_TOKEN", "ticket.new")
  }

  mutating func newIdentifier(_ server: Bool) -> [UInt8] {
    identifiers[server ? 1 : 0] += 1
    let new = out.rng.bytes(8)
    queue(server, [0x18] + varint(identifiers[server ? 1 : 0]) + [0] + vector8(new) + out.rng.bytes(16), "NEW_CONNECTION_ID")
    return new
  }
  /// The client goes on with another ID of the server.
  mutating func change(to identifier: [UInt8], from number: Int) {
    serverID = identifier
    queue(false, [0x19] + varint(number), "RETIRE_CONNECTION_ID")
  }

  /// The server goes on with another ID of the client.
  mutating func change(client identifier: [UInt8], from number: Int) {
    clientID = identifier
    queue(true, [0x19] + varint(number), "RETIRE_CONNECTION_ID")
  }
  /// The next packet of the client comes from another port.
  mutating func move(pause: UInt64) throws {
    out.conversation.movesAt = out.conversation.messages.count
    quiet = pause
  }

  /// A frame in a datagram of full size, to see that the path carries it.
  mutating func probe(_ server: Bool, _ frame: [UInt8], _ name: String) throws {
    var payload = acknowledgment(server, 2) + frame
    payload += Array(repeating: 0, count: Self.datagramSize - overhead(server, .application) - payload.count)
    var pause: UInt64 = 0
    try emit(server, .application, payload, &pause)
    out.cover("frame.\(name)", "frame.PADDING")
  }

  mutating func reset(_ server: Bool, _ stream: Int, _ code: Int) {
    let size = sent[server ? 1 : 0][stream] ?? 0
    queue(server, [4] + varint(stream) + varint(code) + varint(size), "RESET_STREAM")
  }
  mutating func stop(_ server: Bool, _ stream: Int, _ code: Int) {
    queue(server, [5] + varint(stream) + varint(code), "STOP_SENDING")
  }
  func size(_ server: Bool, _ stream: Int) -> Int { sent[server ? 1 : 0][stream] ?? 0 }

  /// The next stream for a request. The server raises the limit once the client has reached it.
  mutating func open() throws -> Int {
    if requests == requestLimit {
      queue(false, [0x16] + varint(requestLimit), "STREAMS_BLOCKED")
      try flush(false)
      requestLimit += options.streams
      queue(true, [0x12] + varint(requestLimit), "MAX_STREAMS")
      try flush(true)
    }
    requests += 1
    return 4 * (requests - 1)
  }

  mutating func end(_ server: Bool, _ code: Int, frame: Int? = 0, _ reason: String = "") throws {
    let bytes = acknowledgment(server, 2) + Self.close(code, frame: frame, reason)
    ship(server, try packet(server, .application, bytes), pause: 0)
    out.cover("frame.CONNECTION_CLOSE")
  }

  /// A server that has lost its memory knows only the token of the connection.
  mutating func forget() {
    ship(true, [0x40 | UInt8(out.number(0..<64))] + out.rng.bytes(24) + resetToken, pause: 0)
    out.cover("packet.stateless-reset")
  }
}
