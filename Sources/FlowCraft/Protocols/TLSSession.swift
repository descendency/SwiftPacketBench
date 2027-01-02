import PacketCraft

/// Cipher suites with the parts that decide their messages.
struct CipherSuite: Sendable {
  enum Exchange: Sendable { case any, rsa, dhe, ecdhe, psk }
  enum Cipher: Sendable {
    case aes128GCM, aes256GCM, chacha
    case ccm(tag: Int), cbc(key: Int, OldTLS.Hash), triple(OldTLS.Hash), stream(OldTLS.Hash)

    var keySize: Int {
      switch self {
      case .aes128GCM, .ccm, .stream: 16
      case .aes256GCM, .chacha: 32
      case .cbc(let size, _): size
      case .triple: 24
      }
    }
    /// The size of the secret part of the nonce, or of the first initialization vector.
    var ivSize: Int {
      switch self {
      case .aes128GCM, .aes256GCM, .ccm: 4
      case .chacha: 12
      case .cbc: 16
      case .triple: 8
      case .stream: 0
      }
    }
    /// The hash of the code that follows the text.
    var code: OldTLS.Hash? {
      switch self {
      case .cbc(_, let hash), .triple(let hash), .stream(let hash): hash
      default: nil
      }
    }
    var isChained: Bool { code != nil && ivSize > 0 }
  }
  let id: UInt16
  let name: String
  let exchange: Exchange
  let cipher: Cipher
  var hash = HashKind.sha256
  let behaviour: String

  init(
    _ id: UInt16, _ name: String, _ exchange: Exchange, _ cipher: Cipher, _ behaviour: String,
    hash: HashKind = .sha256
  ) {
    self.id = id
    self.name = name
    self.exchange = exchange
    self.cipher = cipher
    self.behaviour = "cipher.\(behaviour)"
    self.hash = hash
  }

  static let aes128 = CipherSuite(0x1301, "TLS_AES_128_GCM_SHA256", .any, .aes128GCM, "aes-gcm")
  static let aes256 = CipherSuite(
    0x1302, "TLS_AES_256_GCM_SHA384", .any, .aes256GCM, "aes-gcm", hash: .sha384)
  static let chacha = CipherSuite(0x1303, "TLS_CHACHA20_POLY1305_SHA256", .any, .chacha, "chacha20")
  static let ccm = CipherSuite(0x1304, "TLS_AES_128_CCM_SHA256", .any, .ccm(tag: 16), "aes-ccm")
  static let ccm8 = CipherSuite(
    0xc0ae, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", .ecdhe, .ccm(tag: 8), "aes-ccm")

  static let ecdsa128 = CipherSuite(
    0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", .ecdhe, .aes128GCM, "aes-gcm")
  static let ecdsa256 = CipherSuite(
    0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", .ecdhe, .aes256GCM, "aes-gcm", hash: .sha384)
  static let rsa128 = CipherSuite(
    0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", .ecdhe, .aes128GCM, "aes-gcm")
  static let rsa256 = CipherSuite(
    0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", .ecdhe, .aes256GCM, "aes-gcm", hash: .sha384)
  static let rsaChaCha = CipherSuite(
    0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", .ecdhe, .chacha, "chacha20")
  static let rsaCBC = CipherSuite(
    0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", .ecdhe, .cbc(key: 16, .sha1), "aes-cbc")
  static let rsaCBC384 = CipherSuite(
    0xc028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", .ecdhe, .cbc(key: 32, .sha384), "aes-cbc", hash: .sha384)
  static let dhe = CipherSuite(
    0x009e, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", .dhe, .aes128GCM, "aes-gcm")
  static let keyRSA = CipherSuite(
    0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256", .rsa, .aes128GCM, "aes-gcm")
  static let keyCBC = CipherSuite(
    0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA", .rsa, .cbc(key: 16, .sha1), "aes-cbc")
  static let keyCBC256 = CipherSuite(
    0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256", .rsa, .cbc(key: 16, .sha256), "aes-cbc")
  static let triple = CipherSuite(
    0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", .rsa, .triple(.sha1), "3des")
  static let rc4 = CipherSuite(0x0005, "TLS_RSA_WITH_RC4_128_SHA", .rsa, .stream(.sha1), "rc4")
  static let rc4MD5 = CipherSuite(0x0004, "TLS_RSA_WITH_RC4_128_MD5", .rsa, .stream(.md5), "rc4")
  static let psk = CipherSuite(
    0x00a8, "TLS_PSK_WITH_AES_128_GCM_SHA256", .psk, .aes128GCM, "aes-gcm")

  static let browser: [CipherSuite] = [
    aes128, aes256, chacha, ecdsa128, rsa128, ecdsa256, rsa256, rsaChaCha, rsaCBC, keyRSA, keyCBC,
  ]
}

/// Key agreement groups. The names follow the IANA registry.
enum KeyGroup: UInt16, Sendable {
  case p256 = 23
  case p384 = 24
  case x25519 = 29
  case ffdhe2048 = 256
  case hybrid = 0x11ec

  var behaviour: String {
    switch self {
    case .p256: "group.secp256r1"
    case .p384: "group.secp384r1"
    case .x25519: "group.x25519"
    case .ffdhe2048: "group.ffdhe2048"
    case .hybrid: "group.x25519-mlkem768"
    }
  }

  /// The public value and the size of the shared secret.
  func share(server: Bool, _ rng: inout FixtureRandom) -> (bytes: [UInt8], secret: Int) {
    switch self {
    case .p256: (PublicKey.p256(&rng), 32)
    case .p384: (PublicKey.p384(&rng), 48)
    case .x25519: (rng.bytes(32), 32)
    case .ffdhe2048: (PublicKey.integer(bits: 2048, &rng), 256)
    // An ML-KEM-768 key or ciphertext, then X25519. The coefficients are random.
    case .hybrid: (server ? rng.bytes(1088 + 32) : Self.kemKey(&rng) + rng.bytes(64), 64)
    }
  }

  /// 768 coefficients below 3329, packed two into three bytes.
  static func kemKey(_ rng: inout FixtureRandom) -> [UInt8] {
    var result = [UInt8]()
    for _ in 0..<384 {
      let value = rng.next()
      let a = value % 3329
      let b = (value >> 32) % 3329
      result += [UInt8(a & 255), UInt8(a >> 8 | (b & 15) << 4), UInt8(b >> 4)]
    }
    return result
  }
}

/// What the two sides of one TLS connection do.
struct TLSOptions {
  enum Resumption { case none, session, ticket, psk, pskOnly }
  enum ClientCertificate { case none, sent, missing }
  enum Close { case both, clientOnly, neither }

  var version: UInt16 = 0x0304
  var suite = CipherSuite.aes128
  var group = KeyGroup.x25519
  /// The client first offers a group that the server does not accept.
  var retry = false
  var key = Certificate.Key.p256
  var sendsName = true
  /// Common name patterns such as wildcards. The connection name by default.
  var subject: String?
  var addressCertificate = false
  var selfSigned = false
  var expired = false
  var chain = 1
  var alpn: String? = "h2"
  var resumption = Resumption.none
  var clientCertificate = ClientCertificate.none
  var postHandshakeCertificate = false
  /// Whether the server takes the early data, or nil without any.
  var earlyData: Bool?
  var tickets = 0
  var stapled = false
  var timestamps = false
  var compressedCertificate = false
  var updatesKeys = false
  var renegotiates = false
  var recordLimit: Int?
  var padding = 0
  /// Sizes of the records that carry the ClientHello.
  var helloPieces: [Int] = []
  /// GREASE and the extensions of a browser.
  var browser = true
  var warnsAboutName = false
  /// The client answers the certificate with this alert.
  var rejection: (UInt8, String)?
  /// The server stops after the first message with this alert.
  var refusal: (UInt8, String)?
  /// A fatal alert in place of an answer to the first request.
  var failure: (UInt8, String)?
  var silent = false
  var falseStart = false
  var close = Close.both
  /// Messages to encrypt in place of web requests.
  var script: [Message]?
}

/// One direction of the record layer.
private struct RecordWriter {
  let suite: CipherSuite
  let version: UInt16
  private enum Cipher {
    case sealer(Sealer)
    case ccm(BlockCipher, tag: Int)
    case aes(BlockCipher), triple(TripleDES), stream(RC4)
  }
  private var cipher: Cipher
  /// Of old ciphers, the last block of the record before.
  private var iv: [UInt8]
  private let codeKey: [UInt8]
  private let encryptsFirst: Bool
  private var number: UInt64 = 0

  init(
    _ suite: CipherSuite, version: UInt16, key: [UInt8], iv: [UInt8], codeKey: [UInt8] = [], encryptsFirst: Bool = false
  ) {
    self.suite = suite
    self.version = version
    self.iv = iv
    self.codeKey = codeKey
    self.encryptsFirst = encryptsFirst
    switch suite.cipher {
    case .aes128GCM, .aes256GCM: cipher = .sealer(Sealer(.gcm, key: key))
    case .chacha: cipher = .sealer(Sealer(.chacha, key: key))
    case .ccm(let tag): cipher = .ccm(BlockCipher(key), tag: tag)
    case .cbc: cipher = .aes(BlockCipher(key))
    case .triple: cipher = .triple(TripleDES(key))
    case .stream: cipher = .stream(RC4(key))
    }
  }

  /// A record of a suite with a code of its own.
  private mutating func old(_ type: UInt8, _ plain: [UInt8], _ hash: OldTLS.Hash, _ rng: inout FixtureRandom) -> [UInt8] {
    func code(_ text: [UInt8]) -> [UInt8] {
      // SSL 3.0 leaves out the version.
      let header = be(number) + [type] + (version == 0x0300 ? [] : be(version)) + be(UInt16(text.count))
      return version == 0x0300 ? hash.ssl3(codeKey, header + text) : hash.hmac(codeKey, header + text)
    }
    var text = encryptsFirst ? plain : plain + code(plain)
    let explicit = version >= 0x0302 ? rng.bytes(iv.count) : []
    if !iv.isEmpty {
      // Padding fills the last block with at least one byte. Each byte tells how many follow.
      let rest = iv.count - text.count % iv.count
      text += Array(repeating: UInt8(rest - 1), count: rest)
    }
    let start = explicit.isEmpty ? iv : explicit
    switch cipher {
    case .aes(let block): text = block.chained(text, from: start)
    case .triple(let block): text = block.chained(text, from: start)
    case .stream(var stream):
      text = stream.apply(text)
      cipher = .stream(stream)
    default: break
    }
    iv = text.suffix(iv.count)
    let body = explicit + text
    return [type] + be(version) + vector16(encryptsFirst ? body + code(body) : body)
  }

  mutating func record(
    _ type: UInt8, _ plain: [UInt8], padding: Int, _ rng: inout FixtureRandom
  ) throws -> [UInt8] {
    defer { number += 1 }
    let modern = version == 0x0304
    let inner = modern ? plain + [type] + Array(repeating: 0, count: padding) : plain
    func masked() -> [UInt8] {
      let count = be(number)
      return iv.indices.map { $0 < 4 ? iv[$0] : iv[$0] ^ count[$0 - 4] }
    }
    if let hash = suite.cipher.code { return old(type, plain, hash, &rng) }
    if modern {
      let header = [23, 3, 3] + be(UInt16(inner.count + 16))
      if case .ccm(let block, let tag) = cipher {
        let sealed = block.seal(inner, nonce: masked(), authenticating: header, tag: tag)
        return header + sealed.data + sealed.tag
      }
      guard case .sealer(let sealer) = cipher else { return [] }
      return header + (try sealer.seal(inner, nonce: masked(), authenticating: header))
    }
    let extra = be(number) + [type, 3, 3] + be(UInt16(inner.count))
    if case .ccm(let block, let tag) = cipher {
      let explicit = be(number)
      let sealed = block.seal(inner, nonce: iv + explicit, authenticating: extra, tag: tag)
      return [type, 3, 3] + vector16(explicit + sealed.data + sealed.tag)
    }
    guard case .sealer(let sealer) = cipher else { return [] }
    if sealer.kind == .chacha {
      return [type, 3, 3] + vector16(try sealer.seal(inner, nonce: masked(), authenticating: extra))
    }
    let explicit = be(number)
    return [type, 3, 3]
      + vector16(explicit + (try sealer.seal(inner, nonce: iv + explicit, authenticating: extra)))
  }
}

/// Writes one TLS connection into a conversation.
struct TLSSession {
  private enum Kind {
    static let change: UInt8 = 20
    static let alert: UInt8 = 21
    static let handshake: UInt8 = 22
    static let data: UInt8 = 23
  }

  private let options: TLSOptions
  private let host: String
  private var out: ConversationBuilder
  private var transcript = [UInt8]()
  private var client: RecordWriter?
  private var server: RecordWriter?
  /// Bytes that one side will send together.
  private var pending = [UInt8]()
  private var pendingServer = false
  private var fields = [String: String]()
  private var clientRandom = [UInt8]()
  private var serverRandom = [UInt8]()
  private var sessionID = [UInt8]()
  private var verifyData = (client: [UInt8](), server: [UInt8]())
  private var wantsPause: UInt64 = 0
  private var places = [Int]()

  /// Returns where each message of the script went.
  @discardableResult
  static func write(_ options: TLSOptions, _ out: inout ConversationBuilder) throws -> [Int] {
    var session = TLSSession(options, out)
    if options.version == 0x0304 { try session.modern() } else { try session.classic() }
    session.flush()
    for item in session.asked { session.out.expectInside(item) }
    out = session.out
    return session.places
  }

  private init(_ options: TLSOptions, _ out: ConversationBuilder) {
    self.options = options
    self.out = out
    host = out.site ?? "host-\(self.out.number(1..<200)).example.test"
  }

  // MARK: Records

  private mutating func flush() {
    guard !pending.isEmpty else { return }
    let content = Content(pending)
    if pendingServer {
      out.server(content, pause: wantsPause)
    } else {
      out.client(content, pause: wantsPause)
    }
    pending = []
    wantsPause = 0
  }

  private mutating func send(
    _ fromServer: Bool, _ type: UInt8, _ bytes: [UInt8], pieces: [Int] = []
  ) throws {
    if fromServer != pendingServer { flush() }
    pendingServer = fromServer
    // The limit covers the content type and applies only to protected records.
    let isProtected = fromServer ? server != nil : client != nil
    let limit = isProtected ? options.recordLimit.map { $0 - 1 } ?? 16384 : 16384
    var place = 0
    var pieces = pieces[...]
    while place < bytes.count {
      let size = min(pieces.popFirst() ?? limit, bytes.count - place)
      let part = Array(bytes[place..<place + size])
      place += size
      let padding = min(options.padding, 16384 - size)
      if fromServer, server != nil {
        pending += try server!.record(type, part, padding: padding, &out.rng)
      } else if !fromServer, client != nil {
        pending += try client!.record(type, part, padding: padding, &out.rng)
      } else {
        // The first record of a new client says 1.0 for old middleboxes.
        let first = transcript.isEmpty && !fromServer && options.version > 0x0301
        pending += [type] + be(first ? 0x0301 : min(options.version, 0x0303)) + vector16(part)
      }
    }
  }

  /// Sends a handshake message and adds it to the transcript.
  private mutating func message(
    _ fromServer: Bool, _ type: UInt8, _ body: [UInt8], pieces: [Int] = [], hashed: Bool = true
  ) throws {
    let bytes = [type] + vector24(body)
    try send(fromServer, Kind.handshake, bytes, pieces: pieces)
    if hashed { transcript += bytes }
  }

  private mutating func alert(_ fromServer: Bool, _ code: UInt8, fatal: Bool = true) throws {
    try send(fromServer, Kind.alert, [fatal ? 2 : 1, code])
  }

  private mutating func change(_ fromServer: Bool) throws {
    let writer = (client, server)
    // In TLS 1.3 this message only calms middleboxes, and is never encrypted.
    if options.version == 0x0304 { (client, server) = (nil, nil) }
    try send(fromServer, Kind.change, [1])
    if options.version == 0x0304 { (client, server) = writer }
  }

  /// What the secrets add in TLS 1.3, where the certificates and the chosen protocol are encrypted.
  private var hidden = [String: String]()

  private mutating func expect(_ outcome: ExpectedTransaction.Outcome, _ response: String? = nil) {
    let version = [
      0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2",
    ][Int(options.version)] ?? "TLS 1.2"
    if options.sendsName { fields["server_name"] = host }
    let clear = ExpectedTransaction(
      "tls", request: options.sendsName ? host : version, response: response, outcome, fields: fields)
    var opened = clear
    opened.fields?.merge(hidden) { $1 }
    // The client's alert is encrypted too.
    if options.version == 0x0304, options.rejection != nil, outcome == .ok { opened.outcome = .error }
    out.expect(clear, opened: opened)
  }

  // MARK: ClientHello

  private static let grease: UInt16 = 0x0a0a

  private static func ext(_ id: UInt16, _ body: [UInt8]) -> [UInt8] { be(id) + vector16(body) }

  /// Groups in the order of the client.
  private var groups: [KeyGroup] {
    if options.retry { return [.x25519, options.group] }
    let usual: [KeyGroup] = options.browser ? [.hybrid, .x25519, .p256, .p384] : [.x25519, .p256]
    return [options.group] + usual.filter { $0 != options.group }
  }

  private mutating func hello(
    shares: [(KeyGroup, [UInt8])], cookie: [UInt8]? = nil, ticket: [UInt8]? = nil,
    renegotiation: [UInt8] = []
  ) -> [UInt8] {
    let modern = options.version == 0x0304
    var suites: [CipherSuite]
    if options.version < 0x0303 {
      suites = [.rsaCBC, .keyCBC, .triple, .rc4]
    } else {
      suites = CipherSuite.browser.filter { modern || $0.exchange != .any }
      if !modern { suites.append(.dhe) }
    }
    if !suites.contains(where: { $0.id == options.suite.id }) { suites.insert(options.suite, at: 0) }
    let browser = options.browser && options.version >= 0x0303
    var ids = suites.map(\.id)
    // TLS_EMPTY_RENEGOTIATION_INFO_SCSV, for servers without extensions.
    if options.version < 0x0303 { ids.append(0x00ff) }

    // Identifier and body of each extension. JA3 needs the list again.
    var list: [(UInt16, [UInt8])] = []
    var names: [String] = []
    func add(_ id: UInt16, _ body: [UInt8], _ name: String? = nil) {
      list.append((id, body))
      if let name { names.append("extension.\(name)") }
    }
    let curves = groups
    if options.version > 0x0300 {
      if browser { add(Self.grease, [], "grease") }
      if options.sendsName {
        add(0, vector16([0] + vector16(Array(host.utf8))), "server_name")
      }
      if options.version >= 0x0303 { add(23, [], "extended_master_secret") }
      add(0xff01, vector8(renegotiation), "renegotiation_info")
      let values = (browser ? [Self.grease] : []) + curves.map(\.rawValue)
      add(10, vector16(values.flatMap { be($0) }), "supported_groups")
      add(11, [1, 0], "ec_point_formats")
      if !modern || browser { add(35, modern ? [] : ticket ?? [], "session_ticket") }
      if let alpn = options.alpn {
        let offers = alpn == "h2" ? ["h2", "http/1.1"] : [alpn]
        add(16, vector16(offers.flatMap { vector8(Array($0.utf8)) }), "alpn")
      }
      if options.stapled || browser { add(5, [1, 0, 0, 0, 0], "status_request") }
      if options.version >= 0x0303 {
        let schemes: [UInt16] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0807, 0x0806, 0x0601]
        add(13, vector16(schemes.flatMap { be($0) }), "signature_algorithms")
      }
      if options.timestamps || browser { add(18, [], "signed_certificate_timestamp") }
      if let limit = options.recordLimit { add(28, be(UInt16(limit)), "record_size_limit") }
      if options.suite.cipher.isChained, options.version == 0x0303 { add(22, [], "encrypt_then_mac") }
      if modern {
        if options.postHandshakeCertificate { add(49, [], "post_handshake_auth") }
        var entries = browser ? be(Self.grease) + [0, 1, 0] : []
        for (group, share) in shares { entries += be(group.rawValue) + vector16(share) }
        add(51, vector16(entries), "key_share")
        let modes: [UInt8] = options.resumption == .pskOnly ? [0] : [1]
        add(45, vector8(modes), "psk_key_exchange_modes")
        let versions: [UInt16] = (browser ? [Self.grease] : []) + [0x0304, 0x0303]
        add(43, vector8(versions.flatMap { be($0) }), "supported_versions")
        if let cookie { add(44, vector16(cookie), "cookie") }
        if browser || options.compressedCertificate { add(27, [2, 0, 1], "compress_certificate") }
        if browser {
          // GREASE for Encrypted ClientHello: outer type, suite, configuration, key and payload.
          let body = [0, 0, 1, 0, 1] + out.rng.bytes(1) + vector16(out.rng.bytes(32))
          add(0xfe0d, body + vector16(out.rng.bytes(144)), "encrypted_client_hello")
        }
        if options.earlyData != nil { add(42, [], "early_data") }
      }
      if browser { add(0x1a1a, [0]) }
    }
    func assembled() -> [UInt8] {
      let suites = (browser ? be(Self.grease) : []) + ids.flatMap { be($0) }
      let head = be(min(options.version, 0x0303)) + clientRandom + vector8(sessionID)
      let extensions = list.flatMap { Self.ext($0.0, $0.1) }
      return head + vector16(suites) + [1, 0] + (extensions.isEmpty ? [] : vector16(extensions))
    }
    // Some load balancers failed on messages of 256 to 511 bytes, so browsers pad past them.
    let length = assembled().count + 4
    if browser, ticket == nil, (256..<512).contains(length) {
      add(21, Array(repeating: 0, count: max(0, 508 - length)), "padding")
    }
    if modern, let ticket {
      let age = be(UInt32(truncatingIfNeeded: out.rng.next()))
      let binder = Array(repeating: UInt8(0), count: options.suite.hash.size)
      add(41, vector16(vector16(ticket) + age) + vector16(vector8(binder)), "pre_shared_key")
    }
    func plain(_ values: [UInt16]) -> String {
      values.filter { $0 & 0x0f0f != 0x0a0a || $0 >> 8 != $0 & 255 }.map(String.init).joined(separator: "-")
    }
    if fields["ja3"] == nil {
      let hasCurves = options.version > 0x0300
      let text = [
        "\(min(options.version, 0x0303))", plain(ids), plain(list.map(\.0)),
        hasCurves ? plain(curves.map(\.rawValue)) : "", hasCurves ? "0" : "",
      ].joined(separator: ",")
      fields["ja3"] = Fingerprint.md5(text)
    }
    out.cover(names)
    return assembled()
  }

  private mutating func noteServer(_ extensions: [(UInt16, [UInt8])]) {
    let ids = extensions.map { String($0.0) }.joined(separator: "-")
    fields["ja3s"] = Fingerprint.md5("\(min(options.version, 0x0303)),\(options.suite.id),\(ids)")
    fields["cipher"] = options.suite.name
    fields["version"] = [
      0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
    ][Int(options.version)]!
  }

  private var answer: String { "\(fields["version"]!), \(options.suite.name)" }

  // MARK: Certificates

  private mutating func certificates() -> [[UInt8]] {
    // A server keeps its certificates, so they follow from its name.
    var rng = FixtureRandom(seed: host.utf8.reduce(0xcbf2_9ce4_8422_2325) { ($0 ^ UInt64($1)) &* 0x100_0000_01b3 })
    let subject = options.subject ?? host
    var leaf = Certificate(
      subject: subject, issuer: options.selfSigned ? subject : "Bench Issuing CA 1", key: options.key)
    leaf.names =
      options.addressCertificate
      ? [.address([192, 0, 2, 1])] : [.dns(subject), .dns("www.example.test")]
    leaf.years = options.expired ? 20...21 : 23...33
    var chain = [leaf.encoded(&rng)]
    let kind = options.key
    out.cover(
      { switch kind {
      case .rsa: "certificate.rsa"
      case .p256: "certificate.ecdsa-p256"
      case .p384: "certificate.ecdsa-p384"
      case .ed25519: "certificate.ed25519"
      } }())
    if options.selfSigned { out.cover("certificate.self-signed") }
    if options.expired { out.cover("certificate.expired") }
    if options.addressCertificate { out.cover("certificate.ip-address") }
    if subject.hasPrefix("*.") { out.cover("certificate.wildcard") }
    if !options.selfSigned && options.chain > 0 {
      out.cover("certificate.chain")
      for number in 1...options.chain {
        let issuer = number == options.chain ? "Bench Root CA" : "Bench Issuing CA \(number + 1)"
        var parent = Certificate(subject: "Bench Issuing CA \(number)", issuer: issuer, key: options.key)
        parent.authority = true
        chain.append(parent.encoded(&rng))
      }
    }
    let shown = [
      "certificate": hex(Fingerprint.sha256(chain[0])), "subject": "CN=\(subject)", "issuer": "CN=\(leaf.issuer)",
    ]
    if options.version < 0x0304 { fields.merge(shown) { $1 } } else { hidden.merge(shown) { $1 } }
    return chain
  }

  private var scheme: [UInt8] {
    switch options.key {
    case .rsa: options.version == 0x0304 ? [8, 4] : [4, 1]
    case .p256: [4, 3]
    case .p384: [5, 3]
    case .ed25519: [8, 7]
    }
  }

  private mutating func signed() -> [UInt8] {
    let signature = Certificate.signature(options.key, &out.rng)
    return (options.version >= 0x0303 ? scheme : []) + vector16(signature)
  }

  /// An OCSP answer with the outer layout of RFC 6960 and an opaque body.
  private mutating func statusResponse() -> [UInt8] {
    let body = [4, 0x81, 200] + out.rng.bytes(200)
    let type: [UInt8] = [6, 9, 0x2b, 6, 1, 5, 5, 7, 0x30, 1, 1]
    func long(_ tag: UInt8, _ bytes: [UInt8]) -> [UInt8] { [tag, 0x81, UInt8(bytes.count)] + bytes }
    let response = [10, 1, 0] + long(0xa0, long(0x30, type + body))
    return [1] + vector24(long(0x30, response))
  }

  private mutating func timestampList() -> [UInt8] {
    // Version, log, time, extensions and signature of RFC 6962.
    let entry = [0] + out.rng.bytes(32) + be(UInt64(1_690_000_000_000)) + [0, 0, 4, 3]
    return vector16(vector16(entry + vector16(Certificate.signature(.p256, &out.rng))))
  }

  private mutating func clientChain() -> [UInt8] {
    var certificate = Certificate(subject: "bench-user", issuer: "Bench Client CA", key: .p256)
    certificate.names = []
    return certificate.encoded(&out.rng)
  }

  // MARK: TLS 1.3

  private mutating func writer(_ secret: [UInt8]) -> RecordWriter {
    let hash = options.suite.hash
    return RecordWriter(
      options.suite, version: 0x0304,
      key: hash.expand(secret, "key", count: options.suite.cipher.keySize),
      iv: hash.expand(secret, "iv", count: 12))
  }

  private mutating func log(_ label: String, _ secret: [UInt8]) {
    out.logKey("\(label) \(hex(clientRandom)) \(hex(secret))")
  }

  private mutating func modern() throws {
    let hash = options.suite.hash
    let zeros = Array(repeating: UInt8(0), count: hash.size)
    clientRandom = out.rng.bytes(32)
    serverRandom = out.rng.bytes(32)
    sessionID = options.browser ? out.rng.bytes(32) : []
    let resumes = options.resumption == .psk || options.resumption == .pskOnly
    let psk = resumes ? out.rng.bytes(hash.size) : zeros
    let ticket = resumes ? out.rng.bytes(180) : nil
    let early = hash.hmac(zeros, psk)

    func finishBinder(_ hello: inout [UInt8], after earlier: [UInt8]) {
      guard resumes else { return }
      let key = hash.derive(early, "res binder", [])
      let cut = hello.dropLast(hash.size + 3)
      let digest = hash.digest(earlier + [1] + vector24(hello)[..<3] + cut)
      hello = hello.dropLast(hash.size) + hash.hmac(hash.expand(key, "finished", count: hash.size), digest)
    }

    var shares = [(KeyGroup, [UInt8])]()
    var secretSize = 0
    let firstGroup = options.retry ? .x25519 : options.group
    let first = firstGroup.share(server: false, &out.rng)
    shares.append((firstGroup, first.bytes))
    secretSize = first.secret
    if firstGroup == .hybrid { shares.append((.x25519, Array(first.bytes.suffix(32)))) }
    var hello = self.hello(shares: options.resumption == .pskOnly ? [] : shares, ticket: ticket)
    finishBinder(&hello, after: [])
    if !options.helloPieces.isEmpty { out.cover("record.fragmented") }
    try message(false, 1, hello, pieces: options.helloPieces)
    if options.silent {
      out.cover("handshake.unanswered")
      return expect(.unanswered)
    }
    if let (code, name) = options.refusal {
      try alert(true, code)
      out.cover("alert.\(name)")
      return expect(.error, name)
    }
    var earlyWriter: RecordWriter?
    if let accepted = options.earlyData {
      out.cover("handshake.early-data", accepted ? "early-data.accepted" : "early-data.rejected")
      let secret = hash.derive(early, "c e traffic", transcript)
      log("CLIENT_EARLY_TRAFFIC_SECRET", secret)
      if options.browser { try change(false) }
      client = writer(secret)
      try send(false, Kind.data, request(0))
      // A server that refuses early data never reads the request.
      if !accepted { asked = [] }
      earlyWriter = client
      client = nil
      flush()
    }
    if options.retry {
      transcript = [254, 0, 0, UInt8(hash.size)] + hash.digest(transcript)
      let cookie = out.rng.bytes(48)
      let selected =
        Self.ext(51, be(options.group.rawValue)) + Self.ext(44, vector16(cookie))
        + Self.ext(43, [3, 4])
      // The random that marks a retry is the hash of "HelloRetryRequest".
      let random = HashKind.sha256.digest(Array("HelloRetryRequest".utf8))
      try message(
        true, 2, [3, 3] + random + vector8(sessionID) + be(options.suite.id) + [0] + vector16(selected))
      if options.browser { try change(true) }
      let share = options.group.share(server: false, &out.rng)
      secretSize = share.secret
      if options.browser { try change(false) }
      let again = self.hello(shares: [(options.group, share.bytes)], cookie: cookie)
      try message(false, 1, again)
      out.cover("handshake.hello-retry")
    }

    var selected: [(UInt16, [UInt8])] = [(43, [3, 4])]
    var shared = zeros
    if options.resumption != .pskOnly {
      selected.append((51, be(options.group.rawValue) + vector16(options.group.share(server: true, &out.rng).bytes)))
      shared = out.rng.bytes(secretSize)
      out.cover(options.group.behaviour)
    }
    if resumes {
      selected.append((41, [0, 0]))
      out.cover("handshake.resume.psk", options.resumption == .psk ? "exchange.psk-ecdhe" : "exchange.psk")
    } else {
      out.cover("exchange.ecdhe", "handshake.full")
    }
    noteServer(selected)
    out.cover("version.tls1.3", options.suite.behaviour)
    try message(
      true, 2, [3, 3] + serverRandom + vector8(sessionID) + be(options.suite.id) + [0]
        + vector16(selected.flatMap { Self.ext($0.0, $0.1) }))
    if options.browser && !options.retry { try change(true) }
    let handshake = hash.hmac(hash.derive(early, "derived", []), shared)
    let clientHandshake = hash.derive(handshake, "c hs traffic", transcript)
    let serverHandshake = hash.derive(handshake, "s hs traffic", transcript)
    log("CLIENT_HANDSHAKE_TRAFFIC_SECRET", clientHandshake)
    log("SERVER_HANDSHAKE_TRAFFIC_SECRET", serverHandshake)
    server = writer(serverHandshake)

    var accepted: [UInt8] = []
    if options.sendsName { accepted += Self.ext(0, []) }
    if let alpn = options.alpn {
      accepted += Self.ext(16, vector16(vector8(Array(alpn.utf8))))
      hidden["next_protocol"] = alpn
      out.cover("application.\(alpn)")
    }
    if let limit = options.recordLimit { accepted += Self.ext(28, be(UInt16(limit))) }
    if options.earlyData == true { accepted += Self.ext(42, []) }
    try message(true, 8, vector16(accepted))
    let asks = options.clientCertificate != .none
    let requested = Self.ext(13, vector16([4, 3, 8, 4, 8, 7]))
    if asks {
      try message(true, 13, [0] + vector16(requested + Self.ext(47, vector16(vector16(authority)))))
    }
    if !resumes {
      let chain = certificates()
      var extras = [UInt8]()
      if options.stapled {
        extras += Self.ext(5, statusResponse())
        out.cover("certificate.ocsp-stapling")
      }
      if options.timestamps {
        extras += Self.ext(18, timestampList())
        out.cover("certificate.transparency")
      }
      let entries = chain.enumerated().flatMap { vector24($1) + vector16($0 == 0 ? extras : []) }
      let body = [0] + vector24(entries)
      if options.compressedCertificate {
        // Zlib with one stored block.
        try message(true, 25, [0, 1] + vector24(body)[..<3] + vector24(HTTPModel.zlib(body)))
        out.cover("certificate.compressed")
      } else {
        try message(true, 11, body)
      }
      try message(true, 15, signed())
    }
    func finished(_ secret: [UInt8]) -> [UInt8] {
      hash.hmac(hash.expand(secret, "finished", count: hash.size), hash.digest(transcript))
    }
    try message(true, 20, finished(serverHandshake))
    let master = hash.hmac(hash.derive(handshake, "derived", []), zeros)
    var clientSecret = hash.derive(master, "c ap traffic", transcript)
    var serverSecret = hash.derive(master, "s ap traffic", transcript)
    log("CLIENT_TRAFFIC_SECRET_0", clientSecret)
    log("SERVER_TRAFFIC_SECRET_0", serverSecret)
    expect(.ok, answer)

    if options.earlyData == true {
      client = earlyWriter
      try message(false, 5, [])
    }
    if options.browser && !options.retry && options.earlyData == nil { try change(false) }
    client = writer(clientHandshake)
    if let (code, name) = options.rejection {
      try alert(false, code)
      out.cover("alert.\(name)")
      return
    }
    switch options.clientCertificate {
    case .none: break
    case .missing:
      try message(false, 11, [0, 0, 0, 0])
      out.cover("certificate.client.empty")
    case .sent:
      try message(false, 11, [0] + vector24(vector24(clientChain()) + [0, 0]))
      try message(false, 15, [4, 3] + vector16(Certificate.signature(.p256, &out.rng)))
      out.cover("certificate.client")
    }
    try message(false, 20, finished(clientHandshake))
    client = writer(clientSecret)
    server = writer(serverSecret)
    if options.clientCertificate == .missing {
      try alert(true, 116)
      out.cover("alert.certificate_required")
      return
    }
    for number in 0..<options.tickets {
      // Lifetime, age mask, nonce, ticket and the early data limit.
      let body = be(UInt32(7200)) + out.rng.bytes(4) + [1, UInt8(number)] + vector16(out.rng.bytes(180))
      try message(true, 4, body + vector16(Self.ext(42, be(UInt32(16384)))), hashed: false)
      out.cover("handshake.new-session-ticket")
    }
    if options.earlyData == true { try send(true, Kind.data, response(0)) }
    if options.postHandshakeCertificate {
      try exchange()
      let context = out.rng.bytes(8)
      try message(true, 13, vector8(context) + vector16(requested))
      let chain = vector24(vector24(clientChain()) + [0, 0])
      try message(false, 11, vector8(context) + chain)
      try message(false, 15, [4, 3] + vector16(Certificate.signature(.p256, &out.rng)))
      try message(false, 20, finished(clientSecret))
      out.cover("handshake.post-handshake-auth")
    }
    if options.updatesKeys {
      try exchange()
      // The client asks for an update in return, and the server gives one.
      try message(false, 24, [1], hashed: false)
      clientSecret = hash.expand(clientSecret, "traffic upd", count: hash.size)
      client = writer(clientSecret)
      try message(true, 24, [0], hashed: false)
      serverSecret = hash.expand(serverSecret, "traffic upd", count: hash.size)
      server = writer(serverSecret)
      out.cover("handshake.key-update")
    }
    try finish()
  }

  /// The distinguished name of an accepted client authority.
  private var authority: [UInt8] {
    let name = Array("Bench Client CA".utf8)
    let part: [UInt8] = [6, 3, 0x55, 4, 3, 0x0c, UInt8(name.count)] + name
    return [0x30, UInt8(part.count + 4), 0x31, UInt8(part.count + 2), 0x30, UInt8(part.count)] + part
  }

  // MARK: SSL 3.0 to TLS 1.2

  private mutating func classic() throws {
    clientRandom = out.rng.bytes(32)
    let resumes = options.resumption != .none
    let ticket = options.resumption == .ticket ? out.rng.bytes(192) : nil
    // A client that uses a ticket sends a session identifier to recognise the answer.
    sessionID = resumes ? out.rng.bytes(32) : []
    let hello = self.hello(shares: [], ticket: ticket)
    if !options.helloPieces.isEmpty { out.cover("record.fragmented") }
    try message(false, 1, hello, pieces: options.helloPieces)
    if options.silent {
      out.cover("handshake.unanswered")
      return expect(.unanswered)
    }
    if let (code, name) = options.refusal {
      try alert(true, code)
      out.cover("alert.\(name)")
      return expect(.error, name)
    }
    try classicHandshake(resumes: resumes, ticket: ticket != nil, again: false)
    if options.rejection != nil { return }
    if let (code, name) = options.failure {
      try send(false, Kind.data, request(0))
      try alert(true, code)
      out.cover("alert.\(name)")
      return
    }
    if options.renegotiates {
      try exchange()
      try message(true, 0, [], hashed: false)
      out.cover("handshake.hello-request", "handshake.renegotiation")
      transcript = []
      clientRandom = out.rng.bytes(32)
      sessionID = []
      let known = fields
      try message(false, 1, self.hello(shares: [], renegotiation: verifyData.client))
      try classicHandshake(resumes: false, ticket: false, again: true)
      fields = known
    }
    try finish()
  }

  private mutating func classicHandshake(resumes: Bool, ticket: Bool, again: Bool) throws {
    let suite = options.suite
    let hash = suite.hash
    serverRandom = out.rng.bytes(32)
    let master = out.rng.bytes(48)
    var selected: [(UInt16, [UInt8])] = []
    if options.warnsAboutName {
      try alert(true, 112, fatal: false)
      out.cover("alert.unrecognized_name.warning")
    }
    if options.version > 0x0300 {
      if options.sendsName && !options.warnsAboutName && !resumes { selected.append((0, [])) }
      if options.version == 0x0303 { selected.append((23, [])) }
      selected.append((0xff01, vector8(again ? verifyData.client + verifyData.server : [])))
      if case .ecdhe = suite.exchange { selected.append((11, [1, 0])) }
      if options.tickets > 0 || ticket { selected.append((35, [])) }
      if options.stapled { selected.append((5, [])) }
      if options.timestamps { selected.append((18, timestampList())) }
      if suite.cipher.isChained, options.version == 0x0303 { selected.append((22, [])) }
      if let alpn = options.alpn {
        selected.append((16, vector16(vector8(Array(alpn.utf8)))))
        fields["next_protocol"] = alpn
        out.cover("application.\(alpn)")
      }
    }
    noteServer(selected)
    let versions: [UInt16: String] = [
      0x0300: "version.ssl3", 0x0301: "version.tls1.0", 0x0302: "version.tls1.1",
      0x0303: "version.tls1.2",
    ]
    out.cover(suite.behaviour, versions[options.version]!)
    let identifier = resumes ? sessionID : options.tickets > 0 ? [] : out.rng.bytes(32)
    let extensions = selected.flatMap { Self.ext($0.0, $0.1) }
    try message(
      true, 2, be(options.version) + serverRandom + vector8(identifier) + be(suite.id) + [0]
        + (selected.isEmpty ? [] : vector16(extensions)))

    out.logKey("CLIENT_RANDOM \(hex(clientRandom)) \(hex(master))")
    let (codeSize, keySize, ivSize) = (suite.cipher.code?.size ?? 0, suite.cipher.keySize, suite.cipher.ivSize)
    let (seed, count) = (serverRandom + clientRandom, 2 * (codeSize + keySize + ivSize))
    let block: [UInt8]
    switch options.version {
    case 0x0300: block = OldTLS.ssl3Keys(master, seed, count: count)
    case 0x0303: block = hash.prf(master, "key expansion", seed, count: count)
    default: block = OldTLS.prf(master, "key expansion", seed, count: count)
    }
    let encryptsFirst = selected.contains { $0.0 == 22 }
    func writer(_ side: Int) -> RecordWriter {
      func part(_ start: Int, _ size: Int) -> [UInt8] {
        Array(block[2 * start + side * size..<2 * start + (side + 1) * size])
      }
      return RecordWriter(
        suite, version: options.version, key: part(codeSize, keySize), iv: part(codeSize + keySize, ivSize),
        codeKey: part(0, codeSize), encryptsFirst: encryptsFirst)
    }
    func finish(_ fromServer: Bool) throws {
      try change(fromServer)
      if fromServer { server = writer(1) } else { client = writer(0) }
      let label = fromServer ? "server finished" : "client finished"
      let value: [UInt8]
      switch options.version {
      case 0x0300: value = OldTLS.ssl3Finished(master, transcript, fromServer: fromServer)
      case 0x0303: value = hash.prf(master, label, hash.digest(transcript), count: 12)
      default:
        let both = OldTLS.Hash.md5.digest(transcript) + OldTLS.Hash.sha1.digest(transcript)
        value = OldTLS.prf(master, label, both, count: 12)
      }
      if fromServer { verifyData.server = value } else { verifyData.client = value }
      try message(fromServer, 20, value)
    }
    func issueTicket() throws {
      try message(true, 4, be(UInt32(7200)) + vector16(out.rng.bytes(192)))
      out.cover("handshake.new-session-ticket")
    }

    if resumes {
      out.cover(options.resumption == .ticket ? "handshake.resume.ticket" : "handshake.resume.session-id")
      if ticket { try issueTicket() }
      try finish(true)
      try finish(false)
      expect(.ok, answer)
      return
    }
    if !again { out.cover("handshake.full") }
    if suite.exchange != .psk {
      let chain = certificates()
      try message(true, 11, vector24(chain.flatMap { vector24($0) }))
      if options.stapled {
        try message(true, 22, statusResponse())
        out.cover("certificate.ocsp-stapling")
      }
      if options.timestamps { out.cover("certificate.transparency") }
    }
    var clientKey: [UInt8]
    switch suite.exchange {
    case .rsa:
      clientKey = out.rng.bytes(256)
      if options.version > 0x0300 { clientKey = vector16(clientKey) }
      out.cover("exchange.rsa")
    case .dhe:
      // Prime, generator and public value.
      let prime = PublicKey.integer(bits: 2048, &out.rng)
      let value = vector16(Array(PublicKey.integer(bits: 2048, &out.rng)))
      try message(true, 12, vector16(prime) + [0, 1, 2] + value + signed())
      clientKey = vector16(PublicKey.integer(bits: 2048, &out.rng))
      out.cover("exchange.dhe")
    case .psk:
      try message(true, 12, vector16(Array("bench".utf8)))
      clientKey = vector16(Array("client-\(out.number(1..<100))".utf8))
      out.cover("exchange.psk")
    default:
      let share = options.group.share(server: true, &out.rng).bytes
      try message(true, 12, [3] + be(options.group.rawValue) + vector8(share) + signed())
      clientKey = vector8(options.group.share(server: false, &out.rng).bytes)
      out.cover("exchange.ecdhe", options.group.behaviour)
    }
    if options.clientCertificate != .none {
      try message(true, 13, [1, 64] + vector16([4, 3, 8, 4]) + vector16(vector16(authority)))
    }
    try message(true, 14, [])
    if let (code, name) = options.rejection {
      try alert(false, code, fatal: code != 90)
      if code == 90 { try alert(false, 0, fatal: false) }
      out.cover("alert.\(name)")
      return expect(.error, answer)
    }
    switch options.clientCertificate {
    case .none: break
    case .missing:
      try message(false, 11, [0, 0, 0])
      out.cover("certificate.client.empty")
    case .sent:
      try message(false, 11, vector24(vector24(clientChain())))
      out.cover("certificate.client")
    }
    try message(false, 16, clientKey)
    if options.clientCertificate == .sent {
      try message(false, 15, [4, 3] + vector16(Certificate.signature(.p256, &out.rng)))
    }
    try finish(false)
    if options.falseStart && !again {
      // The first request does not wait for the server's Finished.
      try send(false, Kind.data, request(0))
      out.cover("handshake.false-start")
    }
    if options.tickets > 0 { try issueTicket() }
    try finish(true)
    if options.falseStart && !again { try send(true, Kind.data, response(0)) }
    if !again { expect(.ok, answer) }
  }

  // MARK: Application data

  /// Large bodies are encrypted in memory, unlike the filler of other protocols.
  static let largestBody = 1 << 25

  private var streamNumber = 1

  private static func frame(_ type: UInt8, _ flags: UInt8, _ stream: Int, _ body: [UInt8]) -> [UInt8] {
    vector24(body)[..<3] + [type, flags] + be(UInt32(stream)) + body
  }

  /// Requests inside this session that have no answer yet.
  private var asked = [ExpectedTransaction]()
  /// The number that a DNS question and its answer share.
  private var question = [UInt8]()

  private mutating func ask(_ kind: String, _ request: String) {
    asked.append(ExpectedTransaction(kind, request: request, .unanswered, fields: kind == "dns" ? nil : ["host": host]))
  }
  private mutating func answered(_ response: String) {
    guard !asked.isEmpty else { return }
    var item = asked.removeFirst()
    (item.response, item.outcome) = (response, .ok)
    out.expectInside(item)
  }

  private mutating func request(_ number: Int) -> [UInt8] {
    let size = min(out.upSize(), Self.largestBody)
    let path = "/item/\(out.number(1..<100_000))"
    switch options.alpn {
    case "h2":
      // Indexed method, scheme and path fields of RFC 7541, and a literal host.
      let post = size > 0
      ask("http2", "\(post ? "POST" : "GET") \(path)")
      let fields =
        [post ? 0x83 : 0x82, 0x87, 4] + vector8(Array(path.utf8)) + [1]
        + vector8(Array(host.utf8))
      var bytes = streamNumber == 1 ? Array("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8) + Self.frame(4, 0, 0, []) : []
      bytes += Self.frame(1, post ? 4 : 5, streamNumber, fields)
      if post { bytes += Self.body(size, streamNumber) }
      return bytes
    case "dot":
      let name = [4] + Array("name".utf8) + [7] + Array("example".utf8) + [4] + Array("test".utf8) + [0]
      question = out.rng.bytes(2)
      ask("dns", "A name.example.test")
      return vector16(question + [1, 0, 0, 1, 0, 0, 0, 0, 0, 0] + name + [0, 1, 0, 1])
    default:
      ask("http", "\(size == 0 ? "GET" : "POST") \(path)")
      let head =
        size == 0
        ? "GET \(path) HTTP/1.1\r\nHost: \(host)\r\n\r\n"
        : "POST \(path) HTTP/1.1\r\nHost: \(host)\r\nContent-Length: \(size)\r\n\r\n"
      return Array(head.utf8) + Array(repeating: 0x5a, count: size)
    }
  }

  private static func body(_ size: Int, _ stream: Int) -> [UInt8] {
    var left = size
    var result = [UInt8]()
    repeat {
      let part = min(left, 16384)
      left -= part
      result += frame(0, left == 0 ? 1 : 0, stream, Array(repeating: 0x5a, count: part))
    } while left > 0
    return result
  }

  private mutating func response(_ number: Int) -> [UInt8] {
    let size = min(out.downSize(), Self.largestBody)
    defer { streamNumber += 2 }
    switch options.alpn {
    case "h2":
      answered("200")
      let settings = streamNumber == 1 ? Self.frame(4, 0, 0, []) + Self.frame(4, 1, 0, []) : []
      return settings + Self.frame(1, 4, streamNumber, [0x88]) + Self.body(size, streamNumber)
    case "dot":
      let name = [4] + Array("name".utf8) + [7] + Array("example".utf8) + [4] + Array("test".utf8) + [0]
      let answer = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1] as [UInt8]
      answered("NOERROR, 1 answer(s)")
      return vector16(question + [0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0] + name + [0, 1, 0, 1] + answer)
    default:
      answered("200 OK")
      let head = "HTTP/1.1 200 OK\r\nContent-Length: \(size)\r\n\r\n"
      return Array(head.utf8) + Array(repeating: 0x5a, count: size)
    }
  }

  private mutating func exchange() throws {
    try send(false, Kind.data, request(0))
    try send(true, Kind.data, response(0))
  }

  private mutating func browse() throws {
    for number in 0..<min(out.exchanges(), 200) {
      if number > 0 {
        flush()
        wantsPause = out.pause()
      }
      try exchange()
    }
  }

  private mutating func finish() throws {
    if let script = options.script {
      for message in script {
        flush()
        wantsPause = message.pauseMicroseconds
        places.append(out.conversation.messages.count)
        try send(message.fromServer, Kind.data, message.content.bytes)
      }
      flush()
    } else {
      try browse()
    }
    if options.padding > 0 { out.cover("record.padding") }
    if options.close != .neither { try alert(false, 0, fatal: false) }
    if options.close == .both { try alert(true, 0, fatal: false) }
    out.cover(
      options.close == .both
        ? "close.both" : options.close == .clientOnly ? "close.one-sided" : "close.without-alert")
  }
}
