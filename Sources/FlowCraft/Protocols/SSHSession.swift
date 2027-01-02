import Foundation
import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// What the two sides of one SSH connection do.
struct SSHOptions {
  enum Exchange: String {
    case curve25519 = "curve25519-sha256"
    case p256 = "ecdh-sha2-nistp256"
    case p384 = "ecdh-sha2-nistp384"
    case group14 = "diffie-hellman-group14-sha256"
    case group16 = "diffie-hellman-group16-sha512"
    case negotiatedGroup = "diffie-hellman-group-exchange-sha256"
    case streamlined = "sntrup761x25519-sha512"
    case lattice = "mlkem768x25519-sha256"
  }
  enum HostKey: String {
    case ed25519 = "ssh-ed25519"
    case rsa256 = "rsa-sha2-256"
    case rsa512 = "rsa-sha2-512"
    case ecdsa = "ecdsa-sha2-nistp256"
    case certificate = "ssh-ed25519-cert-v01@openssh.com"
  }
  enum Cipher: String {
    case aes128GCM = "aes128-gcm@openssh.com"
    case aes256GCM = "aes256-gcm@openssh.com"
    // The lengths of these are exact, but the ciphertext is random.
    case chacha = "chacha20-poly1305@openssh.com"
    case aes256CTR = "aes256-ctr"
    case aes128CBC = "aes128-cbc"
  }
  enum Login {
    case none, password, passwordChange, publicKey, publicKeyQuery, keyboard, hostBased
    case failure, partial, banner
  }
  enum Activity {
    case sftpReadProgram, sftpReadResumed, sftpReadUnordered, sftpWriteResumed, sftpRewrite
    case shell, exec, failedExec, killed, sftpRead, sftpWrite, sftpList, scp, subsystemRefused
    case localForward, refusedForward, remoteForward, streamForward, agent, x11
    case keepAlive, hostKeys, multiplexed, bulk, ping
  }

  var clientVersion = "SSH-2.0-OpenSSH_9.9"
  var serverVersion = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
  /// Lines that a server may send before its version.
  var greeting: [String] = []
  var exchange = Exchange.curve25519
  var hostKey = HostKey.ed25519
  var cipher = Cipher.aes128GCM
  var strict = true
  var extensionInfo = true
  var guess: Bool?
  var logins: [Login] = [.none, .publicKeyQuery]
  var activities: [Activity] = [.exec]
  var rekeys = false
  var noise = false
  /// The client gives up on login after its attempts.
  var loginFails = false
  var disconnects = true
  /// The connection stops early.
  var stop: Stop?

  enum Stop { case bannerOnly, protocolMismatch, noCommonExchange, hostKeyRejected, refusedByServer }
}

private enum SSHHash {
  case sha256, sha384, sha512

  func digest(_ bytes: [UInt8]) -> [UInt8] {
    switch self {
    case .sha256: Array(SHA256.hash(data: bytes))
    case .sha384: Array(SHA384.hash(data: bytes))
    case .sha512: Array(SHA512.hash(data: bytes))
    }
  }
}

private func text(_ value: String) -> [UInt8] { vector32(Array(value.utf8)) }
private func number(_ value: Int) -> [UInt8] { be(UInt32(value)) }
/// A positive multiple precision integer.
private func mpint(_ bytes: [UInt8]) -> [UInt8] {
  let bytes = Array(bytes.drop { $0 == 0 })
  return vector32((bytes.first ?? 0) & 0x80 != 0 ? [0] + bytes : bytes)
}

/// Writes one SSH connection into a conversation.
struct SSHSession {
  private struct Writer {
    let cipher: SSHOptions.Cipher
    var sealer: Sealer?
    var fixed = [UInt8]()
    var counter: UInt64 = 0
  }

  private let options: SSHOptions
  private var out: ConversationBuilder
  private var client: Writer?
  private var server: Writer?
  private var pending = [UInt8]()
  private var pendingServer = false
  private var wantsPause: UInt64 = 0
  private var sessionID = [UInt8]()
  private var fields = [String: String]()
  private var channels = 0
  /// The open channels by the number that the client uses for them, as the secrets show them.
  private var opened = [Int: OpenChannel]()

  private struct OpenChannel {
    var name: String
    /// Bytes from the client and from the server.
    var bytes = [0, 0]
    var file: FileDigest?
  }

  static func write(_ options: SSHOptions, _ out: inout ConversationBuilder) throws {
    var session = SSHSession(options: options, out: out)
    try session.run()
    session.flush()
    out = session.out
  }

  private init(options: SSHOptions, out: ConversationBuilder) {
    self.options = options
    self.out = out
  }

  // MARK: Packets

  private mutating func flush() {
    guard !pending.isEmpty else { return }
    if pendingServer {
      out.server(Content(pending), pause: wantsPause)
    } else {
      out.client(Content(pending), pause: wantsPause)
    }
    pending = []
    wantsPause = 0
  }

  private mutating func raw(_ fromServer: Bool, _ bytes: [UInt8]) {
    if fromServer != pendingServer { flush() }
    pendingServer = fromServer
    pending += bytes
  }

  private mutating func send(_ fromServer: Bool, _ payload: [UInt8]) throws {
    let writer = fromServer ? server : client
    // The packet length counts towards the block unless it stays outside the encryption.
    let block = writer == nil || writer?.cipher == .chacha ? 8 : 16
    let covered: Int
    switch writer?.cipher {
    case nil, .aes128CBC: covered = 5
    default: covered = 1
    }
    var padding = block - (covered + payload.count) % block
    if padding < 4 { padding += block }
    let body = [UInt8(padding)] + payload + out.rng.bytes(padding)
    let length = be(UInt32(body.count))
    guard var writer else { return raw(fromServer, length + body) }
    if let sealer = writer.sealer {
      let nonce = writer.fixed + be(writer.counter)
      writer.counter &+= 1
      raw(fromServer, length + (try sealer.seal(body, nonce: nonce, authenticating: length)))
      if fromServer { server = writer } else { client = writer }
      return
    }
    switch writer.cipher {
    case .aes256CTR: raw(fromServer, length + out.rng.bytes(body.count + 32))
    case .aes128CBC: raw(fromServer, out.rng.bytes(4 + body.count + 20))
    default: raw(fromServer, out.rng.bytes(4 + body.count + 16))
    }
  }

  // MARK: Key exchange

  private static let clientExchanges: [SSHOptions.Exchange] = [
    .lattice, .streamlined, .curve25519, .p256, .p384, .negotiatedGroup, .group16, .group14,
  ]
  private static let clientHostKeys: [SSHOptions.HostKey] = [.certificate, .ed25519, .ecdsa, .rsa512, .rsa256]
  private static let clientCiphers: [SSHOptions.Cipher] = [
    .chacha, .aes128GCM, .aes256GCM, .aes256CTR, .aes128CBC,
  ]
  private static let macs = [
    "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha1",
  ]

  /// The client's first match decides, so each list starts with the wanted name.
  private mutating func proposal(server: Bool, first: Bool) -> [UInt8] {
    var exchanges = Self.clientExchanges.map(\.rawValue).filter { $0 != options.exchange.rawValue }
    exchanges.insert(options.exchange.rawValue, at: 0)
    if server { exchanges = [options.exchange.rawValue] }
    if options.stop == .noCommonExchange, server { exchanges = ["diffie-hellman-group1-sha1"] }
    if options.guess == false, !server {
      // The client bets on a method that the server does not list first.
      exchanges.removeAll { $0 == SSHOptions.Exchange.p256.rawValue }
      exchanges.insert(SSHOptions.Exchange.p256.rawValue, at: 0)
    }
    if first {
      if options.extensionInfo, !server { exchanges.append("ext-info-c") }
      if options.strict { exchanges.append("kex-strict-\(server ? "s" : "c")-v00@openssh.com") }
    }
    var keys = Self.clientHostKeys.map(\.rawValue).filter { $0 != options.hostKey.rawValue }
    keys.insert(options.hostKey.rawValue, at: 0)
    if server { keys = [options.hostKey.rawValue] }
    var ciphers = Self.clientCiphers.map(\.rawValue).filter { $0 != options.cipher.rawValue }
    ciphers.insert(options.cipher.rawValue, at: 0)
    if server { ciphers = [options.cipher.rawValue, SSHOptions.Cipher.aes256CTR.rawValue] }
    var macs = Self.macs
    if options.cipher == .aes128CBC { macs = ["hmac-sha1"] }
    let compression = ["none", "zlib@openssh.com"]
    let lists = [exchanges, keys, ciphers, ciphers, macs, macs, compression, compression, [], []]
    if first {
      let name = server ? "hasshServer" : "hassh"
      fields[name] = Fingerprint.md5(
        [exchanges, ciphers, macs, compression].map { $0.joined(separator: ",") }.joined(separator: ";"))
    }
    let guessed: UInt8 = options.guess != nil && !server && first ? 1 : 0
    return [20] + out.rng.bytes(16) + lists.flatMap { text($0.joined(separator: ",")) } + [guessed]
      + [0, 0, 0, 0]
  }

  private mutating func hostKeyBlob() -> [UInt8] {
    // A server keeps its key.
    var rng = FixtureRandom(seed: out.server.utf8.reduce(17) { ($0 &* 31) &+ UInt64($1) })
    switch options.hostKey {
    case .ed25519: return text("ssh-ed25519") + vector32(rng.bytes(32))
    case .rsa256, .rsa512:
      return text("ssh-rsa") + mpint([1, 0, 1]) + mpint(PublicKey.integer(bits: 3072, &rng))
    case .ecdsa: return text("ecdsa-sha2-nistp256") + text("nistp256") + vector32(PublicKey.p256(&rng))
    case .certificate:
      let authority = text("ssh-ed25519") + vector32(rng.bytes(32))
      let head = text(options.hostKey.rawValue) + vector32(rng.bytes(32)) + vector32(rng.bytes(32))
      let identity = be(UInt64(7)) + number(2) + text("bench-host") + vector32(text("host.example.test"))
      let validity = be(UInt64(1_600_000_000)) + be(UInt64(1_900_000_000)) + number(0) + number(0) + number(0)
      return head + identity + validity + vector32(authority) + vector32(signature(.ed25519, &rng))
    }
  }

  private func signature(_ key: SSHOptions.HostKey, _ rng: inout FixtureRandom) -> [UInt8] {
    switch key {
    case .ed25519, .certificate: text("ssh-ed25519") + vector32(rng.bytes(64))
    case .rsa256, .rsa512: text(key.rawValue) + vector32(rng.bytes(384))
    case .ecdsa: text(key.rawValue) + vector32(mpint(rng.bytes(32)) + mpint(rng.bytes(32)))
    }
  }

  private func hash(_ exchange: SSHOptions.Exchange) -> SSHHash {
    switch exchange {
    case .p384: .sha384
    case .group16, .streamlined: .sha512
    default: .sha256
    }
  }

  /// One complete exchange, up to both NEWKEYS messages.
  private mutating func exchangeKeys(first: Bool) throws {
    let clientProposal = proposal(server: false, first: first)
    let serverProposal = proposal(server: true, first: first)
    let cookie = hex(Array(clientProposal[1..<17]))
    try send(false, clientProposal)
    if options.guess == false, first {
      try send(false, [30] + vector32(PublicKey.p256(&out.rng)))
      out.cover("kex.guess.wrong")
    }
    let exchange = options.exchange
    func values() -> (client: [UInt8], server: [UInt8]) {
      switch exchange {
      case .curve25519: (vector32(out.rng.bytes(32)), vector32(out.rng.bytes(32)))
      case .p256: (vector32(PublicKey.p256(&out.rng)), vector32(PublicKey.p256(&out.rng)))
      case .p384: (vector32(PublicKey.p384(&out.rng)), vector32(PublicKey.p384(&out.rng)))
      case .group14, .negotiatedGroup:
        (mpint(PublicKey.integer(bits: 2048, &out.rng)), mpint(PublicKey.integer(bits: 2048, &out.rng)))
      case .group16:
        (mpint(PublicKey.integer(bits: 4096, &out.rng)), mpint(PublicKey.integer(bits: 4096, &out.rng)))
      case .streamlined: (vector32(out.rng.bytes(1158 + 32)), vector32(out.rng.bytes(1039 + 32)))
      case .lattice:
        (vector32(KeyGroup.kemKey(&out.rng) + out.rng.bytes(64)), vector32(out.rng.bytes(1088 + 32)))
      }
    }
    let shares = values()
    let guessedRight = options.guess == true && first
    if guessedRight {
      try send(false, [30] + shares.client)
      out.cover("kex.guess.right")
    }
    try send(true, serverProposal)
    if options.stop == .noCommonExchange {
      try send(false, disconnect(3, "no matching key exchange method found"))
      out.cover("disconnect.key-exchange-failed")
      return
    }
    out.cover("kex.\(exchange.rawValue)", "hostkey.\(options.hostKey.rawValue)", "cipher.\(options.cipher.rawValue)")
    var group = [UInt8]()
    if exchange == .negotiatedGroup {
      let sizes = number(2048) + number(3072) + number(8192)
      try send(false, [34] + sizes)
      let prime = mpint(PublicKey.integer(bits: 2048, &out.rng)) + mpint([2])
      try send(true, [31] + prime)
      group = sizes + prime
    }
    let gex = exchange == .negotiatedGroup
    if !guessedRight { try send(false, [gex ? 32 : 30] + shares.client) }
    let blob = hostKeyBlob()
    try send(true, [gex ? 33 : 31] + vector32(blob) + shares.server + vector32(signature(options.hostKey, &out.rng)))
    if first {
      fields["host_key_alg"] = options.hostKey.rawValue
      let digest = Data(Fingerprint.sha256(blob)).base64EncodedString()
      fields["host_key"] = "SHA256:" + digest.prefix { $0 != "=" }
    }
    if options.stop == .hostKeyRejected {
      try send(false, disconnect(9, "Host key verification failed."))
      out.cover("disconnect.host-key-not-verifiable")
      return
    }

    let digest = hash(exchange)
    let secretSize = exchange == .group16 ? 512 : exchange == .group14 || gex ? 256 : exchange == .p384 ? 48 : 32
    // Hybrid methods pass on a hash of both secrets as a string.
    let hybrid = exchange == .streamlined || exchange == .lattice
    let secret =
      hybrid ? vector32(out.rng.bytes(exchange == .streamlined ? 64 : 32)) : mpint(out.rng.bytes(secretSize))
    let versions = text(options.clientVersion) + text(options.serverVersion)
    let input =
      versions + vector32(clientProposal) + vector32(serverProposal) + vector32(blob) + group
      + shares.client + shares.server + secret
    let exchangeHash = digest.digest(input)
    if sessionID.isEmpty { sessionID = exchangeHash }
    out.logKey("\(cookie) SHARED_SECRET \(hex(Array(secret.dropFirst(4))))")

    func writer(server: Bool) -> Writer {
      func derive(_ letter: UInt8, _ count: Int) -> [UInt8] {
        var result = digest.digest(secret + exchangeHash + [letter] + sessionID)
        while result.count < count { result += digest.digest(secret + exchangeHash + result) }
        return Array(result[..<count])
      }
      var writer = Writer(cipher: options.cipher)
      guard options.cipher == .aes128GCM || options.cipher == .aes256GCM else { return writer }
      let iv = derive(server ? 66 : 65, 12)
      writer.fixed = Array(iv[..<4])
      writer.counter = iv[4...].reduce(0) { $0 << 8 | UInt64($1) }
      writer.sealer = Sealer(.gcm, key: derive(server ? 68 : 67, options.cipher == .aes128GCM ? 16 : 32))
      return writer
    }
    try send(true, [21])
    server = writer(server: true)
    if first, options.extensionInfo {
      let algorithms = "ssh-ed25519,rsa-sha2-256,rsa-sha2-512,ecdsa-sha2-nistp256"
      try send(
        true, [7] + number(2) + text("server-sig-algs") + text(algorithms) + text("ping@openssh.com") + text("0"))
      note("transport.ext-info")
    }
    try send(false, [21])
    client = writer(server: false)
    if first, options.strict { out.cover("kex.strict") }
  }

  private func disconnect(_ code: Int, _ reason: String) -> [UInt8] {
    [1] + number(code) + text(reason) + text("")
  }

  /// Claims for encrypted messages need a cipher that a checker can open.
  private mutating func note(_ names: String...) {
    guard client?.sealer != nil || server?.sealer != nil || (client == nil && server == nil) else { return }
    out.cover(names)
  }

  // MARK: Connection

  private mutating func run() throws {
    let end: [UInt8] = [13, 10]
    if !options.greeting.isEmpty {
      for line in options.greeting { raw(true, Array(line.utf8) + end) }
      out.cover("version.greeting")
    }
    fields["client"] = options.clientVersion
    fields["server"] = options.serverVersion
    if options.stop == .bannerOnly {
      // A scanner that leaves after the version of the server.
      raw(true, Array(options.serverVersion.utf8) + end)
      out.cover("version.server-only")
      return
    }
    raw(false, Array(options.clientVersion.utf8) + end)
    if options.stop == .protocolMismatch {
      raw(true, Array("Protocol mismatch.\r\n".utf8))
      out.cover("version.mismatch")
      out.conversation.ending = .closedByServer
      return
    }
    raw(true, Array(options.serverVersion.utf8) + end)
    if options.serverVersion.hasPrefix("SSH-1.99") { out.cover("version.1.99") }
    if options.serverVersion.contains(" ") { out.cover("version.comment") }
    out.cover("version.2.0")
    if options.stop == .refusedByServer {
      try send(true, disconnect(12, "Too many connections"))
      out.cover("disconnect.too-many-connections")
      out.conversation.ending = .closedByServer
      expect()
      return
    }
    if options.noise, !options.strict {
      try send(false, [2] + text("padding"))
      try send(true, [4, 0] + text("debug message") + text("en"))
      out.cover("transport.ignore", "transport.debug")
    }
    try exchangeKeys(first: true)
    expect()
    if options.stop != nil { return }

    try send(false, [5] + text("ssh-userauth"))
    try send(true, [6] + text("ssh-userauth"))
    note("transport.service")
    for login in options.logins { try self.login(login) }
    if options.loginFails {
      try send(true, disconnect(14, "Too many authentication failures"))
      note("disconnect.no-more-auth-methods")
      out.conversation.ending = .closedByServer
      return
    }
    for (index, activity) in options.activities.enumerated() {
      if index > 0 {
        flush()
        wantsPause = out.pause()
      }
      try self.activity(activity)
      if options.rekeys, index == 0 {
        try exchangeKeys(first: false)
        note("kex.rekey")
      }
    }
    if options.disconnects {
      try send(false, disconnect(11, "disconnected by user"))
      note("disconnect.by-application")
    }
  }

  private mutating func expect() {
    out.expect(
      ExpectedTransaction(
        "ssh", request: options.clientVersion, response: options.serverVersion, .ok, fields: fields))
  }

  /// Expects a record that only the secrets show.
  private mutating func inside(
    _ kind: String, _ request: String, _ response: String, _ outcome: ExpectedTransaction.Outcome = .ok,
    _ fields: [String: String] = [:]
  ) {
    guard client?.sealer != nil, server?.sealer != nil else { return }
    out.expectInside(ExpectedTransaction(kind, request: request, response: response, outcome, fields: fields))
  }
  private mutating func tried(_ method: String, _ response: String, key: [UInt8]? = nil) {
    var fields = ["user": Self.user]
    if let key { fields["key"] = "SHA256:" + Data(Fingerprint.sha256(key)).base64EncodedString().prefix { $0 != "=" } }
    let isOK = ["success", "accepted", "partial success"].contains(response)
    inside("ssh-auth", "\(method) \(Self.user)", response, isOK ? .ok : .error, fields)
  }

  // MARK: Login

  private static let user = "bench"
  private func request(_ method: String) -> [UInt8] {
    [50] + text(Self.user) + text("ssh-connection") + text(method)
  }
  private mutating func fail(_ methods: String, partial: Bool = false) throws {
    try send(true, [51] + text(methods) + [partial ? 1 : 0])
  }

  private mutating func login(_ login: SSHOptions.Login) throws {
    let methods = "publickey,password,keyboard-interactive"
    let key = [.publicKey, .partial, .publicKeyQuery, .hostBased].contains(login) ? text("ssh-ed25519") + vector32(out.rng.bytes(32)) : []
    func signed() -> [UInt8] {
      request("publickey") + [1] + text("ssh-ed25519") + vector32(key)
        + vector32(signature(.ed25519, &out.rng))
    }
    switch login {
    case .none:
      try send(false, request("none"))
      try fail(methods)
      note("auth.none", "auth.failure")
      tried("none", "failure")
    case .banner:
      try send(true, [53] + text("Authorized use only.\r\n") + text(""))
      note("auth.banner")
    case .password:
      try send(false, request("password") + [0] + text("correct horse"))
      try send(true, [52])
      note("auth.password", "auth.success")
      tried("password", "success")
    case .passwordChange:
      try send(false, request("password") + [0] + text("old"))
      try send(true, [60] + text("Password expired. Choose a new one.") + text(""))
      try send(false, request("password") + [1] + text("old") + text("new"))
      try send(true, [52])
      note("auth.password", "auth.password-change", "auth.success")
      tried("password", "password expired")
      tried("password-change", "success")
    case .publicKey:
      try send(false, signed())
      try send(true, [52])
      note("auth.publickey", "auth.success")
      tried("publickey", "success", key: key)
    case .publicKeyQuery:
      try send(false, request("publickey") + [0] + text("ssh-ed25519") + vector32(key))
      try send(true, [60] + text("ssh-ed25519") + vector32(key))
      try send(
        false,
        request("publickey") + [1] + text("ssh-ed25519") + vector32(key)
          + vector32(signature(.ed25519, &out.rng)))
      try send(true, [52])
      note("auth.publickey", "auth.publickey-query", "auth.success")
      tried("publickey-query", "accepted", key: key)
      tried("publickey", "success", key: key)
    case .keyboard:
      try send(false, request("keyboard-interactive") + text("") + text(""))
      try send(true, [60] + text("Login") + text("") + text("") + number(2) + text("Password: ") + [0] + text("Code: ") + [1])
      try send(false, [61] + number(2) + text("correct horse") + text("123456"))
      try send(true, [60] + text("") + text("") + text("") + number(0))
      try send(false, [61] + number(0))
      try send(true, [52])
      note("auth.keyboard-interactive", "auth.success")
      tried("keyboard-interactive", "success")
    case .hostBased:
      try send(
        false,
        request("hostbased") + text("ssh-ed25519") + vector32(key) + text("client.example.test")
          + text(Self.user) + vector32(signature(.ed25519, &out.rng)))
      try send(true, [52])
      note("auth.hostbased", "auth.success")
      tried("hostbased", "success", key: key)
    case .failure:
      try send(false, request("password") + [0] + text("guess \(out.number(1..<1000))"))
      // Servers answer wrong passwords slowly.
      flush()
      wantsPause = out.number(500_000..<2_500_000)
      try fail(methods)
      note("auth.password", "auth.failure")
      tried("password", "failure")
    case .partial:
      try send(false, signed())
      try fail("password", partial: true)
      note("auth.publickey", "auth.partial-success")
      tried("publickey", "partial success", key: key)
    }
  }

  // MARK: Channels

  /// Opens a channel and returns the numbers with which each side addresses the other.
  private mutating func open(
    _ kind: String, _ extra: [UInt8] = [], to target: String? = nil, fromServer: Bool = false
  ) throws -> (
    toServer: Int, toClient: Int
  ) {
    let mine = channels
    let theirs = channels + 3
    channels += 1
    opened[mine] = OpenChannel(name: [kind, target].compactMap { $0 }.joined(separator: " "))
    let limits = number(2_097_152) + number(32768)
    try send(fromServer, [90] + text(kind) + number(fromServer ? theirs : mine) + limits + extra)
    try send(!fromServer, [91] + number(fromServer ? theirs : mine) + number(fromServer ? mine : theirs) + limits)
    note("channel.\(kind)", "channel.open")
    return (theirs, mine)
  }

  private mutating func ask(
    _ channel: (toServer: Int, toClient: Int), _ kind: String, _ extra: [UInt8] = [], reply: Bool? = true
  ) throws {
    try send(false, [98] + number(channel.toServer) + text(kind) + [reply == nil ? 0 : 1] + extra)
    if let reply { try send(true, [reply ? 99 : 100] + number(channel.toClient)) }
    note("request.\(kind)")
    if ["exec", "shell", "subsystem"].contains(kind) {
      opened[channel.toClient]?.name += " \(kind)"
      if !extra.isEmpty { opened[channel.toClient]?.name += " " + String(decoding: extra.dropFirst(4), as: UTF8.self) }
    }
    if reply == false { note("channel.request-failure") }
  }

  private mutating func data(
    _ channel: (toServer: Int, toClient: Int), _ fromServer: Bool, _ bytes: [UInt8]
  ) throws {
    opened[channel.toClient]?.bytes[fromServer ? 1 : 0] += bytes.count
    var place = 0
    while place < bytes.count {
      let size = min(32768, bytes.count - place)
      let head = [94] + number(fromServer ? channel.toClient : channel.toServer)
      try send(fromServer, head + vector32(Array(bytes[place..<place + size])))
      place += size
      if place % 1_048_576 == 0 {
        try send(!fromServer, [93] + number(fromServer ? channel.toServer : channel.toClient) + number(1_048_576))
        note("channel.window-adjust")
      }
    }
    note("channel.data")
  }

  private mutating func close(
    _ channel: (toServer: Int, toClient: Int), status: Int? = 0, killedBy name: String? = nil, isRefused: Bool = false
  ) throws {
    let toClient = number(channel.toClient)
    if let name {
      try send(true, [98] + toClient + text("exit-signal") + [0] + text(name) + [0] + text("") + text(""))
      note("request.exit-signal")
    } else if let status {
      try send(true, [98] + toClient + text("exit-status") + [0] + number(status))
      note("request.exit-status")
    }
    try send(true, [96] + toClient)
    try send(true, [97] + toClient)
    try send(false, [97] + number(channel.toServer))
    note("channel.eof", "channel.close")
    guard let record = opened.removeValue(forKey: channel.toClient) else { return }
    var fields = ["orig_bytes": String(record.bytes[0]), "resp_bytes": String(record.bytes[1])]
    fields["sent_file"] = record.file?.text(name: "file")
    let response = name.map { "signal \($0)" } ?? status.map { "exit \($0)" } ?? (isRefused ? "refused" : "closed")
    inside("ssh-channel", record.name, response, response == "exit 0" || response == "closed" ? .ok : .error, fields)
  }

  private func fill(_ byte: UInt8, _ count: Int) -> [UInt8] {
    Array(repeating: byte, count: min(count, TLSSession.largestBody))
  }

  private mutating func activity(_ activity: SSHOptions.Activity) throws {
    switch activity {
    case .exec:
      let channel = try open("session")
      try ask(channel, "env", text("LANG") + text("C.UTF-8"), reply: nil)
      try ask(channel, "exec", text("uptime"))
      try data(channel, true, fill(0x5a, max(1, out.downSize())))
      try close(channel)
    case .failedExec:
      let channel = try open("session")
      try ask(channel, "exec", text("missing-command"))
      try send(true, [95] + number(channel.toClient) + number(1) + text("sh: missing-command: not found\n"))
      note("channel.extended-data")
      opened[channel.toClient]?.bytes[1] += 31
      try close(channel, status: 127)
    case .killed:
      let channel = try open("session")
      try ask(channel, "exec", text("sleep 60"))
      try ask(channel, "signal", text("TERM"), reply: nil)
      try close(channel, killedBy: "TERM")
    case .shell:
      let channel = try open("session")
      // Terminal, size in characters and pixels, and modes that end with zero.
      let modes = [129] + number(38400) + [128] + number(38400) + [0]
      let size = number(120) + number(40) + number(0) + number(0)
      try ask(channel, "pty-req", text("xterm-256color") + size + vector32(modes))
      try ask(channel, "shell")
      try data(channel, true, Array("Welcome\r\n$ ".utf8))
      let command = "ls -l\r"
      for character in command.utf8 {
        flush()
        wantsPause = out.number(40_000..<300_000)
        // Every key is one packet, and so is its echo.
        try data(channel, false, [character])
        try data(channel, true, [character])
      }
      try data(channel, true, fill(0x5a, max(1, out.downSize())))
      try ask(channel, "window-change", number(100) + number(30) + number(0) + number(0), reply: nil)
      try send(false, [94] + number(channel.toServer) + text("\u{4}"))
      opened[channel.toClient]?.bytes[0] += 1
      note("shell.keystrokes")
      try close(channel)
    case .sftpRead, .sftpReadProgram, .sftpWrite, .sftpList, .sftpReadResumed, .sftpReadUnordered, .sftpWriteResumed, .sftpRewrite:
      try transfer(activity)
    case .scp:
      let channel = try open("session")
      let size = max(1, out.upSize())
      try ask(channel, "exec", text("scp -t /tmp/file"))
      try data(channel, true, [0])
      try data(channel, false, Array("C0644 \(min(size, TLSSession.largestBody)) file\n".utf8))
      try data(channel, true, [0])
      try data(channel, false, fill(0x5a, size) + [0])
      var file = FileDigest()
      file.add(Content(fill(0x5a, size)))
      opened[channel.toClient]?.file = file
      try data(channel, true, [0])
      try send(false, [96] + number(channel.toServer))
      note("transfer.scp")
      try close(channel)
    case .bulk:
      let channel = try open("session")
      try ask(channel, "exec", text("cat backup.tar"))
      try data(channel, true, fill(0x5a, 2_200_000))
      try close(channel)
    case .subsystemRefused:
      let channel = try open("session")
      try ask(channel, "subsystem", text("netconf"), reply: false)
      try close(channel, status: nil, isRefused: true)
    case .localForward:
      let channel = try open(
        "direct-tcpip", text("db.example.test") + number(5432) + text("127.0.0.1") + number(50000),
        to: "db.example.test:5432")
      try data(channel, false, fill(0x31, max(1, out.upSize())))
      try data(channel, true, fill(0x32, max(1, out.downSize())))
      try close(channel, status: nil)
    case .streamForward:
      let channel = try open("direct-streamlocal@openssh.com", text("/run/app.sock") + text("") + number(0), to: "/run/app.sock")
      try data(channel, false, Array("ping".utf8))
      try close(channel, status: nil)
    case .refusedForward:
      let mine = channels
      channels += 1
      let target = text("closed.example.test") + number(25) + text("127.0.0.1") + number(50001)
      try send(false, [90] + text("direct-tcpip") + number(mine) + number(2_097_152) + number(32768) + target)
      try send(true, [92] + number(mine) + number(2) + text("Connection refused") + text(""))
      note("channel.open-failure")
      inside(
        "ssh-channel", "direct-tcpip closed.example.test:25", "open failed: Connection refused", .error,
        ["orig_bytes": "0", "resp_bytes": "0"])
    case .remoteForward:
      try send(false, [80] + text("tcpip-forward") + [1] + text("") + number(0))
      try send(true, [81] + number(40022))
      note("global.tcpip-forward", "global.success")
      inside("ssh-forward", "tcpip-forward *:0", "port 40022")
      let channel = try open(
        "forwarded-tcpip", text("") + number(40022) + text("198.51.100.7") + number(50100), to: "*:40022",
        fromServer: true)
      try data(channel, true, Array("hello".utf8))
      try data(channel, false, Array("reply".utf8))
      try close(channel, status: nil)
      try send(false, [80] + text("cancel-tcpip-forward") + [1] + text("") + number(40022))
      try send(true, [81])
      note("global.cancel-tcpip-forward")
      inside("ssh-forward", "cancel-tcpip-forward *:40022", "OK")
    case .agent:
      let channel = try open("session")
      try ask(channel, "auth-agent-req@openssh.com")
      try ask(channel, "exec", text("ssh next-host"))
      let agent = try open("auth-agent@openssh.com", fromServer: true)
      try data(agent, true, number(1) + [11])
      try data(agent, false, number(5) + [12, 0, 0, 0, 0])
      try close(agent, status: nil)
      try close(channel)
    case .x11:
      let channel = try open("session")
      try ask(channel, "x11-req", [0] + text("MIT-MAGIC-COOKIE-1") + text(hex(out.rng.bytes(16))) + number(0))
      try ask(channel, "exec", text("xclock"))
      let window = try open("x11", text("127.0.0.1") + number(50200), fromServer: true)
      try data(window, true, [0x6c, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0])
      try close(window, status: nil)
      try close(channel)
    case .keepAlive:
      for _ in 0..<2 {
        flush()
        wantsPause = 15_000_000
        try send(true, [80] + text("keepalive@openssh.com") + [1])
        try send(false, [82])
      }
      note("global.keepalive", "global.failure")
    case .hostKeys:
      let blob = hostKeyBlob()
      try send(true, [80] + text("hostkeys-00@openssh.com") + [0] + vector32(blob))
      note("global.hostkeys")
    case .ping:
      try send(false, [192] + text("chaff"))
      try send(true, [193] + text("chaff"))
      note("transport.ping")
    case .multiplexed:
      let first = try open("session")
      let second = try open("session")
      try ask(first, "exec", text("tail -f log"))
      try ask(second, "exec", text("date"))
      try data(first, true, Array("line 1\n".utf8))
      try data(second, true, Array("today\n".utf8))
      try data(first, true, Array("line 2\n".utf8))
      try close(second)
      try close(first)
      note("channel.multiplexed")
    }
  }

  // MARK: SFTP

  private mutating func transfer(_ activity: SSHOptions.Activity) throws {
    let channel = try open("session")
    try ask(channel, "subsystem", text("sftp"))
    func packet(_ type: UInt8, _ body: [UInt8]) -> [UInt8] { vector32([type] + body) }
    try data(channel, false, packet(1, number(3)))
    try data(channel, true, packet(2, number(3) + text("posix-rename@openssh.com") + text("1")))
    var id = 0
    /// `record` is the operation, its answer, and whether that is a failure.
    func call(
      _ type: UInt8, _ body: [UInt8], _ answer: UInt8, _ result: [UInt8], _ record: (String, String, Bool)? = nil
    ) throws {
      id += 1
      try data(channel, false, packet(type, number(id) + body))
      try data(channel, true, packet(answer, number(id) + result))
      if let record { inside("sftp", record.0, record.1, record.2 ? .error : .ok) }
    }
    let done = number(0) + text("Success") + text("")
    let attributes = number(4) + number(0o100644)
    try call(16, text("."), 104, number(1) + text("/home/bench") + text("/home/bench") + number(0), ("REALPATH .", "/home/bench", false))
    let handle = text("h1")
    if activity == .sftpList {
      try call(11, text("/home/bench"), 102, handle)
      let names = ["notes.txt", "data.csv"]
      let list = names.flatMap { text($0) + text("-rw-r--r-- 1 bench bench 10 \($0)") + attributes }
      try call(12, handle, 104, number(names.count) + list)
      try call(12, handle, 101, number(1) + text("End of file") + text(""))
      try call(4, handle, 101, done, ("OPENDIR /home/bench", "OK", false))
      try call(
        17, text("missing"), 101, number(2) + text("No such file") + text(""), ("STAT missing", "No such file", true))
      note("sftp.list", "sftp.error")
    } else if ![.sftpRead, .sftpReadProgram, .sftpWrite].contains(activity) {
      // A part of the file, or its blocks in another order than usual.
      let reads = activity == .sftpReadResumed || activity == .sftpReadUnordered
      let size = 90_000
      let isNew = activity == .sftpRewrite
      if !isNew {
        try call(
          17, text("data.csv"), 105, number(1) + be(UInt64(reads ? size : 40_000)), ("STAT data.csv", "OK", false))
      }
      try call(3, text("data.csv") + number(reads ? 1 : isNew ? 0x1a : 2) + number(0), 102, handle)
      let places: [(Int, Int)] =
        switch activity {
        case .sftpReadResumed: [(50_000, 30_000), (80_000, 10_000)]
        case .sftpReadUnordered: [(30_000, 30_000), (60_000, 30_000), (0, 30_000)]
        case .sftpWriteResumed: [(40_000, 30_000), (70_000, 20_000)]
        default: [(0, 30_000), (30_000, 30_000), (0, 100), (60_000, 20_000)]
        }
      var file = MovedFile(name: "data.csv", size: isNew ? 0 : reads ? size : 40_000)
      var requests = [(number: Int, place: Int, data: [UInt8])]()
      for (place, count) in places {
        let bytes = out.rng.bytes(count)
        file.add(Content(bytes), at: place)
        id += 1
        requests.append((id, place, bytes))
        let offset = be(UInt64(place))
        try data(
          channel, false,
          reads
            ? packet(5, number(id) + handle + offset + number(count)) : packet(6, number(id) + handle + offset + vector32(bytes)))
      }
      // All were asked before the first answer, and a server with several disks may answer the last one first.
      for request in activity == .sftpReadUnordered ? requests.reversed() : requests {
        try data(
          channel, true,
          reads ? packet(103, number(request.number) + vector32(request.data)) : packet(101, number(request.number) + done))
      }
      try call(4, handle, 101, done)
      inside("sftp", "OPEN data.csv", "OK", .ok, [reads ? "received_file" : "sent_file": file.text!])
      note(reads ? "sftp.read" : "sftp.write")
      note(activity == .sftpReadUnordered ? "sftp.unordered" : isNew ? "sftp.rewritten" : "sftp.resumed")
    } else {
      let isProgram = activity == .sftpReadProgram
      let reads = activity == .sftpRead || isProgram
      let name = isProgram ? "tool.exe" : "data.csv"
      var size = min(max(1, reads ? out.downSize() : out.upSize()), TLSSession.largestBody)
      let program = WindowsProgram()
      let content = isProgram ? program.content(size, &out.rng).bytes : fill(0x5a, size)
      size = content.count
      if reads { try call(17, text(name), 105, attributes, ("STAT \(name)", "OK", false)) }
      try call(3, text(name) + number(reads ? 1 : 0x1a) + number(0), 102, handle)
      var place = 0
      while place < size {
        let part = min(32000, size - place)
        let offset = be(UInt64(place))
        if reads {
          try call(5, handle + offset + number(32000), 103, vector32(Array(content[place..<place + part])))
        } else {
          try call(6, handle + offset + vector32(Array(content[place..<place + part])), 101, done)
        }
        place += part
      }
      try call(4, handle, 101, done)
      var digest = FileDigest()
      digest.add(Content(content))
      var fields = [reads ? "received_file" : "sent_file": digest.text(name: name)!]
      if isProgram { fields["executable"] = program.truth }
      inside("sftp", "OPEN \(name)", "OK", .ok, fields)
      if reads { note("sftp.read") } else { note("sftp.write") }
      if !reads {
        try call(18, text("data.csv") + text("old.csv"), 101, done, ("RENAME data.csv old.csv", "OK", false))
        try call(13, text("old.csv"), 101, done, ("REMOVE old.csv", "OK", false))
        try call(14, text("folder") + number(0), 101, done, ("MKDIR folder", "OK", false))
        note("sftp.manage")
      }
    }
    try close(channel)
  }
}
