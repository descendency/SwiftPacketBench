import Foundation
import PacketCraft

/// Remote desktops of Windows. Each case is one connection.
///
/// Everything up to the login is exact, apart from hashes that need the key of the server's certificate. The
/// screen and input that follow have only the right framing.
struct RDPModel: ProtocolModel {
  let name = "rdp"
  let port: UInt16 = 3389
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "MS-RDPBCGR 2.2.1.1":
      "request.cookie request.routing-token request.restricted-admin request.redirected-authentication "
      + "request.correlation request.old-client offer.SSL offer.HYBRID offer.RDSTLS offer.HYBRID_EX offer.RDSAAD",
    "MS-RDPBCGR 2.2.1.2":
      "security.RDP security.SSL security.HYBRID security.HYBRID_EX security.RDSTLS security.RDSAAD answer.old-server "
      + failures.sorted { $0.key < $1.key }.map { "failure.\($0.value)" }.joined(separator: " "),
    "MS-RDPBCGR 2.2.1.3":
      "client.minimal client.monitors client.redirected-session client.product-id "
      + "color-depth.8 color-depth.15 color-depth.16 color-depth.24 color-depth.32 "
      + "channel.rdpdr channel.rdpsnd channel.cliprdr channel.drdynvc channel.rail",
    "MS-RDPBCGR 2.2.1.4":
      "method.40bit method.56bit method.128bit method.FIPS "
      + "level.low level.client-compatible level.high level.FIPS "
      + "certificate.proprietary certificate.x509 certificate.temporary result.user-rejected "
      + "result.resources-not-available result.too-many-channels",
    "MS-RDPBCGR 2.2.1.11": "login.password login.automatic login.shell",
    "MS-RDPBCGR 5.4.5": "session.tls session.credssp",
    "MS-CSSP 2.2": "auth.NTLM auth.Kerberos credssp.STATUS_LOGON_FAILURE credssp.ACCESS_DENIED",
    "MS-RDPBCGR 1.3.1": "session.unanswered session.split session.fast-path session.disconnect",
  ])

  private static let failures: [UInt32: String] = [
    1: "SSL_REQUIRED_BY_SERVER", 2: "SSL_NOT_ALLOWED_BY_SERVER", 3: "SSL_CERT_NOT_ON_SERVER", 4: "INCONSISTENT_FLAGS",
    5: "HYBRID_REQUIRED_BY_SERVER", 6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
  ]
  private static let securities: [(UInt32, String)] = [
    (1, "SSL"), (2, "HYBRID"), (4, "RDSTLS"), (8, "HYBRID_EX"), (16, "RDSAAD"),
  ]

  /// What a client is like.
  private struct Client {
    var name = "WS01"
    var build: UInt32 = 19041
    var keyboard: UInt32 = 1033
    var size: (UInt16, UInt16) = (1920, 1080)
    /// Bits of a pixel. 32 has a flag of its own.
    var depth: UInt16 = 32
    var product = ""
    var channels = ["rdpdr", "rdpsnd", "cliprdr", "drdynvc"]
    var monitors = 1
    var session: UInt32?
    /// A client that ends its settings before the color depth.
    var isMinimal = false
    var automatic = true
    var shell = ""

    static let all = [
      Client(), Client(name: "LAPTOP-7", build: 22621, keyboard: 1031, size: (2560, 1440), monitors: 2),
      Client(name: "KIOSK", build: 7601, keyboard: 1036, size: (1280, 1024), depth: 16, channels: ["rdpdr"], automatic: false, shell: "orders.exe"),
      Client(name: "MACBOOK", build: 25282, keyboard: 2057, size: (1440, 900), depth: 24, product: "55034-112-0000016-00372"),
      Client(name: "OLD-PC", build: 2600, keyboard: 1041, size: (1024, 768), depth: 15, product: "55274-640-1011873-23081", channels: ["cliprdr"]),
      Client(name: "ADMIN", build: 9600, keyboard: 1045, size: (1680, 1050), session: 0),
      Client(name: "APPS", build: 17763, keyboard: 1040, size: (1920, 1200), channels: ["rdpdr", "rail", "cliprdr"]),
      Client(name: "THIN", build: 3790, keyboard: 1049, size: (800, 600), depth: 8, channels: []),
    ]
  }

  /// How RDP encrypts by itself.
  private struct Encryption {
    var method: UInt32
    var level: UInt32
    var x509 = false
    var temporary = false

    var name: String { [1: "40bit", 2: "128bit", 8: "56bit", 16: "FIPS"][method]! }
    var levelName: String { [1: "low", 2: "client-compatible", 3: "high", 4: "FIPS"][level]! }
  }

  private struct Session {
    var out: ConversationBuilder
    let client: Client
    var cookie: String?
    private var fields = [String: String]()
    /// What only the secrets show.
    private var hidden = [String: String]()
    private var chosen: UInt32 = 0

    init(_ out: ConversationBuilder, _ client: Client? = nil, cookie: String? = "alice") {
      self.out = out
      self.client = client ?? self.out.pick(Client.all)
      self.cookie = cookie
      fields["cookie"] = cookie
    }

    var request: String { cookie.map { "CONNECT \($0)" } ?? "CONNECT" }

    mutating func send(_ server: Bool, _ bytes: [UInt8], pause: UInt64 = 0) {
      if server { out.server(Content(bytes), pause: pause) } else { out.client(Content(bytes), pause: pause) }
    }
    /// The header that says how long a message is.
    static func packet(_ body: [UInt8]) -> [UInt8] { [3, 0] + be(UInt16(body.count + 4)) + body }
    mutating func data(_ server: Bool, _ body: [UInt8], pause: UInt64 = 0) {
      send(server, Self.packet([2, 0xf0, 0x80] + body), pause: pause)
    }
    static func length(_ count: Int) -> [UInt8] { be(UInt16(count) | 0x8000) }

    // MARK: Negotiation

    /// `offer` is nil for clients that only know the encryption of RDP itself.
    func ask(_ offer: UInt32?, flags: UInt8 = 0, token: String? = nil, correlation: [UInt8]? = nil) -> [UInt8] {
      var rest = (token ?? cookie.map { "Cookie: mstshash=\($0)" }).map { Array("\($0)\r\n".utf8) } ?? []
      if let offer { rest += [1, flags | (correlation == nil ? 0 : 8), 8, 0] + le(offer) }
      if let correlation { rest += [6, 0, 36, 0] + correlation + Array(repeating: 0, count: 16) }
      return Self.packet([UInt8(rest.count + 6), 0xe0, 0, 0, 0, 0, 0] + rest)
    }
    mutating func connect(_ offer: UInt32?, flags: UInt8 = 0, token: String? = nil, correlates: Bool = false) {
      let correlation = correlates ? out.rng.bytes(16) : nil
      send(false, ask(offer, flags: flags, token: token, correlation: correlation))
      noteRequest(offer, flags: flags, token: token, correlates: correlates)
    }
    mutating func noteRequest(_ offer: UInt32?, flags: UInt8 = 0, token: String? = nil, correlates: Bool = false) {
      if token != nil { out.cover("request.routing-token") } else if cookie != nil { out.cover("request.cookie") }
      guard let offer else { return out.cover("request.old-client") }
      for (bit, name) in RDPModel.securities where offer & bit != 0 { out.cover("offer.\(name)") }
      if flags & 1 != 0 { out.cover("request.restricted-admin") }
      if flags & 2 != 0 { out.cover("request.redirected-authentication") }
      if correlates { out.cover("request.correlation") }
    }
    /// The server picks one, or only confirms if it is old.
    mutating func confirm(_ security: UInt32?) {
      let rest = security.map { [2, 0x1f, 8, 0] + le($0) } ?? []
      send(true, Self.packet([UInt8(rest.count + 6), 0xd0, 0, 0, 0x12, 0x34, 0] + rest), pause: out.number(200..<4000))
      guard let security else { return out.cover("answer.old-server") }
      chosen = security
      fields["security"] = security == 0 ? "RDP" : RDPModel.securities.first { $0.0 == security }!.1
      out.cover("security.\(fields["security"]!)")
    }
    mutating func refuse(_ code: UInt32) {
      send(true, Self.packet([14, 0xd0, 0, 0, 0x12, 0x34, 0, 3, 0, 8, 0] + le(code)), pause: 300)
      let name = RDPModel.failures[code]!
      out.expect(ExpectedTransaction("rdp", request: request, response: name, .error, fields: details(fields)))
      out.cover("failure.\(name)")
      out.conversation.ending = .closedByServer
    }

    // MARK: Settings

    private static func block(_ type: UInt16, _ body: [UInt8]) -> [UInt8] { le(type) + le(UInt16(body.count + 4)) + body }
    private static func fixed(_ text: String, _ size: Int) -> [UInt8] {
      let bytes = wide(text)
      return bytes + Array(repeating: 0, count: size - bytes.count)
    }
    /// The limits of T.125, of which the last is the size of a message.
    private static func limits(_ values: [Int]) -> [UInt8] { DER.tlv(0x30, values.flatMap { DER.integer($0) }) }

    private mutating func clientBlocks(_ methods: UInt32) -> [UInt8] {
      var core = le(UInt32(client.isMinimal ? 0x80001 : 0x80004)) + le(client.size.0) + le(client.size.1) + [1, 0xca, 3, 0xaa]
      core += le(client.keyboard) + le(client.build) + Self.fixed(client.name, 32) + le(UInt32(4)) + le(UInt32(0))
      core += le(UInt32(12)) + Array(repeating: 0, count: 64)
      if !client.isMinimal {
        let wants32 = client.depth == 32
        // The flags say that the client can take error messages, and wants 32 bits for a pixel.
        core += [1, 0xca, 1, 0] + le(UInt32(0)) + le(wants32 ? 24 : client.depth) + le(UInt16(15))
        core += le(UInt16(wants32 ? 3 : 1)) + Self.fixed(client.product, 64) + [0, 0] + le(chosen)
      }
      var blocks = Self.block(0xc001, core)
      let session = client.session.map { le(UInt32(0x0f)) + le($0) } ?? le(UInt32(0x0d)) + le(UInt32(0))
      blocks += Self.block(0xc004, session) + Self.block(0xc002, le(methods) + le(UInt32(0)))
      if !client.channels.isEmpty {
        let list = client.channels.flatMap { name in
          Array(name.utf8) + Array(repeating: 0, count: 8 - name.utf8.count) + le(UInt32(0xc080_0000))
        }
        blocks += Self.block(0xc003, le(UInt32(client.channels.count)) + list)
      }
      if client.monitors > 1 {
        var list = le(UInt32(0)) + le(UInt32(client.monitors))
        for number in 0..<client.monitors {
          let left = Int32(number) * Int32(client.size.0)
          list += le(left) + le(Int32(0)) + le(left + Int32(client.size.0) - 1) + le(Int32(client.size.1) - 1)
          list += le(UInt32(number == 0 ? 1 : 0))
        }
        blocks += Self.block(0xc005, list)
      }
      return blocks
    }
    private mutating func noteClient() {
      hidden["client_name"] = client.name
      hidden["client_build"] = String(client.build)
      if client.isMinimal { out.cover("client.minimal") } else { out.cover("color-depth.\(client.depth)") }
      if client.monitors > 1 { out.cover("client.monitors") }
      if client.session != nil { out.cover("client.redirected-session") }
      if !client.product.isEmpty, !client.isMinimal { out.cover("client.product-id") }
      out.cover(client.channels.map { "channel.\($0)" })
    }

    /// The first message of the client after the negotiation.
    mutating func introduce(pieces: Bool = false) {
      let blocks = clientBlocks(chosen == 0 ? 0x1b : 0)
      let (head, name): ([UInt8], [UInt8]) = ([0, 5, 0, 0x14, 0x7c, 0, 1], [0, 8, 0, 0x10, 0, 1, 0xc0, 0])
      let content = name + Array("Duca".utf8) + Self.length(blocks.count) + blocks
      let conference = head + Self.length(content.count) + content
      let start: [UInt8] = [4, 1, 1, 4, 1, 1, 1, 1, 0xff]
      let body =
        start + Self.limits([34, 2, 0, 1, 0, 1, 65535, 2]) + Self.limits([1, 1, 1, 1, 0, 1, 1056, 2])
        + Self.limits([65535, 64535, 65535, 1, 0, 1, 65535, 2]) + DER.tlv(4, conference)
      let message = Self.packet([2, 0xf0, 0x80, 0x7f] + DER.tlv(0x65, body))
      if pieces {
        send(false, Array(message[..<50]))
        send(false, Array(message[50...]), pause: 300)
        out.cover("session.split")
      } else {
        send(false, message)
      }
      noteClient()
    }

    private mutating func certificate(_ encryption: Encryption) -> [UInt8] {
      if encryption.x509 {
        // A license server makes the certificate of the server. The authority comes first.
        let authority = Certificate(subject: "Bench License Server", issuer: "Bench License Server", key: .rsa(2048), authority: true)
        let server = Certificate(subject: "ncalrpc:TS01", issuer: authority.subject, key: .rsa(2048))
        let chain = [authority.encoded(&out.rng), server.encoded(&out.rng)]
        fields["subject"] = "CN=\(server.subject)"
        fields["issuer"] = "CN=\(server.issuer)"
        fields["certificate"] = hex(HashKind.sha256.digest(chain[1]))
        out.cover("certificate.x509")
        return le(UInt32(2)) + le(UInt32(2)) + chain.flatMap { le(UInt32($0.count)) + $0 } + Array(repeating: 0, count: 16)
      }
      out.cover("certificate.proprietary")
      if encryption.temporary { out.cover("certificate.temporary") }
      let modulus = Array(PublicKey.integer(bits: 512, &out.rng).reversed()) + Array(repeating: 0, count: 8)
      let key = Array("RSA1".utf8) + le(UInt32(72)) + le(UInt32(512)) + le(UInt32(63)) + le(UInt32(65537)) + modulus
      let signature = out.rng.bytes(64) + Array(repeating: 0, count: 8)
      return le(UInt32(encryption.temporary ? 0x8000_0001 : 1)) + le(UInt32(1)) + le(UInt32(1)) + le(UInt16(6))
        + le(UInt16(key.count)) + key + le(UInt16(8)) + le(UInt16(signature.count)) + signature
    }

    /// The server's answer. The connection ends if one of the results is not zero.
    mutating func accept(_ encryption: Encryption?, result: UInt8 = 0, conference: UInt8 = 0) {
      var blocks = Self.block(0x0c01, le(UInt32(0x80004)) + le(chosen == 0 ? UInt32(0) : chosen | 1))
      var security = [UInt8](repeating: 0, count: 8)
      if let encryption {
        let certificate = certificate(encryption)
        security = le(encryption.method) + le(encryption.level) + le(UInt32(32)) + le(UInt32(certificate.count))
        security += out.rng.bytes(32) + certificate
        fields["encryption"] = "\(encryption.name) \(encryption.levelName)"
        fields["security"] = "RDP"
        out.cover("method.\(encryption.name)", "level.\(encryption.levelName)", "security.RDP")
      }
      blocks += Self.block(0x0c02, security)
      let count = client.channels.count
      var numbers = (0..<count).flatMap { le(UInt16(1004 + $0)) }
      if count % 2 == 1 { numbers += [0, 0] }
      blocks += Self.block(0x0c03, le(UInt16(1003)) + le(UInt16(count)) + numbers)
      if result != 0 || conference != 0 { blocks = [] }
      // The result of the conference takes three bits after the one for extensions.
      let head: [UInt8] = [0, 5, 0, 0x14, 0x7c, 0, 1, 0x2a, 0x14, 0x76, 0x0a, 1, 1, conference << 4, 1, 0xc0, 0]
      let answer = head + Array("McDn".utf8) + Self.length(blocks.count) + blocks
      let start: [UInt8] = [10, 1, result, 2, 1, 0]
      let body = start + Self.limits([34, 3, 0, 1, 0, 1, 65528, 2]) + DER.tlv(4, answer)
      send(true, Self.packet([2, 0xf0, 0x80, 0x7f] + DER.tlv(0x66, body)), pause: out.number(300..<9000))
    }

    /// The number of the user, whose own channel comes after those of the client. Numbers start at 1001.
    private var user: UInt16 { UInt16(3 + client.channels.count) }

    /// Opens the channels. Each has a number, and so has the user.
    mutating func join() {
      data(false, [4, 1, 0, 1, 0])
      data(false, [0x28])
      data(true, [0x2e, 0] + be(user))
      for channel in [1001 + user, 1003] + (0..<client.channels.count).map({ UInt16(1004 + $0) }) {
        data(false, [0x38] + be(user) + be(channel))
        data(true, [0x3e, 0] + be(user) + be(channel) + be(channel))
      }
    }
    /// Data in the main channel.
    mutating func channel(_ server: Bool, _ body: [UInt8], pause: UInt64 = 0) {
      data(server, [server ? 0x68 : 0x64] + be(server ? 1 : user) + be(UInt16(1003)) + [0x70] + Self.length(body.count) + body, pause: pause)
    }

    // MARK: Login

    /// Sends the user, in clear or as RDP encrypts it.
    mutating func login(sealed: Bool, user: String = "alice") {
      func text(_ text: String) -> [UInt8] { wide(text) + [0, 0] }
      let password = client.automatic ? "secret" : ""
      let parts = ["EXAMPLE", user, password, client.shell, ""]
      var info = le(UInt32(client.keyboard)) + le(UInt32(client.automatic ? 0x1bb : 0x1b3) | 0x10)
      info += parts.flatMap { le(UInt16($0.utf16.count * 2)) } + parts.flatMap(text)
      let (address, folder) = (text(out.client), text("C:\\Windows\\System32\\mstscax.dll"))
      info += le(UInt16(out.client.contains(":") ? 23 : 2)) + le(UInt16(address.count)) + address + le(UInt16(folder.count)) + folder
      info += Array(repeating: 0, count: 172 + 4) + le(UInt32(7)) + [0, 0]
      if sealed {
        channel(false, le(UInt32(1)) + le(UInt32(72)) + out.rng.bytes(64) + Array(repeating: 0, count: 8))
        channel(false, le(UInt32(0x48)) + out.rng.bytes(8 + info.count))
      } else {
        channel(false, le(UInt32(0x40)) + info)
        hidden["user"] = "EXAMPLE\\\(user)"
        if client.automatic { out.cover("login.password", "login.automatic") }
        if !client.shell.isEmpty { out.cover("login.shell") }
      }
      // No license is needed.
      channel(true, le(UInt32(0x80)) + [0xff, 3, 16, 0] + le(UInt32(7)) + le(UInt32(2)) + le(UInt32(4)), pause: out.number(500..<30_000))
    }

    /// Input of the user, and what the screen shows.
    mutating func work(sealed: Bool) {
      for _ in 0..<min(out.exchanges(), 200) {
        // Two bytes of events for each key, after the number of events. The top bits say that it is encrypted.
        let events = Int(out.number(1..<5))
        let input = sealed ? out.rng.bytes(8 + events * 2) : (0..<events).flatMap { _ in [0, UInt8(out.number(2..<60))] }
        send(false, [UInt8(events << 2) | (sealed ? 0x80 : 0), UInt8(input.count + 2)] + input, pause: out.pause())
        var left = max(8, min(out.downSize(), 1 << 21))
        while left > 0 {
          let size = min(left, 16_000)
          send(true, [sealed ? 0x80 : 0] + Self.length(size + 3) + out.rng.bytes(size))
          left -= size
        }
      }
      out.cover("session.fast-path")
      // The user ended it.
      data(false, [0x21, 0x80])
      out.cover("session.disconnect")
    }

    /// One message of CredSSP.
    private static func credentials(_ parts: [(UInt8, [UInt8])]) -> [UInt8] {
      DER.tlv(0x30, DER.context(0, DER.integer(6)) + parts.flatMap { DER.context($0.0, $0.1) })
    }
    enum Verdict { case fine, wrongPassword, denied }

    /// The login of CredSSP, which comes before everything else inside TLS.
    mutating func authenticate(early: Bool, wrapped: Bool, _ verdict: Verdict = .fine) {
      func token(_ bytes: [UInt8]) -> (UInt8, [UInt8]) { (1, DER.sequence(DER.sequence(DER.context(0, DER.tlv(4, bytes))))) }
      let login = NTLM(host: "TS01", seals: true, &out.rng)
      var protection = NTLMProtection(login.sessionKey, seals: true)
      let (offer, challenge, answer) = (login.negotiate, login.challenge, login.authenticate(isEmpty: false))
      send(false, Self.credentials([token(wrapped ? SPNEGO.ntlm(offer) : offer)]))
      send(true, Self.credentials([token(wrapped ? SPNEGO.more(challenge) : challenge)]), pause: out.number(300..<6000))
      // Each side proves that it sees the same certificate. Random bytes stand for the hashes.
      let proof = protection.wrap(out.rng.bytes(32), fromServer: false)
      send(
        false,
        Self.credentials([token(wrapped ? SPNEGO.answer(answer) : answer), (3, DER.tlv(4, proof)), (5, DER.tlv(4, out.rng.bytes(32)))]))
      out.logKey("NTLM_HASH \(hex(NTLM.hash))")
      out.cover("auth.NTLM", "session.credssp")
      hidden["user"] = "EXAMPLE\\alice"
      if verdict == .wrongPassword {
        send(true, Self.credentials([(4, DER.integer(Int(Int32(bitPattern: 0xc000_006d))))]), pause: 900_000)
        out.cover("credssp.STATUS_LOGON_FAILURE")
        return
      }
      let echo = protection.wrap(out.rng.bytes(32), fromServer: true)
      send(true, Self.credentials([(3, DER.tlv(4, echo))]), pause: out.number(900..<20_000))
      let names = ["EXAMPLE", "alice", "secret"].enumerated().flatMap { DER.context(UInt8($0), DER.tlv(4, wide($1))) }
      let secret = DER.sequence(DER.context(0, DER.integer(1)), DER.context(1, DER.tlv(4, DER.tlv(0x30, names))))
      send(false, Self.credentials([(2, DER.tlv(4, protection.wrap(secret, fromServer: false)))]))
      if early { send(true, le(UInt32(verdict == .denied ? 5 : 0)), pause: 2000) }
      if verdict == .denied { out.cover("credssp.ACCESS_DENIED") }
    }

    // MARK: Connections

    /// Continues inside TLS. `reply` is what the secrets show in place of the kind of protection.
    mutating func secure(reply: String? = nil, _ body: (inout Self) -> Void) throws {
      var options = ConversationBuilder.upgrade(modern: out.number(0..<4) > 0)
      // Windows makes a certificate for itself.
      options.selfSigned = out.number(0..<3) > 0
      var inner = self
      try out.secure(options) { out in
        inner.out = out
        body(&inner)
        out = inner.out
      }
      (fields, hidden) = (inner.fields, inner.hidden)
      let security = fields["security"]!
      let clear = ExpectedTransaction("rdp", request: request, response: security, .ok, fields: details(fields))
      let opened = ExpectedTransaction(
        "rdp", request: request, response: reply ?? security, reply == nil ? .ok : .error,
        fields: details(fields.merging(hidden) { $1 }))
      // RDP came before TLS.
      out.conversation.transactions.insert(clear, at: 0)
      out.conversation.decrypted.insert(opened, at: 0)
      out.cover("session.tls")
    }
    /// Notes a connection whose settings everybody can read.
    mutating func note(_ failure: String? = nil) {
      out.expect(
        ExpectedTransaction(
          "rdp", request: request, response: failure ?? "RDP", failure == nil ? .ok : .error,
          fields: details(fields.merging(hidden) { $1 })))
      if let failure { out.cover("result.\(failure)") }
    }
    /// Everything after the negotiation, with the encryption of RDP.
    mutating func run(_ encryption: Encryption, pieces: Bool = false) {
      introduce(pieces: pieces)
      accept(encryption)
      join()
      login(sealed: true)
      work(sealed: true)
      note()
    }
    /// The same inside TLS.
    mutating func runInside() {
      introduce()
      accept(nil)
      join()
      login(sealed: false)
      work(sealed: false)
    }
  }

  // MARK: Cases

  private static func recipe(
    _ name: String, _ weight: UInt64, _ client: Client? = nil, cookie: String? = "alice",
    _ body: @escaping @Sendable (inout Session) throws -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in
      var session = Session(out, client, cookie: cookie)
      try body(&session)
      out = session.out
    }
  }
  private static func standard(_ name: String, _ weight: UInt64, _ encryption: Encryption) -> Recipe {
    recipe("standard.\(name)", weight) { session in
      session.connect(session.out.pick([0, 3]))
      session.confirm(0)
      session.run(encryption)
    }
  }
  private static func refused(_ code: UInt32, _ offer: UInt32, _ weight: UInt64 = 3) -> Recipe {
    recipe("refused.\(code)", weight) { session in
      session.connect(offer)
      session.refuse(code)
    }
  }
  private static func rejected(_ name: String, result: UInt8, conference: UInt8) -> Recipe {
    recipe("rejected.\(name)", 2) { session in
      session.connect(0)
      session.confirm(0)
      session.introduce()
      session.accept(nil, result: result, conference: conference)
      session.note(name)
      session.out.conversation.ending = .closedByServer
    }
  }
  private static let usual = Encryption(method: 2, level: 2)

  private static let recipes: [Recipe] = [
    recipe("credssp", 400) { session in
      session.connect(0x0b)
      session.confirm(8)
      try session.secure {
        $0.authenticate(early: true, wrapped: true)
        $0.runInside()
      }
    },
    recipe("credssp.older", 200) { session in
      session.connect(3)
      session.confirm(2)
      let wrapped = session.out.number(0..<2) == 0
      try session.secure {
        $0.authenticate(early: false, wrapped: wrapped)
        $0.runInside()
      }
    },
    recipe("credssp.wrong-password", 60) { session in
      session.connect(0x0b)
      session.confirm(8)
      try session.secure(reply: "STATUS_LOGON_FAILURE") { $0.authenticate(early: true, wrapped: true, .wrongPassword) }
    },
    recipe("credssp.denied", 5) { session in
      session.connect(0x0b)
      session.confirm(8)
      try session.secure(reply: "ACCESS_DENIED") { $0.authenticate(early: true, wrapped: true, .denied) }
    },
    recipe("credssp.restricted-admin", 5) { session in
      session.connect(0x0b, flags: 1, correlates: true)
      session.confirm(8)
      try session.secure {
        $0.authenticate(early: true, wrapped: false)
        $0.runInside()
      }
    },
    recipe("tls", 100) { session in
      session.connect(1)
      session.confirm(1)
      try session.secure { $0.runInside() }
    },
    recipe("tls.no-cookie", 30, cookie: nil) { session in
      session.connect(0x0b)
      session.confirm(1)
      try session.secure { $0.runInside() }
    },
    recipe("tls.every-offer", 5) { session in
      session.connect(0x1f, flags: 2)
      session.confirm(1)
      try session.secure { $0.runInside() }
    },
    recipe("balanced", 20, cookie: nil) { session in
      // A load balancer wrote the address and port of a server into the token.
      session.connect(3, token: "Cookie: msts=3640205228.15629.0000")
      session.confirm(1)
      try session.secure { $0.runInside() }
    },
    standard("client-compatible", 40, usual), standard("high", 20, Encryption(method: 2, level: 3)),
    standard("low", 5, Encryption(method: 2, level: 1, temporary: true)),
    standard("56bit", 3, Encryption(method: 8, level: 2)), standard("40bit", 3, Encryption(method: 1, level: 2)),
    standard("fips", 3, Encryption(method: 16, level: 4)),
    standard("x509", 15, Encryption(method: 2, level: 2, x509: true)),
    recipe("standard.split", 5) { session in
      session.connect(0)
      session.confirm(0)
      session.run(usual, pieces: true)
    },
    recipe("old", 10, Client(name: "NT4", build: 419, size: (640, 480), channels: [], isMinimal: true)) { session in
      session.connect(nil)
      session.confirm(nil)
      session.run(Encryption(method: 1, level: 1))
    },
    recipe("old-server", 5) { session in
      session.connect(3)
      session.confirm(nil)
      session.run(usual)
    },
    refused(1, 0), refused(2, 1), refused(3, 1), refused(4, 2), refused(5, 1, 20), refused(6, 2),
    rejected("user-rejected", result: 0, conference: 1),
    rejected("resources-not-available", result: 0, conference: 2),
    rejected("too-many-channels", result: 11, conference: 0),
    recipe("unanswered", 10) { session in
      session.connect(3)
      session.out.expect(ExpectedTransaction("rdp", request: session.request, .unanswered, fields: details(["cookie": session.cookie])))
      session.out.cover("session.unanswered")
      session.out.conversation.ending = .reset
    },
  ]
}

/// How RDP opens a second way over UDP, beside the connection over TCP. TLS or DTLS would be inside what
/// follows, for which random bytes stand here.
struct RDPEUDPModel: ProtocolModel {
  let name = "rdpeudp"
  let port: UInt16 = 3389
  let transport = Conversation.Transport.udp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "MS-RDPEUDP 2.2.2.9": "client-version.1 client-version.2 client-version.3 server-version.1 server-version.2 server-version.3 "
      + "handshake.cookie-hash",
    "MS-RDPEUDP 2.2.2.5": "handshake.smaller-datagrams",
    "MS-RDPEUDP 2.2.2.1": "mode.reliable mode.lossy request.correlation",
    "MS-RDPEUDP 3.1.5.1": "handshake.repeated handshake.unanswered handshake.downgrade data.version-1 data.version-2",
    "MS-RDPEUDP 1.3.2": "session.tls session.dtls",
  ])

  private static let numbers: [Int: UInt16] = [1: 1, 2: 2, 3: 0x101]

  private static func syn(
    _ version: Int?, lossy: Bool, number: UInt32, acknowledges: UInt32?, correlation: [UInt8]?, hash: [UInt8]?,
    limit: UInt16 = 1232
  ) -> [UInt8] {
    var flags: UInt16 = acknowledges == nil ? 1 : 5
    if lossy { flags |= 0x200 }
    if correlation != nil { flags |= 0x800 }
    if version != nil { flags |= 0x1000 }
    var bytes = be(acknowledges ?? .max) + be(UInt16(64)) + be(flags) + be(number) + be(limit) + be(limit)
    if let correlation { bytes += correlation + Array(repeating: 0, count: 16) }
    if let version { bytes += be(UInt16(1)) + be(numbers[version]!) + (hash ?? []) }
    return bytes + Array(repeating: 0, count: 1232 - bytes.count)
  }

  /// `version` and `answer` are nil for sides that do not tell one, which means 1.
  private static func recipe(
    _ name: String, _ weight: UInt64, _ version: Int?, _ answer: Int?, lossy: Bool = false, correlates: Bool = false,
    repeats: Int = 0, isAnswered: Bool = true, limit: UInt16 = 1232
  ) -> Recipe {
    Recipe(name, weight) { out in
      let (mine, theirs) = (UInt32(truncatingIfNeeded: out.rng.next()), UInt32(truncatingIfNeeded: out.rng.next()))
      let correlation = correlates ? out.rng.bytes(16) : nil
      // The hash of a secret that the server gave over TCP.
      let first = syn(
        version, lossy: lossy, number: mine, acknowledges: nil, correlation: correlation, hash: version == 3 ? out.rng.bytes(32) : nil)
      for number in 0...repeats { out.client(Content(first), pause: number == 0 ? 0 : 1_000_000) }
      let request = "SYN v\(version ?? 1)"
      out.cover("client-version.\(version ?? 1)", lossy ? "mode.lossy" : "mode.reliable")
      if correlates { out.cover("request.correlation") }
      if version == 3 { out.cover("handshake.cookie-hash") }
      if repeats > 0 { out.cover("handshake.repeated") }
      guard isAnswered else {
        out.cover("handshake.unanswered")
        return out.expect(ExpectedTransaction("rdpeudp", request: request, .unanswered))
      }
      out.server(
        Content(syn(answer, lossy: lossy, number: theirs, acknowledges: mine, correlation: nil, hash: nil, limit: limit)), pause: out.number(200..<4000))
      out.cover("server-version.\(answer ?? 1)")
      if limit < 1232 { out.cover("handshake.smaller-datagrams") }
      if answer ?? 1 < version ?? 1 { out.cover("handshake.downgrade") }
      out.expect(ExpectedTransaction("rdpeudp", request: request, response: "SYN-ACK v\(answer ?? 1)", .ok))

      let common = min(version ?? 1, answer ?? 1)
      out.cover(common == 3 ? "data.version-2" : "data.version-1")
      var counts: [UInt32] = [mine, theirs]
      for _ in 0..<min(out.exchanges(), 100) {
        for side in [0, 1] {
          var left = max(1, min(side == 0 ? out.upSize() : out.downSize(), 200_000))
          while left > 0 {
            let size = min(left, 1100)
            left -= size
            counts[side] &+= 1
            // Version 2 of the protocol has another header.
            let header =
              common == 3
              ? le(UInt16(0x0104)) + le(UInt16(truncatingIfNeeded: counts[side]))
              : be(counts[1 - side]) + be(UInt16(64)) + be(UInt16(0x0c)) + [0, 0, 0, 0] + be(counts[side]) + be(counts[side])
            let content = Content(header + out.rng.bytes(size))
            let pause: UInt64 = side == 0 && left + size > 1100 ? 200 : 20
            if side == 0 { out.client(content, pause: pause) } else { out.server(content, pause: pause) }
          }
        }
      }
    }
  }

  private static let recipes: [Recipe] = [
    recipe("version-3", 300, 3, 3), recipe("version-3.correlated", 60, 3, 3, correlates: true),
    recipe("version-3.older-server", 40, 3, 2), recipe("version-2", 60, 2, 2),
    recipe("version-2.lossy", 30, 2, 2, lossy: true), recipe("version-1", 10, nil, nil),
    recipe("version-1.lossy", 10, nil, nil, lossy: true), recipe("version-2.old-server", 5, 2, nil),
    recipe("version-2.smaller", 5, 2, 2, limit: 1132),
    recipe("repeated", 10, 3, 3, repeats: 1), recipe("unanswered", 40, 3, nil, repeats: 2, isAnswered: false),
  ]
}
