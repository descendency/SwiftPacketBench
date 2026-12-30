import Foundation

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

enum SSHFixture {
  private static func field(_ data: Data) -> Data { Data(be(UInt32(data.count))) + data }
  private static func packet(_ payload: Data) -> Data {
    var padding = 8 - ((5 + payload.count) % 8)
    if padding < 4 { padding += 8 }
    return field(
      Data([UInt8(padding)]) + payload + Data(SHA256.hash(data: payload)).prefix(padding))
  }

  // CryptoKit may randomize valid Ed25519 signatures. Freeze just those bytes
  // so captures reproduce across runs. HandshakeTests verifies each signature
  // over the independently reconstructed RFC 8731 exchange hash.
  private static let signatures = [
    "Jxzm62Nahgwy9n08fgAj/tvpKb6H/cOhKIbVIxYMnP5iQGwii0GsLpOWtUg79CWyRrBhlcpWCzYSE5Mau9bTDA==",
    "dLlngXAW3NzWHtL3+p+pNKYpN5Ja/KmhK97FggXpEG0zILucnlFB1lrUoVo8I0Byiu9w5Zp2LsLGZD+hbpYmDg==",
    "mLriTdyZkbP5R529tVI0W2FcgE1bzrAW/3xCEZFk0brS5Fy8vL2c4UPbr2CrG0qq7m3+cCTup1V1+Y+Uz6adDQ==",
    "HY+Xp/toZMUvMaHfDcW3YMVwxwJBUBmUoCnQNJ/66N91RwN/GHFCvMBUqJSjRuM70lDLkKoqmS6eU9SjhXJRDQ==",
    "M/7DYY6/KHZ5EqUg57sCThctUEikglLd9flVzjfzyvZEQBBTXc8tslwpHWM1SLuxfL+9yYHgqzFlgYarKskEBA==",
    "Tj/e21DJilql8FHTPjODT7Hjc54FTr/proYRkMI+boQPrO39Jg7mWnA95jq6rvXgBaL/czLg7NbsPcaLi9uRBg==",
    "pFwDkQH009w6vIos9vr6LkbIiv155owLsgAa56GSw0+GFcPZSDGwqH+xHUnNqSZQ7hhBjCLtWAhZ7kPgfJljAw==",
    "cZzNezSWCgJPJu2FYmc+h2n+pS7aKpBZ9hZjGUi4/PiX4RqsDHnEYBvwLqbogpBR3YvQ0+gyTfoaMVlxX11iBw==",
  ]

  // The AES-GCM proposal changes the signed exchange hash. Each pair
  // signs that exchange and the matching synthetic userauth request.
  private static let channelSignatures = [
    (
      host:
        "GYntXP+/WZD/voNaVUChT1j+WRai0NVI2lG17z0B3WW3KKZKWkn6AZmIEjS+Hu/6yl00fJEUssEkNek+PTyYCQ==",
      user:
        "jHrgSuQ0gQFAaVI8/tj+Tg/Mo8ZFhIKXz/SBKznR8cIyTlMOOdR60PI0XHtZtNX5+JNvxkH6SWpvDg4vLsNiCw=="
    ),
    (
      host:
        "Lt0zHymMCOdCzpCp7h7Y6kh99XaXKlUoRStoGzZv08yIjTXnl3y+IhX/0w6dbYHSwSNkVpQAfciDJO6xv0gWAA==",
      user:
        "Enwo/KyOOpzyW3zxtWeYa4YKJ8G/yv1FFHqtRKAVbUwl7TSm5vVD0DMikY5ZgqnVGDJ0sQ5lEFHHlCzJ3OqQDA=="
    ),
    (
      host:
        "3ogrTfBGlocIGm/dxON8eFPiVeS++KXzd4qXaanIFEyOmmu9UAGCsQ8890EIpzDG8kxsuJq//gGf4OTD9N0bAA==",
      user:
        "BTbxo13WlrPCtzSaRY3qHlk12oGsqBx1twaRUM04Cz168RQUu1ywQEMXQeLQ/UqLZPv8qUIczL0ZSi+XTY3oBQ=="
    ),
    (
      host:
        "A+GOHxZPkzxylfwekYT1iDi1E7RFYCz98n53yEbB1EtUWT+aVbumzl97LSPl9aWr9Mcv7ApMDt8lyvcBqQxNCw==",
      user:
        "cI6IQrd7w+9iu7t/iDcZYrh7jGq7C9eXAgSxdf85LQuA8cAgZ0vDXDx/jgWqgUCqOO/NNdISCdit7/b0NLkPDg=="
    ),
    (
      host:
        "phw0s/UcSaBDjtUWjRFP79BK+0Jn5cJ4n3wSoNAaQa9TUIuiosqOIuYqEWLnP5xXcqKINxChcwEsYYrZTTmHAA==",
      user:
        "y6dScuBSRZhyn6QBePIiFt6i9rBGA1klmyscN+gSIEjOm3PrPCioyf5w2SGIajIDpk7PBNHL3e8Inuwq2Z9vCw=="
    ),
    (
      host:
        "MKCWpeEh5Ifklgf9KHCeO3fQdT9R8AYy/a2FgrWGVx1otEGxAvuYS9ZeGCMGgE7q/0lIN7XPiR+uO/UK5SyZDA==",
      user:
        "gF+E3NglVGJI2baX+Sn+h1vxpQHuJsGtj4KSs+m9agYPc3orC7mmUJNsdtRyAkTepGpdZsLE/lvRGn4gRRJpBw=="
    ),
    (
      host:
        "rUVXdlDnILLR1bIxzqMi76W1ffDL2aY16QP95adkLZayjyXstoxTQY2qkdavzjqp9SaSxg6CNrmqR7cOT43IBg==",
      user:
        "a7xDIqJSz/GZd7wtDQsaNJCDMGFc0DxuM26AXYDKtyRkF6u+KbLofTtSQ/PKlQB41I18fPe4u491OtfrGLipAQ=="
    ),
    (
      host:
        "O8BXNuHLE4T6qX5S+jvcI5cf8i48tBEiAW8BFKBuvmEgSozDWZ6XpJdKt/yPbdmVPHO/lPRYP6MjhCkdtvoQBw==",
      user:
        "Z5L9N1IMtRhI3RHNGr487Iu+jWcULbKr80ESRI5K6E9T/vP4ipRu58hrwKiBNt/i3vNTcy5b7N9DHMLMlVPVAg=="
    ),
  ]
  private static let channels = channelSignatures.indices.map { index in
    Result { try build(UInt32(index), channel: true) }
  }
  private static let fixtures = signatures.indices.map { index in
    Result { try build(UInt32(index)) }
  }

  static func make(_ session: UInt32, channel: Bool = false) throws -> [Handshake.Flight] {
    let templates = channel ? channels : fixtures
    return try templates[Int(session % UInt32(templates.count))].get()
  }

  private static func build(_ session: UInt32, channel: Bool = false) throws -> [Handshake.Flight] {
    func seed(_ role: String) -> Data {
      Data(SHA256.hash(data: Data("ssh-\(session)-\(role)".utf8)))
    }
    let cipher = channel ? "aes128-gcm@openssh.com" : "aes128-ctr"
    func proposal(_ role: String) -> Data {
      var bytes = Data([20]) + seed(role).prefix(16)
      for name in [
        "curve25519-sha256", "ssh-ed25519", cipher, cipher,
        "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", "",
      ] {
        bytes += field(Data(name.utf8))
      }
      return bytes + Data(count: 5)
    }
    let client = Data("SSH-2.0-BenchClient_1".utf8)
    let server = Data("SSH-2.0-BenchServer_1".utf8)
    let ic = proposal("client-cookie")
    let isrv = proposal("server-cookie")
    let c = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: seed("client"))
    let s = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: seed("server"))
    let host = try Curve25519.Signing.PrivateKey(
      rawRepresentation: Data(SHA256.hash(data: Data("bench host".utf8))))
    let algorithm = field(Data("ssh-ed25519".utf8))
    let hostBlob = algorithm + field(host.publicKey.rawRepresentation)
    let qc = field(c.publicKey.rawRepresentation)
    let qs = field(s.publicKey.rawRepresentation)
    let signature: Data
    let encrypted: [Handshake.Flight]
    if channel {
      let shared = try c.sharedSecretFromKeyAgreement(with: s.publicKey)
      var mpint = shared.withUnsafeBytes { Data($0.drop(while: { $0 == 0 })) }
      if let first = mpint.first, first & 0x80 != 0 { mpint.insert(0, at: 0) }
      let secret = field(mpint)
      let exchange = [
        field(client), field(server), field(ic), field(isrv),
        field(hostBlob), qc, qs, secret,
      ].reduce(Data(), +)
      let digest = Data(SHA256.hash(data: exchange))
      let user = try Curve25519.Signing.PrivateKey(
        rawRepresentation:
          Data(SHA256.hash(data: Data("packetbench test identity".utf8))))
      let publicKey = algorithm + field(user.publicKey.rawRepresentation)
      var request = Data([50]) + text("fixture") + text("ssh-connection")
      request += text("publickey") + Data([1]) + algorithm + field(publicKey)
      let frozen = channelSignatures[Int(session)]
      guard let userSignature = Data(base64Encoded: frozen.user),
        let signed = Data(base64Encoded: frozen.host)
      else { throw CraftError.invalidFixture }
      signature = signed
      request += field(algorithm + field(userSignature))
      encrypted = try messages(secret: secret, hash: digest, request: request, session: session)
    } else {
      guard let frozen = Data(base64Encoded: signatures[Int(session)]) else {
        throw CraftError.invalidFixture
      }
      signature = frozen
      encrypted = []
    }
    let reply = Data([31]) + field(hostBlob) + qs + field(algorithm + field(signature))
    let crlf = Data([13, 10])
    return [
      .init(false, client + crlf), .init(true, server + crlf),
      .init(false, packet(ic)), .init(true, packet(isrv)),
      .init(false, packet(Data([30]) + qc)), .init(true, packet(reply)),
      .init(true, packet(Data([21]))), .init(false, packet(Data([21]))),
    ] + encrypted
  }

  private static func text(_ value: String) -> Data { field(Data(value.utf8)) }

  // RFC 5647 framing. Only the four-byte length is outside the ciphertext.
  private struct Writer {
    let key: SymmetricKey
    let fixed: Data
    var counter: UInt64

    init(secret: Data, hash: Data, server: Bool) {
      func derive(_ letter: UInt8) -> Data {
        Data(SHA256.hash(data: secret + hash + Data([letter]) + hash))
      }
      let iv = derive(server ? 66 : 65).prefix(12)
      fixed = iv.prefix(4)
      counter = iv.suffix(8).reduce(0) { ($0 << 8) | UInt64($1) }
      key = SymmetricKey(data: derive(server ? 68 : 67).prefix(16))
    }

    mutating func seal(_ message: Data) throws -> Data {
      let nonce = try AES.GCM.Nonce(data: fixed + Data(be(counter)))
      counter &+= 1
      var padding = 16 - ((1 + message.count) % 16)
      if padding < 4 { padding += 16 }
      let plaintext =
        Data([UInt8(padding)]) + message + Data(SHA256.hash(data: message)).prefix(padding)
      let length = Data(be(UInt32(plaintext.count)))
      let box = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: length)
      return length + box.ciphertext + box.tag
    }
  }

  // A synthetic echo subsystem, with no command execution or external peer.
  private static func messages(secret: Data, hash: Data, request: Data, session: UInt32) throws
    -> [Handshake.Flight]
  {
    var client = Writer(secret: secret, hash: hash, server: false)
    var server = Writer(secret: secret, hash: hash, server: true)
    let service = text("ssh-userauth")
    let clientID = Data(be(UInt32(0)))
    let serverID = Data(be(UInt32(7)))
    let limits = Data(be(UInt32(65536)) + be(UInt32(32768)))
    let open = Data([90]) + text("session") + clientID + limits
    let confirm = Data([91]) + clientID + serverID + limits
    let subsystem =
      Data([98]) + serverID + text("subsystem") + Data([1]) + text("echo@bench.example.test")
    let payload = text("packet-\(session)")
    let status = Data([98]) + clientID + text("exit-status") + Data(count: 5)
    let disconnect = Data([1]) + Data(be(UInt32(11))) + text("complete") + text("")
    let exchange: [(Bool, Data)] = [
      (false, Data([5]) + service), (true, Data([6]) + service),
      (false, request), (true, Data([52])),
      (false, open), (true, confirm),
      (false, subsystem), (true, Data([99]) + clientID),
      (false, Data([94]) + serverID + payload), (true, Data([94]) + clientID + payload),
      (false, Data([96]) + serverID), (true, Data([96]) + clientID),
      (true, status), (true, Data([97]) + clientID), (false, Data([97]) + serverID),
      (false, disconnect),
    ]
    return try exchange.map { fromServer, message in
      let bytes = try fromServer ? server.seal(message) : client.seal(message)
      return Handshake.Flight(fromServer, bytes)
    }
  }
}
