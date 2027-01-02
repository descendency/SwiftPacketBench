import Foundation

/// RFB, the protocol of VNC (RFC 6143). Each case is one session.
struct RFBModel: ProtocolModel {
  let name = "rfb"
  let port: UInt16 = 5900
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws {
    try Self.recipes[index].build(&out)
  }

  let behaviours = behaviourList([
    "RFC 6143 section 7.1":
      "version.3.3 version.3.7 version.3.8 offer.several security.none security.vnc security.invalid "
      + "result.failed result.reason result.refused",
    "RFC 6143 section 7.3": "access.shared access.exclusive desktop.named desktop.unnamed depth.8 depth.16 depth.24",
    "RFC 6143 section 7.5":
      "message.SetPixelFormat message.SetEncodings message.FramebufferUpdateRequest message.KeyEvent "
      + "message.PointerEvent message.ClientCutText",
    "RFC 6143 section 7.6":
      "message.FramebufferUpdate message.SetColourMapEntries message.Bell message.ServerCutText",
    "RFC 6143 section 7.7": "encoding.raw encoding.copyrect encoding.rre encoding.cursor encoding.desktop-size encoding.zrle",
    "RFC 6143 section 7.1.1": "session.dropped",
    "rfbproto": "security.tight security.vencrypt security.tls result.too-many",
    "Apple Remote Desktop": "version.3.889 security.apple",
  ])

  private static let securityNames: [UInt8: String] = [
    0: "Invalid", 1: "None", 2: "VNC Authentication", 16: "Tight", 19: "VeNCrypt", 30: "Apple Remote Desktop",
  ]
  private static let slugs: [UInt8: String] = [
    0: "invalid", 1: "none", 2: "vnc", 16: "tight", 19: "vencrypt", 30: "apple",
  ]

  private static func text(_ text: String) -> [UInt8] { vector32(Array(text.utf8)) }

  /// One session, as far as the description of the desktop.
  private struct Session {
    var out: ConversationBuilder
    var version = 8
    private var fields: [String: String] = [:]
    private var title = "RFB"
    init(_ out: ConversationBuilder) { self.out = out }

    /// The server names its version first, and the client the one that both will use.
    mutating func greet(server: Int = 8, client: Int? = nil) {
      let client = client ?? server
      for (number, isServer) in [(server, true), (client, false)] {
        let digits = String(number)
        let text = "003." + String(repeating: "0", count: 3 - digits.count) + digits
        let line = Content("RFB \(text)\n")
        if isServer { out.server(line) } else { out.client(line) }
        fields[isServer ? "server_version" : "client_version"] = text
        out.cover("version.3.\(number)")
      }
      version = client
      title = "RFB 3.\(client)"
    }

    /// The types that the server offers and the one that the client takes. In 3.3 the server decides.
    mutating func choose(_ type: UInt8, of offer: [UInt8]? = nil) {
      if version == 3 {
        out.server(Content(be(UInt32(type))))
      } else {
        let offer = offer ?? [type]
        out.server(Content(vector8(offer)))
        if offer.count > 1 { out.cover("offer.several") }
        if type != 0 { out.client(Content([type])) }
      }
      name(type)
    }
    mutating func name(_ type: UInt8) {
      let name = RFBModel.securityNames[type]!
      title += " \(name)"
      fields["security"] = name
      out.cover("security.\(RFBModel.slugs[type]!)")
    }

    mutating func note(_ response: String?, _ outcome: ExpectedTransaction.Outcome) {
      out.expect(ExpectedTransaction("rfb", request: title, response: response, outcome, fields: fields))
    }

    /// The server sends random bytes, and the client encrypts them with the password.
    mutating func prove(_ password: String = "secret") {
      let challenge = out.rng.bytes(16)
      out.server(Content(challenge))
      // The bits of each byte of the key are in the opposite order.
      let key = (Array(password.utf8) + Array(repeating: 0, count: 8)).prefix(8).map { byte in
        (0..<8).reduce(UInt8(0)) { $0 | (byte >> $1 & 1) << (7 - $1) }
      }
      let cipher = TripleDES(key + key + key)
      let none = [UInt8](repeating: 0, count: 8)
      out.client(Content(cipher.chained(Array(challenge[..<8]), from: none) + cipher.chained(Array(challenge[8...]), from: none)))
    }

    /// Diffie-Hellman with a name and a password in 128 encrypted bytes. Nobody can check them
    /// without a private key, so they are random.
    mutating func proveToApple() {
      let size = 128
      out.server(Content(be(UInt16(2)) + be(UInt16(size)) + PublicKey.integer(bits: 1024, &out.rng) + out.rng.bytes(size)))
      out.client(Content(out.rng.bytes(128 + size)))
    }

    /// The result of the login. Only 3.8 explains a failure.
    mutating func decide(_ result: UInt32 = 0, _ reason: String = "Authentication failed") {
      out.server(Content(be(result) + (result != 0 && version >= 8 ? RFBModel.text(reason) : [])), pause: 300)
      guard result != 0 else { return }
      let text = result == 2 ? "too many attempts" : "authentication failed"
      out.cover(result == 2 ? "result.too-many" : "result.failed")
      if version >= 8 { out.cover("result.reason") }
      note(text + (version >= 8 ? ": \(reason)" : ""), .error)
      out.conversation.ending = .closedByServer
    }

    mutating func refuse(_ reason: String) {
      choose(0, of: [])
      out.server(Content(RFBModel.text(reason)))
      out.cover("result.refused", "result.reason")
      note("refused: \(reason)", .error)
      out.conversation.ending = .closedByServer
    }

    /// The desktop that the server shows. Without `isReadable`, a monitor stops before it.
    mutating func begin(
      _ name: String = "alice@workstation", width: UInt16 = 1280, height: UInt16 = 800, depth: UInt8 = 24,
      shared: Bool = true, isReadable: Bool = true, more: [UInt8] = []
    ) {
      out.client(Content([shared ? 1 : 0]))
      let bits: UInt8 = depth == 24 ? 32 : depth
      let colours: [UInt8] =
        depth == 24
        ? be(UInt16(255)) + be(UInt16(255)) + be(UInt16(255)) + [16, 8, 0]
        : depth == 16 ? be(UInt16(31)) + be(UInt16(63)) + be(UInt16(31)) + [11, 5, 0] : [UInt8](repeating: 0, count: 9)
      let format = [bits, depth, 0, depth == 8 ? 0 : 1] + colours + [0, 0, 0]
      out.server(Content(be(width) + be(height) + format + RFBModel.text(name) + more), pause: 200)
      guard isReadable else { return }
      if !name.isEmpty { fields["desktop"] = name }
      out.cover(
        "access.\(shared ? "shared" : "exclusive")", "desktop.\(name.isEmpty ? "unnamed" : "named")", "depth.\(depth)")
      note("\(width)x\(height)" + (name.isEmpty ? "" : " \(name)"), .ok)
    }

    // MARK: The desktop

    /// The colours that the client wants, and the encodings that it knows.
    mutating func prepare(_ encodings: [Int32] = [0]) {
      out.client(
        Content([0, 0, 0, 0, 32, 24, 0, 1] + be(UInt16(255)) + be(UInt16(255)) + be(UInt16(255)) + [16, 8, 0, 0, 0, 0]))
      out.client(Content([2, 0] + be(UInt16(encodings.count)) + encodings.flatMap { be($0) }))
      out.cover("message.SetPixelFormat", "message.SetEncodings")
    }

    mutating func ask(isIncremental: Bool = true, pause: UInt64 = 0) {
      out.client(
        Content([3, isIncremental ? 1 : 0] + be(UInt16(0)) + be(UInt16(0)) + be(UInt16(1280)) + be(UInt16(800))),
        pause: pause)
      out.cover("message.FramebufferUpdateRequest")
    }

    mutating func update(_ rectangles: [(encoding: Int32, place: [UInt16], data: Content)]) {
      var content = Content([0, 0] + be(UInt16(rectangles.count)))
      let names: [Int32: String] = [0: "raw", 1: "copyrect", 2: "rre", -239: "cursor", -223: "desktop-size"]
      for item in rectangles {
        content.append(item.place.flatMap { be($0) } + be(item.encoding))
        content.append(item.data)
        out.cover("encoding.\(names[item.encoding]!)")
      }
      out.server(content, pause: 500)
      out.cover("message.FramebufferUpdate")
    }

    /// Rows of pixels of one colour, about as many as the profile has bytes.
    mutating func paint(_ size: Int? = nil) {
      let pixels = max(1, (size ?? out.downSize()) / 4)
      let width = min(1280, pixels)
      let height = min(65_535, max(1, pixels / width))
      update([(0, [0, 0, UInt16(width), UInt16(height)], Content(fill: 0x20, count: width * height * 4))])
    }

    mutating func press(_ text: String) {
      for byte in text.utf8 {
        for isDown in [1, 0] as [UInt8] {
          out.client(Content([4, isDown, 0, 0] + be(UInt32(byte))), pause: 60_000)
        }
      }
      out.cover("message.KeyEvent")
    }
    mutating func click(_ x: UInt16, _ y: UInt16) {
      for buttons in [0, 1, 0] as [UInt8] { out.client(Content([5, buttons] + be(x) + be(y)), pause: 20_000) }
      out.cover("message.PointerEvent")
    }

    mutating func work() {
      prepare()
      ask(isIncremental: false)
      paint()
      for _ in 1..<max(2, min(out.exchanges(), 200)) {
        click(UInt16(out.number(0..<1280)), UInt16(out.number(0..<800)))
        ask(pause: out.pause())
        paint()
      }
    }
  }

  private static func recipe(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Session) throws -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in
      var session = Session(out)
      try body(&session)
      out = session.out
    }
  }

  private static let recipes: [Recipe] = [
    recipe("desktop", 400) { session in
      session.greet()
      session.choose(2, of: [2, 16])
      session.prove()
      session.decide()
      session.begin()
      session.work()
    },
    recipe("desktop.open", 60) { session in
      session.greet()
      session.choose(1)
      session.decide()
      session.begin("kiosk", width: 1920, height: 1080, shared: false)
      session.work()
    },
    recipe("desktop.3.7", 30) { session in
      session.greet(server: 8, client: 7)
      session.choose(1, of: [1, 2])
      // This version has no result without a login.
      session.begin("scada-panel", width: 1024, height: 768, depth: 16)
      session.prepare([0, 1])
      session.ask(isIncremental: false)
      session.paint()
    },
    recipe("desktop.3.3", 40) { session in
      session.greet(server: 3)
      session.choose(2)
      session.prove("old")
      session.decide()
      session.begin("", width: 640, height: 480, depth: 8)
      // Eight bits are an index into colours that the server sends.
      session.out.server(
        Content([1, 0] + be(UInt16(0)) + be(UInt16(2)) + be(UInt16(0)) + be(UInt16(0)) + be(UInt16(0))
          + be(UInt16(0xffff)) + be(UInt16(0xffff)) + be(UInt16(0xffff))))
      session.out.cover("message.SetColourMapEntries")
      session.ask()
    },
    recipe("desktop.3.3.open", 10) { session in
      session.greet(server: 8, client: 3)
      session.choose(1)
      session.begin("lab", width: 800, height: 600, shared: false)
      session.ask(isIncremental: false)
      session.paint()
    },
    recipe("encodings", 30) { session in
      session.greet()
      session.choose(1)
      session.decide()
      session.begin("editor")
      session.prepare([1, 2, 0, -239, -223])
      session.ask(isIncremental: false)
      session.paint()
      // A window moves, one part has a single colour, and the pointer gets another shape.
      session.update([
        (1, [100, 100, 400, 300], Content(be(UInt16(80)) + be(UInt16(90)))),
        (2, [0, 0, 64, 64], Content(be(UInt32(1)) + [0, 0, 0, 0] + [255, 255, 255, 0] + [8, 8, 16, 16].flatMap { be(UInt16($0)) })),
        (-239, [0, 0, 16, 8], Content(fill: 0xff, count: 16 * 8 * 4 + 2 * 8)),
      ])
      session.update([(-223, [0, 0, 1600, 900], Content())])
      session.press("ls\r")
      session.out.client(Content([6, 0, 0, 0] + text("copied here")))
      session.out.server(Content([3, 0, 0, 0] + text("copied there")), pause: 1000)
      session.out.server(Content([2]), pause: 1000)
      session.out.cover("message.ClientCutText", "message.ServerCutText", "message.Bell")
    },
    recipe("apple", 40) { session in
      session.greet(server: 889)
      session.choose(30, of: [30, 33, 36, 35])
      session.proveToApple()
      session.decide()
      session.begin("Alice's Mac", width: 2560, height: 1440)
      session.work()
    },
    recipe("apple.failed", 10) { session in
      session.greet(server: 889)
      session.choose(30, of: [30, 33, 36, 35])
      session.proveToApple()
      session.decide(1)
    },
    recipe("tight", 20) { session in
      session.greet()
      session.choose(16, of: [2, 16])
      session.note("hidden", .ok)
      // No tunnels, and no login.
      session.out.server(Content(be(UInt32(0))))
      session.out.server(Content(be(UInt32(0))))
      session.decide()
      session.begin("tight", isReadable: false, more: be(UInt16(0)) + be(UInt16(0)) + be(UInt16(0)) + be(UInt16(0)))
      session.prepare()
      session.ask(isIncremental: false)
      session.paint()
    },
    recipe("vencrypt.refused", 10) { session in
      session.greet()
      session.choose(19, of: [19])
      session.note("hidden", .ok)
      // Version 0.2, and a list of types with TLS and with a certificate.
      session.out.server(Content([0, 2]))
      session.out.client(Content([0, 2]))
      session.out.server(Content([0, 2] + be(UInt32(258)) + be(UInt32(261))))
      session.out.client(Content(be(UInt32(258))))
      // The server cannot do it after all.
      session.out.server(Content([0]))
      session.out.conversation.ending = .closedByServer
    },
    recipe("login.failed", 60) { session in
      session.greet()
      session.choose(2)
      session.prove("guess")
      session.decide(1)
    },
    recipe("login.failed.3.3", 10) { session in
      session.greet(server: 3)
      session.choose(2)
      session.prove("guess")
      session.decide(1)
    },
    recipe("login.locked", 10) { session in
      session.greet()
      session.choose(2)
      session.prove("guess")
      session.decide(2, "Too many authentication failures")
    },
    recipe("refused", 10) { session in
      session.greet()
      session.refuse("Too many security failures")
    },
    recipe("refused.3.3", 5) { session in
      session.greet(server: 8, client: 3)
      session.refuse("Server is full")
    },
    recipe("dropped", 20) { session in
      session.greet()
      session.choose(2)
      session.out.server(Content(session.out.rng.bytes(16)))
      session.note(nil, .unanswered)
      session.out.cover("session.dropped")
      // The person never gives the password.
      session.out.conversation.ending = .reset
    },
  ]
}
