import Foundation
import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// TACACS+ for the administration of network devices. The shared secret is in the key log.
struct TACACSModel: ProtocolModel {
  let name = "tacacs"
  let port: UInt16 = 49
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "RFC 8907 section 4": "body.obfuscated body.clear connection.single connection.reuse version.0 version.1",
    "RFC 8907 section 5.1":
      "authentication.ascii authentication.pap authentication.chap authentication.mschap "
      + "authentication.mschapv2 authentication.sendauth authentication.enable authentication.change-password",
    "RFC 8907 section 5.2":
      "authentication.status.pass authentication.status.fail authentication.status.getdata "
      + "authentication.status.getuser authentication.status.getpass authentication.status.restart "
      + "authentication.status.error authentication.status.follow",
    "RFC 8907 section 5.3": "authentication.abort",
    "RFC 8907 section 6":
      "authorization.shell authorization.command authorization.status.pass-add "
      + "authorization.status.pass-replace authorization.status.fail authorization.status.error "
      + "authorization.status.follow",
    "RFC 8907 section 7":
      "accounting.start accounting.stop accounting.watchdog accounting.status.success "
      + "accounting.status.error accounting.status.follow",
    "RFC 9887": "session.tls",
  ])

  private static let secret = "bench-secret"

  /// One TACACS+ session. Sequence numbers count its packets.
  private struct Session {
    var out: ConversationBuilder
    let id: UInt32
    var sequence: UInt8 = 0
    var version: UInt8 = 0xc0
    var flags: UInt8 = 0
    /// The last words of the server, and the command that the session is about.
    private var message, command: String?

    init(_ out: ConversationBuilder) {
      self.out = out
      id = UInt32(truncatingIfNeeded: self.out.rng.next())
    }

    mutating func send(
      _ kind: TACACSPacket.Kind, values: [String: UInt8], texts: [String: String] = [:],
      arguments: [String] = []
    ) throws {
      sequence += 1
      let packet = TACACSPacket(
        kind, sequence: sequence, session: id, version: version, flags: flags, values: values,
        texts: texts.mapValues { Data($0.unicodeScalars.map { UInt8($0.value) }) },
        arguments: arguments.map { Data($0.utf8) })
      let content = Content(try packet.encode(secret: Data(TACACSModel.secret.utf8)))
      if sequence % 2 == 0 { out.server(content) } else { out.client(content) }
      out.cover(flags & 1 == 0 ? "body.obfuscated" : "body.clear", "version.\(version & 1)")
    }

    var origin: [String: String] { ["user": "alice", "port": "tty1", "rem_addr": "10.0.0.9"] }

    mutating func start(
      _ type: UInt8, _ name: String, action: UInt8 = 1, service: UInt8 = 1, user: Bool = true, data: String = ""
    ) throws {
      if type > 1 { version = 0xc1 }
      var texts = origin
      if !user { texts["user"] = "" }
      texts["data"] = data
      try send(
        .authenticationStart,
        values: ["action": action, "priv_lvl": service == 2 ? 15 : 1, "authen_type": type, "authen_service": service],
        texts: texts)
      out.cover("authentication.\(name)")
    }
    static let statuses: [UInt8: String] = [
      1: "pass", 2: "fail", 3: "getdata", 4: "getuser", 5: "getpass", 6: "restart", 7: "error", 0x21: "follow",
    ]
    mutating func reply(_ status: UInt8, _ text: String = "") throws {
      try send(
        .authenticationReply, values: ["status": status, "flags": status == 5 ? 1 : 0],
        texts: ["server_msg": text])
      // A question is not the result.
      if !(3...5).contains(status) { message = text }
      out.cover("authentication.status.\(Self.statuses[status]!)")
    }
    mutating func more(_ text: String, abort: Bool = false) throws {
      try send(
        .authenticationContinue, values: ["flags": abort ? 1 : 0], texts: abort ? ["data": text] : ["user_msg": text])
    }
    mutating func finish(_ request: String, _ response: String?, ok: Bool) {
      let fields = details([
        "user": "alice", "port": "tty1", "remote_addr": "10.0.0.9", "command": command, "message": message,
      ])
      out.expect(
        ExpectedTransaction(
          "tacacs", request: request, response: response, response == nil ? .unanswered : ok ? .ok : .error,
          fields: fields))
    }

    /// Asks for a password, as a console login does.
    mutating func ask(_ status: UInt8, user: Bool = true) throws {
      try start(1, "ascii", user: user)
      if !user {
        try reply(4, "Username: ")
        try more("alice")
      }
      try reply(5, "Password: ")
      try more("secret")
      try reply(status, status == 2 ? "Access denied" : "")
      finish("authentication alice", Self.statuses[status]!, ok: status == 1)
    }

    private mutating func note(_ arguments: [String]) {
      command = arguments.filter { $0.hasPrefix("cmd=") || $0.hasPrefix("cmd-arg=") }
        .map { String($0[$0.firstIndex(of: "=")!...].dropFirst()) }.joined(separator: " ")
    }

    mutating func authorize(_ arguments: [String], _ status: UInt8, _ answer: [String] = [], text: String = "") throws {
      let command = arguments.first { $0.hasPrefix("cmd=") }.map { String($0.dropFirst(4)) } ?? ""
      note(arguments)
      message = text
      try send(
        .authorizationRequest,
        values: ["authen_method": 6, "priv_lvl": 15, "authen_type": 1, "authen_service": 1], texts: origin,
        arguments: arguments)
      try send(.authorizationReply, values: ["status": status], texts: ["server_msg": text], arguments: answer)
      let name = [1: "pass-add", 2: "pass-replace", 0x10: "fail", 0x11: "error", 0x21: "follow"][status]!
      out.cover("authorization.\(command.isEmpty ? "shell" : "command")", "authorization.status.\(name)")
      finish("authorization alice" + (command.isEmpty ? "" : " \(command)"), name, ok: status < 3)
    }

    mutating func account(_ kind: UInt8, _ arguments: [String], _ status: UInt8 = 1) throws {
      note(arguments)
      try send(
        .accountingRequest,
        values: ["flags": kind, "authen_method": 6, "priv_lvl": 15, "authen_type": 1, "authen_service": 1],
        texts: origin, arguments: arguments)
      try send(.accountingReply, values: ["status": status])
      let name = [2: "start", 4: "stop", 8: "watchdog"][kind]!
      let result = [1: "success", 2: "error", 0x21: "follow"][status]!
      out.cover("accounting.\(name)", "accounting.status.\(result)")
      finish("accounting \(name) alice", result, ok: status == 1)
    }
  }

  private static func recipe(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Session) throws -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in
      out.logKey("TACACS_SECRET \(hex(Array(secret.utf8)))")
      var session = Session(out)
      try body(&session)
      out = session.out
    }
  }

  private static let recipes: [Recipe] = [
    recipe("login", 200) { try $0.ask(1) },
    recipe("login.prompted", 40) { try $0.ask(1, user: false) },
    recipe("login.failed", 40) { try $0.ask(2) },
    recipe("login.error", 3) { try $0.ask(7) },
    recipe("login.follow", 1) { try $0.ask(0x21) },
    recipe("login.pap", 60) {
      try $0.start(2, "pap", data: "secret")
      try $0.reply(1)
      $0.finish("authentication alice", "pass", ok: true)
    },
    recipe("login.chap", 10) {
      let hash = Array(Insecure.MD5.hash(data: Data([7] + Array("secret".utf8) + Array(repeating: 9, count: 16))))
      try $0.start(3, "chap", data: latin([7] + Array(repeating: 9, count: 16) + hash))
      try $0.reply(1)
      $0.finish("authentication alice", "pass", ok: true)
    },
    recipe("login.mschap", 3) {
      let answer = $0.out.rng.bytes(49)
      try $0.start(5, "mschap", data: latin([7] + $0.out.rng.bytes(8) + answer))
      try $0.reply(1)
      $0.finish("authentication alice", "pass", ok: true)
    },
    recipe("login.mschapv2", 5) {
      let answer = $0.out.rng.bytes(49)
      try $0.start(6, "mschapv2", data: latin([7] + $0.out.rng.bytes(16) + answer))
      try $0.reply(1)
      $0.finish("authentication alice", "pass", ok: true)
    },
    recipe("login.restart", 1) {
      try $0.start(3, "chap", data: latin(Array(repeating: 1, count: 33)))
      try $0.reply(6)
      $0.finish("authentication alice", "restart", ok: false)
    },
    recipe("enable", 60) {
      try $0.start(1, "enable", service: 2)
      try $0.reply(5, "Password: ")
      try $0.more("secret")
      try $0.reply(1)
      $0.finish("authentication alice", "pass", ok: true)
    },
    recipe("change-password", 3) {
      try $0.start(1, "change-password", action: 2)
      try $0.reply(5, "Old password: ")
      try $0.more("secret")
      try $0.reply(3, "New password: ")
      try $0.more("better")
      try $0.reply(1)
      $0.finish("authentication alice", "pass", ok: true)
    },
    recipe("abandoned", 5) {
      try $0.start(1, "ascii")
      try $0.reply(5, "Password: ")
      try $0.more("User left", abort: true)
      $0.out.cover("authentication.abort")
      $0.finish("authentication alice", nil, ok: false)
    },
    recipe("shell", 200) { try $0.authorize(["service=shell", "cmd="], 1, ["priv-lvl=15"]) },
    recipe("command", 300) { try $0.authorize(["service=shell", "cmd=show", "cmd-arg=version"], 1) },
    recipe("command.replaced", 5) {
      try $0.authorize(["service=shell", "cmd=copy"], 2, ["service=shell", "cmd=show"])
    },
    recipe("command.denied", 30) {
      try $0.authorize(["service=shell", "cmd=reload"], 0x10, text: "Command not authorized")
    },
    recipe("command.error", 2) { try $0.authorize(["service=shell", "cmd=show"], 0x11) },
    recipe("command.follow", 1) { try $0.authorize(["service=shell", "cmd=show"], 0x21) },
    recipe("account.start", 150) { try $0.account(2, ["task_id=7", "service=shell", "start_time=1700000000"]) },
    recipe("account.stop", 150) { try $0.account(4, ["task_id=7", "service=shell", "elapsed_time=60"]) },
    recipe("account.watchdog", 20) { try $0.account(8, ["task_id=7", "service=shell", "elapsed_time=30"]) },
    recipe("account.error", 2) { try $0.account(2, ["task_id=8", "service=shell"], 2) },
    recipe("account.follow", 1) { try $0.account(2, ["task_id=8", "service=shell"], 0x21) },
    Recipe("clear", 5) { out in
      var session = Session(out)
      session.flags = 1
      try session.authorize(["service=shell", "cmd="], 1)
      out = session.out
    },
    Recipe("single-connection", 60) { out in
      out.logKey("TACACS_SECRET \(hex(Array(secret.utf8)))")
      for step in 0..<3 {
        var session = Session(out)
        // Both sides offer to keep the connection for more sessions.
        session.flags = 4
        if step == 0 {
          try session.ask(1)
        } else if step == 1 {
          try session.authorize(["service=shell", "cmd=show", "cmd-arg=clock"], 1)
        } else {
          try session.account(4, ["task_id=9", "service=shell", "cmd=show clock"])
        }
        out = session.out
      }
      out.cover("connection.single", "connection.reuse")
    },
  ]

  private static func latin(_ bytes: [UInt8]) -> String {
    String(String.UnicodeScalarView(bytes.map { Unicode.Scalar($0) }))
  }
}
