import Foundation

/// Logins on a terminal without encryption, with what a monitor should say of them.
private struct TerminalSession {
  var out: ConversationBuilder
  let kind: String
  var fields: [String: String] = [:]

  mutating func show(_ text: String, pause: UInt64 = 0) { out.server(Content(text), pause: pause) }

  /// What a person types, letter by letter, or as one line. The server echoes all but passwords.
  mutating func type(_ text: String, byLetter: Bool, echo: Bool = true, end: String = "\r\0") {
    if byLetter {
      for letter in text {
        out.client(Content(String(letter)), pause: out.number(40_000..<250_000))
        if echo { show(letter == "\u{7F}" ? "\u{8} \u{8}" : String(letter)) }
      }
      out.client(Content(end), pause: 80_000)
    } else {
      out.client(Content(text + end), pause: 400_000)
      if echo { show(text) }
    }
    out.cover(byLetter ? "typing.letters" : "typing.lines")
  }

  mutating func expect(_ user: String?, _ isAccepted: Bool?) {
    var fields = fields
    fields["user"] = user
    out.expect(
      ExpectedTransaction(
        kind, request: user.map { "LOGIN \($0)" } ?? "LOGIN",
        response: isAccepted.map { $0 ? "accepted" : "refused" }, isAccepted.map { $0 ? .ok : .error } ?? .unanswered,
        fields: fields.isEmpty ? nil : fields))
    out.cover("login.\(isAccepted.map { $0 ? "accepted" : "refused" } ?? "unanswered")")
  }

  /// A short session in the shell, which nobody should read.
  mutating func work(_ prompt: String) {
    for (command, answer) in [("uptime", " 10:15:01 up 12 days,  2 users,  load average: 0.08\r\n"), ("exit", "logout\r\n")] {
      type(command, byLetter: false, end: "\r\0")
      show("\r\n" + answer + (command == "exit" ? "" : prompt), pause: 3_000)
    }
  }
}

/// Telnet: a login with options, and its result.
struct TelnetModel: ProtocolModel {
  let name = "telnet"
  let port: UInt16 = 23
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "RFC 854": "command.IP command.AYT typing.letters typing.lines typing.corrected",
    "RFC 855":
      "option.echo option.suppress-go-ahead option.terminal-type option.window-size option.terminal-speed "
      + "option.display option.environment option.authentication option.encryption option.refused",
    "RFC 1091": "values.terminal-type", "RFC 1073": "values.window-size", "RFC 1079": "values.terminal-speed",
    "RFC 1096": "values.display", "RFC 1572": "values.environment values.user",
    "RFC 2941 and RFC 2942": "authentication.accepted authentication.rejected",
    "RFC 2944": "authentication.srp", "RFC 2946": "session.encrypted", "RFC 1184": "option.line-mode",
    "RFC 2355": "option.tn3270e", "draft-altman-telnet-starttls": "session.starttls", "IANA port 992": "session.implicit-tls",
    "login of Unix systems and routers":
      "login.accepted login.refused login.unanswered login.repeated login.no-password login.no-name login.timed-out "
      + "session.no-login",
  ])

  private static let (iac, will, wont, `do`, dont, sb, se): (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) =
    (255, 251, 252, 253, 254, 250, 240)

  private static func values(_ option: UInt8, _ bytes: [UInt8]) -> [UInt8] {
    [iac, sb, option] + bytes.flatMap { $0 == iac ? [iac, iac] : [$0] } + [iac, se]
  }

  private static let names: [UInt8: String] = [
    1: "echo", 3: "suppress-go-ahead", 24: "terminal-type", 31: "window-size", 32: "terminal-speed", 35: "display",
    37: "authentication", 38: "encryption", 39: "environment",
  ]

  /// What a server asks at the start, and what the client says.
  private static func negotiate(_ session: inout TerminalSession, user: String? = nil, short: Bool = false) {
    let asked: [UInt8] = short ? [24, 31] : [24, 32, 35, 39, 31]
    session.out.server(Content(asked.flatMap { [iac, `do`, $0] }), pause: 2_000)
    // A terminal without a display refuses that option.
    let hasDisplay = session.out.number(0..<2) == 0
    let accepted = asked.filter { $0 != 35 || hasDisplay }
    session.out.client(Content(asked.flatMap { [iac, accepted.contains($0) ? will : wont, $0] }))
    if accepted.count < asked.count { session.out.cover("option.refused") }
    let windows = session.out.pick([[0, 80, 0, 24], [0, 132, 0, 43], [0, 255, 0, 60]] as [[UInt8]])
    session.out.server(Content(accepted.filter { $0 != 31 }.flatMap { values($0, [1]) }))
    let terminal = session.out.pick(["XTERM-256COLOR", "VT100", "LINUX"])
    var said = values(31, windows) + values(24, [0] + Array(terminal.utf8))
    session.out.cover("values.window-size", "values.terminal-type")
    if !short {
      said += values(32, [0] + Array("38400,38400".utf8))
      if hasDisplay {
        said += values(35, [0] + Array("desk:0.0".utf8))
        session.out.cover("values.display")
      }
      var variables: [UInt8] = [0, 0] + Array("LANG".utf8) + [1] + Array("en_US.UTF-8".utf8)
      if let user {
        variables += [0] + Array("USER".utf8) + [1] + Array(user.utf8)
        session.out.cover("values.user")
      }
      said += values(39, variables)
      session.out.cover("values.terminal-speed", "values.environment")
    }
    session.out.client(Content(said))
    session.out.server(Content([iac, will, 3, iac, will, 1]))
    session.out.client(Content([iac, `do`, 3, iac, `do`, 1]))
    session.out.cover((accepted + [1, 3]).map { "option.\(names[$0]!)" })
    session.fields["terminal"] = terminal
  }

  private static func recipe(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout TerminalSession) throws -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in
      var session = TerminalSession(out: out, kind: "telnet")
      try body(&session)
      out = session.out
    }
  }

  private static let question = "Ubuntu 22.04.3 LTS\r\nhost1 login: "
  private static let wrong = "\r\n\r\nLogin incorrect\r\nhost1 login: "
  private static let right = "\r\nLast login: Mon Nov 13 09:12:44 on pts/0\r\nalice@host1:~$ "

  private static let recipes: [Recipe] = [
    recipe("login", 300) {
      negotiate(&$0)
      $0.show(question, pause: 50_000)
      $0.type("alice", byLetter: true)
      $0.show("\r\nPassword: ", pause: 5_000)
      $0.type("secret", byLetter: true, echo: false)
      $0.show(right, pause: 90_000)
      $0.expect("alice", true)
      $0.work("alice@host1:~$ ")
    },
    recipe("login.lines", 100) {
      negotiate(&$0, short: true)
      $0.show(question, pause: 50_000)
      $0.type("alice", byLetter: false, end: "\r\n")
      $0.show("\r\nPassword: ", pause: 5_000)
      $0.type("secret", byLetter: false, echo: false, end: "\r\n")
      $0.show("\r\nWelcome to host1\r\n$ ", pause: 90_000)
      $0.expect("alice", true)
      $0.work("$ ")
    },
    recipe("login.corrected", 30) {
      negotiate(&$0, short: true)
      $0.show(question)
      $0.type("alixe\u{7F}\u{7F}ce", byLetter: true)
      $0.out.cover("typing.corrected")
      $0.show("\r\nPassword: ", pause: 5_000)
      $0.type("secret", byLetter: true, echo: false)
      $0.show(right, pause: 90_000)
      $0.expect("alice", true)
    },
    recipe("login.repeated", 80) {
      negotiate(&$0)
      $0.show(question)
      for (user, isRight) in [("alice", false), ("alice", true)] {
        $0.type(user, byLetter: false)
        $0.show("\r\nPassword: ", pause: 5_000)
        $0.type(isRight ? "secret" : "sceret", byLetter: true, echo: false)
        $0.show(isRight ? right : wrong, pause: isRight ? 90_000 : 2_000_000)
        $0.expect(user, isRight)
      }
      $0.out.cover("login.repeated")
    },
    recipe("login.guessed", 200) {
      // A program that tries names and passwords.
      negotiate(&$0, short: true)
      $0.show(question)
      for user in ["root", "admin", "support"] {
        $0.type(user, byLetter: false)
        $0.show("\r\nPassword: ")
        $0.type("12345", byLetter: false, echo: false)
        $0.show(user == "support" ? "\r\n\r\nLogin incorrect\r\nToo many tries\r\n" : wrong, pause: 1_500_000)
        $0.expect(user, false)
      }
      $0.out.cover("login.repeated")
      $0.out.conversation.ending = .closedByServer
    },
    recipe("login.router", 60) {
      $0.out.server(Content([iac, will, 1, iac, will, 3, iac, `do`, 24, iac, `do`, 31]))
      $0.out.client(Content([iac, `do`, 1, iac, `do`, 3, iac, wont, 24, iac, wont, 31]))
      $0.out.cover("option.echo", "option.suppress-go-ahead", "option.refused")
      $0.show("\r\n\r\nUser Access Verification\r\n\r\nPassword: ", pause: 20_000)
      for isRight in [false, true] {
        $0.type(isRight ? "secret" : "cisco", byLetter: true, echo: false)
        $0.show(isRight ? "\r\nsw1>" : "\r\nPassword: ", pause: 30_000)
        $0.expect(nil, isRight)
      }
      $0.out.cover("login.no-name", "login.repeated")
      $0.work("\r\nsw1>")
    },
    recipe("login.switch", 40) {
      $0.out.server(Content([iac, will, 1, iac, will, 3]))
      $0.out.client(Content([iac, `do`, 1, iac, `do`, 3]))
      $0.out.cover("option.echo", "option.suppress-go-ahead")
      $0.show("\r\nUsername: ", pause: 20_000)
      $0.type("admin", byLetter: true, end: "\r\n")
      $0.show("\r\nPassword: ")
      $0.type("secret", byLetter: true, echo: false, end: "\r\n")
      $0.show("\r\n% Authentication failed\r\n\r\n", pause: 2_000_000)
      $0.expect("admin", false)
      $0.out.conversation.ending = .closedByServer
    },
    recipe("login.no-password", 20) {
      negotiate(&$0, short: true)
      $0.show(question)
      $0.type("guest", byLetter: false)
      $0.show("\r\nWelcome, guest\r\n> ", pause: 10_000)
      $0.expect("guest", true)
      $0.out.cover("login.no-password")
    },
    recipe("login.named", 20) {
      // The option tells the name, so the server asks only for the password.
      negotiate(&$0, user: "alice")
      $0.show("Password: ", pause: 50_000)
      $0.type("secret", byLetter: false, echo: false)
      $0.show(right, pause: 90_000)
      $0.expect("alice", true)
    },
    recipe("login.timed-out", 20) {
      negotiate(&$0)
      $0.show(question)
      $0.type("alice", byLetter: false)
      $0.show("\r\nPassword: ")
      $0.show("\r\nLogin timed out after 60 seconds\r\n", pause: 60_000_000)
      $0.expect("alice", false)
      $0.out.cover("login.timed-out")
      $0.out.conversation.ending = .closedByServer
    },
    recipe("login.left", 20) {
      negotiate(&$0)
      $0.show(question)
      $0.type("alice", byLetter: false)
      $0.show("\r\nPassword: ")
      $0.type("secret", byLetter: false, echo: false)
      $0.expect("alice", nil)
      $0.out.conversation.ending = .reset
    },
    recipe("login.kerberos", 20) { try authenticate(&$0, isAccepted: true) },
    recipe("login.kerberos.rejected", 10) { try authenticate(&$0, isAccepted: false) },
    recipe("session.no-login", 30) {
      negotiate(&$0, short: true)
      $0.show("\r\nDeparture board of the central station\r\n\r\n10:20  Airport   2\r\n10:31  Harbor   5\r\n", pause: 5_000)
      $0.out.client(Content([iac, 246]), pause: 900_000)
      $0.show("\r\n[Yes]\r\n")
      $0.out.client(Content([iac, 244]), pause: 900_000)
      $0.out.cover("command.AYT", "command.IP", "session.no-login")
      $0.out.expect(ExpectedTransaction("telnet", request: "SESSION", .ok, fields: $0.fields))
    },
  ]

  /// A Kerberos ticket in an option, and then everything encrypted or a password.
  private static func authenticate(_ session: inout TerminalSession, isAccepted: Bool) throws {
    session.out.server(Content([iac, `do`, 37, iac, `do`, 38]))
    session.out.client(Content([iac, will, 37, iac, will, 38]))
    session.out.cover("option.authentication", "option.encryption")
    // The server takes Kerberos 5, one way and both ways.
    session.out.server(Content(values(37, [1, 2, 2, 2, 0])))
    let ticket: [UInt8] = [0x6E, 0x82, 2, 0] + session.out.rng.bytes(512)
    session.out.client(Content(values(37, [3] + Array("alice".utf8)) + values(37, [0, 2, 2, 0] + ticket)))
    session.out.server(
      Content(values(37, isAccepted ? [2, 2, 2, 2] + Array("alice@EXAMPLE.TEST".utf8) : [2, 2, 2, 1] + Array("Clock skew".utf8))),
      pause: 4_000)
    session.expect("alice", isAccepted)
    session.out.cover("authentication.\(isAccepted ? "accepted" : "rejected")")
    if isAccepted {
      session.out.cover("login.no-password")
      session.out.client(Content(values(38, [0, 1] + session.out.rng.bytes(8)) + values(38, [3, 0])))
      session.out.server(Content(values(38, [0, 1] + session.out.rng.bytes(8)) + values(38, [3, 0])))
      for size in [120, 300] {
        session.out.client(Content(session.out.rng.bytes(8)), pause: 500_000)
        session.out.server(Content(session.out.rng.bytes(size)))
      }
      session.out.cover("session.encrypted")
    } else {
      session.show("\r\nPassword: ")
      session.type("secret", byLetter: false, echo: false)
      session.show(right, pause: 90_000)
      session.expect("alice", true)
      session.out.cover("login.repeated")
    }
  }
}

/// rlogin: the client tells its user, and the server trusts it or asks for a password.
struct RloginModel: ProtocolModel {
  let name = "rlogin"
  let port: UInt16 = 513
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "RFC 1282": "start.trusted start.password start.denied window.request window.size typing.letters typing.lines",
    "login of Unix systems": "login.accepted login.refused login.unanswered login.repeated",
  ])

  private static func recipe(
    _ name: String, _ weight: UInt64, user: String = "alice", _ body: @escaping @Sendable (inout TerminalSession) -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in
      var session = TerminalSession(out: out, kind: "rlogin")
      let terminal = session.out.pick(["xterm", "vt100", "sun"])
      session.fields = ["client_user": "alice", "terminal": terminal]
      // The first zero comes alone, as most clients send it.
      session.out.send(Message(fromServer: false, Content("\0alice\0\(user)\0\(terminal)/9600\0"), segments: [1]))
      body(&session)
      out = session.out
    }
  }

  private static func sendWindow(_ session: inout TerminalSession) {
    session.out.client(Content([0xFF, 0xFF, 0x73, 0x73, 0, 24, 0, 80, 2, 128, 1, 224]))
    session.out.cover("window.size")
  }

  private static let recipes: [Recipe] = [
    recipe("trusted", 200) {
      // The mark for urgent data asks for the size of the window.
      $0.out.server(Content([0, 0x80]))
      $0.out.cover("window.request", "start.trusted")
      sendWindow(&$0)
      $0.show("Last login: Mon Nov 13 09:12:44 from desk\r\n$ ", pause: 60_000)
      $0.expect("alice", true)
      $0.type("date", byLetter: true, end: "\r")
      $0.show("\r\nTue Nov 14 10:15:00 UTC\r\n$ ")
    },
    recipe("password", 150) {
      $0.show("\0")
      $0.show("Password: ", pause: 20_000)
      $0.type("secret", byLetter: true, echo: false, end: "\r")
      $0.show("\r\nWelcome to host1\r\n$ ", pause: 60_000)
      $0.expect("alice", true)
      $0.out.cover("start.password")
    },
    recipe("password.wrong", 60, user: "root") {
      $0.show("\0Password: ", pause: 20_000)
      $0.type("guess", byLetter: false, echo: false, end: "\r")
      $0.show("\r\nLogin incorrect\r\nlogin: ", pause: 2_000_000)
      $0.expect("root", false)
      $0.type("alice", byLetter: false, end: "\r")
      $0.show("\r\nPassword: ")
      $0.type("secret", byLetter: false, echo: false, end: "\r")
      $0.show("\r\nLast login: Mon Nov 13 09:12:44\r\n$ ", pause: 60_000)
      $0.expect("alice", true)
      $0.out.cover("start.password", "login.repeated")
    },
    recipe("denied", 30, user: "root") {
      $0.show("\u{1}rlogind: Permission denied.\r\n", pause: 10_000)
      $0.expect("root", false)
      $0.out.cover("start.denied")
      $0.out.conversation.ending = .closedByServer
    },
    recipe("left", 20) {
      $0.show("\0Password: ", pause: 20_000)
      $0.expect("alice", nil)
      $0.out.cover("start.password")
      $0.out.conversation.ending = .reset
    },
  ]
}

/// rsh: one command of a trusted user.
struct RSHModel: ProtocolModel {
  let name = "rsh"
  let port: UInt16 = 514
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "rcmd of 4.2BSD": "errors.none errors.connection reply.ok reply.error reply.none output.large input.sent",
  ])

  /// The last words of `answer` are the output of the command.
  private static func run(
    _ out: inout ConversationBuilder, _ command: String, errorPort: UInt16? = nil, _ answer: Content?, _ response: String?
  ) {
    let port = errorPort.map { String($0) } ?? "0"
    out.client(Content("\(port)\0"))
    if let errorPort {
      // The server opens a second connection to the client for the error messages.
      var errors = out.other("rsh-errors", port: errorPort) { _ in }
      errors.ending = .closed
      out.followUps.append(.init(message: out.lastMessage, conversation: errors, ownPort: true, fromServerPort: 1023))
    }
    out.client(Content("alice\0backup\0\(command)\0"), pause: errorPort == nil ? 0 : 4 * out.roundTrip + 1_000)
    if let answer { out.server(answer, pause: 20_000) }
    out.expect(
      ExpectedTransaction(
        "rsh", request: command, response: response, response == nil ? .unanswered : response == "OK" ? .ok : .error,
        fields: ["user": "backup", "client_user": "alice", "command": command]))
    out.cover(
      errorPort == nil ? "errors.none" : "errors.connection",
      response == nil ? "reply.none" : response == "OK" ? "reply.ok" : "reply.error")
  }

  private static let recipes: [Recipe] = [
    Recipe("command", 200) { out in
      run(&out, "uname -a", Content("\0Linux host1 5.15.0 x86_64 GNU/Linux\n"), "OK")
      out.conversation.ending = .closedByServer
    },
    Recipe("command.errors", 60) { out in
      let port = UInt16(out.number(600..<1023))
      run(&out, "df -k /export", errorPort: port, Content("\0/dev/sda1  41152832 17402620  21633108  45% /export\n"), "OK")
      out.conversation.ending = .closedByServer
    },
    Recipe("copy", 60) { out in
      let size = max(out.downSize(), 10_000)
      run(&out, "dd if=/export/image", Content("\0") + Content(fill: 0x5A, count: size), "OK")
      out.cover("output.large")
      out.conversation.ending = .closedByServer
    },
    Recipe("store", 40) { out in
      run(&out, "dd of=/export/copy", Content([0]), "OK")
      out.client(Content(fill: 0x31, count: out.upSize()), pause: 1_000)
      out.cover("input.sent")
    },
    Recipe("denied", 40) { out in
      run(&out, "reboot", Content("\u{1}Permission denied.\n"), "Permission denied.")
      out.conversation.ending = .closedByServer
    },
    Recipe("left", 10) { out in
      run(&out, "sleep 1000", nil, nil)
      out.conversation.ending = .reset
    },
  ]
}
