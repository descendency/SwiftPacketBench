import Foundation
import PacketCraft

/// IMAP mailbox access. Each case is one connection.
struct IMAPModel: ProtocolModel {
  let name = "imap"
  let port: UInt16 = 143
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws {
    try Self.recipes[index].build(&out)
  }

  let behaviours =
    behaviourList([
      "RFC 9051 section 6":
        "command.CAPABILITY command.NOOP command.LOGOUT command.STARTTLS command.AUTHENTICATE "
        + "command.LOGIN command.ENABLE command.SELECT command.EXAMINE command.CREATE command.DELETE "
        + "command.RENAME command.SUBSCRIBE command.UNSUBSCRIBE command.LIST command.NAMESPACE "
        + "command.STATUS command.APPEND command.IDLE command.CLOSE command.UNSELECT command.EXPUNGE "
        + "command.SEARCH command.FETCH command.STORE command.COPY command.MOVE command.UID",
      "RFC 3501 section 6": "command.CHECK command.LSUB",
      "RFC 9051 section 7":
        "result.OK result.NO result.BAD untagged.BYE untagged.PREAUTH untagged.FLAGS untagged.EXISTS "
        + "untagged.EXPUNGE untagged.FETCH untagged.SEARCH untagged.ESEARCH code.ALERT code.UIDVALIDITY code.UIDNEXT "
        + "code.PERMANENTFLAGS code.READ-ONLY code.READ-WRITE code.TRYCREATE code.APPENDUID code.COPYUID "
        + "code.AUTHENTICATIONFAILED code.OVERQUOTA code.NONEXISTENT",
      "RFC 3501 section 7": "untagged.RECENT",
      "RFC 9051 section 4.3": "literal.client literal.server literal.nonsynchronizing literal.binary",
      "RFC 9051 section 5.5": "session.pipelining session.unsolicited",
      "RFC 9051 section 6.4.5": "fetch.envelope fetch.structure fetch.headers fetch.body fetch.partial fetch.flags",
      "RFC 9051 section 6.2.1": "session.starttls", "RFC 8314": "session.implicit-tls",
      "RFC 9051 section 7.1.5": "session.timeout", "RFC 2971": "command.ID",
      "RFC 9208": "command.GETQUOTAROOT command.SETQUOTA", "RFC 5256": "command.SORT command.THREAD",
      "RFC 7162": "extension.CONDSTORE extension.QRESYNC", "RFC 4978": "command.COMPRESS",
      "RFC 4314": "command.GETACL command.SETACL", "RFC 5464": "command.GETMETADATA",
      "RFC 5465": "command.NOTIFY", "RFC 6154": "extension.SPECIAL-USE", "RFC 6855": "extension.UTF8",
      "RFC 4616": "auth.PLAIN", "draft-murchison-sasl-login": "auth.LOGIN", "RFC 2195": "auth.CRAM-MD5",
      "RFC 7628": "auth.OAUTHBEARER", "RFC 4752": "auth.GSSAPI", "RFC 4959": "auth.initial-response",
    ])
    // Literals carry dots without an escape.
    + behaviourList(MailMessage.behaviours).filter { $0.name != "content.dot-stuffed" }

  /// The commands of one connection, with their tags.
  private struct Session {
    var out: ConversationBuilder
    var number = 0
    private var held: [(line: String, tag: String, command: String)]?

    init(_ out: ConversationBuilder) { self.out = out }

    mutating func tag() -> String {
      number += 1
      return "A\(String(format: "%03d", number))"
    }

    static let names = Set(
      IMAPModel().behaviours.map(\.name).filter { $0.hasPrefix("command.") }.map { String($0.dropFirst(8)) })

    /// The files of the message that the next command moves.
    var mail: [String: String]?

    mutating func note(_ command: String, _ result: String?) {
      let words = command.split(separator: " ")
      let verb = String(words[0])
      var shown = command
      if ["LOGIN", "AUTHENTICATE"].contains(verb), words.count > 2 { shown = "\(verb) \(words[1]) ***" }
      let ok = result?.hasPrefix("OK")
      out.expect(
        ExpectedTransaction(
          "imap", request: shown, response: result, ok == nil ? .unanswered : ok! ? .ok : .error,
          fields: mail))
      mail = nil
      if Self.names.contains(verb) { out.cover("command.\(verb)") }
      if verb == "UID", Self.names.contains(String(words[1])) { out.cover("command.\(words[1])") }
      if let result {
        out.cover("result.\(result.prefix { $0 != " " })")
        code(result)
      }
    }

    /// Notes a response code such as [UIDNEXT 7].
    mutating func code(_ text: String) {
      guard let open = text.firstIndex(of: "[") else { return }
      let name = text[text.index(after: open)...].prefix { $0 != " " && $0 != "]" }
      if IMAPModel.codes.contains(String(name)) { out.cover("code.\(name)") }
    }

    mutating func untagged(_ line: String) -> Content {
      let words = line.split(separator: " ")
      for word in words.prefix(2) where IMAPModel.untagged.contains(String(word)) {
        out.cover("untagged.\(word)")
      }
      if words.first == "OK" { code(line) }
      return Content("* \(line)\r\n")
    }

    /// A command with its answer. Extra content follows the untagged lines.
    mutating func run(
      _ command: String, _ lines: [String] = [], body: Content? = nil, _ result: String? = "OK Done",
      pause: UInt64 = 0
    ) {
      let tag = tag()
      out.say("\(tag) \(command)", pause: pause)
      finish(tag, command, lines, body: body, result)
    }

    mutating func finish(
      _ tag: String, _ command: String, _ lines: [String] = [], body: Content? = nil, _ result: String?
    ) {
      var content = Content()
      for line in lines { content.append(untagged(line)) }
      if let body { content.append(body) }
      if let result { content.append("\(tag) \(result)\r\n") }
      if content.count > 0 { out.server(content) }
      note(command, result)
    }

    mutating func greet(_ text: String = "OK IMAP4rev2 ready") { out.server(untagged(text)) }
    mutating func login() { run("LOGIN alice secret", "OK [CAPABILITY IMAP4rev2] Logged in") }
    mutating func run(_ command: String, _ result: String) { run(command, [], result) }

    mutating func select(_ command: String = "SELECT INBOX", count: Int = 3) {
      let reads = command.hasPrefix("EXAMINE")
      run(
        command,
        [
          "FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)", "\(count) EXISTS", "0 RECENT",
          "OK [PERMANENTFLAGS (\\Deleted \\Seen \\*)] Limited", "OK [UIDVALIDITY 1700000000] Valid",
          "OK [UIDNEXT \(count + 1)] Next",
        ], reads ? "OK [READ-ONLY] Done" : "OK [READ-WRITE] Done")
    }

    mutating func logout() { run("LOGOUT", ["BYE Logging out"], "OK Done") }

    mutating func authenticate(
      _ mechanism: String, _ initial: String?, _ steps: [(String, String)], _ result: String = "OK Logged in"
    ) {
      let tag = tag()
      let command = "AUTHENTICATE \(mechanism)" + (initial.map { " " + $0.base64 } ?? "")
      out.say("\(tag) \(command)")
      for (challenge, answer) in steps {
        out.answer("+ " + challenge.base64)
        out.say(answer.base64)
      }
      finish(tag, command, result)
      out.cover("auth.\(mechanism)")
      if initial != nil { out.cover("auth.initial-response") }
    }
    mutating func finish(_ tag: String, _ command: String, _ result: String) {
      finish(tag, command, [], result)
    }

    /// Reads whole messages, which arrive as literals.
    mutating func read(_ kinds: [MailMessage], size: Int? = nil, peek: Bool = false) {
      for (index, kind) in kinds.enumerated() {
        let size = size ?? out.downSize()
        let mail = kind.mail(size: size, &out.rng)
        let message = mail.content
        self.mail = mail.fields
        var body = untagged("\(index + 1) FETCH (UID \(index + 1) BODY[] {\(message.count)}")
        body.append(message)
        body.append(")\r\n")
        run(
          "UID FETCH \(index + 1) (UID BODY\(peek ? ".PEEK" : "")[])", body: body,
          pause: index == 0 ? 0 : out.pause())
        out.cover("literal.server", "fetch.body")
        for name in kind.shown { out.cover(name) }
      }
    }

    mutating func summaries(_ count: Int) {
      let lines = (1...count).map { number in
        "\(number) FETCH (FLAGS (\\Seen) UID \(number) ENVELOPE (\"Tue, 14 Nov 2023 22:13:20 +0000\" \"Status\" "
          + "((NIL NIL \"carol\" \"example.net\")) NIL NIL ((NIL NIL \"alice\" \"example.test\")) NIL NIL NIL "
          + "\"<\(number)@example.net>\") BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" 900 12))"
      }
      run("FETCH 1:\(count) (FLAGS UID ENVELOPE BODYSTRUCTURE)", lines)
      out.cover("fetch.envelope", "fetch.structure", "fetch.flags")
    }
  }

  private static let codes: Set = [
    "ALERT", "UIDVALIDITY", "UIDNEXT", "PERMANENTFLAGS", "READ-ONLY", "READ-WRITE", "TRYCREATE",
    "APPENDUID", "COPYUID", "AUTHENTICATIONFAILED", "OVERQUOTA", "NONEXISTENT",
  ]
  private static let untagged: Set = [
    "BYE", "PREAUTH", "FLAGS", "EXISTS", "EXPUNGE", "FETCH", "SEARCH", "ESEARCH", "RECENT",
  ]

  private static func recipe(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Session) throws -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in
      var session = Session(out)
      try body(&session)
      out = session.out
    }
  }

  /// The usual start, then `body`, then the usual end.
  private static func inbox(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Session) -> Void
  ) -> Recipe {
    recipe(name, weight) { session in
      session.greet()
      session.login()
      session.select()
      body(&session)
      session.logout()
    }
  }

  private static func append(_ session: inout Session, mark: String, _ result: String) {
    let mail = MailMessage.plain.mail(size: session.out.upSize(), &session.out.rng)
    let message = mail.content
    session.mail = mail.fields
    let tag = session.tag()
    let command = "APPEND Sent (\\Seen) {\(message.count)\(mark)}"
    let line = Content("\(tag) \(command)\r\n")
    if mark.isEmpty {
      session.out.client(line)
      session.out.answer("+ Ready")
      session.out.client(message + Content("\r\n"))
      session.out.cover("literal.client")
    } else {
      session.out.client(line + message + Content("\r\n"))
      session.out.cover("literal.nonsynchronizing")
    }
    session.finish(tag, command, result)
    session.out.cover(MailMessage.plain.behaviour)
  }

  private static let recipes: [Recipe] = [
    recipe("read", 100) { session in
      session.greet()
      session.run("CAPABILITY", ["CAPABILITY IMAP4rev2 IMAP4rev1 STARTTLS IDLE MOVE"])
      session.login()
      session.select()
      session.summaries(3)
      let count = min(session.out.exchanges(), 100)
      session.read((0..<count).map { _ in session.out.pick(MailMessage.allCases.filter { $0 != .dotted }) })
      session.logout()
    },
    recipe("read.starttls", 400) { session in
      session.greet()
      session.run("STARTTLS", "OK Begin TLS negotiation")
      session.out.cover("session.starttls")
      let options = ConversationBuilder.upgrade(modern: session.out.number(0..<4) > 0)
      var inner = session
      try session.out.secure(options) { out in
        inner.out = out
        inner.authenticate("PLAIN", "\0alice\0secret", [])
        inner.select()
        inner.summaries(3)
        inner.read([.alternative, .attachment])
        inner.logout()
        out = inner.out
      }
    },
    inbox("content.structured", 20) {
      $0.read([.plain, .alternative, .attachment, .related, .calendar, .forwarded, .files], peek: true)
    },
    inbox("content.large", 5) { session in
      session.read([.files], size: MailMessage.large)
      session.out.cover("content.large")
    },
    inbox("content.special", 20) {
      $0.read([.quotedPrintable, .report, .receipt, .pgpSigned, .smimeSigned, .dkim])
    },
    inbox("headers", 60) { session in
      let headers = "From: <carol@example.net>\r\nSubject: Status\r\n\r\n"
      session.run(
        "FETCH 1 BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]",
        body: session.untagged("1 FETCH (BODY[HEADER.FIELDS (FROM SUBJECT)] {\(headers.utf8.count)}")
          + Content(headers + ")\r\n"))
      session.run(
        "FETCH 1 BODY.PEEK[TEXT]<0.20>",
        body: session.untagged("1 FETCH (BODY[TEXT]<0> {20}") + Content("The first 20 bytes..)\r\n"))
      session.out.cover("fetch.headers", "fetch.partial", "literal.server")
    },
    inbox("idle", 200) { session in
      let tag = session.tag()
      session.out.say("\(tag) IDLE")
      session.out.answer("+ idling")
      for count in 4...5 {
        session.out.server(session.untagged("\(count) EXISTS"), pause: session.out.pause())
      }
      session.out.say("DONE", pause: session.out.pause())
      session.finish(tag, "IDLE", "OK Idle completed")
      session.out.cover("session.unsolicited")
    },
    inbox("organize", 60) { session in
      session.run("SEARCH UNSEEN", ["SEARCH 1 3"])
      session.run("SEARCH RETURN (COUNT) ALL", ["ESEARCH (TAG \"A005\") COUNT 3"])
      session.run("STORE 1 +FLAGS (\\Flagged)", ["1 FETCH (FLAGS (\\Seen \\Flagged))"])
      session.run("UID COPY 1 Archive", "OK [COPYUID 1700000001 1 9] Done")
      session.run("UID MOVE 2 Trash", ["OK [COPYUID 1700000002 2 5] Moved", "2 EXPUNGE"], "OK Done")
      session.run("STORE 1 +FLAGS (\\Deleted)", ["1 FETCH (FLAGS (\\Deleted))"])
      session.run("EXPUNGE", ["1 EXPUNGE"])
      session.run("COPY 1 Missing", "NO [TRYCREATE] No such mailbox")
      session.run("CLOSE")
    },
    recipe("folders", 40) { session in
      session.greet()
      session.login()
      session.run("NAMESPACE", ["NAMESPACE ((\"\" \"/\")) NIL NIL"])
      session.run(
        "LIST \"\" \"*\"",
        ["LIST (\\HasNoChildren) \"/\" INBOX", "LIST (\\HasNoChildren \\Sent) \"/\" Sent"])
      session.out.cover("extension.SPECIAL-USE")
      session.run("LSUB \"\" \"*\"", ["LSUB () \"/\" INBOX"])
      session.run("CREATE Projects")
      session.run("SUBSCRIBE Projects")
      session.run("RENAME Projects Work")
      session.run("STATUS Work (MESSAGES UNSEEN)", ["STATUS Work (MESSAGES 0 UNSEEN 0)"])
      session.run("UNSUBSCRIBE Projects")
      session.run("DELETE Work")
      session.run("DELETE Work", "NO [NONEXISTENT] No such mailbox")
      session.logout()
    },
    recipe("examine", 20) { session in
      session.greet()
      session.login()
      session.select("EXAMINE Archive")
      session.run("CHECK")
      session.run("NOOP", ["4 EXISTS"])
      session.out.cover("session.unsolicited")
      session.run("UNSELECT")
      session.logout()
    },
    inbox("append", 60) { append(&$0, mark: "", "OK [APPENDUID 1700000003 12] Done") },
    inbox("append.at-once", 40) { append(&$0, mark: "+", "OK [APPENDUID 1700000003 13] Done") },
    inbox("append.over-quota", 3) { append(&$0, mark: "+", "NO [OVERQUOTA] Mailbox is full") },
    inbox("binary", 5) { session in
      let data = Content(fill: 0, count: 200)
      session.run(
        "FETCH 1 BINARY.PEEK[2]",
        body: session.untagged("1 FETCH (BINARY[2] ~{200}") + data + Content(")\r\n"))
      session.out.cover("literal.binary")
    },
    inbox("pipelined", 30) { session in
      let commands = ["NOOP", "SEARCH ALL", "FETCH 1:3 FLAGS"]
      let tags = commands.map { _ in session.tag() }
      session.out.client(Content(zip(tags, commands).map { "\($0) \($1)\r\n" }.joined()))
      session.finish(tags[0], commands[0], [], "OK Done")
      session.finish(tags[1], commands[1], ["SEARCH 1 2 3"], "OK Done")
      session.finish(tags[2], commands[2], (1...3).map { "\($0) FETCH (FLAGS ())" }, "OK Done")
      session.out.cover("session.pipelining", "fetch.flags")
    },
    recipe("synchronize", 60) { session in
      session.greet()
      session.login()
      session.run("ID (\"name\" \"Bench\")", ["ID (\"name\" \"Bench Server\")"])
      session.run("ENABLE CONDSTORE QRESYNC UTF8=ACCEPT", ["ENABLED CONDSTORE QRESYNC UTF8=ACCEPT"])
      session.run(
        "SELECT INBOX (QRESYNC (1700000000 90 1:3))",
        [
          "3 EXISTS", "OK [HIGHESTMODSEQ 99] Highest", "VANISHED (EARLIER) 2",
          "1 FETCH (UID 1 FLAGS (\\Seen) MODSEQ (95))",
        ], "OK [READ-WRITE] Done")
      session.run("FETCH 1:3 (FLAGS) (CHANGEDSINCE 98)", ["3 FETCH (UID 3 FLAGS () MODSEQ (99))"])
      session.out.cover("extension.CONDSTORE", "extension.QRESYNC", "extension.UTF8", "fetch.flags")
      session.logout()
    },
    inbox("server-side", 10) { session in
      session.run("SORT (DATE) UTF-8 ALL", ["SORT 2 1 3"])
      session.run("THREAD REFERENCES UTF-8 ALL", ["THREAD (1 2)(3)"])
      session.run("GETQUOTAROOT INBOX", ["QUOTAROOT INBOX \"\"", "QUOTA \"\" (STORAGE 10 512)"])
      session.run("SETQUOTA \"\" (STORAGE 1024)", "NO Permission denied")
      session.run("GETACL INBOX", ["ACL INBOX alice lrswipkxtecda"])
      session.run("SETACL INBOX bob lr")
      session.run("GETMETADATA INBOX /shared/comment", ["METADATA INBOX (/shared/comment \"Shared\")"])
      session.run("NOTIFY SET (SELECTED (MessageNew MessageExpunge))")
    },
    recipe("login.sasl", 20) { session in
      session.greet()
      session.authenticate("PLAIN", nil, [("", "\0alice\0secret")])
      session.logout()
    },
    recipe("login.login", 5) { session in
      session.greet()
      session.authenticate("LOGIN", nil, [("User Name", "alice"), ("Password", "secret")])
      session.logout()
    },
    recipe("login.cram-md5", 5) { session in
      session.greet()
      session.authenticate(
        "CRAM-MD5", nil,
        [("<1896.697170952@imap.example.test>", "alice b913a602c7eda7a495b4e6e7334d3890")])
      session.logout()
    },
    recipe("login.oauth", 60) { session in
      session.greet()
      session.authenticate(
        "OAUTHBEARER", "n,a=alice@example.test,\u{1}auth=Bearer vF9dft4qmT\u{1}\u{1}", [])
      session.select()
      session.logout()
    },
    recipe("login.failed", 60) { session in
      session.greet()
      for _ in 0..<3 { session.run("LOGIN admin guess", "NO [AUTHENTICATIONFAILED] Invalid credentials") }
      session.logout()
    },
    recipe("preauthenticated", 5) { session in
      session.greet("PREAUTH Logged in as alice")
      session.select()
      session.logout()
    },
    recipe("bad-command", 10) { session in
      session.greet()
      session.run("FROB", "BAD Unknown command")
      session.logout()
    },
    recipe("refused", 5) { session in
      session.greet("BYE Too many connections")
      session.run("CAPABILITY", [], nil)
      session.out.conversation.ending = .resetByServer
    },
    recipe("timeout", 40) { session in
      session.greet()
      session.login()
      session.out.server(session.untagged("OK [ALERT] Server restarts soon"), pause: session.out.pause())
      session.out.server(session.untagged("BYE Idle too long"), pause: session.out.pause())
      session.out.cover("session.timeout", "session.unsolicited")
      session.out.conversation.ending = .closedByServer
    },
  ]
}
