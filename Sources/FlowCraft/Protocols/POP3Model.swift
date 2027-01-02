import Foundation
import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// POP3 mailbox access. Each case is one connection.
struct POP3Model: ProtocolModel {
  let name = "pop3"
  let port: UInt16 = 110
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws {
    try Self.recipes[index].build(&out)
  }

  let behaviours =
    behaviourList([
      "RFC 1939":
        "command.USER command.PASS command.APOP command.STAT command.LIST command.RETR command.DELE "
        + "command.NOOP command.RSET command.QUIT command.TOP command.UIDL list.all list.single "
        + "uidl.all uidl.single result.ok result.error mailbox.empty message.missing quit.without-login "
        + "session.dropped",
      "RFC 2449":
        "command.CAPA extension.pipelining code.LOGIN-DELAY code.IN-USE extension.expire "
        + "extension.implementation",
      "RFC 3206": "code.AUTH code.SYS/TEMP code.SYS/PERM", "RFC 2595": "command.STLS session.starttls",
      "RFC 8314": "session.implicit-tls", "RFC 5034": "command.AUTH auth.challenge auth.list",
      "RFC 4616": "auth.PLAIN", "draft-murchison-sasl-login": "auth.LOGIN", "RFC 2195": "auth.CRAM-MD5",
      "RFC 7628": "auth.OAUTHBEARER", "RFC 4752": "auth.GSSAPI",
      "RFC 6856": "command.UTF8 command.LANG",
    ]) + behaviourList(MailMessage.behaviours)

  private static let stamp = "<1896.697170952@pop.example.test>"

  /// One command. A reply of several lines ends with a dot.
  private static func ask(
    _ command: String, _ reply: String?, body: Content? = nil, _ out: inout ConversationBuilder,
    pause: UInt64 = 0, fields: [String: String]? = nil
  ) {
    out.say(command, pause: pause)
    respond(command, reply, body: body, &out, fields: fields)
  }

  private static func respond(
    _ command: String, _ reply: String?, body: Content? = nil, _ out: inout ConversationBuilder,
    fields: [String: String]? = nil
  ) {
    let words = command.split(separator: " ")
    let verb = String(words[0])
    if let reply {
      var content = Content(reply + "\r\n")
      if let body { content.append(body) }
      out.server(content)
    }
    var shown = command
    if verb == "PASS" { shown = "PASS ***" }
    if ["APOP", "AUTH"].contains(verb), words.count > 2 { shown = "\(verb) \(words[1]) ***" }
    let ok = reply?.hasPrefix("+OK")
    out.expect(
      ExpectedTransaction(
        "pop3", request: shown, response: reply, ok == nil ? .unanswered : ok! ? .ok : .error,
        fields: fields))
    out.cover("command.\(verb)")
    if let ok { out.cover(ok ? "result.ok" : "result.error") }
    if verb == "LIST" || verb == "UIDL" {
      out.cover("\(verb.lowercased()).\(words.count > 1 ? "single" : "all")")
    }
    if let reply, let open = reply.firstIndex(of: "["), let close = reply.firstIndex(of: "]") {
      out.cover("code.\(reply[reply.index(after: open)..<close])")
    }
  }

  private static func lines(_ text: [String]) -> Content {
    Content((text + [".", ""]).joined(separator: "\r\n"))
  }
  private static func greet(_ out: inout ConversationBuilder) { out.answer("+OK POP3 ready \(stamp)") }
  private static func quit(_ out: inout ConversationBuilder) { ask("QUIT", "+OK Bye", &out) }
  private static func capabilities(_ out: inout ConversationBuilder) {
    let names = [
      "USER", "TOP", "UIDL", "RESP-CODES", "AUTH-RESP-CODE", "PIPELINING", "STLS", "UTF8 USER", "LANG",
      "SASL PLAIN LOGIN CRAM-MD5 OAUTHBEARER", "LOGIN-DELAY 60", "EXPIRE NEVER", "IMPLEMENTATION Bench",
    ]
    ask("CAPA", "+OK Capabilities follow", body: lines(names), &out)
    out.cover("extension.expire", "extension.implementation")
  }
  private static func enter(_ out: inout ConversationBuilder) {
    ask("USER alice", "+OK", &out)
    ask("PASS secret", "+OK Logged in", &out)
  }

  private static func login(
    _ mechanism: String, _ initial: String?, _ steps: [(String, String)], _ result: String,
    _ out: inout ConversationBuilder
  ) {
    let command = "AUTH \(mechanism)" + (initial.map { " " + $0.base64 } ?? "")
    out.say(command)
    for (challenge, answer) in steps {
      out.answer("+ " + challenge.base64)
      out.say(answer.base64)
      out.cover("auth.challenge")
    }
    respond(command, result, &out)
    out.cover("auth.\(mechanism)")
  }

  /// Lists, reads and perhaps deletes messages.
  private static func collect(
    _ out: inout ConversationBuilder, kinds: [MailMessage]? = nil, size: Int? = nil,
    deletes: Bool = true
  ) {
    let count = kinds?.count ?? min(out.exchanges(), 100)
    var messages = [(MailMessage, MailMessage.Mail)]()
    for number in 0..<count {
      let kind = kinds?[number] ?? out.pick(MailMessage.allCases)
      let size = size ?? out.downSize()
      messages.append((kind, kind.mail(size: size, &out.rng)))
    }
    let total = messages.reduce(0) { $0 + $1.1.content.count }
    ask("STAT", "+OK \(count) \(total)", &out)
    ask(
      "LIST", "+OK \(count) messages",
      body: lines(messages.enumerated().map { "\($0.offset + 1) \($0.element.1.content.count)" }), &out)
    ask("UIDL", "+OK", body: lines((1...count).map { "\($0) uid-\($0)" }), &out)
    for (number, (kind, mail)) in messages.enumerated() {
      let message = mail.content
      ask(
        "RETR \(number + 1)", "+OK \(message.count) octets", body: MailMessage.stuffed(message), &out,
        pause: number == 0 ? 0 : out.pause(), fields: mail.fields)
      for name in kind.shown { out.cover(name) }
      if deletes { ask("DELE \(number + 1)", "+OK Marked for deletion", &out) }
    }
  }

  private static func failure(_ name: String, _ weight: UInt64, _ reply: String) -> Recipe {
    Recipe(name, weight) { out in
      greet(&out)
      ask("USER alice", "+OK", &out)
      ask("PASS secret", reply, &out)
      quit(&out)
    }
  }

  private static let recipes: [Recipe] = [
    Recipe("collect", 200) { out in
      greet(&out)
      capabilities(&out)
      enter(&out)
      collect(&out)
      quit(&out)
    },
    Recipe("collect.starttls", 400) { out in
      greet(&out)
      capabilities(&out)
      ask("STLS", "+OK Begin TLS negotiation", &out)
      out.cover("session.starttls")
      try out.secure(ConversationBuilder.upgrade(modern: out.number(0..<4) > 0)) { out in
        capabilities(&out)
        login("PLAIN", "\0alice\0secret", [], "+OK Logged in", &out)
        collect(&out)
        quit(&out)
      }
    },
    Recipe("empty", 300) { out in
      greet(&out)
      enter(&out)
      ask("STAT", "+OK 0 0", &out)
      out.cover("mailbox.empty")
      quit(&out)
    },
    Recipe("content.structured", 20) { out in
      greet(&out)
      enter(&out)
      collect(
        &out, kinds: [.plain, .alternative, .attachment, .related, .calendar, .forwarded, .files],
        deletes: false)
      quit(&out)
    },
    Recipe("content.large", 5) { out in
      greet(&out)
      enter(&out)
      collect(&out, kinds: [.files], size: MailMessage.large)
      out.cover("content.large")
      quit(&out)
    },
    Recipe("content.special", 20) { out in
      greet(&out)
      enter(&out)
      collect(
        &out, kinds: [.quotedPrintable, .report, .receipt, .pgpSigned, .smimeSigned, .dkim, .dotted],
        deletes: false)
      quit(&out)
    },
    Recipe("apop", 10) { out in
      greet(&out)
      let digest = Array(Insecure.MD5.hash(data: Data((stamp + "secret").utf8)))
      ask("APOP alice \(hex(digest))", "+OK Logged in", &out)
      collect(&out)
      quit(&out)
    },
    Recipe("login.plain", 20) { out in
      greet(&out)
      login("PLAIN", nil, [("", "\0alice\0secret")], "+OK Logged in", &out)
      collect(&out)
      quit(&out)
    },
    Recipe("login.login", 10) { out in
      greet(&out)
      login("LOGIN", nil, [("Username:", "alice"), ("Password:", "secret")], "+OK Logged in", &out)
      collect(&out)
      quit(&out)
    },
    Recipe("login.cram-md5", 5) { out in
      greet(&out)
      login("CRAM-MD5", nil, [(stamp, "alice b913a602c7eda7a495b4e6e7334d3890")], "+OK Logged in", &out)
      collect(&out)
      quit(&out)
    },
    Recipe("login.oauth", 30) { out in
      greet(&out)
      login(
        "OAUTHBEARER", "n,a=alice@example.test,\u{1}auth=Bearer vF9dft4qmT\u{1}\u{1}", [], "+OK Logged in", &out)
      collect(&out)
      quit(&out)
    },
    failure("login.failed", 40, "-ERR [AUTH] Authentication failed"),
    failure("login.busy", 5, "-ERR [IN-USE] Mailbox is locked by another session"),
    failure("login.delay", 5, "-ERR [LOGIN-DELAY] Wait before the next login"),
    failure("login.temporary", 3, "-ERR [SYS/TEMP] Storage is offline"),
    failure("login.permanent", 2, "-ERR [SYS/PERM] Account needs attention"),
    Recipe("preview", 40) { out in
      greet(&out)
      enter(&out)
      ask("UIDL 1", "+OK 1 uid-1", &out)
      ask("LIST 1", "+OK 1 1200", &out)
      ask(
        "TOP 1 0", "+OK Headers follow",
        body: Content("From: <carol@example.net>\r\nSubject: Preview\r\n\r\n.\r\n"), &out)
      ask("DELE 1", "+OK Marked for deletion", &out)
      ask("RSET", "+OK", &out)
      ask("NOOP", "+OK", &out)
      quit(&out)
    },
    Recipe("missing", 10) { out in
      greet(&out)
      enter(&out)
      ask("RETR 99", "-ERR No such message", &out)
      out.cover("message.missing")
      quit(&out)
    },
    Recipe("pipelined", 10) { out in
      greet(&out)
      enter(&out)
      out.client(Content("STAT\r\nDELE 1\r\nDELE 2\r\n"))
      for (command, reply) in [("STAT", "+OK 2 800"), ("DELE 1", "+OK"), ("DELE 2", "+OK")] {
        respond(command, reply, &out)
      }
      out.cover("extension.pipelining")
      quit(&out)
    },
    Recipe("international", 3) { out in
      greet(&out)
      ask("UTF8", "+OK UTF8 enabled", &out)
      ask("LANG", "+OK Languages follow", body: lines(["en English", "de Deutsch"]), &out)
      ask("LANG de", "+OK de Sprache geändert", &out)
      enter(&out)
      quit(&out)
    },
    Recipe("mechanisms", 3) { out in
      greet(&out)
      ask("AUTH", "+OK Mechanisms follow", body: lines(["PLAIN", "LOGIN"]), &out)
      out.cover("auth.list", "quit.without-login")
      quit(&out)
    },
    Recipe("dropped", 20) { out in
      greet(&out)
      ask("USER alice", "+OK", &out)
      ask("PASS secret", nil, &out)
      out.cover("session.dropped")
      out.conversation.ending = .resetByServer
    },
  ]
}
