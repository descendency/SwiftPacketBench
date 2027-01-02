import Foundation
import PacketCraft

/// SMTP submission and delivery. Each case is one connection.
struct SMTPModel: ProtocolModel {
  let name = "smtp"
  let port: UInt16 = 25
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws {
    try Self.recipes[index].build(&out)
  }

  let behaviours =
    behaviourList([
      "RFC 5321 section 4.1":
        "command.HELO command.EHLO command.MAIL command.RCPT command.DATA command.RSET command.VRFY "
        + "command.EXPN command.HELP command.NOOP command.QUIT",
      "RFC 5321 section 4.2":
        "code.211 code.214 code.220 code.221 code.250 code.251 code.252 code.354 code.421 code.450 "
        + "code.451 code.452 code.455 code.500 code.501 code.502 code.503 code.504 code.550 code.551 "
        + "code.552 code.553 code.554 code.555",
      "RFC 7504": "code.521 code.556", "RFC 5321 section 4.5.5": "sender.empty",
      "RFC 5321 section 3.3": "recipient.several recipient.partly-refused session.several-messages",
      "RFC 5321 section 3.8": "session.dropped", "RFC 2034": "reply.enhanced-code",
      "RFC 2920": "extension.pipelining", "RFC 1870": "extension.size", "RFC 6152": "extension.8bitmime",
      "RFC 3030": "extension.chunking extension.binarymime", "RFC 3461": "extension.dsn",
      "RFC 6531": "extension.smtputf8", "RFC 2852": "extension.deliverby",
      "RFC 4865": "extension.futurerelease", "RFC 6710": "extension.mt-priority",
      "RFC 8689": "extension.requiretls", "RFC 1985": "command.ETRN", "RFC 9422": "extension.limits",
      "RFC 3207": "session.starttls code.454", "RFC 8314": "session.implicit-tls",
      "RFC 4954": "auth.challenge auth.cancelled code.235 code.334 code.530 code.534 code.535",
      "RFC 4616": "auth.PLAIN", "draft-murchison-sasl-login": "auth.LOGIN", "RFC 2195": "auth.CRAM-MD5",
      "RFC 7677": "auth.SCRAM-SHA-256", "RFC 4422": "auth.EXTERNAL", "RFC 7628": "auth.OAUTHBEARER",
      "RFC 4752": "auth.GSSAPI",
    ]) + behaviourList(MailMessage.behaviours)

  private static let greeting = "220 mail.example.test ESMTP ready"
  private static let host = "client.example.test"

  /// Commands that leave together and their replies.
  private static func batch(
    _ items: [(command: String, reply: String?)], _ out: inout ConversationBuilder, pause: UInt64 = 0
  ) {
    out.client(Content(items.map { $0.command + "\r\n" }.joined()), pause: pause)
    let replies = items.compactMap(\.reply)
    if !replies.isEmpty { out.server(Content(replies.map { $0 + "\r\n" }.joined())) }
    for (command, reply) in items {
      let verb = String(command.prefix { $0 != " " })
      out.expect("smtp", coded: reply, to: shown(command))
      if Self.commands.contains(verb) { out.cover("command.\(verb)") }
      if let reply { note(reply, &out) }
    }
    if items.count > 1 { out.cover("extension.pipelining") }
  }

  private static let commands: Set = [
    "HELO", "EHLO", "MAIL", "RCPT", "DATA", "RSET", "VRFY", "EXPN", "HELP", "NOOP", "QUIT", "ETRN",
  ]

  private static func note(_ reply: String, _ out: inout ConversationBuilder) {
    let last = reply.components(separatedBy: "\r\n").last!
    out.cover("code.\(last.prefix(3))")
    let words = last.split(separator: " ")
    if words.count > 1, words[1].split(separator: ".").count == 3, words[1].first!.isNumber {
      out.cover("reply.enhanced-code")
    }
  }

  /// A monitor hides credentials.
  static func shown(_ command: String) -> String {
    let words = command.split(separator: " ", maxSplits: 2)
    guard words.first == "AUTH", words.count == 3 else { return command }
    return "AUTH \(words[1]) ***"
  }

  private static func ask(
    _ command: String, _ reply: String?, _ out: inout ConversationBuilder, pause: UInt64 = 0
  ) { batch([(command, reply)], &out, pause: pause) }

  private static func open(_ out: inout ConversationBuilder, starttls: Bool = false) {
    var lines = [
      "mail.example.test greets \(host)", "PIPELINING", "SIZE 52428800", "8BITMIME", "SMTPUTF8", "DSN",
      "CHUNKING", "BINARYMIME", "DELIVERBY", "MT-PRIORITY", "FUTURERELEASE 86400 2023-11-16T00:00:00Z",
      "LIMITS RCPTMAX=100", "AUTH PLAIN LOGIN CRAM-MD5 SCRAM-SHA-256 EXTERNAL OAUTHBEARER",
    ]
    if out.isSecured { lines.append("REQUIRETLS") }
    if starttls { lines.append("STARTTLS") }
    lines.append("ENHANCEDSTATUSCODES")
    if !out.isSecured { out.answer(greeting) }
    let reply = lines.enumerated().map { "250\($0.offset == lines.count - 1 ? " " : "-")\($0.element)" }
    ask("EHLO \(host)", reply.joined(separator: "\r\n"), &out)
    out.cover("extension.limits")
  }

  private static func quit(_ out: inout ConversationBuilder) { ask("QUIT", "221 2.0.0 Bye", &out) }

  private struct Envelope {
    var helo = host
    var from = "alice@example.test"
    var to = ["bob@example.net"]
    var mailOptions = ""
    var recipientOptions = ""
    var refused: String?
    /// The answer to the whole message.
    var result = "250 2.0.0 Queued"
    var pipelined = true
    var chunked = false
    var stamped = true
    /// The size of the message, instead of one from the profile.
    var size: Int?
  }

  /// One message with its envelope.
  private static func deliver(
    _ kind: MailMessage = .plain, _ envelope: Envelope = Envelope(), _ out: inout ConversationBuilder,
    pause: UInt64 = 0
  ) {
    let size = envelope.size ?? out.upSize()
    let mail = kind.mail(
      from: envelope.from.isEmpty ? "mailer-daemon@example.test" : envelope.from, to: envelope.to[0],
      size: size, &out.rng)
    let message = mail.content
    var options = envelope.mailOptions
    if envelope.stamped { options = " SIZE=\(message.count)" + options }
    var items: [(command: String, reply: String?)] = [
      ("MAIL FROM:<\(envelope.from)>\(options)", "250 2.1.0 Ok")
    ]
    for to in envelope.to { items.append(("RCPT TO:<\(to)>\(envelope.recipientOptions)", "250 2.1.5 Ok")) }
    if let refused = envelope.refused {
      items.append(("RCPT TO:<\(refused)>", "550 5.1.1 No such user"))
      out.cover("recipient.partly-refused")
    }
    if !envelope.chunked { items.append(("DATA", "354 End data with <CRLF>.<CRLF>")) }
    if envelope.pipelined {
      batch(items, &out, pause: pause)
    } else {
      for (index, item) in items.enumerated() { batch([item], &out, pause: index == 0 ? pause : 0) }
    }
    let fields = [
      "helo": envelope.helo, "mailfrom": envelope.from,
      "rcptto": (envelope.to + [envelope.refused].compactMap { $0 }).joined(separator: ","),
    ]
    if envelope.chunked {
      let first = message.count / 2
      for (start, count, last) in [(0, first, false), (first, message.count - first, true)] {
        let command = "BDAT \(count)\(last ? " LAST" : "")"
        out.client(Content(command + "\r\n") + message.slice(start, count))
        out.answer(last ? envelope.result : "250 2.0.0 \(count) octets received")
        out.expect(
          "smtp", coded: last ? envelope.result : "250 2.0.0 \(count) octets received", to: command,
          fields: last ? fields.merging(mail.fields) { $1 } : fields)
      }
      out.cover("extension.chunking")
    } else {
      out.client(MailMessage.stuffed(message))
      out.answer(envelope.result)
      // The end of the message has no command of its own. SwiftFlow calls it DATA_END.
      out.expect("smtp", coded: envelope.result, to: "DATA_END", fields: fields.merging(mail.fields) { $1 })
    }
    note(envelope.result, &out)
    for name in kind.shown { out.cover(name) }
    if envelope.stamped { out.cover("extension.size") }
    if envelope.from.isEmpty { out.cover("sender.empty") }
    if envelope.to.count > 1 { out.cover("recipient.several") }
  }

  private static func several(_ out: inout ConversationBuilder) {
    let count = min(out.exchanges(), 100)
    for number in 0..<count {
      deliver(number == 0 ? .plain : out.pick(MailMessage.allCases), &out, pause: number == 0 ? 0 : out.pause())
    }
    if count > 1 { out.cover("session.several-messages") }
  }
  private static func deliver(_ kind: MailMessage, _ out: inout ConversationBuilder, pause: UInt64) {
    deliver(kind, Envelope(), &out, pause: pause)
  }

  private static func starttls(_ out: inout ConversationBuilder) {
    open(&out, starttls: true)
    ask("STARTTLS", "220 2.0.0 Ready to start TLS", &out)
    out.cover("session.starttls")
  }

  /// A login, where the server may ask for more with code 334.
  private static func login(
    _ mechanism: String, _ initial: String?, _ steps: [(String, String)], _ result: String,
    _ out: inout ConversationBuilder
  ) {
    out.say("AUTH \(mechanism)" + (initial.map { " " + $0.base64 } ?? ""))
    for (challenge, answer) in steps {
      out.answer("334 " + challenge.base64)
      out.say(answer == "*" ? answer : answer.base64)
      out.cover("auth.challenge", "code.334")
    }
    out.answer(result)
    out.expect("smtp", coded: result, to: "AUTH \(mechanism)" + (initial == nil ? "" : " ***"))
    out.cover("auth.\(mechanism)")
    note(result, &out)
  }
  private static let welcome = "235 2.7.0 Authentication successful"

  /// A command in a normal session that gets one unusual answer.
  private static func single(
    _ name: String, _ weight: UInt64, _ command: String, _ reply: String
  ) -> Recipe {
    Recipe(name, weight) { out in
      open(&out)
      ask(command, reply, &out)
      quit(&out)
    }
  }

  private static let recipes: [Recipe] =
    [
      Recipe("deliver", 200) { out in
        open(&out)
        several(&out)
        quit(&out)
      },
      Recipe("deliver.starttls", 500) { out in
        starttls(&out)
        let options = ConversationBuilder.upgrade(modern: out.number(0..<4) > 0)
        try out.secure(options) { out in
          open(&out)
          several(&out)
          quit(&out)
        }
      },
      Recipe("submit", 200) { out in
        starttls(&out)
        try out.secure(ConversationBuilder.upgrade()) { out in
          open(&out)
          login("PLAIN", "\0alice\0secret", [], welcome, &out)
          var envelope = Envelope()
          envelope.mailOptions = " REQUIRETLS"
          deliver(.attachment, envelope, &out)
          out.cover("extension.requiretls")
          quit(&out)
        }
      },
      Recipe("submit.login", 40) { out in
        open(&out)
        login("LOGIN", nil, [("Username:", "alice"), ("Password:", "secret")], welcome, &out)
        deliver(.alternative, Envelope(), &out)
        quit(&out)
      },
      Recipe("submit.cram-md5", 5) { out in
        open(&out)
        login(
          "CRAM-MD5", nil,
          [("<1896.697170952@mail.example.test>", "alice b913a602c7eda7a495b4e6e7334d3890")], welcome, &out)
        deliver(.plain, Envelope(), &out)
        quit(&out)
      },
      Recipe("submit.scram", 10) { out in
        open(&out)
        login(
          "SCRAM-SHA-256", "n,,n=alice,r=rOprNGfwEbeRWgbNEkqO",
          [
            (
              "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
              "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
            ), ("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=", ""),
          ], welcome, &out)
        deliver(.pgpSigned, Envelope(), &out)
        quit(&out)
      },
      Recipe("submit.oauth", 40) { out in
        starttls(&out)
        try out.secure(ConversationBuilder.upgrade()) { out in
          open(&out)
          login("OAUTHBEARER", "n,a=alice@example.test,\u{1}auth=Bearer vF9dft4qmT\u{1}\u{1}", [], welcome, &out)
          deliver(.quotedPrintable, Envelope(), &out)
          quit(&out)
        }
      },
      Recipe("submit.external", 3) { out in
        starttls(&out)
        var options = ConversationBuilder.upgrade()
        options.clientCertificate = .sent
        try out.secure(options) { out in
          open(&out)
          login("EXTERNAL", "alice", [], welcome, &out)
          deliver(.smimeSigned, Envelope(), &out)
          quit(&out)
        }
      },
      Recipe("login.failed", 60) { out in
        open(&out)
        for _ in 0..<3 {
          login("LOGIN", nil, [("Username:", "admin"), ("Password:", "guess")], "535 5.7.8 Authentication failed", &out)
        }
        ask("QUIT", "221 2.0.0 Bye", &out)
      },
      Recipe("login.cancelled", 2) { out in
        open(&out)
        login("PLAIN", nil, [("", "*")], "501 5.7.0 Authentication cancelled", &out)
        out.cover("auth.cancelled")
        quit(&out)
      },
      Recipe("login.weak", 2) { out in
        open(&out)
        login("PLAIN", "\0alice\0secret", [], "534 5.7.9 Mechanism is too weak", &out)
        quit(&out)
      },
      Recipe("helo", 30) { out in
        out.answer("220 old.example.test")
        ask("HELO \(host)", "250 old.example.test", &out)
        var envelope = Envelope()
        envelope.pipelined = false
        envelope.stamped = false
        envelope.result = "250 Accepted"
        deliver(.plain, envelope, &out)
        ask("QUIT", "221 Bye", &out)
      },
      Recipe("chunked", 40) { out in
        open(&out)
        var envelope = Envelope()
        envelope.chunked = true
        envelope.mailOptions = " BODY=BINARYMIME"
        deliver(.attachment, envelope, &out)
        out.cover("extension.binarymime")
        quit(&out)
      },
      Recipe("eight-bit", 60) { out in
        open(&out)
        var envelope = Envelope()
        envelope.mailOptions = " BODY=8BITMIME"
        deliver(.alternative, envelope, &out)
        out.cover("extension.8bitmime")
        quit(&out)
      },
      Recipe("recipients", 60) { out in
        open(&out)
        var envelope = Envelope()
        envelope.to = (1...8).map { "user\($0)@example.net" }
        envelope.refused = "nobody@example.net"
        deliver(.calendar, envelope, &out)
        quit(&out)
      },
      Recipe("bounce", 30) { out in
        open(&out)
        var envelope = Envelope()
        envelope.from = ""
        deliver(.report, envelope, &out)
        quit(&out)
      },
      Recipe("receipt", 5) { out in
        open(&out)
        var envelope = Envelope()
        envelope.from = ""
        deliver(.receipt, envelope, &out)
        quit(&out)
      },
      Recipe("notify", 10) { out in
        open(&out)
        var envelope = Envelope()
        envelope.mailOptions = " RET=HDRS ENVID=QQ314159"
        envelope.recipientOptions = " NOTIFY=SUCCESS,DELAY ORCPT=rfc822;bob@example.net"
        deliver(.forwarded, envelope, &out)
        out.cover("extension.dsn")
        quit(&out)
      },
      Recipe("international", 10) { out in
        open(&out)
        var envelope = Envelope()
        envelope.from = "jörg@example.test"
        envelope.mailOptions = " SMTPUTF8"
        deliver(.quotedPrintable, envelope, &out)
        out.cover("extension.smtputf8")
        quit(&out)
      },
      Recipe("timed", 3) { out in
        open(&out)
        var envelope = Envelope()
        envelope.mailOptions = " BY=120;R MT-PRIORITY=3 HOLDFOR=60"
        deliver(.related, envelope, &out)
        out.cover("extension.deliverby", "extension.mt-priority", "extension.futurerelease")
        quit(&out)
      },
      Recipe("signed", 100) { out in
        open(&out)
        deliver(.dkim, Envelope(), &out)
        quit(&out)
      },
      Recipe("files", 60) { out in
        open(&out)
        deliver(.files, Envelope(), &out)
        quit(&out)
      },
      Recipe("large", 10) { out in
        open(&out)
        var envelope = Envelope()
        envelope.size = MailMessage.large
        deliver(.files, envelope, &out)
        envelope.chunked = true
        deliver(.attachment, envelope, &out)
        out.cover("content.large", "session.several-messages")
        quit(&out)
      },
      Recipe("dotted", 10) { out in
        open(&out)
        deliver(.dotted, Envelope(), &out)
        quit(&out)
      },
      Recipe("rejected.content", 40) { out in
        open(&out)
        var envelope = Envelope()
        envelope.result = "554 5.7.1 Message rejected as spam"
        deliver(.related, envelope, &out)
        quit(&out)
      },
      Recipe("deferred.content", 10) { out in
        open(&out)
        var envelope = Envelope()
        envelope.result = "451 4.3.0 Try again later"
        deliver(.plain, envelope, &out)
        quit(&out)
      },
      Recipe("greylisted", 60) { out in
        open(&out)
        ask("MAIL FROM:<alice@example.test>", "250 2.1.0 Ok", &out)
        ask("RCPT TO:<bob@example.net>", "450 4.2.0 Greylisted, try again later", &out)
        ask("RSET", "250 2.0.0 Ok", &out)
        quit(&out)
      },
      Recipe("refused.greeting", 20) { out in
        out.answer("554 5.7.1 No SMTP service for you")
        ask("QUIT", "221 2.0.0 Bye", &out)
      },
      Recipe("refused.no-service", 3) { out in
        out.answer("521 mail.example.test does not accept mail")
        out.cover("code.521")
        ask("QUIT", "221 Bye", &out)
      },
      Recipe("too-busy", 10) { out in
        open(&out)
        ask("MAIL FROM:<alice@example.test>", "421 4.3.2 Shutting down", &out)
        out.conversation.ending = .closedByServer
      },
      Recipe("dropped", 20) { out in
        open(&out)
        ask("MAIL FROM:<alice@example.test>", "250 2.1.0 Ok", &out)
        ask("RCPT TO:<bob@example.net>", nil, &out)
        out.cover("session.dropped")
        out.conversation.ending = .resetByServer
      },
      Recipe("harvest", 10) { out in
        // A search for valid addresses.
        open(&out)
        ask("VRFY alice", "252 2.5.2 Cannot verify, but will accept", &out)
        ask("VRFY bob", "251 2.1.5 User not local; will forward to <bob@example.net>", &out)
        ask("EXPN staff", "250-<alice@example.test>\r\n250 <carol@example.test>", &out)
        ask("VRFY nobody", "550 5.1.1 No such user", &out)
        quit(&out)
      },
      Recipe("help", 3) { out in
        open(&out)
        ask("HELP", "214-Commands:\r\n214 HELO EHLO MAIL RCPT DATA", &out)
        ask("HELP STATUS", "211 System is up", &out)
        ask("NOOP", "250 2.0.0 Ok", &out)
        quit(&out)
      },
      Recipe("queue-start", 2) { out in
        open(&out)
        ask("ETRN example.net", "250 2.0.0 Queuing started", &out)
        quit(&out)
      },
      single("refused.starttls", 3, "STARTTLS", "454 4.7.0 TLS not available"),
      single("refused.relay", 40, "MAIL FROM:<alice@example.test>", "530 5.7.0 Authentication required"),
      single("refused.storage", 3, "MAIL FROM:<alice@example.test>", "452 4.3.1 Insufficient storage"),
      single("refused.parameters", 2, "MAIL FROM:<alice@example.test> SIZE=1", "455 4.5.4 Parameters not accommodated now"),
      single("refused.size", 5, "MAIL FROM:<alice@example.test> SIZE=99999999", "552 5.3.4 Message too big"),
      single("refused.address", 5, "MAIL FROM:<alice@>", "553 5.1.7 Address is not valid"),
      single("refused.option", 2, "MAIL FROM:<alice@example.test> COLOR=RED", "555 5.5.4 Unknown parameter"),
      single("error.unknown", 5, "WHO", "500 5.5.2 Command not recognized"),
      single("error.syntax", 5, "MAIL alice", "501 5.5.4 Syntax error in parameters"),
      single("error.disabled", 5, "EXPN staff", "502 5.5.1 Command not implemented"),
      single("error.order", 5, "RCPT TO:<bob@example.net>", "503 5.5.1 Need MAIL first"),
      single("error.parameter", 2, "AUTH NTLM", "504 5.5.4 Mechanism not supported"),
      Recipe("error.moved", 2) { out in
        open(&out)
        ask("MAIL FROM:<alice@example.test>", "250 2.1.0 Ok", &out)
        ask("RCPT TO:<old@example.net>", "551 5.1.6 User moved to <new@example.org>", &out)
        ask("RCPT TO:<bob@nomail.example>", "556 5.1.10 Domain does not accept mail", &out)
        ask("RSET", "250 2.0.0 Ok", &out)
        quit(&out)
      },
    ]
}
