import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for mail.
  static let mail: [String: Check] = [
    "smtp": Check(
      scope: [
        "auth", "code", "command", "content", "extension", "recipient", "reply", "sender", "session.starttls",
      ],
      // The truth file does not count greetings, nor commands that belong to extensions.
      loose: [
        "code.220", "code.554", "command.AUTH", "command.BDAT", "command.STARTTLS", "command.WHO", "extension.size",
      ], observe: smtp),
    "pop3": Check(
      scope: ["auth", "code", "command", "content", "extension", "list", "result", "session.starttls", "uidl"],
      observe: pop3),
    "imap": Check(
      scope: [
        "auth", "code", "command", "content", "extension", "fetch", "literal", "result", "session.starttls", "untagged",
      ],
      loose: ["code.CAPABILITY", "code.HIGHESTMODSEQ", "command.FROB", "fetch.flags"], observe: imap),
  ]

  /// Gives both sides of a connection to `receive`, which tells if TLS begins.
  static func follow(_ flow: Flow, _ record: ExpectedFlow, _ receive: (Data, Bool) -> Bool) {
    converse(flow, record) { bytes, fromServer in
      receive(bytes, fromServer) ? .secures(bytes.count) : .took(bytes.count)
    }
  }

  /// The kind of a message, if its parts say what they should.
  private static func contents(_ message: MIMEEntity, escapedLines: Int = 0) -> [String] {
    let kind = content(message, escapedLines: escapedLines)
    let parts = kind == "content.several-files" ? ["content.attachment", "content.forwarded", "content.quoted-printable"] : []
    return [kind] + parts + (message.source.count > 4 << 20 ? ["content.large"] : [])
  }

  private static func content(_ message: MIMEEntity, escapedLines: Int) -> String {
    let unread = "content.unread"
    guard message.messageID?.hasSuffix("@example.test") == true, message.addresses("From").count == 1,
      message.addresses("To").first?.domain != nil
    else { return unread }
    if let field = message.header("DKIM-Signature") {
      guard let signature = DKIMSignature(field), signature.domain == "example.test", signature.signature.count == 256
      else { return unread }
      return signature.matchesBody(of: message) == true ? "content.dkim" : unread
    }
    let type = message.contentType
    let parts = message.parts
    guard type.value.hasPrefix("multipart/") else {
      if message.transferEncoding == "quoted-printable" {
        let isRead = message.text?.hasPrefix("Schöne Grüße und bis bald\r\n") == true
        return isRead && message.subject?.hasPrefix("Grüße ") == true ? "content.quoted-printable" : unread
      }
      if escapedLines > 0 {
        return message.text?.contains("\r\n.\r\n.hidden\r\n..two\r\n") == true ? "content.dot-stuffed" : unread
      }
      return message.text?.contains("quick brown fox") == true ? "content.text" : unread
    }
    if parts.count == 5 {
      let names = message.allParts.compactMap(\.fileName)
      let isRead = parts[2].text?.hasPrefix("Größe;1=1;ja\r\n") == true && parts[4].parts.isEmpty
      return isRead && message.isComplete
        && names == ["report.pdf", "prices.csv", "notes.txt", "original.eml", "photo.png"]
        ? "content.several-files" : unread
    }
    guard message.isComplete, parts.count == 2, let last = parts.last else { return unread }
    switch (type.value, last.contentType.value) {
    case ("multipart/alternative", "text/html"):
      return last.text?.hasSuffix("</html>") == true ? "content.alternative" : unread
    case ("multipart/alternative", "text/calendar"):
      let calendar = last.text.flatMap { ContentLineComponent.parse($0).first }
      return calendar?["METHOD"] == "REQUEST" && calendar?.components.first?["SUMMARY"] == "Review"
        ? "content.calendar" : unread
    case ("multipart/mixed", "application/pdf"):
      return last.isAttachment && last.fileName == "report.pdf" && last.body.count % 57 == 0 && !last.body.isEmpty
        ? "content.attachment" : unread
    case ("multipart/mixed", "message/rfc822"):
      return last.enclosedMessage.first?.subject == "Original" ? "content.forwarded" : unread
    case ("multipart/related", "image/png"):
      return last.contentID == "logo@example.test" && last.body.count % 57 == 0 ? "content.related" : unread
    case ("multipart/report", "message/delivery-status"):
      let fields = last.reportFields
      return fields.count == 2 && fields[1].contains(HTTPHeader(name: "Status", value: "5.1.1"))
        ? "content.delivery-report" : unread
    case ("multipart/report", "message/disposition-notification"):
      return last.reportFields.first?.contains { $0.name == "Disposition" && $0.value.hasSuffix("displayed") } == true
        ? "content.read-receipt" : unread
    case ("multipart/signed", "application/pgp-signature"):
      guard message.signature?.kind == "application/pgp-signature" else { return unread }
      return PGPArmor.parse(last.body)?.content.count == 45 ? "content.pgp-signed" : unread
    case ("multipart/signed", "application/pkcs7-signature"):
      guard let (content, signature, _) = message.signature else { return unread }
      return content.text != nil && signature.body.count % 57 == 0 ? "content.smime-signed" : unread
    default: return unread
    }
  }

  /// Notes a login whose parts are the ones that the generator writes.
  private static func note(_ login: SASLExchange, _ shown: inout Set<String>) {
    if login.isCancelled { shown.formUnion(["auth.cancelled", "auth.\(login.mechanism)"]) }
    if !login.challenges.isEmpty { shown.insert("auth.challenge") }
    let name = login.username
    let isRead: Bool
    switch login.mechanism {
    case "PLAIN": isRead = name == "alice" && login.password == "secret"
    case "LOGIN": isRead = name == "alice" && login.password == "secret" || name == "admin" && login.password == "guess"
    case "OAUTHBEARER": isRead = name == "alice@example.test" && login.bearerToken == "vF9dft4qmT"
    case "SCRAM-SHA-256": isRead = name == "alice" && login.scramParameters?.iterations == 4096
    default: isRead = name == "alice"
    }
    if isRead { shown.insert("auth.\(login.mechanism)") }
  }

  private static func smtp(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var connection = SMTPConnection()
    var shown = Set<String>()
    var open = 0
    var (accepted, refused) = (0, 0)
    follow(flow, record) { bytes, fromServer in
      var startsTLS = false
      for event in connection.receive(bytes, fromServer: fromServer) {
        switch event {
        case .command(let command):
          shown.insert("command.\(command.verb)")
          if open > 0 { shown.insert("extension.pipelining") }
          open += 1
          let parameters = command.parameters
          if command.verb == "MAIL" {
            (accepted, refused) = (0, 0)
            if command.mailbox == "" { shown.insert("sender.empty") }
            if let size = parameters["SIZE"], Int(size) != nil { shown.insert("extension.size") }
            if parameters["BODY"] == "8BITMIME" { shown.insert("extension.8bitmime") }
            if parameters["BODY"] == "BINARYMIME" { shown.insert("extension.binarymime") }
            if parameters["RET"] == "HDRS", parameters["ENVID"] != nil { shown.insert("extension.dsn") }
            if parameters["SMTPUTF8"] != nil, command.mailbox == "jörg@example.test" { shown.insert("extension.smtputf8") }
            if parameters["BY"] == "120;R" { shown.insert("extension.deliverby") }
            if parameters["MT-PRIORITY"] == "3" { shown.insert("extension.mt-priority") }
            if parameters["HOLDFOR"] == "60" { shown.insert("extension.futurerelease") }
            if parameters["REQUIRETLS"] != nil { shown.insert("extension.requiretls") }
          }
          if command.chunk?.isLast == true { shown.insert("extension.chunking") }
        case .reply(let reply, let subject):
          shown.insert("code.\(reply.code)")
          if reply.enhancedCode != nil { shown.insert("reply.enhanced-code") }
          guard case .command(let command) = subject else { continue }
          if reply.code != 334 { open -= 1 }
          if command.verb == "EHLO", reply.extensions["LIMITS"] == ["RCPTMAX=100"] { shown.insert("extension.limits") }
          if command.verb == "RCPT" { if reply.isError { refused += 1 } else { accepted += 1 } }
        case .message(let message):
          shown.formUnion(contents(message.entity, escapedLines: message.escapedLineCount))
          if accepted > 1 { shown.insert("recipient.several") }
          if accepted > 0, refused > 0 { shown.insert("recipient.partly-refused") }
        case .login(let login, _): note(login, &shown)
        case .startTLS:
          shown.insert("session.starttls")
          startsTLS = true
        case .unreadable: shown.insert("command.unread")
        }
      }
      return startsTLS
    }
    return shown
  }

  private static func pop3(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var connection = POP3Connection()
    var shown = Set<String>()
    var open = 0
    follow(flow, record) { bytes, fromServer in
      var startsTLS = false
      for event in connection.receive(bytes, fromServer: fromServer) {
        switch event {
        case .command(let command):
          shown.insert("command.\(command.verb)")
          if command.verb == "APOP", connection.isAuthentic(command, password: "secret") != true {
            shown.insert("command.unread")
          }
          if open > 0 { shown.insert("extension.pipelining") }
          open += 1
        case .response(let response):
          guard let command = response.command else { continue }
          open -= 1
          shown.insert(response.isOK ? "result.ok" : "result.error")
          if let code = response.code { shown.insert("code.\(code)") }
          if response.isOK {
            let extent = command.arguments.isEmpty ? "all" : "single"
            let isEmpty = command.arguments.isEmpty && response.lines.isEmpty
            if command.verb == "LIST", isEmpty != !response.sizes.isEmpty { shown.insert("list.\(extent)") }
            if command.verb == "UIDL", isEmpty || response.identifiers[1] == "uid-1" { shown.insert("uidl.\(extent)") }
          }
          if command.verb == "AUTH", !response.lines.isEmpty { shown.insert("auth.list") }
          let capabilities = response.capabilities
          if capabilities["EXPIRE"] == ["NEVER"] { shown.insert("extension.expire") }
          if capabilities["IMPLEMENTATION"] == ["Bench"] { shown.insert("extension.implementation") }
          if command.verb == "RETR", let message = response.message {
            shown.formUnion(contents(message, escapedLines: response.content?.escapedLineCount ?? 0))
          }
          if command.verb == "TOP", response.message?.header("Subject") != "Preview" { shown.insert("content.unread") }
        case .login(let login, _): note(login, &shown)
        case .startTLS:
          shown.insert("session.starttls")
          startsTLS = true
        case .unreadable: shown.insert("command.unread")
        }
      }
      return startsTLS
    }
    return shown
  }

  private static func imap(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    let names: Set = ["EXISTS", "RECENT", "EXPUNGE", "FETCH", "SEARCH", "ESEARCH", "FLAGS"]
    var connection = IMAPConnection()
    var shown = Set<String>()
    follow(flow, record) { bytes, fromServer in
      var startsTLS = false
      for event in connection.receive(bytes, fromServer: fromServer) {
        switch event {
        case .command(let command):
          shown.insert("command.\(command.name)")
          if command.isUID { shown.insert("command.UID") }
          for literal in command.literals {
            shown.insert(literal.isSynchronizing ? "literal.client" : "literal.nonsynchronizing")
            if command.name == "APPEND" { shown.formUnion(contents(MIMEEntity(literal.bytes))) }
          }
        case .response(let response):
          if let status = response.status {
            if let code = status.code { shown.insert("code.\(code.name)") }
            if response.command != nil {
              shown.insert("result.\(status.condition.rawValue)")
            } else if [.bye, .preauth].contains(status.condition) {
              shown.insert("untagged.\(status.condition.rawValue)")
            }
          }
          if case .data(let name, _, _) = response.content, names.contains(name) { shown.insert("untagged.\(name)") }
          if response.enabled?.contains("CONDSTORE") == true { shown.insert("extension.CONDSTORE") }
          if response.enabled?.contains("QRESYNC") == true { shown.insert("extension.QRESYNC") }
          if response.enabled?.contains("UTF8=ACCEPT") == true { shown.insert("extension.UTF8") }
          if response.mailbox?.attributes.contains("\\Sent") == true { shown.insert("extension.SPECIAL-USE") }
          guard case .data("FETCH", _, _) = response.content else { continue }
          guard let fetch = response.fetch else {
            shown.insert("fetch.unread")
            continue
          }
          if fetch.flags != nil { shown.insert("fetch.flags") }
          if fetch.envelope?.from.first?.address == "carol@example.net" { shown.insert("fetch.envelope") }
          if fetch.structure?.type == "text/plain", fetch.structure?.lineCount == 12 { shown.insert("fetch.structure") }
          for section in fetch.sections {
            shown.insert(section.isDecoded ? "literal.binary" : "literal.server")
            if section.specifier.hasPrefix("HEADER.FIELDS"), MIMEEntity(section.content).header("Subject") == "Status" {
              shown.insert("fetch.headers")
            }
            if section.origin == 0, section.content.count == 20 { shown.insert("fetch.partial") }
            if let message = section.entity { shown.formUnion(["fetch.body"] + contents(message)) }
          }
        case .login(let login, _):
          note(login, &shown)
          shown.remove("auth.challenge")
          if login.hasInitialResponse { shown.insert("auth.initial-response") }
        case .startTLS:
          shown.insert("session.starttls")
          startsTLS = true
        case .continuation, .idleEnded, .compressed: break
        case .unreadable: shown.insert("command.unread")
        }
      }
      return startsTLS
    }
    return shown
  }
}
