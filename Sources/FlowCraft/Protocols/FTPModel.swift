import Foundation
import PacketCraft

/// FTP control connections with the data connections that they open. Each case is one control
/// connection.
struct FTPModel: ProtocolModel {
  let name = "ftp"
  let port: UInt16 = 21
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws {
    try Self.recipes[index].build(&out)
  }

  let behaviours = behaviourList([
    "RFC 959 section 4.1":
      "command.USER command.PASS command.ACCT command.CWD command.CDUP command.SMNT command.QUIT "
      + "command.REIN command.PORT command.PASV command.TYPE command.STRU command.MODE command.RETR "
      + "command.STOR command.STOU command.APPE command.ALLO command.REST command.RNFR command.RNTO "
      + "command.ABOR command.DELE command.RMD command.MKD command.PWD command.LIST command.NLST "
      + "command.SITE command.SYST command.STAT command.HELP command.NOOP",
    "RFC 959 section 4.2":
      "code.110 code.120 code.125 code.150 code.200 code.202 code.211 code.212 code.213 code.214 code.215 "
      + "code.220 code.221 code.225 code.226 code.227 code.230 code.250 code.257 code.331 code.332 "
      + "code.350 code.421 code.425 code.426 code.450 code.451 code.452 code.500 code.501 code.502 "
      + "code.503 code.504 code.530 code.532 code.550 code.551 code.552 code.553",
    "RFC 959 section 3": "type.ascii type.image type.ebcdic structure.record mode.block mode.compressed",
    "RFC 959 section 5.1": "data.active data.passive reply.multiline session.several-transfers session.dropped",
    "RFC 1635": "login.anonymous", "RFC 2389": "command.FEAT command.OPTS",
    "RFC 2428": "command.EPRT command.EPSV data.extended-active data.extended-passive code.229 code.522",
    "RFC 3659": "command.MDTM command.SIZE command.MLST command.MLSD transfer.resumed",
    "RFC 2228": "command.PBSZ command.PROT command.CCC data.protected code.234 code.232 code.534",
    "RFC 4217": "command.AUTH session.starttls session.implicit-tls", "RFC 7151": "command.HOST",
    "RFC 2640": "command.LANG name.utf8", "draft-somers-ftp-mfxx": "command.MFMT",
  ])

  /// One control connection.
  private struct Session {
    var out: ConversationBuilder
    var user: String?
    var protected = false
    var passive = true
    var extended = false
    init(_ out: ConversationBuilder) { self.out = out }

    static let names = Set(
      FTPModel().behaviours.map(\.name).filter { $0.hasPrefix("command.") }.map { String($0.dropFirst(8)) })

    mutating func note(_ reply: String) {
      out.cover("code.\(reply.components(separatedBy: "\r\n").last!.prefix(3))")
      if reply.contains("\r\n") { out.cover("reply.multiline") }
    }

    mutating func ask(
      _ command: String, _ reply: String?, fields: [String: String] = [:], pause: UInt64 = 0
    ) {
      out.say(command, pause: pause)
      if let reply { out.answer(reply) }
      finish(command, reply, fields)
    }

    mutating func finish(_ command: String, _ reply: String?, _ more: [String: String] = [:]) {
      let words = command.split(separator: " ", maxSplits: 1).map(String.init)
      if words[0] == "USER" { user = words[1] }
      var fields = more
      fields["user"] = user
      out.expect("ftp", coded: reply, to: words[0] == "PASS" ? "PASS ***" : command, fields: fields)
      if Self.names.contains(words[0]) { out.cover("command.\(words[0])") }
      if let reply { note(reply) }
    }

    mutating func greet() { answer("220 FTP server ready") }
    mutating func answer(_ reply: String) {
      out.answer(reply)
      note(reply)
    }
    mutating func login() {
      ask("USER alice", "331 Password required")
      ask("PASS secret", "230 Logged in")
    }
    mutating func quit() { ask("QUIT", "221 Goodbye") }

    enum Failure { case refused, aborted, server }

    /// A command that moves data over its own connection.
    mutating func transfer(
      _ command: String, _ content: Content, failure: Failure? = nil, preliminary: String? = nil,
      final: String = "226 Transfer complete", program: String? = nil
    ) throws {
      let upload = ["STOR", "STOU", "APPE"].contains { command.hasPrefix($0) }
      let v6 = out.client.contains(":")
      let extended = extended || v6
      let port: UInt16
      let endpoint: String
      if passive {
        port = UInt16(out.number(52000..<60000))
        if extended {
          endpoint = v6 ? "[\(out.server)]:\(port)" : "\(out.server):\(port)"
          ask("EPSV", "229 Entering Extended Passive Mode (|||\(port)|)", fields: ["data_channel": endpoint])
        } else {
          let numbers = (out.server.split(separator: ".") + ["\(port >> 8)", "\(port & 255)"])
            .joined(separator: ",")
          endpoint = "\(out.server):\(port)"
          ask("PASV", "227 Entering Passive Mode (\(numbers))", fields: ["data_channel": endpoint])
        }
        out.cover(extended ? "data.extended-passive" : "data.passive")
      } else {
        port = UInt16(out.number(20000..<48000))
        if extended {
          endpoint = v6 ? "[\(out.client)]:\(port)" : "\(out.client):\(port)"
          ask("EPRT |\(v6 ? 2 : 1)|\(out.client)|\(port)|", "200 EPRT command successful",
              fields: ["data_channel": endpoint])
        } else {
          let numbers = (out.client.split(separator: ".") + ["\(port >> 8)", "\(port & 255)"])
            .joined(separator: ",")
          endpoint = "\(out.client):\(port)"
          ask("PORT \(numbers)", "200 PORT command successful", fields: ["data_channel": endpoint])
        }
        out.cover(extended ? "data.extended-active" : "data.active")
      }
      let place = out.lastMessage
      let verb = String(command.prefix { $0 != " " })
      var fields = ["data_channel": endpoint]
      if ["RETR", "STOR", "APPE"].contains(verb) { fields["arg"] = String(command.dropFirst(5)) }
      if failure == .refused {
        ask(command, "425 Cannot open data connection", fields: fields)
        return
      }
      let isProtected = protected
      let roundTrip = out.roundTrip
      let client = passive
      // The side that opened the connection counts as its client.
      let fromServer = client != upload
      var conversation = try out.other("ftp-data", port: port) { data in
        // A passive transfer begins once the server has read the command.
        let pause = client && !upload ? roundTrip : 0
        if isProtected {
          try data.secure(ConversationBuilder.upgrade()) {
            if content.count > 0 { $0.send(Message(fromServer: fromServer, content, pause: pause)) }
          }
        } else if content.count > 0 {
          data.send(Message(fromServer: fromServer, content, pause: pause))
        }
        var digest = FileDigest()
        digest.add(content)
        let name = fields["arg"]
        var fields = [String: String]()
        fields["arg"] = name
        fields["executable"] = program
        fields[fromServer ? "received_file" : "sent_file"] = digest.text(name: name)
        let opened = ExpectedTransaction(
          "ftp-data", request: name ?? command, response: "\(content.count) bytes", .ok, fields: fields)
        // The commands are encrypted as well then, and nothing else tells what this connection is for.
        if isProtected { data.expectInside(opened) } else { data.expect(opened) }
      }
      if isProtected { out.cover("data.protected") }
      conversation.ending = failure != nil ? (client ? .reset : .resetByServer) : fromServer ? .closedByServer : .closed
      out.followUps.append(
        .init(message: passive ? place : place + 2, conversation: conversation, ownPort: true,
              fromServerPort: passive ? nil : 20))
      out.say(command)
      let first = preliminary ?? "150 Opening data connection"
      answer(first)
      // The last reply waits for the end of the data.
      let wait = out.duration(conversation) + 1000
      fields["preliminary"] = first
      var last = final
      if failure == .aborted {
        last = "426 Connection closed; transfer aborted"
        out.say("ABOR", pause: wait)
        out.answer(last)
        out.answer("226 Abort successful")
        finish(command, last, fields)
        finish("ABOR", "226 Abort successful")
      } else {
        if failure == .server { last = "451 Local error in processing" }
        out.answer(last, pause: wait)
        finish(command, last, fields)
      }
    }

    mutating func file(up: Bool) -> Content {
      Content(fill: 0x78, count: max(1, min(up ? out.upSize() : out.downSize(), protected ? 1 << 20 : 1 << 32)))
    }
    static let listing = Content(
      "-rw-r--r--   1 ftp ftp      1200 Nov 14 22:13 report.txt\r\n"
        + "drwxr-xr-x   2 ftp ftp      4096 Nov 14 22:13 archive\r\n")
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

  /// A command after login with one unusual answer.
  private static func single(_ name: String, _ weight: UInt64, _ command: String, _ reply: String) -> Recipe {
    recipe(name, weight) {
      $0.greet()
      $0.login()
      $0.ask(command, reply)
      $0.quit()
    }
  }

  /// A login, the given transfers and a goodbye.
  private static func transfers(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Session) throws -> Void
  ) -> Recipe {
    recipe(name, weight) {
      $0.greet()
      $0.login()
      $0.ask("TYPE I", "200 Type set to I")
      $0.out.cover("type.image")
      try body(&$0)
      $0.quit()
    }
  }

  private static let recipes: [Recipe] = [
    transfers("download", 300) { session in
      let count = min(session.out.exchanges(), 50)
      for number in 0..<count {
        try session.transfer("RETR file\(number).bin", session.file(up: false))
      }
      if count > 1 { session.out.cover("session.several-transfers") }
    },
    transfers("upload", 200) { session in
      try session.transfer("STOR report.bin", session.file(up: true))
      try session.transfer("STOR report2.bin", session.file(up: true))
      session.out.cover("session.several-transfers")
    },
    recipe("browse", 200) { session in
      session.greet()
      session.ask("USER anonymous", "331 Send your address as the password")
      session.ask("PASS guest@example.test", "230-Welcome\r\n230 Logged in")
      session.out.cover("login.anonymous")
      session.ask("SYST", "215 UNIX Type: L8")
      session.ask("FEAT", "211-Features:\r\n EPSV\r\n MDTM\r\n SIZE\r\n REST STREAM\r\n UTF8\r\n211 End")
      session.ask("OPTS UTF8 ON", "200 UTF8 enabled")
      session.ask("PWD", "257 \"/\" is the current directory")
      session.ask("TYPE A", "200 Type set to A")
      session.out.cover("type.ascii")
      try session.transfer("LIST", Session.listing)
      session.ask("CWD archive", "250 Directory changed")
      try session.transfer("NLST", Content("a.txt\r\nb.txt\r\n"))
      session.ask("CDUP", "250 Directory changed")
      session.quit()
    },
    transfers("active", 40) { session in
      session.passive = false
      try session.transfer("RETR file.bin", session.file(up: false))
      try session.transfer("STOR copy.bin", session.file(up: true))
    },
    transfers("extended", 60) { session in
      session.extended = true
      try session.transfer("RETR file.bin", session.file(up: false))
      session.passive = false
      try session.transfer("RETR other.bin", session.file(up: false))
    },
    transfers("facts", 40) { session in
      session.ask("SIZE file.bin", "213 1200")
      session.ask("MDTM file.bin", "213 20231114221320")
      session.ask("MLST file.bin", "250-Listing\r\n type=file;size=1200; file.bin\r\n250 End")
      try session.transfer(
        "MLSD", Content("type=file;size=1200;modify=20231114221320; file.bin\r\n"))
      session.ask("MFMT 20231114221320 file.bin", "213 Modify=20231114221320; file.bin")
    },
    transfers("resumed", 20) { session in
      session.ask("REST 1000", "350 Restarting at 1000")
      try session.transfer("RETR file.bin", session.file(up: false))
      session.out.cover("transfer.resumed")
      try session.transfer("APPE log.bin", session.file(up: true))
    },
    transfers("manage", 40) { session in
      session.ask("MKD reports", "257 \"/reports\" created")
      session.ask("RNFR a.txt", "350 Ready for the new name")
      session.ask("RNTO b.txt", "250 Renamed")
      session.ask("DELE b.txt", "250 Deleted")
      session.ask("RMD reports", "250 Removed")
      session.ask("SITE CHMOD 644 c.txt", "200 Mode changed")
      session.ask("NOOP", "200 Ok")
      session.ask("RETR größe.txt", "550 No such file", fields: ["arg": "größe.txt"])
      session.out.cover("name.utf8")
    },
    recipe("rare", 10) { session in
      session.greet()
      session.ask("HOST ftp.example.test", "220 Host accepted")
      session.ask("LANG de", "200 Sprache: Deutsch")
      session.login()
      session.ask("STRU F", "200 Structure set to F")
      session.ask("MODE S", "200 Mode set to S")
      session.ask("ALLO 5000", "202 No storage allocation necessary")
      session.ask("SMNT /dev/x", "502 Not implemented")
      session.ask("STAT", "211-Status:\r\n Connected\r\n211 End")
      session.ask("STAT file.bin", "213 -rw-r--r-- 1200 file.bin")
      session.ask("STAT archive", "212 drwxr-xr-x archive")
      session.ask("HELP", "214-Commands:\r\n USER PASS QUIT\r\n214 End")
      session.ask("TYPE E", "504 Type not supported")
      session.ask("ABOR", "225 No transfer to abort")
      session.ask("REIN", "220 Service ready for new user")
      session.login()
      try session.transfer(
        "STOU", session.file(up: true), preliminary: "125 FILE: unique.1",
        final: "250 Transfer complete")
      session.quit()
    },
    transfers("program", 10) { session in
      var program = WindowsProgram()
      program.tables.insert(.certificates)
      let size = Int(session.out.number(3000..<200_000))
      try session.transfer("RETR setup.exe", program.content(size, &session.out.rng), program: program.truth)
      program.isLibrary = true
      program.tables = [.exports, .imports]
      try session.transfer("STOR codec.dll", program.content(size, &session.out.rng), program: program.truth)
    },
    recipe("account", 5) { session in
      session.greet()
      session.ask("USER alice", "331 Password required")
      session.ask("PASS secret", "332 Account required")
      session.ask("ACCT sales", "230 Logged in")
      session.ask("STOR big.bin", "532 Need another account to store files", fields: ["arg": "big.bin"])
      session.quit()
    },
    recipe("protected", 200) { session in
      session.greet()
      session.ask("AUTH TLS", "234 Proceed with negotiation")
      session.out.cover("session.starttls")
      var inner = session
      try session.out.secure(ConversationBuilder.upgrade(modern: session.out.number(0..<4) > 0)) { out in
        inner.out = out
        inner.login()
        inner.ask("PBSZ 0", "200 PBSZ=0")
        inner.ask("PROT P", "200 Protection level set to P")
        inner.protected = true
        try inner.transfer("LIST", Session.listing)
        try inner.transfer("STOR secret.bin", inner.file(up: true))
        inner.quit()
        out = inner.out
      }
    },
    recipe("login.failed", 100) { session in
      session.greet()
      for _ in 0..<3 {
        session.ask("USER admin", "331 Password required")
        session.ask("PASS guess", "530 Login incorrect")
      }
      session.quit()
    },
    transfers("aborted", 10) { session in
      try session.transfer("RETR large.bin", session.file(up: false), failure: .aborted)
    },
    transfers("failed", 10) { session in
      try session.transfer("RETR broken.bin", session.file(up: false), failure: .server)
      try session.transfer("RETR file.bin", session.file(up: false), failure: .refused)
    },
    recipe("too-many", 10) { $0.answer("421 Too many connections"); $0.out.conversation.ending = .closedByServer },
    recipe("delayed", 2) { session in
      session.answer("120 Service ready in 1 minute")
      session.out.answer("220 FTP server ready", pause: session.out.pause())
      session.note("220 FTP server ready")
      session.quit()
    },
    recipe("dropped", 10) { session in
      session.greet()
      session.ask("USER alice", nil)
      session.out.cover("session.dropped")
      session.out.conversation.ending = .resetByServer
    },
    single("busy-file", 3, "DELE open.bin", "450 File is in use"),
    single("full", 3, "MKD x", "452 Insufficient storage"),
    single("quota", 3, "MKD y", "552 Quota exceeded"),
    single("bad-name", 3, "MKD a?b", "553 File name not allowed"),
    single("bad-command", 5, "XYZZ", "500 Unknown command"),
    single("bad-syntax", 5, "TYPE Q", "501 Syntax error in parameters"),
    single("bad-order", 3, "RNTO b.txt", "503 Send RNFR first"),
    single("bad-family", 2, "EPRT |9|10.0.0.1|5000|", "522 Protocol not supported, use (1,2)"),
    single("unprotected", 2, "PROT E", "534 Request denied for policy reasons"),
  ]
}
