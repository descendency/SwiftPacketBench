import Foundation

/// IRC with its extensions, and the files that clients send to each other. Each case is one connection.
///
/// A flow has two hosts, so the other side of a file is on the host of the server, as with a bouncer.
struct IRCModel: ProtocolModel {
  let name = "irc"
  let port: UInt16 = 6667
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws {
    try Self.recipes[index].build(&out)
  }

  let behaviours = behaviourList([
    "RFC 2812 section 3.1": "command.PASS command.NICK command.USER command.OPER command.MODE command.QUIT",
    "RFC 2812 section 3.2":
      "command.JOIN command.PART command.TOPIC command.NAMES command.LIST command.INVITE command.KICK "
      + "channel.key",
    "RFC 2812 section 3.3": "command.PRIVMSG command.NOTICE message.incoming message.private",
    "RFC 2812 section 3.4":
      "command.MOTD command.LUSERS command.VERSION command.STATS command.LINKS command.TIME command.ADMIN command.INFO",
    "RFC 2812 section 3.6": "command.WHO command.WHOIS command.WHOWAS",
    "RFC 2812 section 3.7": "command.PING command.PONG session.ended-by-server",
    "RFC 2812 section 4": "command.AWAY command.USERHOST command.ISON",
    "RFC 2812 section 5":
      "code.001 code.219 code.221 code.255 code.259 code.302 code.303 code.305 code.306 code.315 code.318 code.323 "
      + "code.324 code.331 code.332 code.341 code.351 code.365 code.366 code.368 code.369 code.374 code.376 code.381 "
      + "code.391 code.401 code.403 code.404 code.405 code.421 code.422 code.432 code.433 code.441 code.442 code.461 "
      + "code.462 code.464 code.465 code.471 code.473 code.474 code.475 code.481 code.482 code.491",
    "IRCv3 capability negotiation":
      "command.CAP capability.multi-prefix capability.sasl capability.server-time capability.message-tags "
      + "capability.away-notify capability.tls capability.refused",
    "IRCv3 SASL": "command.AUTHENTICATE auth.PLAIN auth.EXTERNAL auth.SCRAM-SHA-256 auth.cancelled code.903 code.904 code.906",
    "IRCv3 STARTTLS": "command.STARTTLS session.starttls code.670 code.691",
    "IRCv3 message tags": "line.tags",
    "CTCP": "ctcp.ACTION ctcp.VERSION ctcp.PING ctcp.DCC",
    "DCC":
      "dcc.SEND dcc.CHAT dcc.RESUME dcc.ACCEPT file.incoming file.outgoing file.reverse file.quoted-name",
    "Services": "command.NICKSERV",
    "RFC 7194": "session.implicit-tls",
    "RFC 1459 section 8": "session.dropped session.split",
  ])

  private static let host = "irc.example.test"
  private static let welcome = "Welcome to the Example IRC Network"

  /// One connection.
  private struct Session {
    var out: ConversationBuilder
    var nick = "alice"
    /// With the name that others see.
    var mask: String { "\(nick)!alice@client.example.test" }
    init(_ out: ConversationBuilder) { self.out = out }

    mutating func say(_ line: String, pause: UInt64 = 0) { out.say(line, pause: pause) }
    /// Lines of the server, each with its name in front.
    mutating func reply(_ lines: String..., pause: UInt64 = 0) {
      out.server(Content(lines.map { ":\(host) \($0)\r\n" }.joined()), pause: pause)
    }

    mutating func note(
      _ request: String, _ response: String?, _ outcome: ExpectedTransaction.Outcome = .ok, _ fields: [String: String] = [:]
    ) {
      let verb = String(request.prefix { $0 != " " })
      out.expect(
        ExpectedTransaction(
          "irc", request: request, response: response, outcome, fields: ["command": verb].merging(fields) { $1 }))
      out.cover("command.\(verb)")
      if let response, Int(response.prefix(3)) != nil { out.cover("code.\(response.prefix(3))") }
      if outcome == .unanswered { out.cover("session.dropped") }
    }

    /// One command with the lines of its answer. The last parameter of the last line is its text.
    mutating func ask(
      _ command: String, _ replies: [String], shown: String? = nil, fields: [String: String] = [:], pause: UInt64 = 0
    ) {
      say(command, pause: pause)
      out.server(Content(replies.map { ":\(host) \($0)\r\n" }.joined()))
      let code = replies.last!.prefix(3)
      note(shown ?? plain(command), Self.text(replies.last!), Self.fails(code) ? .error : .ok, fields)
    }
    /// A line that begins with a code, as its record shows it.
    static func text(_ line: String) -> String {
      let words = line.components(separatedBy: " :")
      let last = words.count > 1 ? words.dropFirst().joined(separator: " :") : String(line.split(separator: " ").last!)
      return "\(line.prefix(3)) \(last)"
    }
    static func fails(_ code: Substring) -> Bool {
      (400..<600).contains(Int(code)!) && code != "422" || ["691", "904", "906"].contains(code)
    }
    /// A command without the mark before its last parameter.
    func plain(_ command: String) -> String { command.replacingOccurrences(of: " :", with: " ") }

    /// A change that the server tells everybody about.
    mutating func change(_ command: String, _ echo: String? = nil, shown: String? = nil, fields: [String: String] = [:]) {
      say(command)
      out.answer(":\(mask) \(echo ?? command)")
      note(shown ?? plain(command), String(command.prefix { $0 != " " }), .ok, fields)
    }

    // MARK: Start and end

    mutating func register(_ nick: String = "alice", password: String? = nil) {
      self.nick = nick
      if let password { say("PASS \(password)") }
      say("NICK \(nick)")
      say("USER alice 0 * :Alice Example", pause: 20)
      arrive(hasPassword: password != nil)
    }
    /// What a server tells every client that has a name.
    mutating func arrive(hasPassword: Bool = false) {
      reply(
        "001 \(nick) :\(welcome) \(mask)", "002 \(nick) :Your host is \(host), running version 5.1",
        "003 \(nick) :This server was created on Nov 1 2023", "004 \(nick) \(host) 5.1 iow biklmnopstv bklov",
        "005 \(nick) CHANTYPES=# PREFIX=(ov)@+ NETWORK=Example :are supported by this server", pause: 200)
      reply(
        "251 \(nick) :There are 12 users and 3 invisible on 1 servers", "255 \(nick) :I have 15 clients and 0 servers")
      reply(
        "375 \(nick) :- \(host) Message of the day", "372 \(nick) :- Be kind.", "376 \(nick) :End of /MOTD command.")
      let text = "001 \(welcome) \(mask)"
      if hasPassword { note("PASS ***", text) }
      note("NICK \(nick)", text, .ok, ["nick": nick])
      note("USER alice", text, .ok, ["user": "alice"])
    }

    mutating func quit(_ reason: String = "Leaving") {
      say("QUIT :\(reason)", pause: 100)
      let text = "Closing Link: client.example.test (Quit: \(reason))"
      out.answer("ERROR :\(text)")
      note("QUIT \(reason)", "ERROR \(text)")
      out.conversation.ending = .closedByServer
    }

    mutating func join(_ channel: String, key: String? = nil) {
      say("JOIN \(channel)" + (key.map { " \($0)" } ?? ""))
      out.answer(":\(mask) JOIN \(channel)")
      reply(
        "332 \(nick) \(channel) :All about \(channel)", "353 \(nick) = \(channel) :\(nick) @bob carol",
        "366 \(nick) \(channel) :End of /NAMES list.")
      noteJoin(channel, hasKey: key != nil)
    }
    mutating func noteJoin(_ channel: String, hasKey: Bool = false) {
      note("JOIN \(channel)" + (hasKey ? " ***" : ""), "JOIN", .ok, ["target": channel])
      if hasKey { out.cover("channel.key") }
    }

    // MARK: Messages

    mutating func tell(_ target: String, _ text: String, _ verb: String = "PRIVMSG", pause: UInt64 = 0) {
      say("\(verb) \(target) :\(text)", pause: pause)
      note("\(verb) \(target)", nil, .ok, ["target": target])
      cover(target, text)
    }
    mutating func hear(
      _ target: String, _ text: String, _ verb: String = "PRIVMSG", from source: String = "bob", tags: String = "",
      pause: UInt64 = 0
    ) {
      out.answer("\(tags):\(source)!\(source)@host.example.test \(verb) \(target) :\(text)", pause: pause)
      noteIncoming("\(verb) \(target)", source, target)
      cover(nil, text)
      if !tags.isEmpty { out.cover("line.tags") }
    }
    private mutating func noteIncoming(_ request: String, _ source: String, _ target: String, _ fields: [String: String] = [:]) {
      let verb = String(request.prefix { $0 != " " })
      out.expect(
        ExpectedTransaction(
          "irc", request: request, .ok,
          fields: ["command": verb, "nick": source, "target": target].merging(fields) { $1 }))
      out.cover("message.incoming")
    }
    private mutating func cover(_ target: String?, _ text: String) {
      if let target, !target.hasPrefix("#") { out.cover("message.private") }
      if text.hasPrefix("\u{1}") { out.cover("ctcp.\(text.dropFirst().prefix { $0 != " " && $0 != "\u{1}" })") }
    }

    /// An error about a message that got no other answer.
    mutating func complain(_ code: Int, _ target: String, _ text: String) {
      reply("\(code) \(nick) \(target) :\(text)")
      out.expect(ExpectedTransaction("irc", request: "\(code) \(target) \(text)", .error, fields: ["target": target]))
      out.cover("code.\(code)")
    }

    // MARK: Files

    private static func address(_ text: String) -> String {
      let parts = text.split(separator: ".").compactMap { UInt32($0) }
      return parts.count == 4 ? "\(parts.reduce(0) { $0 << 8 | $1 })" : text
    }
    private static func endpoint(_ host: String, _ port: UInt16) -> String {
      host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    /// An offer in one direction. `host` is where the file is, or who waits for it.
    private mutating func offer(
      _ kind: String, _ name: String, host: String?, port: UInt16, size: String?, token: String? = nil, fromServer: Bool
    ) {
      let words = [
        "DCC", kind, name.contains(" ") ? "\"\(name)\"" : name, host.map(Self.address), "\(port)", size, token,
      ]
      let text = "\u{1}\(words.compactMap { $0 }.joined(separator: " "))\u{1}"
      var fields = ["arg": name]
      if let host { fields["data_channel"] = Self.endpoint(host, port) }
      if fromServer {
        out.answer(":bob!bob@host.example.test PRIVMSG \(nick) :\(text)", pause: 2000)
        noteIncoming("PRIVMSG \(nick) DCC \(kind) \(name)", "bob", nick, fields)
      } else {
        say("PRIVMSG bob :\(text)", pause: 2000)
        note("PRIVMSG bob DCC \(kind) \(name)", nil, .ok, ["target": "bob"].merging(fields) { $1 })
        out.cover("message.private")
      }
      out.cover("ctcp.DCC", "dcc.\(kind)")
      if name.contains(" ") { out.cover("file.quoted-name") }
      guard kind == "SEND" else { return }
      if port == 0 { out.cover("file.reverse") }
      out.cover(fromServer ? "file.incoming" : "file.outgoing")
    }

    /// A file with its own connection. The receiver counts in four bytes what it has.
    private mutating func move(
      _ name: String, _ content: Content, total: Int, toClient: Bool, port: UInt16, clientListens: Bool
    ) {
      let roundTrip = out.roundTrip
      var conversation = out.other("irc-dcc-data", port: port) { data in
        // Those who connect are the clients of this connection.
        let fromServer = toClient != clientListens
        data.send(Message(fromServer: fromServer, content, pause: fromServer ? roundTrip : 0))
        data.send(Message(fromServer: !fromServer, Content(be(UInt32(truncatingIfNeeded: total)))))
        var digest = FileDigest()
        digest.add(content)
        let moved = content.count
        let text = moved == total ? digest.text(name: name) : "- \(moved)/\(total) \(name)"
        data.expect(
          ExpectedTransaction(
            "irc-dcc-data", request: name, response: "\(moved) bytes", .ok,
            fields: ["arg": name, fromServer ? "received_file" : "sent_file": text!]))
      }
      // The sender closes once the receiver has everything.
      conversation.ending = toClient != clientListens ? .closedByServer : .closed
      let source = UInt16(out.number(40_000..<48_000))
      out.followUps.append(
        .init(message: out.lastMessage, conversation: conversation, ownPort: true, fromServerPort: clientListens ? source : nil))
    }

    private mutating func file(up: Bool) -> Content {
      Content(fill: 0x69, count: max(1, min(up ? out.upSize() : out.downSize(), 1 << 28)))
    }
    private mutating func port() -> UInt16 { UInt16(out.number(20_000..<32_000)) }

    /// Another user offers a file, and this client gets it.
    mutating func receive(_ name: String, resumed: Bool = false) {
      let (content, port) = (file(up: false), port())
      let start = resumed ? 4096 : 0
      let total = start + content.count
      offer("SEND", name, host: out.server, port: port, size: "\(total)", fromServer: true)
      if resumed {
        offer("RESUME", name, host: nil, port: port, size: "\(start)", fromServer: false)
        offer("ACCEPT", name, host: nil, port: port, size: "\(start)", fromServer: true)
      }
      move(name, content, total: total, toClient: true, port: port, clientListens: false)
    }
    /// This client offers a file.
    mutating func send(_ name: String) {
      let (content, port) = (file(up: true), port())
      offer("SEND", name, host: out.client, port: port, size: "\(content.count)", fromServer: false)
      move(name, content, total: content.count, toClient: false, port: port, clientListens: true)
    }
    /// The sender cannot accept connections, so the receiver does.
    mutating func receiveReversed(_ name: String) {
      let (content, port) = (file(up: false), port())
      let size = "\(content.count)"
      offer("SEND", name, host: out.server, port: 0, size: size, token: "17", fromServer: true)
      offer("SEND", name, host: out.client, port: port, size: size, token: "17", fromServer: false)
      move(name, content, total: content.count, toClient: true, port: port, clientListens: true)
    }
    mutating func offerChat() {
      offer("CHAT", "chat", host: out.server, port: port(), size: nil, fromServer: true)
      say("NOTICE bob :\u{1}DCC REJECT CHAT chat\u{1}", pause: 3000)
      note("NOTICE bob", nil, .ok, ["target": "bob"])
      out.cover("message.private", "ctcp.DCC")
    }

    // MARK: Extensions

    mutating func capabilities(_ names: String = "multi-prefix sasl=PLAIN,EXTERNAL,SCRAM-SHA-256 server-time message-tags away-notify tls") {
      say("CAP LS 302")
      reply("CAP * LS :\(names)")
      note("CAP LS 302", "CAP LS")
      out.cover(names.split(separator: " ").map { "capability.\($0.prefix { $0 != "=" })" })
    }
    mutating func request(_ names: String, isRefused: Bool = false) {
      say("CAP REQ :\(names)")
      reply("CAP \(nick) \(isRefused ? "NAK" : "ACK") :\(names)")
      note("CAP REQ \(names)", "CAP \(isRefused ? "NAK" : "ACK")", isRefused ? .error : .ok)
      if isRefused { out.cover("capability.refused") }
      out.cover(names.split(separator: " ").map { "capability.\($0)" })
    }
    /// The start of a connection that logs in before it has a name.
    mutating func begin() {
      capabilities()
      say("NICK \(nick)")
      say("USER alice 0 * :Alice Example", pause: 20)
      request("multi-prefix sasl")
    }
    mutating func finish() {
      say("CAP END")
      arrive()
    }
    mutating func authenticate(_ mechanism: String, _ steps: [(String, String)], _ failure: String? = nil) {
      say("AUTHENTICATE \(mechanism)")
      for (challenge, answer) in steps {
        out.answer("AUTHENTICATE \(challenge)")
        say("AUTHENTICATE \(answer)")
      }
      out.cover("auth.\(mechanism)")
      if let failure {
        reply(failure)
        note("AUTHENTICATE \(mechanism)", Self.text(failure), .error)
        return
      }
      reply("900 \(nick) \(mask) alice :You are now logged in as alice", "903 \(nick) :SASL authentication successful")
      note("AUTHENTICATE \(mechanism)", "903 SASL authentication successful", .ok, ["user": "alice"])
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

  /// A registration that the server turns down for good.
  private static func rejected(_ name: String, _ weight: UInt64, _ code: String, _ reason: String, password: String? = nil) -> Recipe {
    recipe(name, weight) { session in
      if let password { session.say("PASS \(password)") }
      session.say("NICK alice")
      session.say("USER alice 0 * :Alice Example", pause: 20)
      session.reply("\(code) alice :\(reason)", pause: 200)
      let text = "Closing Link: client.example.test (\(reason))"
      session.out.answer("ERROR :\(text)")
      // The code is for the password or for the first command, and the last line ends the next one.
      if password != nil {
        session.note("PASS ***", "\(code) \(reason)", .error)
        session.note("NICK alice", "ERROR \(text)", .error, ["nick": "alice"])
      } else {
        session.note("NICK alice", "\(code) \(reason)", .error, ["nick": "alice"])
      }
      if password == nil { session.note("USER alice", "ERROR \(text)", .error, ["user": "alice"]) } else {
        session.note("USER alice", nil, .unanswered, ["user": "alice"])
      }
      session.out.cover("session.ended-by-server")
      session.out.conversation.ending = .closedByServer
    }
  }

  private static let recipes: [Recipe] = [
    recipe("chat", 400) { session in
      session.register()
      session.join("#swift")
      for number in 0..<min(session.out.exchanges(), 200) {
        session.hear("#swift", "Has anybody seen line \(number)?", pause: session.out.pause())
        session.tell("#swift", "Yes, it is number \(number).", pause: session.out.pause())
      }
      // The server wants to know if the client is still there.
      session.out.answer("PING :\(host)", pause: 1000)
      session.say("PONG :\(host)")
      session.out.cover("command.PONG")
      session.ask("PART #swift", ["403 alice #swift :No such channel"])
      session.quit()
    },
    recipe("talk", 100) { session in
      session.register("alice", password: "letmein")
      session.hear("alice", "\u{1}VERSION\u{1}")
      session.tell("bob", "\u{1}VERSION Bench 1.0\u{1}", "NOTICE")
      session.tell("bob", "\u{1}PING 1700000000\u{1}")
      session.hear("alice", "\u{1}PING 1700000000\u{1}", "NOTICE")
      session.tell("bob", "\u{1}ACTION waves\u{1}", pause: session.out.pause())
      session.tell("nobody", "Hello?")
      session.complain(401, "nobody", "No such nick/channel")
      session.quit("Bye")
    },
    recipe("channel", 60) { session in
      session.register()
      session.join("#ops", key: "sesame")
      session.change("TOPIC #ops :Maintenance tonight")
      session.ask("TOPIC #ops", ["332 alice #ops :Maintenance tonight"])
      session.ask("TOPIC #new", ["331 alice #new :No topic is set"])
      session.ask("NAMES #ops", ["353 alice = #ops :alice @bob carol", "366 alice #ops :End of /NAMES list."])
      session.ask("MODE #ops", ["324 alice #ops +nt"])
      session.ask("MODE #ops b", ["367 alice #ops *!*@bad.example.test", "368 alice #ops :End of channel ban list"])
      session.change("MODE #ops +k tulip", shown: "MODE #ops +k ***")
      session.change("KICK #ops carol :Too loud")
      session.ask("INVITE dave #ops", ["341 alice dave #ops"])
      session.change("PART #ops :Later")
      session.quit()
    },
    recipe("several-channels", 40) { session in
      session.register()
      session.say("JOIN #a,#b")
      for channel in ["#a", "#b"] {
        session.out.answer(":\(session.mask) JOIN \(channel)")
        session.reply("353 alice = \(channel) :alice", "366 alice \(channel) :End of /NAMES list.")
        session.noteJoin(channel)
      }
      session.change("NICK alice2", "NICK :alice2", fields: ["nick": "alice2"])
      session.nick = "alice2"
      session.change("MODE alice2 +i", "MODE alice2 :+i")
      session.ask("MODE alice2", ["221 alice2 +i"])
      session.quit()
    },
    recipe("look-around", 40) { session in
      session.register()
      session.ask("LIST", ["321 alice Channel :Users Name", "322 alice #swift 12 :All about Swift", "323 alice :End of /LIST"])
      session.ask(
        "WHO #swift", [
          "352 alice #swift bob host.example.test \(host) bob H@ :0 Bob", "315 alice #swift :End of /WHO list.",
        ])
      session.ask(
        "WHOIS bob", [
          "311 alice bob bob host.example.test * :Bob", "312 alice bob \(host) :Example server",
          "317 alice bob 42 1699990000 :seconds idle, signon time", "319 alice bob :@#swift #ops",
          "318 alice bob :End of /WHOIS list.",
        ])
      session.ask("WHOWAS eve", ["314 alice eve eve old.example.test * :Eve", "369 alice eve :End of WHOWAS"])
      session.ask("WHOIS zed", ["401 alice zed :No such nick/channel"])
      session.ask("USERHOST bob", ["302 alice :bob=+bob@host.example.test"])
      session.ask("ISON bob eve", ["303 alice :bob"])
      session.ask("AWAY :Lunch", ["306 alice :You have been marked as being away"])
      session.ask("AWAY", ["305 alice :You are no longer marked as being away"])
      session.quit()
    },
    recipe("server-facts", 20) { session in
      session.register()
      session.ask("MOTD", ["375 alice :- Message of the day", "372 alice :- Be kind.", "376 alice :End of /MOTD command."])
      session.ask("MOTD other", ["422 alice :MOTD File is missing"])
      session.ask("LUSERS", ["251 alice :There are 15 users on 1 servers", "255 alice :I have 15 clients and 0 servers"])
      session.ask("VERSION", ["351 alice ircd-5.1 \(host) :Example"])
      session.ask("STATS u", ["242 alice :Server Up 12 days 3:14:15", "219 alice u :End of /STATS report"])
      session.ask("LINKS", ["364 alice \(host) \(host) :0 Example", "365 alice * :End of /LINKS list."])
      session.ask("TIME", ["391 alice \(host) :Tue Nov 14 2023 22:13:20 UTC"])
      session.ask(
        "ADMIN", [
          "256 alice \(host) :Administrative info", "257 alice :Example Site", "258 alice :Rack 4",
          "259 alice :admin@example.test",
        ])
      session.ask("INFO", ["371 alice :An example server", "374 alice :End of /INFO list."])
      session.say("PING :alive")
      session.reply("PONG \(host) :alive")
      session.note("PING alive", "PONG")
      session.quit()
    },
    recipe("operator", 10) { session in
      session.register()
      session.ask("OPER alice guess", ["464 alice :Password incorrect"], shown: "OPER alice ***")
      session.ask("OPER eve guess", ["491 alice :No O-lines for your host"], shown: "OPER eve ***")
      session.ask("OPER alice secret", ["381 alice :You are now an IRC operator"], shown: "OPER alice ***")
      session.quit()
    },
    recipe("mistakes", 20) { session in
      session.register()
      for (channel, code, text) in [
        ("#full", 471, "l"), ("#closed", 473, "i"), ("#banned", 474, "b"), ("#secret", 475, "k"),
      ] {
        session.ask(
          "JOIN \(channel)", ["\(code) alice \(channel) :Cannot join channel (+\(text))"], fields: ["target": channel])
      }
      session.ask("JOIN #many", ["405 alice #many :You have joined too many channels"], fields: ["target": "#many"])
      session.ask("PART #other", ["442 alice #other :You're not on that channel"])
      session.ask("KICK #swift zed :Out", ["441 alice zed #swift :They aren't on that channel"])
      session.ask("TOPIC #swift :Mine", ["482 alice #swift :You're not channel operator"])
      session.ask("INVITE", ["461 alice INVITE :Not enough parameters"])
      session.ask("USER alice 0 * :Again", ["462 alice :You may not reregister"], shown: "USER alice", fields: ["user": "alice"])
      session.tell("#closed", "Hello")
      session.complain(404, "#closed", "Cannot send to channel")
      // Nobody knows what such a command holds.
      session.say("FROB secret")
      session.note("FROB ***", nil)
      session.out.conversation.behaviours.remove("command.FROB")
      session.complain(421, "FROB", "Unknown command")
      session.ask("LINKS a b", ["481 alice :Permission Denied- You're not an IRC operator"])
      session.quit()
    },
    recipe("nick-in-use", 30) { session in
      session.say("NICK alice")
      session.say("USER alice 0 * :Alice Example")
      session.reply("433 * alice :Nickname is already in use")
      session.note("NICK alice", "433 Nickname is already in use", .error, ["nick": "alice"])
      session.ask("NICK 1alice", ["432 * 1alice :Erroneous nickname"], fields: ["nick": "1alice"])
      session.nick = "alice_"
      session.say("NICK alice_")
      session.arrive()
      session.quit()
    },
    rejected("banned", 10, "465", "You are banned from this server"),
    rejected("bad-password", 10, "464", "Password incorrect", password: "guess"),
    recipe("services", 60) { session in
      session.register()
      session.tell("NickServ", "IDENTIFY secret")
      session.hear("alice", "You are now identified for alice.", "NOTICE", from: "NickServ")
      session.say("NICKSERV IDENTIFY secret")
      session.note("NICKSERV *** ***", nil)
      session.hear("alice", "You are already identified.", "NOTICE", from: "NickServ")
      session.quit()
    },
    recipe("login.plain", 150) { session in
      session.begin()
      session.authenticate("PLAIN", [("+", "\0alice\0secret".base64)])
      session.finish()
      session.join("#swift")
      session.hear("#swift", "Morning", tags: "@time=2023-11-14T22:13:20.000Z;msgid=63E1033A ")
      session.quit()
    },
    recipe("login.external", 10) { session in
      session.begin()
      session.authenticate("EXTERNAL", [("+", "+")])
      session.finish()
      session.quit()
    },
    recipe("login.scram", 20) { session in
      let (client, server) = (session.out.rng.bytes(12).base64, session.out.rng.bytes(12).base64)
      let (salt, proof, answer) = (session.out.rng.bytes(16).base64, session.out.rng.bytes(32).base64, session.out.rng.bytes(32).base64)
      session.begin()
      session.authenticate(
        "SCRAM-SHA-256", [
          ("+", "n,,n=alice,r=\(client)".base64),
          ("r=\(client)\(server),s=\(salt),i=4096".base64, "c=biws,r=\(client)\(server),p=\(proof)".base64),
          ("v=\(answer)".base64, "+"),
        ])
      session.finish()
      session.quit()
    },
    recipe("login.failed", 20) { session in
      session.begin()
      session.authenticate("PLAIN", [("+", "\0alice\0guess".base64)], "904 alice :SASL authentication failed")
      session.authenticate("PLAIN", [("+", "*")], "906 alice :SASL authentication aborted")
      session.out.cover("auth.cancelled")
      session.request("fancy-colours", isRefused: true)
      session.out.conversation.behaviours.remove("capability.fancy-colours")
      session.finish()
      session.quit()
    },
    recipe("starttls", 60) { session in
      session.ask("STARTTLS", ["670 * :STARTTLS successful, proceed with TLS handshake"])
      session.out.cover("session.starttls")
      var inner = session
      try session.out.secure(ConversationBuilder.upgrade(modern: session.out.number(0..<4) > 0)) { out in
        inner.out = out
        inner.register("alice", password: "letmein")
        inner.join("#private")
        inner.tell("#private", "Nobody else can read this.")
        inner.quit()
        out = inner.out
      }
      // The last line of the server, inside TLS.
      session.out.conversation.ending = .closedByServer
    },
    recipe("starttls.failed", 5) { session in
      session.ask("STARTTLS", ["691 * :STARTTLS failed"])
      session.register()
      session.quit()
    },
    recipe("files", 60) { session in
      session.register()
      session.receive("photo.jpg")
      session.tell("bob", "Thanks")
      session.receive("holiday plans.txt")
      session.quit()
    },
    recipe("files.sent", 40) { session in
      session.register()
      session.send("report.pdf")
      session.hear("alice", "Got it", pause: 5000)
      session.quit()
    },
    recipe("files.reverse", 10) { session in
      session.register()
      session.receiveReversed("track.flac")
      session.quit()
    },
    recipe("files.resumed", 10) { session in
      session.register()
      session.receive("image.iso", resumed: true)
      session.quit()
    },
    recipe("files.chat", 5) { session in
      session.register()
      session.offerChat()
      session.quit()
    },
    recipe("split", 10) { session in
      session.register()
      let first = session.out.conversation.messages.count
      session.tell("#swift", "This line comes in two parts.")
      session.out.conversation.messages[first].segments = [9]
      session.out.cover("session.split")
      session.quit()
    },
    recipe("dropped", 20) { session in
      session.say("NICK alice")
      session.note("NICK alice", nil, .unanswered, ["nick": "alice"])
      session.say("USER alice 0 * :Alice Example", pause: 20)
      session.note("USER alice", nil, .unanswered, ["user": "alice"])
      session.out.conversation.ending = .resetByServer
    },
  ]
}
