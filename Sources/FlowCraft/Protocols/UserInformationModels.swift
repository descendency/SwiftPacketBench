import Foundation
import PacketCraft

/// Ident (RFC 1413): a server asks the host of a client who has the connection.
struct IdentModel: ProtocolModel {
  let name = "ident"
  let port: UInt16 = 113
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "RFC 1413 section 3": "request.single request.several request.pipelined",
    "RFC 1413 section 4": "reply.user reply.none reply.split system.UNIX system.OTHER system.charset",
    "RFC 1413 section 6": "error.INVALID-PORT error.NO-USER error.HIDDEN-USER error.UNKNOWN-ERROR",
  ])

  private static func expect(_ out: inout ConversationBuilder, _ ports: String, user: String? = nil, _ system: String? = nil, error: String? = nil) {
    out.expect(
      ExpectedTransaction(
        "ident", request: "USER \(ports)", response: error ?? user.map { "\(system!) \($0)" },
        error != nil ? .error : user == nil ? .unanswered : .ok, fields: details(["user": user, "system": system])))
  }
  private static func ports(_ out: inout ConversationBuilder) -> String { "\(out.number(1024..<65_536)), \(out.pick([21, 25, 6667]))" }

  private static func user(_ name: String, _ weight: UInt64, _ system: String, _ user: String, _ covers: String...) -> Recipe {
    Recipe(name, weight) { out in
      let ports = ports(&out)
      out.client(Content("\(ports)\r\n"))
      out.server(Content("\(ports) : USERID : \(system) :\(user)\r\n"), pause: 3_000)
      expect(&out, ports, user: user, system)
      out.cover(["request.single", "reply.user"] + covers)
      out.conversation.ending = .closedByServer
    }
  }
  private static func error(_ name: String, _ weight: UInt64) -> Recipe {
    Recipe("error.\(name)", weight) { out in
      let ports = ports(&out)
      out.client(Content("\(ports)\r\n"))
      out.server(Content("\(ports) : ERROR : \(name)\r\n"), pause: 3_000)
      expect(&out, ports, error: name)
      out.cover("request.single", "error.\(name)")
      out.conversation.ending = .closedByServer
    }
  }

  private static let recipes: [Recipe] = [
    user("user", 300, "UNIX", "alice", "system.UNIX"), user("user.token", 60, "OTHER", "3f9a1c77d2", "system.OTHER"),
    user("user.charset", 10, "UNIX,US-ASCII", "bob:staff", "system.charset"),
    error("NO-USER", 60), error("HIDDEN-USER", 60), error("INVALID-PORT", 10), error("UNKNOWN-ERROR", 10),
    Recipe("several", 30) { out in
      for turn in 0..<3 {
        let ports = "\(40_000 + turn), 25"
        out.client(Content("\(ports)\r\n"), pause: out.pause())
        out.server(Content("\(ports) : USERID : UNIX : carol\r\n"))
        expect(&out, ports, user: "carol", "UNIX")
      }
      out.cover("request.several", "reply.user", "system.UNIX")
    },
    Recipe("pipelined", 10) { out in
      out.client(Content("41000, 25\r\n41001, 25\r\n"))
      out.server(Content("41000, 25 : USERID : UNIX : da"), pause: 2_000)
      out.server(Content("ve\r\n41001, 25 : ERROR : NO-USER\r\n"), pause: 50_000)
      expect(&out, "41000, 25", user: "dave", "UNIX")
      expect(&out, "41001, 25", error: "NO-USER")
      out.cover("request.several", "request.pipelined", "reply.user", "reply.split", "system.UNIX", "error.NO-USER")
    },
    Recipe("silent", 20) { out in
      let ports = ports(&out)
      out.client(Content("\(ports)\r\n"))
      expect(&out, ports)
      out.cover("request.single", "reply.none")
      out.conversation.ending = .reset
    },
  ]
}

/// Finger (RFC 1288): who is logged in, and what a user tells about themselves.
struct FingerModel: ProtocolModel {
  let name = "finger"
  let port: UInt16 = 79
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "RFC 1288 section 2.3": "request.user request.list request.verbose request.forwarded request.chain",
    "RFC 1288 section 2.5": "reply.user reply.list reply.long reply.nobody reply.none",
  ])

  private static func ask(
    _ out: inout ConversationBuilder, _ line: String, user: String? = nil, host: String? = nil, _ answer: [String]?, isUnknown: Bool = false
  ) {
    out.client(Content("\(line)\r\n"))
    for (index, part) in (answer ?? []).enumerated() { out.server(Content(part), pause: index == 0 ? 8_000 : 30_000) }
    let lines = (answer ?? []).joined().components(separatedBy: "\r\n").count - 1
    out.expect(
      ExpectedTransaction(
        "finger", request: line.isEmpty ? "FINGER" : "FINGER \(line)",
        response: answer == nil ? nil : isUnknown ? "no such user" : "\(lines) lines", answer == nil ? .unanswered : isUnknown ? .error : .ok,
        fields: details(["user": user, "host": host])))
    out.conversation.ending = answer == nil ? .reset : .closedByServer
  }

  private static let alice =
    "Login: alice          \t\t\tName: Alice Example\r\nDirectory: /home/alice            \tShell: /bin/bash\r\n"
    + "On since Mon Nov 13 09:12 (CET) on pts/0 from desk.example.test\r\nNo mail.\r\n"

  private static let recipes: [Recipe] = [
    Recipe("user", 200) { out in
      ask(&out, "alice", user: "alice", [alice, "No Plan.\r\n"])
      out.cover("request.user", "reply.user")
    },
    Recipe("user.verbose", 60) { out in
      ask(&out, "/W alice", user: "alice", [alice + "Plan:\r\nHolidays until Monday.\r\n"])
      out.cover("request.user", "request.verbose", "reply.user")
    },
    Recipe("user.long", 30) { out in
      let plan = (1...120).map { "\($0). An item of a long plan, with the same words in each line.\r\n" }.joined()
      ask(&out, "bob", user: "bob", [alice.replacingOccurrences(of: "alice", with: "bob") + "Plan:\r\n" + plan])
      out.cover("request.user", "reply.user", "reply.long")
    },
    Recipe("list", 150) { out in
      let isVerbose = out.number(0..<2) == 0
      ask(
        &out, isVerbose ? "/W" : "",
        ["Login     Name            Tty      Idle  Login Time   Office\r\nalice     Alice Example   pts/0          Nov 13 09:12\r\n"])
      out.cover("request.list", "reply.list")
      if isVerbose { out.cover("request.verbose") }
    },
    Recipe("nobody", 30) { out in
      ask(&out, "", ["No one logged on.\r\n"])
      out.cover("request.list", "reply.list")
    },
    Recipe("unknown", 100) { out in
      let name = out.pick(["root1", "admin", "test"])
      ask(&out, name, user: name, ["finger: \(name): no such user.\r\n"], isUnknown: true)
      out.cover("request.user", "reply.nobody")
    },
    Recipe("forwarded", 20) { out in
      ask(&out, "alice@inner.example.test", user: "alice", host: "inner.example.test", ["[inner.example.test]\r\n" + alice])
      out.cover("request.forwarded", "reply.user")
    },
    Recipe("forwarded.chain", 5) { out in
      ask(&out, "@a.example.test@b.example.test", host: "a.example.test@b.example.test", ["Finger forwarding service denied\r\n"])
      out.cover("request.forwarded", "request.chain")
    },
    Recipe("silent", 20) { out in
      ask(&out, "alice", user: "alice", nil)
      out.cover("request.user", "reply.none")
    },
  ]
}
