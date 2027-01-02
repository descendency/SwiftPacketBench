import Foundation
import PacketCraft

/// The NetWare Core Protocol over TCP: logins, and files of a server.
struct NCPModel: ProtocolModel {
  let name = "ncp"
  let port: UInt16 = 524
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "NCP over IP": "connection.created connection.destroyed connection.busy connection.unanswered",
    "NetWare Core Protocols":
      "function.BINDERY.GET_SERVER_INFORMATION function.BINDERY.GET_LOGIN_KEY function.BINDERY.KEYED_LOGIN "
      + "function.BINDERY.GET_OBJECT_ID function.NEGOTIATE_BUFFER_SIZE function.GET_DATE_AND_TIME function.END_OF_JOB "
      + "function.LOGOUT function.OPEN_FILE function.READ_FILE function.WRITE_FILE function.CLOSE_FILE function.ERASE_FILE "
      + "function.GET_FILE_SIZE function.ENHANCED_FILE.1 function.DIRECTORY_SERVICES.2",
    "NCP completion codes":
      "result.BAD_PASSWORD result.LOGIN_LOCKOUT result.INVALID_PATH result.NO_READ_PRIVILEGES result.INVALID_FILE_HANDLE "
      + "result.FAILURE result.other",
    "NCP packet signatures": "session.signed",
  ])

  private struct Session {
    var out: ConversationBuilder
    var sequence: UInt8 = 0
    /// The number that the server gives the connection.
    let number: UInt16

    init(_ out: ConversationBuilder) {
      self.out = out
      number = UInt16(self.out.number(1..<1000))
    }

    /// The type, the number of the message, and the connection in two parts with the task in between.
    private func head(_ type: UInt16, _ connection: UInt16) -> [UInt8] {
      be(type) + [sequence, UInt8(connection & 0xFF), 1, UInt8(connection >> 8)]
    }
    private mutating func send(_ type: UInt16, _ content: Content, buffer: UInt32, connection: UInt16? = nil) {
      let message = Content(head(type, connection ?? number)) + content
      out.client(Content(Array("DmdT".utf8) + be(UInt32(16 + message.count)) + be(1 as UInt32) + be(buffer)) + message, pause: out.turn == 0 && sequence == 0 ? 0 : 1_500)
    }
    private mutating func reply(_ type: UInt16, _ code: UInt8, _ content: Content, pause: UInt64 = 800) {
      let message = Content(head(type, number) + [code, 0]) + content
      out.server(Content(Array("tNcP".utf8) + be(UInt32(8 + message.count))) + message, pause: pause)
    }
    private mutating func expect(_ name: String, function: String? = nil, user: String? = nil, _ response: String?) {
      out.expect(
        ExpectedTransaction(
          "ncp", request: name, response: response, response == nil ? .unanswered : response == "OK" ? .ok : .error,
          fields: details(["function": function, "user": user])))
    }

    mutating func open() {
      send(0x1111, Content(), buffer: 0, connection: 0xFFFF)
      reply(0x3333, 0, Content())
      expect("CREATE_CONNECTION", "OK")
      out.cover("connection.created")
      // A client and a server agree on the size of their messages.
      call("NEGOTIATE_BUFFER_SIZE", 33, Content(be(4096 as UInt16)), Content(be(4096 as UInt16)))
    }
    mutating func close() {
      sequence &+= 1
      send(0x5555, Content(), buffer: 0)
      reply(0x3333, 0, Content())
      expect("DESTROY_CONNECTION", "OK")
      out.cover("connection.destroyed")
    }

    mutating func call(
      _ name: String, _ function: UInt8, part: UInt8? = nil, hasLength: Bool = false, _ request: Content, _ answer: Content? = Content(),
      code: UInt8 = 0, _ result: String = "OK", user: String? = nil, isBusy: Bool = false
    ) {
      sequence &+= 1
      var content = Content([function])
      if let part {
        if hasLength { content.append(be(UInt16(1 + request.count))) }
        content.append([part])
      }
      send(0x2222, content + request, buffer: UInt32(8 + 8 + (answer?.count ?? 0)))
      if isBusy {
        reply(0x9999, 0, Content(), pause: 500_000)
        out.cover("connection.busy")
      }
      if let answer { reply(0x3333, code, answer) }
      expect(name, function: part.map { "\(function).\($0)" } ?? "\(function)", user: user, answer == nil ? nil : result)
      if code == 0, answer != nil { out.cover("function.\(name)") }
      if code != 0 { out.cover(result.hasPrefix("code") ? "result.other" : "result.\(result)") }
    }

    mutating func login(_ user: String, code: UInt8 = 0, _ result: String = "OK") {
      let name = Content([0, 1, UInt8(user.utf8.count)] + Array(user.utf8))
      call("BINDERY.GET_LOGIN_KEY", 23, part: 23, hasLength: true, Content(), Content(out.rng.bytes(8)))
      call("BINDERY.GET_OBJECT_ID", 23, part: 53, hasLength: true, name, Content(out.rng.bytes(4) + [0, 1]) + Content(fill: 0, count: 48))
      call("BINDERY.KEYED_LOGIN", 23, part: 24, hasLength: true, Content(out.rng.bytes(8)) + name, code: code, result, user: user)
    }
    mutating func openFile(_ path: String) -> [UInt8] {
      let handle = out.rng.bytes(6)
      call(
        "OPEN_FILE", 76, Content([1, 0, 1, UInt8(path.utf8.count)] + Array(path.utf8)), Content(handle + [0, 0]) + Content(fill: 0x20, count: 30))
      return handle
    }
  }

  private static func recipe(_ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Session) -> Void) -> Recipe {
    Recipe(name, weight) { out in
      var session = Session(out)
      session.open()
      body(&session)
      out = session.out
    }
  }

  private static let recipes: [Recipe] = [
    recipe("login", 100) { session in
      session.call("BINDERY.GET_SERVER_INFORMATION", 23, part: 17, hasLength: true, Content(), Content("SERVER1") + Content(fill: 0, count: 121))
      session.login(session.out.pick(["ALICE", "BOB", "ADMIN"]))
      session.call("GET_DATE_AND_TIME", 20, Content(), Content([123, 11, 14, 9, 12, 44, 2]))
      session.call("LOGOUT", 25, Content())
      session.close()
    },
    recipe("login.refused", 40) { session in
      session.login("ALICE", code: 0xDE, "BAD_PASSWORD")
      session.login("ALICE", code: 0xC5, "LOGIN_LOCKOUT")
      session.login("NOBODY", code: 0xFF, "FAILURE")
      session.close()
    },
    recipe("read", 200) { session in
      let handle = session.openFile("SYS:PUBLIC\\LOGIN.EXE")
      session.call("GET_FILE_SIZE", 71, Content([0] + handle), Content(be(UInt32(65_536))))
      var place: UInt32 = 0
      for _ in 0..<session.out.exchanges() {
        let count = min(4096, max(2, session.out.downSize()))
        session.call(
          "READ_FILE", 72, Content([0] + handle + be(place) + be(UInt16(count))), Content(be(UInt16(count))) + Content(fill: 0x4E, count: count))
        place += UInt32(count)
      }
      session.call("CLOSE_FILE", 66, Content([0] + handle))
      session.call("END_OF_JOB", 24, Content())
      session.close()
    },
    recipe("write", 100) { session in
      let handle = session.openFile("VOL1:DATA\\REPORT.TXT")
      let count = min(4096, max(1, session.out.upSize()))
      session.call(
        "WRITE_FILE", 73, Content([0] + handle + be(0 as UInt32) + be(UInt16(count))) + Content(fill: 0x57, count: count), isBusy: true)
      session.call("CLOSE_FILE", 66, Content([0] + handle))
      session.call("ERASE_FILE", 68, Content([0, 0, 10] + Array("REPORT.OLD".utf8)))
      session.close()
    },
    recipe("refused", 40) { session in
      session.call("OPEN_FILE", 76, Content([1, 0, 1, 4] + Array("NONE".utf8)), code: 0x9C, "INVALID_PATH")
      session.call("READ_FILE", 72, Content(fill: 0, count: 13), code: 0x93, "NO_READ_PRIVILEGES")
      session.call("CLOSE_FILE", 66, Content(fill: 0, count: 7), code: 0x88, "INVALID_FILE_HANDLE")
      session.call("ERASE_FILE", 68, Content([0, 0, 4] + Array("NONE".utf8)), code: 0x8A, "code 0x8a")
      session.close()
    },
    recipe("directory", 60) { session in
      session.call("DIRECTORY_SERVICES.2", 104, part: 2, Content(fill: 0xFF, count: 4) + Content(fill: 0x11, count: 200), Content(fill: 0x22, count: 900))
      session.call("ENHANCED_FILE.1", 87, part: 1, Content(fill: 0, count: 40), Content(fill: 0x33, count: 84))
      session.close()
    },
    recipe("dropped", 10) { session in
      session.call("GET_DATE_AND_TIME", 20, Content(), nil)
      session.out.cover("connection.unanswered")
      session.out.conversation.ending = .reset
    },
  ]
}
