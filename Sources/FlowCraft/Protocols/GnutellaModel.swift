import Foundation
import PacketCraft

/// Gnutella 0.4 and 0.6: programs connect, and pass on searches and their results.
struct GnutellaModel: ProtocolModel {
  let name = "gnutella"
  let port: UInt16 = 6346
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "Gnutella 0.4": "version.0.4 message.ping message.pong message.query message.query-hit message.push search.found search.unanswered search.passed-on",
    "Gnutella 0.6": "version.0.6 handshake.accepted handshake.refused role.leaf role.ultrapeer message.bye",
    "Query Routing 0.1": "message.route-table", "Gnutella compression": "handshake.compressed",
    "HUGE 0.94": "search.by-hash", "GUESS 0.1": "session.udp", "Gnutella TLS": "session.tls",
  ])

  private struct Link {
    var out: ConversationBuilder

    mutating func send(_ name: String, _ type: UInt8, id: [UInt8]? = nil, _ payload: [UInt8], fromServer: Bool = false, pause: UInt64 = 0) {
      let id = id ?? guid()
      out.send(Message(fromServer: fromServer, Content(id + [type, 3, 1] + le(UInt32(payload.count)) + payload), pause: pause))
      out.cover("message.\(name)")
    }
    /// An ID by the rules of version 0.6: one byte is 255, and the last is zero.
    mutating func guid() -> [UInt8] { out.rng.bytes(8) + [255] + out.rng.bytes(6) + [0] }

    mutating func connect(_ agent: String = "LimeWire/4.9.37", ultrapeer: Bool = false, _ status: String = "200 OK", compressed: Bool = false) {
      out.client(
        Content(
          "GNUTELLA CONNECT/0.6\r\nUser-Agent: \(agent)\r\nX-Ultrapeer: \(ultrapeer ? "True" : "False")\r\nX-Query-Routing: 0.1\r\n"
            + "Listen-IP: \(out.client):6346\r\n\(compressed ? "Accept-Encoding: deflate\r\n" : "")\r\n"))
      let isAccepted = status.hasPrefix("200")
      out.server(
        Content(
          "GNUTELLA/0.6 \(status)\r\nUser-Agent: gtk-gnutella/1.1.15\r\n"
            + (isAccepted ? "X-Ultrapeer: True\r\n" : "X-Try-Ultrapeers: 10.3.0.1:6346,10.3.0.2:6346\r\n")
            + (compressed ? "Content-Encoding: deflate\r\n" : "") + "\r\n"), pause: 4_000)
      if isAccepted { out.client(Content("GNUTELLA/0.6 200 OK\r\n\r\n")) }
      expect("CONNECT 0.6", status, isAccepted ? .ok : .error, ["user_agent": agent])
      out.cover("version.0.6", ultrapeer ? "role.ultrapeer" : "role.leaf", isAccepted ? "handshake.accepted" : "handshake.refused")
      if compressed { out.cover("handshake.compressed") }
    }
    mutating func expect(_ request: String, _ response: String?, _ outcome: ExpectedTransaction.Outcome, _ fields: [String: String?]) {
      out.expect(ExpectedTransaction("gnutella", request: request, response: response, outcome, fields: details(fields)))
    }

    mutating func search(_ text: String, hash: String? = nil, fromServer: Bool = false, files: [[String]] = []) {
      let id = guid()
      let words = le(0 as UInt16) + Array("\(text)\0".utf8) + (hash.map { Array($0.utf8) + [0] } ?? [])
      send("query", 0x80, id: id, words, fromServer: fromServer, pause: out.pause())
      for names in files {
        var hit = [UInt8(names.count)] + le(6346 as UInt16) + [10, 3, 0, UInt8(out.number(1..<255))] + le(1000 as UInt32)
        for (index, name) in names.enumerated() {
          hit += le(UInt32(index + 1)) + le(UInt32(out.number(1_000_000..<9_000_000))) + Array("\(name)\0".utf8)
          hit += Array("urn:sha1:PLSTHIPQGSSZTS5FJUPAKUZWUGYQYPFB\0".utf8)
        }
        hit += Array("LIME".utf8) + [2, 0x1C, 0x19] + out.rng.bytes(16)
        send("query-hit", 0x81, id: id, hit, fromServer: !fromServer, pause: 30_000)
      }
      let request = text.isEmpty ? "QUERY" : "QUERY \(text)"
      expect(request, files.first.map { "\($0.count) files" }, files.isEmpty ? .unanswered : .ok, ["search": text])
      out.cover(files.isEmpty ? "search.unanswered" : "search.found")
      if fromServer { out.cover("search.passed-on") }
      if hash != nil { out.cover("search.by-hash") }
    }
    mutating func greet() {
      let id = guid()
      send("ping", 0, id: id, [])
      send("pong", 1, id: id, le(6346 as UInt16) + [10, 3, 0, 9] + le(120 as UInt32) + le(450_000 as UInt32), fromServer: true)
    }
  }

  private static func recipe(_ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Link) -> Void) -> Recipe {
    Recipe(name, weight) { out in
      var link = Link(out: out)
      body(&link)
      out = link.out
    }
  }

  private static let recipes: [Recipe] = [
    recipe("leaf", 200) { link in
      link.connect()
      link.greet()
      // The words that this program has files for, as a table that is empty at first.
      link.send("route-table", 0x30, [0] + le(65_536 as UInt32) + [7])
      link.send("route-table", 0x30, [1, 1, 1, 0, 4] + [UInt8](repeating: 0, count: link.out.upSize() % 2000))
      link.search("free music ogg", files: [["free music.ogg", "free music 2.ogg"], ["free.ogg"]])
      link.search("lecture notes")
      link.send("bye", 2, le(200 as UInt16) + Array("User closed\0".utf8))
    },
    recipe("ultrapeer", 100) { link in
      link.connect("gtk-gnutella/1.1.15", ultrapeer: true)
      link.greet()
      link.search("linux iso", fromServer: true, files: [["linux.iso"]])
      link.search("", hash: "urn:sha1:PLSTHIPQGSSZTS5FJUPAKUZWUGYQYPFB", fromServer: true)
      link.send("push", 0x40, link.out.rng.bytes(16) + le(1 as UInt32) + [10, 3, 0, 4] + le(6346 as UInt16), fromServer: true)
    },
    recipe("refused", 150) { link in
      link.connect(link.out.pick(["LimeWire/4.9.37", "BearShare 5.1"]), link.out.pick(["503 Service unavailable", "503 Shielded leaf node"]))
      link.out.conversation.ending = .closedByServer
    },
    recipe("compressed", 60) { link in
      link.connect(compressed: true)
      // One block that is stored as it is, in the form of zlib.
      let ping = link.guid() + [0, 3, 1, 0, 0, 0, 0]
      var (low, high): (UInt32, UInt32) = (1, 0)
      for byte in ping {
        low = (low + UInt32(byte)) % 65_521
        high = (high + low) % 65_521
      }
      let count = UInt16(ping.count)
      link.out.server(Content([0x78, 0x01, 1] + le(count) + le(~count) + ping + be(high << 16 | low)))
    },
    recipe("old", 20) { link in
      link.out.client(Content("GNUTELLA CONNECT/0.4\n\n"))
      link.out.server(Content("GNUTELLA OK\n\n"))
      link.expect("CONNECT 0.4", "OK", .ok, [:])
      link.out.cover("version.0.4", "handshake.accepted")
      link.greet()
      link.search("old song", files: [["old song.mp3"]])
    },
  ]
}
