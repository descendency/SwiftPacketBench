import Foundation
import PacketCraft

/// The encoding and the names that all parts of BitTorrent have.
enum BitTorrent {
  indirect enum Value {
    case number(Int), bytes([UInt8]), list([Value]), pairs(KeyValuePairs<String, Value>)
    static func text(_ text: String) -> Value { .bytes(Array(text.utf8)) }

    var encoded: [UInt8] {
      switch self {
      case .number(let number): Array("i\(number)e".utf8)
      case .bytes(let bytes): Array("\(bytes.count):".utf8) + bytes
      case .list(let items): [0x6C] + items.flatMap(\.encoded) + [0x65]
      case .pairs(let pairs): [0x64] + pairs.flatMap { Value.text($0.key).encoded + $0.value.encoded } + [0x65]
      }
    }
  }

  struct Peer {
    let id: [UInt8]
    /// The name of its program, as far as the ID tells.
    let client: String?
    var idText: String { String(decoding: id, as: UTF8.self) }
  }
  private static let programs = [("-TR4050-", "Transmission 4050"), ("-qB4650-", "qBittorrent 4650"), ("-DE2110-", "Deluge 2110"), ("-UT3550-", "uTorrent 3550")]
  static func peer(_ out: inout ConversationBuilder) -> Peer {
    let (start, name) = out.pick(programs)
    return Peer(id: Array(start.utf8) + letters(12, &out), client: name)
  }
  static func letters(_ count: Int, _ out: inout ConversationBuilder) -> [UInt8] {
    let all = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".utf8)
    return (0..<count).map { _ in out.pick(all) }
  }
  static func hex(_ bytes: [UInt8]) -> String { bytes.map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined() }
}

/// Two peers exchange parts of a file (BEP 3, 4, 5, 6 and 10).
struct BitTorrentModel: ProtocolModel {
  let name = "bittorrent"
  let port: UInt16 = 6881
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "BEP 3":
      "handshake.accepted handshake.unanswered handshake.other-torrent message.keep-alive message.choke message.unchoke "
      + "message.interested message.not-interested message.have message.bitfield message.request message.piece message.cancel",
    "BEP 5": "message.port",
    "BEP 6": "message.have-all message.have-none message.suggest message.reject message.allowed-fast",
    "BEP 10": "message.extended extension.ut_metadata extension.ut_pex extension.version",
    "BEP 20": "client.known client.unknown", "BEP 52": "message.hash-request", "Message Stream Encryption": "session.encrypted",
    "BEP 29": "session.utp",
  ])

  private struct Peers {
    var out: ConversationBuilder
    let hash: [UInt8]
    let client, server: BitTorrent.Peer

    init(_ out: ConversationBuilder, unknown: Bool = false) {
      var out = out
      hash = out.rng.bytes(20)
      client = BitTorrent.peer(&out)
      // A program whose ID has another form.
      server = unknown ? .init(id: Array("M7-9-2--".utf8) + BitTorrent.letters(12, &out), client: nil) : BitTorrent.peer(&out)
      self.out = out
    }

    func hello(_ peer: BitTorrent.Peer, _ hash: [UInt8]? = nil) -> [UInt8] {
      [19] + Array("BitTorrent protocol".utf8) + [0, 0, 0, 0, 0, 0x10, 0, 0x05] + (hash ?? self.hash) + peer.id
    }
    mutating func send(_ name: String, _ type: UInt8, _ content: Content = Content(), fromServer: Bool, pause: UInt64 = 0) {
      out.send(Message(fromServer: fromServer, Content(be(UInt32(content.count + 1)) + [type]) + content, pause: pause))
      out.cover("message.\(name)")
    }
    mutating func expect(_ response: String?, _ outcome: ExpectedTransaction.Outcome) {
      out.expect(
        ExpectedTransaction(
          "bittorrent", request: "HANDSHAKE \(BitTorrent.hex(hash))", response: response, outcome,
          fields: details(["info_hash": BitTorrent.hex(hash), "peer": client.idText, "client": client.client])))
    }
    mutating func greet() {
      out.client(Content(hello(client)))
      out.server(Content(hello(server)), pause: 2_000)
      expect(server.client ?? "accepted", .ok)
      out.cover("handshake.accepted", "client.known")
      if server.client == nil { out.cover("client.unknown") }
    }
    mutating func extend(fromServer: Bool, _ version: String) {
      let value = BitTorrent.Value.pairs(["m": .pairs(["ut_metadata": .number(2), "ut_pex": .number(1)]), "p": .number(6881), "v": .text(version)])
      send("extended", 20, Content([0] + value.encoded), fromServer: fromServer)
      out.cover("extension.ut_metadata", "extension.ut_pex", "extension.version")
    }
    /// Asks for parts of 16 KiB and gets them.
    mutating func load(_ size: Int, piece: UInt32) {
      let block = 16_384
      var place = 0
      while place < size {
        let count = min(block, size - place)
        send("request", 6, Content(be(piece) + be(UInt32(place)) + be(UInt32(count))), fromServer: false)
        send("piece", 7, Content(be(piece) + be(UInt32(place))) + Content(fill: UInt8(truncatingIfNeeded: piece), count: count), fromServer: true)
        place += count
      }
      send("have", 4, Content(be(piece)), fromServer: false)
    }
  }

  private static func recipe(
    _ name: String, _ weight: UInt64, unknown: Bool = false, _ body: @escaping @Sendable (inout Peers) -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in
      var peers = Peers(out, unknown: unknown)
      body(&peers)
      out = peers.out
    }
  }

  private static let recipes: [Recipe] = [
    recipe("download", 300) { peers in
      peers.greet()
      peers.extend(fromServer: false, "Transmission 4.0.5")
      peers.extend(fromServer: true, "qBittorrent/4.6.5")
      peers.send("bitfield", 5, Content([0xFF, 0xFF, 0xE0]), fromServer: true)
      peers.send("interested", 2, fromServer: false)
      peers.send("unchoke", 1, fromServer: true, pause: 20_000)
      for piece in 0..<UInt32(peers.out.exchanges()) { peers.load(max(1, peers.out.downSize()), piece: piece) }
      peers.send("not-interested", 3, fromServer: false)
    },
    recipe("download.fast", 80) { peers in
      peers.greet()
      peers.send("have-all", 14, fromServer: true)
      peers.send("have-none", 15, fromServer: false)
      peers.send("allowed-fast", 17, Content(be(3 as UInt32)), fromServer: true)
      peers.send("suggest", 13, Content(be(4 as UInt32)), fromServer: true)
      peers.load(20_000, piece: 3)
      peers.send("request", 6, Content(be(9 as UInt32) + be(0 as UInt32) + be(16_384 as UInt32)), fromServer: false)
      peers.send("reject", 16, Content(be(9 as UInt32) + be(0 as UInt32) + be(16_384 as UInt32)), fromServer: true)
    },
    recipe("cancelled", 40, unknown: true) { peers in
      peers.greet()
      peers.send("bitfield", 5, Content([0x80]), fromServer: true)
      peers.send("interested", 2, fromServer: false)
      peers.send("unchoke", 1, fromServer: true)
      peers.send("request", 6, Content(be(0 as UInt32) + be(0 as UInt32) + be(16_384 as UInt32)), fromServer: false)
      peers.send("cancel", 8, Content(be(0 as UInt32) + be(0 as UInt32) + be(16_384 as UInt32)), fromServer: false)
      peers.send("choke", 0, fromServer: true)
    },
    recipe("waiting", 80) { peers in
      peers.greet()
      peers.send("port", 9, Content(be(6881 as UInt16)), fromServer: true)
      peers.send("port", 9, Content(be(51_413 as UInt16)), fromServer: false)
      for _ in 0..<2 {
        peers.out.client(Content([0, 0, 0, 0]), pause: 100_000_000)
        peers.out.server(Content([0, 0, 0, 0]), pause: 2_000_000)
      }
      peers.out.cover("message.keep-alive")
    },
    recipe("unknown-torrent", 60) { peers in
      // The other side does not have the torrent, and hangs up.
      peers.out.client(Content(peers.hello(peers.client)))
      peers.expect(nil, .unanswered)
      peers.out.cover("handshake.unanswered", "client.known")
      peers.out.conversation.ending = .closedByServer
    },
    recipe("other-torrent", 5) { peers in
      let other = peers.out.rng.bytes(20)
      peers.out.client(Content(peers.hello(peers.client)))
      peers.out.server(Content(peers.hello(peers.server, other)))
      peers.expect("other torrent \(BitTorrent.hex(other))", .error)
      peers.out.cover("handshake.other-torrent", "client.known")
    },
  ]
}

/// Nodes find the peers of a torrent without a tracker (BEP 5).
struct BitTorrentDHTModel: ProtocolModel {
  let name = "bittorrent-dht"
  let port: UInt16 = 6881
  let transport = Conversation.Transport.udp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "BEP 5":
      "query.ping query.find_node query.get_peers query.announce_peer reply.nodes reply.peers reply.error query.unanswered "
      + "query.outstanding",
    "BEP 32": "reply.nodes6", "BEP 44": "query.get query.put", "BEP 51": "query.sample_infohashes",
  ])

  private typealias Value = BitTorrent.Value
  /// Two nodes, and a query of the first.
  private struct Nodes {
    var out: ConversationBuilder
    let own, other: [UInt8]
    init(_ out: ConversationBuilder) {
      var out = out
      (own, other) = (out.rng.bytes(20), out.rng.bytes(20))
      self.out = out
    }
    mutating func ask(_ name: String, target: [UInt8]? = nil) -> (id: [UInt8], text: String) {
      let id = [UInt8(truncatingIfNeeded: out.lastMessage &+ 2)] + out.rng.bytes(1)
      let arguments: Value =
        switch name {
        case "find_node": .pairs(["id": .bytes(own), "target": .bytes(target!)])
        case "get_peers": .pairs(["id": .bytes(own), "info_hash": .bytes(target!)])
        case "announce_peer": .pairs(["id": .bytes(own), "implied_port": .number(1), "info_hash": .bytes(target!), "port": .number(6881), "token": .text("aoeusnth")])
        default: .pairs(["id": .bytes(own)])
        }
      out.client(Content(Value.pairs(["a": arguments, "q": .text(name), "t": .bytes(id), "v": .text("LT\u{1}\u{2}"), "y": .text("q")]).encoded), pause: 10_000)
      out.cover("query.\(name)")
      return (id, "DHT \(name)" + (target.map { " \(BitTorrent.hex($0))" } ?? ""))
    }
    mutating func answer(_ query: (id: [UInt8], text: String), _ results: Value) {
      out.server(Content(Value.pairs(["r": results, "t": .bytes(query.id), "y": .text("r")]).encoded), pause: 30_000)
    }
    mutating func expect(_ query: (id: [UInt8], text: String), hash: [UInt8]? = nil, _ response: String?, _ outcome: ExpectedTransaction.Outcome = .ok) {
      out.expect(
        ExpectedTransaction(
          "bittorrent", request: query.text, response: response, outcome,
          fields: details(["info_hash": hash.map(BitTorrent.hex), "peer": BitTorrentDHTModel.text(own)])))
    }
    mutating func lookup(_ hash: [UInt8]) {
      let query = ask("get_peers", target: hash)
      let peers = (0..<3).map { _ in Value.bytes(out.rng.bytes(6)) }
      answer(query, .pairs(["id": .bytes(other), "token": .text("aoeusnth"), "values": .list(peers)]))
      expect(query, hash: hash, "3 peers")
      out.cover("reply.peers")
    }
  }
  private static func text(_ id: [UInt8]) -> String { BitTorrent.hex(id) }

  private static func recipe(_ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Nodes) -> Void) -> Recipe {
    Recipe(name, weight) { out in
      var nodes = Nodes(out)
      body(&nodes)
      out = nodes.out
    }
  }

  private static let recipes: [Recipe] = [
    recipe("ping", 200) { nodes in
      let query = nodes.ask("ping")
      nodes.answer(query, .pairs(["id": .bytes(nodes.other)]))
      nodes.expect(query, "OK")
    },
    recipe("find", 200) { nodes in
      for _ in 0..<nodes.out.exchanges() {
        let query = nodes.ask("find_node", target: nodes.out.rng.bytes(20))
        nodes.answer(query, .pairs(["id": .bytes(nodes.other), "nodes": .bytes(nodes.out.rng.bytes(8 * 26))]))
        nodes.expect(query, "8 nodes")
      }
      nodes.out.cover("reply.nodes")
    },
    recipe("lookup", 200) { nodes in nodes.lookup(nodes.out.rng.bytes(20)) },
    recipe("announce", 60) { nodes in
      let hash = nodes.out.rng.bytes(20)
      nodes.lookup(hash)
      let query = nodes.ask("announce_peer", target: hash)
      nodes.answer(query, .pairs(["id": .bytes(nodes.other)]))
      nodes.expect(query, hash: hash, "OK")
    },
    recipe("refused", 20) { nodes in
      let hash = nodes.out.rng.bytes(20)
      let query = nodes.ask("announce_peer", target: hash)
      nodes.out.server(Content(Value.pairs(["e": .list([.number(203), .text("Invalid token")]), "t": .bytes(query.id), "y": .text("e")]).encoded))
      nodes.expect(query, hash: hash, "203 Invalid token", .error)
      nodes.out.cover("reply.error")
    },
    recipe("outstanding", 30) { nodes in
      let (first, second) = (nodes.ask("ping"), nodes.ask("find_node", target: nodes.own))
      nodes.answer(second, .pairs(["id": .bytes(nodes.other), "nodes": .bytes(nodes.out.rng.bytes(26))]))
      nodes.answer(first, .pairs(["id": .bytes(nodes.other)]))
      nodes.expect(second, "1 nodes")
      nodes.expect(first, "OK")
      nodes.out.cover("query.outstanding", "reply.nodes")
    },
    recipe("unanswered", 100) { nodes in
      let query = nodes.ask("ping")
      nodes.expect(query, nil, .unanswered)
      nodes.out.cover("query.unanswered")
    },
  ]
}

/// A client tells a tracker over HTTP what it has, and gets the addresses of peers (BEP 3, 7, 23 and 48).
struct BitTorrentTrackerModel: ProtocolModel {
  let name = "bittorrent-tracker"
  let port: UInt16 = 6969
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "BEP 3": "event.started event.stopped event.completed event.none reply.peers reply.failure reply.list reply.interval",
    "BEP 23": "reply.compact", "BEP 7": "reply.ipv6", "BEP 31": "reply.warning", "BEP 48": "request.scrape request.several reply.scrape",
    "trackers in use": "reply.until-close reply.unanswered reply.gzip", "BEP 15": "session.udp",
  ])

  private typealias Value = BitTorrent.Value
  private static func escaped(_ bytes: [UInt8]) -> String {
    bytes.map { byte in
      let isPlain = (0x30...0x39).contains(byte) || (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte) || byte == 0x2D
      return isPlain ? String(UnicodeScalar(byte)) : "%" + BitTorrent.hex([byte]).uppercased()
    }.joined()
  }

  private static func get(
    _ out: inout ConversationBuilder, _ target: String, _ reply: Value?, untilClose: Bool = false, _ request: String, _ response: String?,
    _ outcome: ExpectedTransaction.Outcome, _ fields: [String: String?]
  ) {
    let agent = "Transmission/4.0.5"
    out.client(Content("GET \(target) HTTP/1.1\r\nHost: tracker.example.test\r\nUser-Agent: \(agent)\r\nAccept: */*\r\n\r\n"), pause: 1_000)
    if let reply {
      let body = reply.encoded
      let length = untilClose ? "Connection: close" : "Content-Length: \(body.count)"
      out.server(Content("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\(length)\r\n\r\n") + Content(body), pause: 40_000)
    }
    out.expect(
      ExpectedTransaction(
        "http", request: "GET \(target)", response: reply == nil ? nil : "200 OK", reply == nil ? .unanswered : .ok,
        fields: ["host": "tracker.example.test", "user_agent": agent]))
    out.expect(ExpectedTransaction("bittorrent-tracker", request: request, response: response, outcome, fields: details(fields)))
    if untilClose { out.cover("reply.until-close") }
  }

  private static func announce(
    _ name: String, _ weight: UInt64, event: String? = nil, untilClose: Bool = false, _ response: String?,
    _ outcome: ExpectedTransaction.Outcome = .ok, _ covers: String..., reply: @escaping @Sendable (inout ConversationBuilder) -> Value?
  ) -> Recipe {
    Recipe(name, weight) { out in
      let (hash, peer) = (out.rng.bytes(20), BitTorrent.peer(&out))
      var target = "/announce?info_hash=\(escaped(hash))&peer_id=\(peer.idText)&port=51413&uploaded=0&downloaded=\(out.upSize())&left=0&compact=1"
      if let event { target += "&event=\(event)" }
      get(
        &out, target, reply(&out), untilClose: untilClose, "ANNOUNCE \(BitTorrent.hex(hash))", response, outcome,
        ["info_hash": BitTorrent.hex(hash), "peer": peer.idText, "client": peer.client])
      out.cover(["event.\(event ?? "none")"] + covers)
      if response == nil { out.conversation.ending = .reset } else if untilClose { out.conversation.ending = .closedByServer }
    }
  }

  private static let recipes: [Recipe] = [
    announce("started", 200, event: "started", "50 peers", .ok, "reply.peers", "reply.compact", "reply.interval") { out in
      .pairs(["complete": .number(40), "incomplete": .number(10), "interval": .number(1800), "peers": .bytes(out.rng.bytes(300))])
    },
    announce("periodic", 200, "3 peers", .ok, "reply.peers", "reply.compact", "reply.interval", "reply.ipv6") { out in
      .pairs(["interval": .number(1800), "peers": .bytes(out.rng.bytes(12)), "peers6": .bytes(out.rng.bytes(18))])
    },
    announce("completed", 40, event: "completed", untilClose: true, "2 peers", .ok, "reply.peers", "reply.list", "reply.interval") { out in
      let peers = (0..<2).map { index in
        Value.pairs(["ip": .text("10.2.0.\(index + 1)"), "peer id": .bytes(out.rng.bytes(20)), "port": .number(6881)])
      }
      return .pairs(["interval": .number(900), "peers": .list(peers)])
    },
    announce("stopped", 60, event: "stopped", "0 peers", .ok, "reply.interval") { _ in
      .pairs(["interval": .number(1800), "peers": .bytes([])])
    },
    announce("failed", 60, event: "started", "failure: Torrent not registered with this tracker", .error, "reply.failure") { _ in
      .pairs(["failure reason": .text("Torrent not registered with this tracker")])
    },
    announce("warned", 20, "1 peers", .ok, "reply.peers", "reply.warning", "reply.compact", "reply.interval") { out in
      .pairs(["interval": .number(1800), "peers": .bytes(out.rng.bytes(6)), "warning message": .text("Old client")])
    },
    announce("silent", 20, event: "started", nil, .unanswered, "reply.unanswered") { _ in nil },
    Recipe("scrape", 40) { out in
      let hashes = [out.rng.bytes(20), out.rng.bytes(20)].sorted { $0.lexicographicallyPrecedes($1) }
      let target = "/scrape?" + hashes.map { "info_hash=\(escaped($0))" }.joined(separator: "&")
      let numbers = Value.pairs(["complete": .number(5), "downloaded": .number(50), "incomplete": .number(1)]).encoded
      // The keys are bytes and not text.
      let files = [0x64] + Array("5:files".utf8) + [0x64] + hashes.flatMap { Value.bytes($0).encoded + numbers } + [0x65, 0x65]
      let first = BitTorrent.hex(hashes[0])
      out.client(Content("GET \(target) HTTP/1.1\r\nHost: tracker.example.test\r\nUser-Agent: Deluge/2.1\r\n\r\n"))
      out.server(Content("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: \(files.count)\r\n\r\n") + Content(files))
      out.expect(
        ExpectedTransaction(
          "http", request: "GET \(target)", response: "200 OK", .ok, fields: ["host": "tracker.example.test", "user_agent": "Deluge/2.1"]))
      out.expect(ExpectedTransaction("bittorrent-tracker", request: "SCRAPE \(first) and 1 more", response: "2 torrents", .ok, fields: ["info_hash": first]))
      out.cover("request.scrape", "request.several", "reply.scrape")
    },
  ]
}
