import Foundation

/// Address leases for IPv4, as a server sees them behind relay agents and from clients with an address.
struct DHCPModel: ProtocolModel {
  let name = "dhcp"
  let port: UInt16 = 67
  let transport = Conversation.Transport.udp
  let hasFixedClientPort = true
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws {
    guard !out.client.contains(":") else { throw FlowError("dhcp needs IPv4 addresses") }
    try Self.recipes[index].build(&out)
  }

  private static let messages: [UInt8: String] = [
    1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM",
    10: "LEASEQUERY", 11: "LEASEUNASSIGNED", 12: "LEASEUNKNOWN", 13: "LEASEACTIVE",
  ]
  private static let options: [UInt8: String] = [
    1: "subnet-mask", 2: "time-offset", 3: "router", 4: "time-server", 6: "dns-server", 7: "log-server",
    9: "lpr-server", 12: "host-name", 13: "boot-size", 15: "domain-name", 17: "root-path", 19: "ip-forwarding",
    23: "ttl", 26: "mtu", 28: "broadcast", 33: "static-route", 35: "arp-timeout", 40: "nis-domain", 41: "nis-server",
    42: "ntp-server", 43: "vendor-data", 44: "netbios-server", 46: "netbios-node", 47: "netbios-scope",
    50: "requested-address", 51: "lease-time", 52: "overload", 53: "message-type", 54: "server-identifier",
    55: "parameter-list", 56: "message", 57: "max-size", 58: "renewal-time", 59: "rebinding-time",
    60: "vendor-class", 61: "client-identifier", 66: "tftp-server", 67: "boot-file", 77: "user-class",
    80: "rapid-commit", 81: "client-fqdn", 82: "relay-agent", 91: "last-transaction", 92: "associated-address",
    93: "architecture", 94: "network-interface", 97: "machine-identifier", 100: "posix-timezone",
    101: "tz-timezone", 108: "ipv6-only", 114: "captive-portal", 116: "auto-configure", 118: "subnet-selection",
    119: "domain-search", 120: "sip-server", 121: "classless-route", 124: "vendor-identifying-class",
    125: "vendor-identifying-data", 138: "capwap-controller", 150: "tftp-address", 252: "wpad",
  ]
  private static let relays: [UInt8: String] = [
    1: "circuit", 2: "remote", 5: "link-selection", 6: "subscriber", 7: "radius", 10: "flags", 11: "server-override",
    151: "virtual-subnet",
  ]

  let behaviours = behaviourList([
    "RFC 2131 section 3": messages.sorted { $0.key < $1.key }.filter { $0.key < 9 }.map { "message.\($0.value)" }
      .joined(separator: " "),
    "RFC 2131 section 4.3.2": "state.selecting state.init-reboot state.renewing state.rebinding",
    "RFC 2131 section 4":
      "path.relayed path.unicast path.link-broadcast flag.broadcast exchange.unanswered exchange.retransmission "
      + "exchange.several-servers",
    "RFC 951": "message.BOOTP",
    "RFC 4388":
      "message.LEASEQUERY message.LEASEUNASSIGNED message.LEASEUNKNOWN message.LEASEACTIVE query.address "
      + "query.hardware query.client-identifier",
    "RFC 6926": "message.BULKLEASEQUERY",
    "RFC 3203": "message.FORCERENEW",
    "RFC 2132 and the documents that extend it":
      options.sorted { $0.key < $1.key }.map { "option.\($0.value)" }.joined(separator: " "),
    "RFC 3396": "option.split",
    "RFC 3118": "option.authentication",
    "RFC 3046 and the documents that extend it":
      relays.sorted { $0.key < $1.key }.map { "relay.\($0.value)" }.joined(separator: " ") + " relay.several-hops",
    "RFC 4578": "boot.pxe boot.http",
  ])

  private typealias Option = (UInt8, [UInt8])
  private static func text(_ value: String) -> [UInt8] { Array(value.utf8) }
  private static func address(_ value: String) -> [UInt8] { value.split(separator: ".").map { UInt8($0)! } }

  private struct Client {
    var out: ConversationBuilder
    var id: UInt32
    var hardware: [UInt8]
    var host: UInt8
    var hops: UInt8 = 1
    var broadcast = false
    var seconds: UInt16 = 0
    /// Zero for clients that talk to the server directly.
    var relay: [UInt8]
    let relayed: Bool
    var agent: [UInt8]
    let server: [UInt8]
    /// What the last request and answer say.
    private var asked: [UInt8: [UInt8]] = [:]
    private var given: [UInt8: [UInt8]] = [:]
    private var device: [UInt8] = []

    init(_ out: ConversationBuilder, relayed: Bool) {
      self.out = out
      self.relayed = relayed
      server = address(out.server)
      relay = relayed ? address(out.client) : [0, 0, 0, 0]
      agent = [1, 6, 0, 4, 0, 20, 0, 7, 2, 8, 0, 6, 2, 2, 0, 0, 0, 1]
      id = UInt32(truncatingIfNeeded: self.out.rng.next())
      host = UInt8(self.out.number(10..<250))
      hardware = [2, 0, 0x5e] + self.out.rng.bytes(3)
      self.out.conversation.clientPort = relayed ? 67 : 68
      if !relayed { hops = 0 }
      self.out.cover(relayed ? "path.relayed" : "path.unicast")
    }

    /// The address on offer lies in the network of the relay agent.
    var lease: [UInt8] { [10, 40, 0, host] }

    static func encode(_ options: [Option]) -> [UInt8] {
      options.flatMap { code, value -> [UInt8] in
        guard value.count > 255 else { return [code, UInt8(value.count)] + value }
        return [code, 255] + value[..<255] + encode([(code, Array(value[255...]))])
      }
    }

    mutating func send(
      _ kind: UInt8?, _ options: [Option], address: [UInt8] = [0, 0, 0, 0], own: [UInt8] = [0, 0, 0, 0],
      next: [UInt8] = [0, 0, 0, 0], file: [UInt8] = [], name: [UInt8] = [], fromServer: Bool = false,
      pause: UInt64 = 0
    ) {
      var all = options
      if let kind { all.insert((53, [kind]), at: 0) }
      if relayed, !agent.isEmpty { all.append((82, agent)) }
      func filled(_ bytes: [UInt8], _ size: Int) -> [UInt8] { bytes + [UInt8](repeating: 0, count: size - bytes.count) }
      var bytes: [UInt8] = [fromServer ? 2 : 1, 1, 6, fromServer ? 0 : hops]
      bytes += be(id) + be(fromServer ? 0 : seconds) + [broadcast ? 0x80 : 0, 0] + own + address + next + relay
      bytes += filled(hardware, 16) + filled(name, 64) + filled(file, 128) + [99, 130, 83, 99]
      bytes += Self.encode(all) + [255]
      // Some receivers need the 300 bytes of BOOTP.
      bytes = filled(bytes, max(300, bytes.count))
      if fromServer { out.server(Content(bytes), pause: pause) } else { out.client(Content(bytes), pause: pause) }
      out.cover("message.\(kind.map { messages[$0]! } ?? "BOOTP")")
      let values = Dictionary(all.map { ($0.0, $0.1) }) { $1 }
      if fromServer { given = values } else { (asked, device) = (values, hardware) }
      for (code, value) in all {
        out.cover("option.\(DHCPModel.options[code]!)")
        if value.count > 255 { out.cover("option.split") }
      }
      if broadcast { out.cover("flag.broadcast") }
      if relayed, !agent.isEmpty {
        var place = 0
        while place < agent.count {
          out.cover("relay.\(relays[agent[place]]!)")
          place += Int(agent[place + 1]) + 2
        }
      }
      if hops > 1, !fromServer { out.cover("relay.several-hops") }
    }

    var shown: String { hardware.map { hex([$0]) }.joined(separator: ":") }

    mutating func finish(_ request: UInt8?, _ response: UInt8?, _ address: [UInt8]? = nil, ok: Bool = true) {
      let name = request.map { messages[$0]! } ?? "BOOTP"
      func text(_ values: [UInt8: [UInt8]], _ code: UInt8) -> String? { values[code].map { String(decoding: $0, as: UTF8.self) } }
      func place(_ bytes: [UInt8]?) -> String? { bytes?.map(String.init).joined(separator: ".") }
      var fields: [String: String?] = [
        "mac": device.map { hex([$0]) }.joined(separator: ":"), "host_name": text(asked, 12),
        "vendor_class": text(asked, 60), "server": place(asked[54]),
      ]
      guard let response else {
        // A client that gives its address back expects no answer.
        let quiet = request == 4 || request == 7
        return out.expect(ExpectedTransaction("dhcp", request: "\(name) \(shown)", quiet ? .ok : .unanswered, fields: details(fields)))
      }
      fields["server"] = place(given[54])
      fields["assigned_addr"] = place(address)
      fields["lease_time"] = given[51].map { String($0.reduce(0) { $0 << 8 | Int($1) }) }
      let answer = response == 0 ? "BOOTP" : messages[response]!
      let suffix = place(address).map { " " + $0 } ?? ""
      out.expect(ExpectedTransaction("dhcp", request: "\(name) \(shown)", response: answer + suffix, ok ? .ok : .error, fields: details(fields)))
    }

    static let wanted: [UInt8] = [1, 3, 6, 15, 26, 28, 42, 51, 58, 59, 108, 114, 119, 121]
    var identity: [Option] { [(61, [1] + hardware), (12, text("host-\(host)"))] }
    var terms: [Option] {
      [
        (54, server), (51, be(UInt32(86400))), (58, be(UInt32(43200))), (59, be(UInt32(75600))),
        (1, [255, 255, 255, 0]), (28, [10, 40, 0, 255]), (3, [10, 40, 0, 1]), (6, [10, 2, 0, 53, 10, 2, 0, 54]),
        (15, text("example.test")),
      ]
    }

    /// The four messages of a new lease.
    mutating func obtain(
      _ asked: [Option] = [], _ given: [Option] = [], next: [UInt8] = [0, 0, 0, 0], file: [UInt8] = [],
      name: [UInt8] = []
    ) {
      let ask = [(55, Self.wanted)] + identity + asked
      send(1, ask)
      send(2, terms + given, address: lease, next: next, file: file, name: name, fromServer: true, pause: 900)
      finish(1, 2, lease)
      send(3, ask + [(50, lease), (54, server)], pause: 400)
      send(5, terms + given, address: lease, next: next, file: file, name: name, fromServer: true, pause: 700)
      finish(3, 5, lease)
      out.cover("state.selecting")
    }

    /// A request that names an address that the client already had.
    mutating func confirm(_ state: String, accepted: Bool = true) {
      let own = state == "init-reboot" ? [0, 0, 0, 0] : relayed ? lease : address(out.client)
      let place = relayed ? lease : address(out.client)
      var past: [Option] = []
      if state == "init-reboot" { past = [(50, lease)] }
      send(3, [(55, Self.wanted)] + identity + past, own: own)
      out.cover("state.\(state)")
      if accepted {
        send(5, terms, address: place, own: own, fromServer: true, pause: 600)
        finish(3, 5, place)
      } else {
        send(6, [(54, server), (56, text("requested address not available"))], fromServer: true, pause: 600)
        finish(3, 6, ok: false)
      }
    }
  }

  private static func recipe(
    _ name: String, _ weight: UInt64, relayed: Bool = true, _ body: @escaping @Sendable (inout Client) -> Void
  ) -> Recipe {
    // Relay agents and clients use different ports, so each case needs a connection of its own.
    Recipe(name, weight) { out in
      var client = Client(out, relayed: relayed)
      body(&client)
      out = client.out
    }
  }

  private static func lease(_ name: String, _ weight: UInt64, _ asked: [Option], _ given: [Option]) -> Recipe {
    recipe("lease.\(name)", weight) { $0.obtain(asked, given) }
  }

  /// Domain names with a pointer to the shared end.
  private static let search: [UInt8] =
    [3] + text("eng") + [7] + text("example") + [4] + text("test") + [0, 5] + text("sales") + [0xc0, 4]

  private static let recipes: [Recipe] = [
    recipe("lease", 300) { $0.obtain() },
    recipe("lease.broadcast", 60) {
      $0.broadcast = true
      $0.obtain()
    },
    lease(
      "windows", 150, [(60, text("MSFT 5.0")), (81, [0, 0, 0] + text("host.example.test")), (116, [1])],
      [
        (81, [3, 255, 255] + text("host.example.test")), (43, [1, 4, 0, 0, 0, 2]), (44, [10, 2, 0, 44]), (46, [8]),
        (47, text("office")), (252, text("http://wpad.example.test/wpad.dat\n")), (116, [0]),
      ]),
    lease(
      "phone", 40,
      [(60, text("Cisco Systems, Inc. IP Phone CP-7945G")), (124, be(UInt32(9)) + vector8([4] + text("7945")))],
      [
        (150, [10, 2, 0, 69]), (66, text("tftp.example.test")), (120, [1, 10, 2, 0, 60]),
        (125, be(UInt32(32473)) + [5, 1, 3] + text("v20")),
      ]),
    lease(
      "mobile", 120, [(57, be(UInt16(1500))), (60, text("android-dhcp-14"))],
      [
        (26, be(UInt16(1492))), (108, be(UInt32(1800))), (114, text("https://portal.example.test/api")),
      ]),
    lease(
      "unix", 40, [(57, be(UInt16(576))), (77, text("lab"))],
      [
        (2, be(UInt32(3600))), (4, [10, 2, 0, 37]), (7, [10, 2, 0, 5]), (9, [10, 2, 0, 9]), (17, text("/export/root")),
        (19, [0]), (23, [64]), (33, [10, 50, 0, 0, 10, 40, 0, 2]), (35, be(UInt32(60))), (40, text("lab")),
        (41, [10, 2, 0, 41]), (42, [10, 2, 0, 123]), (100, text("CET-1CEST,M3.5.0,M10.5.0/3")),
        (101, text("Europe/Oslo")),
        (119, search), (121, [16, 10, 60, 10, 40, 0, 2, 0, 10, 40, 0, 1]),
      ]),
    lease(
      "access-point", 10, [(60, text("Example AP 2100"))],
      [(138, [10, 2, 0, 138, 10, 2, 0, 139]), (43, [0xf1, 4, 10, 2, 0, 138])]),
    recipe("lease.many-domains", 3) { client in
      let names = (10..<34).flatMap { number -> [UInt8] in vector8(text("department-\(number)")) + [0xc0, 4] }
      client.obtain([(57, be(UInt16(1500)))], [(119, search + names)])
    },
    recipe("lease.rapid", 10) { client in
      client.send(1, [(80, []), (55, Client.wanted)] + client.identity)
      client.send(5, client.terms + [(80, [])], address: client.lease, fromServer: true, pause: 900)
      client.finish(1, 5, client.lease)
    },
    recipe("lease.other-server", 10) { client in
      let ask = [(55, Client.wanted)] + client.identity
      client.send(1, ask)
      client.send(2, client.terms, address: client.lease, fromServer: true, pause: 900)
      client.finish(1, 2, client.lease)
      // The request names the server that the client chose, and only that one answers.
      client.send(3, ask + [(50, [10, 40, 0, 251]), (54, [10, 2, 0, 251])], pause: 400)
      client.finish(3, nil)
      client.out.cover("state.selecting", "exchange.several-servers")
    },
    recipe("boot.pxe", 15) { client in
      client.obtain(
        [
          (60, text("PXEClient:Arch:00007:UNDI:003016")), (93, [0, 7]), (94, [1, 3, 16]),
          (97, [0] + client.out.rng.bytes(16)),
        ],
        [(60, text("PXEClient")), (13, be(UInt16(512))), (43, [6, 1, 8, 255])], next: [10, 2, 0, 69],
        file: text("boot/bootx64.efi"), name: text("tftp.example.test"))
      client.out.cover("boot.pxe")
    },
    recipe("boot.http", 4) { client in
      client.obtain(
        [
          (60, text("HTTPClient:Arch:00016:UNDI:003016")), (93, [0, 16]), (94, [1, 3, 16]),
          (97, [0] + client.out.rng.bytes(16)),
        ],
        [(60, text("HTTPClient")), (67, text("http://boot.example.test/bootx64.efi"))])
      client.out.cover("boot.http")
    },
    recipe("boot.overload", 2) { client in
      // Two more options fill the field of the file name.
      client.obtain(
        [], [(52, [1])], file: Client.encode([(66, text("tftp.example.test")), (67, text("boot.bin"))]) + [255])
      client.out.cover("option.tftp-server", "option.boot-file")
    },
    recipe("boot.bootp", 4) { client in
      client.agent = []
      client.hops = 0
      client.send(nil, [(1, [255, 255, 255, 0])])
      client.send(
        nil, [(1, [255, 255, 255, 0]), (3, [10, 40, 0, 1])], address: client.lease, next: client.server,
        file: text("node.img"), fromServer: true, pause: 900)
      client.finish(nil, 0, client.lease)
    },
    recipe("reboot", 150) { $0.confirm("init-reboot") },
    recipe("reboot.refused", 20) { $0.confirm("init-reboot", accepted: false) },
    recipe("rebind", 20) { $0.confirm("rebinding") },
    recipe("decline", 5) { client in
      client.obtain()
      client.id &+= 1
      client.send(4, [(50, client.lease), (54, client.server), (56, text("address in use"))], pause: 2_000_000)
      client.finish(4, nil)
    },
    recipe("unanswered", 15) { client in
      for wait: UInt64 in [0, 4_000_000, 8_000_000] {
        client.seconds += UInt16(wait / 1_000_000)
        client.send(1, [(55, Client.wanted)] + client.identity, pause: wait)
      }
      client.out.cover("exchange.unanswered", "exchange.retransmission")
      client.finish(1, nil)
    },
    recipe("relay.busy", 80) { client in
      for _ in 0..<client.out.exchanges() {
        var next = Client(client.out, relayed: true)
        next.obtain()
        client.out = next.out
      }
    },
    recipe("relay.details", 30) { client in
      client.agent += [5, 4, 10, 40, 0, 0, 6, 4] + text("ab12") + [11, 4] + client.relay + [10, 1, 0x80]
      client.obtain()
    },
    recipe("relay.provider", 10) { client in
      client.hops = 2
      client.agent += [7, 7, 1, 7] + text("alice") + [151, 4, 0] + text("red")
      client.obtain([(118, [10, 40, 0, 0])], [])
    },
    recipe("query.address", 8) { client in
      client.agent = []
      client.hops = 0
      let device = client.hardware
      client.hardware = [0, 0, 0, 0, 0, 0]
      client.send(10, [(55, [51, 61, 91, 92])], own: client.lease)
      client.hardware = device
      client.send(
        13, [(54, client.server), (51, be(UInt32(5000))), (61, [1] + device), (91, be(UInt32(120)))], own: client.lease,
        fromServer: true, pause: 500)
      client.hardware = [0, 0, 0, 0, 0, 0]
      client.finish(10, 13, client.lease)
      client.out.cover("query.address")
    },
    recipe("query.hardware", 4) { client in
      client.agent = []
      client.hops = 0
      client.send(10, [(55, [51, 92])])
      client.send(
        13, [(54, client.server), (51, be(UInt32(5000))), (92, client.lease + [10, 40, 1, 7])], own: client.lease,
        fromServer: true, pause: 500)
      client.finish(10, 13, client.lease)
      client.out.cover("query.hardware")
    },
    recipe("query.unknown", 3) { client in
      client.agent = []
      client.hops = 0
      client.hardware = [0, 0, 0, 0, 0, 0]
      client.send(10, [(61, [0] + text("sensor-7")), (55, [51])])
      client.send(12, [(54, client.server)], fromServer: true, pause: 500)
      client.finish(10, 12, ok: false)
      client.out.cover("query.client-identifier")
    },
    recipe("query.unassigned", 3) { client in
      client.agent = []
      client.hops = 0
      client.hardware = [0, 0, 0, 0, 0, 0]
      client.send(10, [(55, [51])], own: client.lease)
      client.send(11, [(54, client.server)], own: client.lease, fromServer: true, pause: 500)
      client.finish(10, 11, client.lease)
      client.out.cover("query.address")
    },
    recipe("renew", 500, relayed: false) { $0.confirm("renewing") },
    recipe("renew.refused", 8, relayed: false) { $0.confirm("renewing", accepted: false) },
    recipe("release", 40, relayed: false) { client in
      client.send(7, [(54, client.server), (61, [1] + client.hardware)], own: address(client.out.client))
      client.finish(7, nil)
    },
    recipe("inform", 60, relayed: false) { client in
      client.send(
        8, [(55, [6, 15, 43, 252]), (60, text("MSFT 5.0"))] + client.identity, own: address(client.out.client))
      client.send(
        5,
        [
          (54, client.server), (6, [10, 2, 0, 53]), (15, text("example.test")),
          (252, text("http://wpad.example.test/wpad.dat\n")),
        ], own: address(client.out.client), fromServer: true, pause: 700)
      client.finish(8, 5)
    },
  ]
}
