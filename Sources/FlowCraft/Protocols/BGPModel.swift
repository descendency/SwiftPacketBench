/// Routes between two routers with BGP-4. Each case is one session.
struct BGPModel: ProtocolModel {
  let name = "bgp"
  let port: UInt16 = 179
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  private static let errors: [UInt8: (name: String, details: [UInt8: String])] = [
    1: ("Message Header Error", [1: "Connection Not Synchronized", 2: "Bad Message Length", 3: "Bad Message Type"]),
    2: (
      "OPEN Message Error",
      [
        1: "Unsupported Version Number", 2: "Bad Peer AS", 3: "Bad BGP Identifier", 4: "Unsupported Optional Parameter",
        6: "Unacceptable Hold Time", 7: "Unsupported Capability", 11: "Role Mismatch",
      ]
    ),
    3: (
      "UPDATE Message Error",
      [
        1: "Malformed Attribute List", 2: "Unrecognized Well-known Attribute", 3: "Missing Well-known Attribute",
        4: "Attribute Flags Error", 5: "Attribute Length Error", 6: "Invalid ORIGIN Attribute",
        8: "Invalid NEXT_HOP Attribute", 9: "Optional Attribute Error", 10: "Invalid Network Field",
        11: "Malformed AS_PATH",
      ]
    ),
    4: ("Hold Timer Expired", [:]),
    5: (
      "Finite State Machine Error",
      [
        1: "Unexpected Message in OpenSent", 2: "Unexpected Message in OpenConfirm",
        3: "Unexpected Message in Established",
      ]
    ),
    6: (
      "Cease",
      [
        1: "Maximum Number of Prefixes Reached", 2: "Administrative Shutdown", 3: "Peer De-configured",
        4: "Administrative Reset", 5: "Connection Rejected", 6: "Other Configuration Change",
        7: "Connection Collision Resolution", 8: "Out of Resources", 9: "Hard Reset", 10: "BFD Down",
      ]
    ),
    7: ("ROUTE-REFRESH Message Error", [1: "Invalid Message Length"]),
  ]

  let behaviours = behaviourList([
    "RFC 4271 section 4":
      "message.OPEN message.UPDATE message.NOTIFICATION message.KEEPALIVE update.withdraw update.several-prefixes "
      + "update.replace session.hold-time-zero session.keepalives session.closed-silently peer.internal peer.external",
    "RFC 4271 section 5":
      "attribute.ORIGIN attribute.AS_PATH attribute.NEXT_HOP attribute.MULTI_EXIT_DISC attribute.LOCAL_PREF "
      + "attribute.ATOMIC_AGGREGATE attribute.AGGREGATOR origin.IGP origin.EGP origin.INCOMPLETE "
      + "path.AS_SEQUENCE path.AS_SET path.empty path.prepended",
    "RFC 5065": "path.AS_CONFED_SEQUENCE path.AS_CONFED_SET",
    "IANA BGP path attributes":
      "attribute.COMMUNITIES attribute.ORIGINATOR_ID attribute.CLUSTER_LIST attribute.MP_REACH_NLRI "
      + "attribute.MP_UNREACH_NLRI attribute.EXTENDED_COMMUNITIES attribute.AS4_PATH attribute.AS4_AGGREGATOR "
      + "attribute.PMSI_TUNNEL attribute.TUNNEL_ENCAPSULATION attribute.AIGP attribute.BGP-LS "
      + "attribute.LARGE_COMMUNITY attribute.ONLY_TO_CUSTOMER attribute.PREFIX_SID attribute.unknown "
      + "attribute.BGPsec_PATH attribute.ATTR_SET",
    "RFC 1997 and RFC 7999":
      "community.NO_EXPORT community.NO_ADVERTISE community.BLACKHOLE community.GRACEFUL_SHUTDOWN community.private",
    "IANA BGP capabilities":
      "capability.multiprotocol capability.route-refresh capability.outbound-filter capability.extended-next-hop "
      + "capability.extended-message capability.role capability.graceful-restart capability.four-octet-as "
      + "capability.add-path capability.enhanced-refresh capability.long-lived-restart capability.fqdn "
      + "capability.none capability.bgpsec",
    "IANA address families":
      "family.ipv4-unicast family.ipv4-multicast family.ipv4-labeled family.ipv4-vpn family.ipv6-unicast "
      + "family.ipv6-labeled family.ipv6-vpn family.l2vpn-evpn family.ipv4-flowspec family.route-target "
      + "family.link-state family.l2vpn-vpls family.ipv4-sr-policy",
    "RFC 7432 and RFC 9136": "evpn.auto-discovery evpn.mac-ip evpn.multicast evpn.segment evpn.prefix",
    "RFC 7911": "update.path-identifier",
    "RFC 8950": "update.ipv6-next-hop",
    "RFC 8654": "message.extended",
    "RFC 4724": "restart.end-of-rib restart.restarting restart.forwarding",
    "RFC 2918, RFC 5291 and RFC 7313": "message.ROUTE-REFRESH refresh.begin refresh.end refresh.filter",
    "RFC 9003": "shutdown.reason",
    "RFC 2385 and RFC 5925": "session.tcp-md5 session.tcp-ao",
    "RFC 4271 section 6 and the documents that extend it":
      errors.sorted { $0.key < $1.key }.flatMap { code, entry in
        entry.details.isEmpty ? ["error.\(code)"] : entry.details.keys.sorted().map { "error.\(code).\($0)" }
      }.joined(separator: " "),
  ])

  private typealias Attribute = (flags: UInt8, code: UInt8, value: [UInt8])
  private static let attributes: [UInt8: String] = [
    1: "ORIGIN", 2: "AS_PATH", 3: "NEXT_HOP", 4: "MULTI_EXIT_DISC", 5: "LOCAL_PREF", 6: "ATOMIC_AGGREGATE",
    7: "AGGREGATOR", 8: "COMMUNITIES", 9: "ORIGINATOR_ID", 10: "CLUSTER_LIST", 14: "MP_REACH_NLRI",
    15: "MP_UNREACH_NLRI", 16: "EXTENDED_COMMUNITIES", 17: "AS4_PATH", 18: "AS4_AGGREGATOR", 22: "PMSI_TUNNEL",
    23: "TUNNEL_ENCAPSULATION", 26: "AIGP", 29: "BGP-LS", 32: "LARGE_COMMUNITY", 35: "ONLY_TO_CUSTOMER",
    40: "PREFIX_SID",
  ]
  private static let capabilities: [UInt8: String] = [
    1: "multiprotocol", 2: "route-refresh", 3: "outbound-filter", 5: "extended-next-hop", 6: "extended-message",
    9: "role", 64: "graceful-restart", 65: "four-octet-as", 69: "add-path", 70: "enhanced-refresh",
    71: "long-lived-restart", 73: "fqdn",
  ]
  private struct Family: Equatable {
    let name: String
    let afi: UInt16
    let safi: UInt8
    var bytes: [UInt8] { be(afi) + [safi] }
    /// The name with the words of the IANA registries.
    var title: String {
      [
        "ipv4-labeled": "ipv4-labeled-unicast", "ipv6-labeled": "ipv6-labeled-unicast",
        "ipv4-flowspec": "ipv4-flow-specification", "route-target": "ipv4-route-target",
        "link-state": "bgp-ls-link-state",
      ][name] ?? name
    }
    static let v4 = Family(name: "ipv4-unicast", afi: 1, safi: 1)
    static let v6 = Family(name: "ipv6-unicast", afi: 2, safi: 1)
    static let evpn = Family(name: "l2vpn-evpn", afi: 25, safi: 70)
  }

  private struct Peers {
    var out: ConversationBuilder
    var local: UInt32 = 65001
    var remote: UInt32 = 65002
    var wide = true
    var families = [Family.v4]
    var extra: [[UInt8]] = []
    var hold: UInt16 = 60
    var plain = false
    let identifiers: [[UInt8]]

    init(_ out: ConversationBuilder) {
      self.out = out
      identifiers = [[10, 255, 0, 1], [10, 255, 0, 2]]
    }

    mutating func send(_ server: Bool, _ type: UInt8, _ body: [UInt8], pause: UInt64 = 0) {
      let bytes = [UInt8](repeating: 0xff, count: 16) + be(UInt16(body.count + 19)) + [type] + body
      if server { out.server(Content(bytes), pause: pause) } else { out.client(Content(bytes), pause: pause) }
      if bytes.count > 4096 { out.cover("message.extended") }
      if let name = [1: "OPEN", 2: "UPDATE", 3: "NOTIFICATION", 4: "KEEPALIVE", 5: "ROUTE-REFRESH"][type] {
        out.cover("message.\(name)")
      }
    }

    static func capability(_ code: UInt8, _ value: [UInt8] = []) -> [UInt8] { [code] + vector8(value) }

    func open(_ server: Bool, version: UInt8 = 4, identifier: [UInt8]? = nil, hold: UInt16? = nil, parameter: UInt8 = 2)
      -> [UInt8]
    {
      let own = server ? remote : local
      var list = plain ? [] : families.map { Self.capability(1, be($0.afi) + [0, $0.safi]) } + [Self.capability(2)]
      if wide && !plain { list.append(Self.capability(65, be(own))) }
      list += extra
      // Each capability may have a parameter of its own.
      let parameters = parameter == 2 ? list.flatMap { [2] + vector8($0) } : [parameter] + vector8([1, 2])
      return [version] + be(own > 65535 ? 23456 : UInt16(own)) + be(hold ?? self.hold)
        + (identifier ?? identifiers[server ? 1 : 0]) + vector8(parameters)
    }

    func shown(_ server: Bool) -> String {
      let own = server ? remote : local
      return "AS\(own) \(identifiers[server ? 1 : 0].map(String.init).joined(separator: "."))"
    }

    mutating func noteOpen() {
      if plain && extra.isEmpty { out.cover("capability.none") }
      if !plain {
        out.cover("capability.multiprotocol", "capability.route-refresh")
        if wide { out.cover("capability.four-octet-as") }
      }
      for item in extra { out.cover("capability.\(capabilities[item[0]]!)") }
      if hold == 0 { out.cover("session.hold-time-zero") }
    }

    mutating func establish() {
      send(false, 1, open(false))
      send(true, 1, open(true), pause: 300)
      noteOpen()
      out.cover(local == remote ? "peer.internal" : "peer.external")
      out.expect(ExpectedTransaction("bgp", request: "OPEN \(shown(false))", response: "OPEN \(shown(true))", .ok,
          fields: ["as": String(local), "peer_as": String(remote)]))
      send(true, 4, [])
      send(false, 4, [])
    }

    /// Keeps the session alive for a while.
    mutating func idle(_ rounds: Int = 2) {
      for _ in 0..<rounds {
        send(false, 4, [], pause: 20_000_000)
        send(true, 4, [], pause: 100_000)
      }
      out.cover("session.keepalives")
    }

    // MARK: Routes

    /// An AS path. Two-octet peers see 23456 in place of larger numbers.
    func path(_ segments: [(UInt8, [UInt32])], wide: Bool? = nil) -> [UInt8] {
      segments.flatMap { kind, list in
        [kind, UInt8(list.count)]
          + list.flatMap { number in wide ?? self.wide ? be(number) : be(number > 65535 ? 23456 : UInt16(number)) }
      }
    }
    func base(_ server: Bool, origin: UInt8 = 0, _ segments: [(UInt8, [UInt32])]? = nil, hop: Bool = true)
      -> [Attribute]
    {
      let own = server ? remote : local
      let inner = local == remote
      return [(0x40, 1, [origin]), (0x40, 2, path(segments ?? (inner ? [] : [(2, [own, 64500])])))]
        + (hop ? [(0x40, 3, [10, 255, 0, server ? 2 : 1])] : [])
        + (inner ? [(0x40, 5, be(UInt32(100)))] : [])
    }
    static func prefix(_ address: [UInt8], _ length: UInt8) -> [UInt8] {
      [length] + address.prefix((Int(length) + 7) / 8)
    }
    func prefixes(_ count: Int) -> [[UInt8]] {
      (0..<count).map { index in
        Self.prefix([UInt8(100 + index / 125 % 27), 64, UInt8(index % 125 * 2), 0], index % 5 == 4 ? 23 : 24)
      }
    }

    static func encode(_ attributes: [Attribute]) -> [UInt8] {
      attributes.flatMap { flags, code, value in
        value.count > 255
          ? [flags | 0x10, code] + be(UInt16(value.count)) + value : [flags, code, UInt8(value.count)] + value
      }
    }
    mutating func update(
      _ server: Bool, _ attributes: [Attribute], routes: [[UInt8]] = [], withdrawn: [[UInt8]] = [], added: Int = 0,
      removed: Int = 0, pause: UInt64 = 200
    ) {
      let old = withdrawn.flatMap { $0 }
      let list = Self.encode(attributes)
      send(server, 2, be(UInt16(old.count)) + old + be(UInt16(list.count)) + list + routes.flatMap { $0 }, pause: pause)
      note(attributes)
      if !routes.isEmpty || !withdrawn.isEmpty { out.cover("family.ipv4-unicast") }
      let (plus, minus) = (routes.count + added, withdrawn.count + removed)
      if minus > 0 { out.cover("update.withdraw") }
      if plus > 1 { out.cover("update.several-prefixes") }
      out.expect(ExpectedTransaction("bgp", request: "UPDATE +\(plus) -\(minus)", .ok))
    }
    mutating func note(_ attributes: [Attribute]) {
      for (_, code, value) in attributes {
        out.cover("attribute.\(BGPModel.attributes[code] ?? "unknown")")
        if code == 1 { out.cover("origin.\(["IGP", "EGP", "INCOMPLETE"][Int(value[0])])") }
        if code == 2, value.isEmpty { out.cover("path.empty") }
      }
    }
    /// Marks the end of the first transfer of routes.
    mutating func finishTable(_ server: Bool, _ family: Family = .v4) {
      let value: [Attribute] = family == .v4 ? [] : [(0x80, 15, family.bytes)]
      let list = Self.encode(value)
      send(server, 2, [0, 0] + be(UInt16(list.count)) + list, pause: 200)
      note(value)
      out.cover("restart.end-of-rib")
      out.expect(ExpectedTransaction("bgp", request: "End-of-RIB \(family.title)", .ok))
    }

    mutating func reach(
      _ server: Bool, _ family: Family, hop: [UInt8], _ routes: [[UInt8]], _ more: [Attribute] = []
    ) {
      let value = family.bytes + vector8(hop) + [0] + routes.flatMap { $0 }
      update(server, base(server, hop: false) + [(0x80, 14, value)] + more, added: routes.count)
      out.cover("family.\(family.name)")
    }
    mutating func unreach(_ server: Bool, _ family: Family, _ routes: [[UInt8]]) {
      update(server, [(0x80, 15, family.bytes + routes.flatMap { $0 })], removed: routes.count, pause: 2_000_000)
    }

    mutating func refresh(_ server: Bool, _ kind: UInt8, _ filter: [UInt8] = []) {
      send(server, 5, [0, 1, kind, 1] + filter, pause: 1_000_000)
      out.expect(
        ExpectedTransaction("bgp", request: "ROUTE-REFRESH ipv4-unicast" + ["", " begin", " end"][Int(kind)], .ok))
    }

    // MARK: Ends

    static func text(_ code: UInt8, _ detail: UInt8) -> String {
      let entry = errors[code]!
      return "NOTIFICATION " + entry.name + (entry.details[detail].map { "/\($0)" } ?? "")
    }
    mutating func notify(
      _ server: Bool, _ code: UInt8, _ detail: UInt8 = 0, _ data: [UInt8] = [], after: String? = nil,
      pause: UInt64 = 200
    ) {
      send(server, 3, [code, detail] + data, pause: pause)
      out.cover(errors[code]!.details.isEmpty ? "error.\(code)" : "error.\(code).\(detail)")
      let text = Self.text(code, detail)
      let isShutdown = code == 6 && (detail == 2 || detail == 4) && data.count > 1
      var fields = ["reason": isShutdown ? String(decoding: data.dropFirst(), as: UTF8.self) : nil]
      if after?.hasPrefix("OPEN") == true { fields["as"] = String(server ? local : remote) }
      out.expect(
        after.map { ExpectedTransaction("bgp", request: $0, response: text, .error, fields: details(fields)) }
          ?? ExpectedTransaction("bgp", request: text, .error, fields: details(fields)))
      out.conversation.ending = server ? .closedByServer : .closed
    }
  }

  private static func recipe(_ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Peers) -> Void)
    -> Recipe
  {
    Recipe(name, weight) { out in
      var peers = Peers(out)
      body(&peers)
      out = peers.out
    }
  }

  /// A session in which one route has further attributes.
  private static func route(
    _ name: String, _ weight: UInt64 = 5, internal inner: Bool = false, _ covers: [String] = [],
    attributes: @escaping @Sendable (Peers) -> [Attribute]
  ) -> Recipe {
    recipe("route.\(name)", weight) { peers in
      if inner { peers.remote = peers.local }
      peers.establish()
      peers.update(false, attributes(peers), routes: [Peers.prefix([192, 0, 2, 0], 24)])
      peers.out.cover(covers)
      peers.idle(1)
    }
  }
  private static func communities(_ values: UInt32...) -> [UInt8] { values.flatMap { be($0) } }

  /// A session for the routes of another family.
  private static func family(
    _ family: Family, _ weight: UInt64 = 5, hop: [UInt8], _ more: [Attribute] = [], _ covers: [String] = [],
    routes: @escaping @Sendable (inout Peers) -> [[UInt8]]
  ) -> Recipe {
    recipe("family.\(family.name)", weight) { peers in
      peers.families = [family]
      if family.afi == 25 || family.safi == 128 || family.safi == 132 { peers.remote = peers.local }
      peers.establish()
      let list = routes(&peers)
      peers.reach(true, family, hop: hop, list, more)
      peers.finishTable(true, family)
      peers.unreach(true, family, [list[0]])
      peers.out.cover(covers)
      peers.idle(1)
    }
  }

  private static let distinguisher: [UInt8] = [0, 0, 0xfd, 0xe9, 0, 0, 0, 7]  // 65001:7
  private static let target: [UInt8] = [0, 2, 0xfd, 0xe9, 0, 0, 0, 7]
  private static let near: [UInt8] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
  private static func evpn(_ kind: UInt8, _ body: [UInt8]) -> [UInt8] { [kind] + vector8(distinguisher + body) }
  private static let segment: [UInt8] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]

  /// A session that ends because of a mistake in its first message.
  private static func badOpen(
    _ detail: UInt8, _ data: [UInt8] = [], _ change: @escaping @Sendable (inout Peers) -> [UInt8]
  ) -> Recipe {
    recipe("error.2.\(detail)", 2) { peers in
      let open = change(&peers)
      peers.send(false, 1, open)
      let first =
        "OPEN AS\(UInt16(open[1]) << 8 | UInt16(open[2])) \(open[5..<9].map(String.init).joined(separator: "."))"
      peers.notify(true, 2, detail, data, after: first)
    }
  }
  /// A session that ends because of a mistake in a route.
  private static func badUpdate(
    _ detail: UInt8, _ data: [UInt8] = [], routes: [UInt8] = [24, 192, 0, 2],
    _ change: @escaping @Sendable (Peers) -> [UInt8]
  ) -> Recipe {
    recipe("error.3.\(detail)", 2) { peers in
      peers.establish()
      let list = change(peers)
      peers.send(false, 2, [0, 0] + be(UInt16(list.count)) + list + routes, pause: 1000)
      peers.notify(true, 3, detail, data, after: "UPDATE")
    }
  }
  private static func cease(_ detail: UInt8, _ weight: UInt64 = 3, _ data: [UInt8] = [], server: Bool = true) -> Recipe
  {
    recipe("error.6.\(detail)", weight) { peers in
      peers.establish()
      let list = peers.prefixes(3)
      peers.update(false, peers.base(false), routes: list)
      peers.idle(1)
      peers.notify(server, 6, detail, data)
      if !data.isEmpty, detail == 2 || detail == 4 { peers.out.cover("shutdown.reason") }
    }
  }

  private static let recipes: [Recipe] = [
    recipe("table", 200) { peers in
      peers.establish()
      for server in [false, true] {
        for index in 0..<peers.out.exchanges() {
          let (count, origin) = (Int(peers.out.number(1..<120)), UInt8(index % 3 == 1 ? 2 : 0))
          let list = peers.prefixes(count)
          let own = server ? peers.remote : peers.local
          let path = [own] + (0..<peers.out.number(1..<6)).map { _ in UInt32(peers.out.number(64496..<64512)) }
          peers.update(
            server, peers.base(server, origin: origin, [(2, path)]) + [(0x80, 4, be(UInt32(index)))], routes: list)
        }
        peers.finishTable(server)
      }
      peers.out.cover("path.AS_SEQUENCE")
      peers.idle()
    },
    recipe("changes", 100) { peers in
      peers.establish()
      let list = peers.prefixes(6)
      peers.update(true, peers.base(true), routes: list)
      peers.update(true, [], withdrawn: Array(list[..<2]), pause: 3_000_000)
      peers.update(
        true, peers.base(true, [(2, [65002, 65002, 65002, 64500])]), routes: [list[3]], withdrawn: [list[4]],
        pause: 5_000_000)
      peers.out.cover("path.AS_SEQUENCE", "path.prepended", "update.replace")
      peers.idle()
    },
    recipe("quiet", 80) { peers in
      peers.establish()
      peers.idle(Int(peers.out.number(2..<6)))
    },
    recipe("internal", 60) { peers in
      peers.remote = peers.local
      peers.establish()
      peers.update(false, peers.base(false), routes: [Peers.prefix([10, 20, 0, 0], 16)])
      peers.update(
        false,
        peers.base(false, [(2, [64500])]) + [(0x80, 9, [10, 255, 0, 9]), (0x80, 10, [0, 0, 0, 1, 0, 0, 0, 2])],
        routes: [Peers.prefix([198, 51, 100, 0], 24)])
      peers.finishTable(false)
      peers.out.cover("path.AS_SEQUENCE")
      peers.idle(1)
    },
    recipe("no-timer", 5) { peers in
      peers.hold = 0
      peers.establish()
      peers.update(false, peers.base(false), routes: peers.prefixes(1))
    },
    recipe("no-capabilities", 5) { peers in
      (peers.plain, peers.wide) = (true, false)
      peers.establish()
      peers.update(false, peers.base(false, origin: 1), routes: peers.prefixes(2))
    },
    recipe("four-octet", 30) { peers in
      peers.local = 4_200_000_001
      peers.establish()
      peers.update(false, peers.base(false, [(2, [4_200_000_001, 64500])]), routes: peers.prefixes(3))
    },
    recipe("four-octet.old-peer", 5) { peers in
      // The new numbers travel in attributes that the old peer passes on.
      (peers.plain, peers.wide) = (true, false)
      peers.establish()
      let path: [(UInt8, [UInt32])] = [(2, [65001, 4_200_000_001])]
      peers.update(
        false,
        peers.base(false, path) + [
          (0xc0, 7, be(UInt16(23456)) + [10, 9, 9, 9]), (0xc0, 17, peers.path(path, wide: true)),
          (0xc0, 18, be(UInt32(4_200_000_001)) + [10, 9, 9, 9]),
        ],
        routes: peers.prefixes(1))
    },
    route("aggregate", 5, ["path.AS_SEQUENCE", "path.AS_SET"]) { peers in
      peers.base(false, [(2, [65001]), (1, [64500, 64501])]) + [
        (0x40, 6, []), (0xc0, 7, be(UInt32(65001)) + [10, 9, 9, 9]),
      ]
    },
    route("confederation", 5, ["path.AS_CONFED_SEQUENCE", "path.AS_CONFED_SET"]) { peers in
      peers.base(false, [(3, [65001, 65010]), (4, [65011, 65012])]) + [(0x40, 5, be(UInt32(200)))]
    },
    route("communities", 60, ["community.NO_EXPORT", "community.private"]) { peers in
      peers.base(false) + [(0xc0, 8, communities(0xffff_ff01, 0xfde9_0064, 0xfde9_00c8))]
    },
    route("no-advertise", 5, ["community.NO_ADVERTISE"]) { $0.base(false) + [(0xc0, 8, communities(0xffff_ff02))] },
    route("blackhole", 8, ["community.BLACKHOLE"]) { $0.base(false) + [(0xc0, 8, communities(0xffff_029a))] },
    route("graceful-shutdown", 5, ["community.GRACEFUL_SHUTDOWN"]) {
      $0.base(false) + [(0xc0, 8, communities(0xffff_0000))]
    },
    route("large-communities", 20) {
      $0.base(false) + [(0xc0, 32, communities(4_200_000_001, 1, 100, 4_200_000_001, 2, 7))]
    },
    route("igp-cost", 3, internal: true) { $0.base(false) + [(0x80, 26, [1, 0, 11] + be(UInt64(1200)))] },
    route("only-to-customer", 3) { $0.base(false) + [(0xc0, 35, be(UInt32(65001)))] },
    route("unknown-attribute", 2) { $0.base(false) + [(0xc0, 250, [1, 2, 3])] },
    route("encapsulation", 3) {
      $0.base(false) + [(0xc0, 23, [0, 8, 0, 12, 6, 10] + be(UInt32(0)) + [0, 1, 10, 255, 0, 1])]
    },
    family(.v6, 60, hop: near) { _ in (0..<9).map { Peers.prefix([0x20, 1, 0xd, 0xb8, 0, $0, 0, 0], 48) } },
    family(Family(name: "ipv4-multicast", afi: 1, safi: 2), 2, hop: [10, 255, 0, 2]) { _ in
      [Peers.prefix([192, 0, 2, 0], 24)]
    },
    family(
      Family(name: "ipv4-labeled", afi: 1, safi: 4), hop: [10, 255, 0, 2], [(0xc0, 40, [1, 0, 7, 0, 0, 0, 0, 0, 0, 9])]
    ) { _ in
      [[48, 0, 0x3e, 0x91, 192, 0, 2]]
    },
    family(Family(name: "ipv6-labeled", afi: 2, safi: 4), 3, hop: near) { _ in
      [[72, 0, 0x3e, 0x91, 0x20, 1, 0xd, 0xb8, 0, 9]]
    },
    family(
      Family(name: "ipv4-vpn", afi: 1, safi: 128), 20, hop: [UInt8](repeating: 0, count: 8) + [10, 255, 0, 2],
      [(0xc0, 16, target)]
    ) { _ in
      (0..<3).map { [112, 0, 0x3e, 0x91] + distinguisher + [10, 70, $0] }
    },
    family(
      Family(name: "ipv6-vpn", afi: 2, safi: 128), 5, hop: [UInt8](repeating: 0, count: 8) + near, [(0xc0, 16, target)]
    ) { _ in
      [[136, 0, 0x3e, 0x91] + distinguisher + [0x20, 1, 0xd, 0xb8, 0, 7]]
    },
    family(
      .evpn, 30, hop: [10, 255, 0, 2],
      [(0xc0, 16, target + [3, 0x0c, 0, 0, 0, 0, 0, 8]), (0xc0, 22, [0, 6, 0, 0, 100, 10, 255, 0, 2])],
      ["evpn.auto-discovery", "evpn.mac-ip", "evpn.multicast", "evpn.segment", "evpn.prefix"]
    ) { _ in
      let tag: [UInt8] = [0, 0, 0, 0]
      return [
        evpn(1, segment + tag + [0, 0, 100]),
        evpn(2, segment + tag + [48, 2, 0, 0x5e, 0, 0, 7, 32, 10, 70, 0, 7, 0, 0, 100]),
        evpn(3, tag + [32, 10, 255, 0, 2]), evpn(4, segment + [32, 10, 255, 0, 2]),
        evpn(5, segment + tag + [24, 10, 71, 0, 0, 0, 0, 0, 0, 0, 0, 100]),
      ]
    },
    family(Family(name: "ipv4-flowspec", afi: 1, safi: 133), 5, hop: [], [(0xc0, 16, [0x80, 6, 0, 0, 0, 0, 0, 0])]) {
      _ in
      // UDP from port 123 to one host is discarded.
      [vector8([1, 32, 192, 0, 2, 7, 3, 0x81, 17, 6, 0x81, 123])]
    },
    family(Family(name: "route-target", afi: 1, safi: 132), 3, hop: [10, 255, 0, 2]) { _ in
      [[96] + be(UInt32(65001)) + target]
    },
    family(
      Family(name: "link-state", afi: 16388, safi: 71), 3, hop: [10, 255, 0, 2],
      [(0x80, 29, [4, 2, 0, 3, 0x72, 0x31, 0x30])]
    ) { _ in
      // One node of an IS-IS area.
      let node: [UInt8] = [2, 0, 0, 4, 0, 0, 0xfd, 0xe9] + [2, 3, 0, 6, 0, 0, 0, 0, 0, 1]
      let body: [UInt8] = [2, 0, 0, 0, 0, 0, 0, 0, 0] + [1, 0] + be(UInt16(node.count)) + node
      return [[0, 1] + be(UInt16(body.count)) + body]
    },
    recipe("next-hop.ipv6", 5) { peers in
      peers.extra = [Peers.capability(5, [0, 1, 0, 1, 0, 2])]
      peers.establish()
      peers.reach(false, .v4, hop: near, [Peers.prefix([192, 0, 2, 0], 24)])
      peers.out.cover("update.ipv6-next-hop")
      peers.idle(1)
    },
    recipe("several-paths", 10) { peers in
      peers.extra = [Peers.capability(69, [0, 1, 1, 3])]
      peers.establish()
      for number: UInt32 in [1, 2] {
        peers.update(
          false, peers.base(false, [(2, [65001, 64500 + number])]),
          routes: [be(number) + Peers.prefix([192, 0, 2, 0], 24)])
      }
      peers.out.cover("path.AS_SEQUENCE", "update.path-identifier")
      peers.idle(1)
    },
    recipe("large-message", 3) { peers in
      peers.extra = [Peers.capability(6)]
      peers.establish()
      let list = peers.prefixes(1400)
      peers.update(false, peers.base(false), routes: list)
      peers.idle(1)
    },
    recipe("restart", 10) { peers in
      peers.extra = [
        Peers.capability(64, [0x80, 120, 0, 1, 1, 0x80]), Peers.capability(71, [0, 1, 1, 0x80, 0, 14, 16]),
        Peers.capability(73, vector8(Array("r1".utf8)) + vector8(Array("example.test".utf8))),
      ]
      peers.establish()
      peers.update(false, peers.base(false), routes: peers.prefixes(4))
      peers.finishTable(false)
      peers.finishTable(true)
      peers.out.cover("restart.restarting", "restart.forwarding")
      peers.idle(1)
    },
    recipe("roles", 5) { peers in
      peers.extra = [Peers.capability(9, [4])]
      peers.establish()
      peers.idle(1)
    },
    recipe("refresh", 15) { peers in
      peers.extra = [Peers.capability(70)]
      peers.establish()
      let list = peers.prefixes(5)
      peers.update(true, peers.base(true), routes: list)
      for (server, kind) in [(false, 0), (true, 1)] as [(Bool, UInt8)] { peers.refresh(server, kind) }
      peers.update(true, peers.base(true), routes: list)
      peers.refresh(true, 2)
      peers.out.cover("refresh.begin", "refresh.end")
      peers.idle(1)
    },
    recipe("refresh.filter", 3) { peers in
      peers.extra = [Peers.capability(3, [0, 1, 0, 1, 1, 64, 3])]
      peers.establish()
      // Permits every prefix up to 24 bits below 10.0.0.0/8.
      peers.refresh(false, 0, [1, 64, 0, 9, 0] + be(UInt32(5)) + [0, 24, 8, 10])
      peers.out.cover("refresh.filter")
      peers.idle(1)
    },
    recipe("lost", 10) { peers in
      peers.establish()
      peers.idle(1)
      peers.out.cover("session.closed-silently")
      peers.out.conversation.ending = .reset
    },
    recipe("error.1.1", 2) { peers in
      peers.establish()
      peers.out.client(Content([UInt8](repeating: 0, count: 16) + [0, 19, 4]), pause: 1000)
      peers.notify(true, 1, 1)
    },
    recipe("error.1.2", 2) { peers in
      peers.establish()
      peers.out.client(Content([UInt8](repeating: 0xff, count: 16) + [0, 18, 4]), pause: 1000)
      peers.notify(true, 1, 2, [0, 18])
    },
    recipe("error.1.3", 2) { peers in
      peers.establish()
      peers.send(false, 9, [], pause: 1000)
      peers.notify(true, 1, 3, [9])
    },
    badOpen(1, [0, 4]) { $0.open(false, version: 5) },
    badOpen(2) { peers in
      peers.local = 65099
      return peers.open(false)
    },
    badOpen(3) { $0.open(false, identifier: [0, 0, 0, 0]) }, badOpen(4) { $0.open(false, parameter: 9) },
    badOpen(6) { $0.open(false, hold: 2) },
    badOpen(7, [1, 4, 0, 2, 0, 1]) { $0.open(false) },
    badOpen(11) { peers in
      peers.extra = [Peers.capability(9, [4])]
      return peers.open(false)
    },
    // The attributes claim more bytes than there are.
    badUpdate(1, routes: []) { Peers.encode($0.base(false)) + [0x40, 5, 200, 0] },
    badUpdate(2, [0x40, 60, 1, 0]) { Peers.encode($0.base(false) + [(0x40, 60, [0])]) },
    badUpdate(3, [3]) { Peers.encode($0.base(false, hop: false)) },
    badUpdate(4, [0xc0, 1, 1, 0]) { peers in
      var list = peers.base(false)
      list[0].flags = 0xc0
      return Peers.encode(list)
    },
    badUpdate(5, [0x40, 1, 2, 0, 0]) { peers in
      var list = peers.base(false)
      list[0].value = [0, 0]
      return Peers.encode(list)
    },
    badUpdate(6, [0x40, 1, 1, 7]) { peers in
      var list = peers.base(false)
      list[0].value = [7]
      return Peers.encode(list)
    },
    badUpdate(8, [0x40, 3, 4, 224, 0, 0, 5]) { peers in
      var list = peers.base(false)
      list[2].value = [224, 0, 0, 5]
      return Peers.encode(list)
    },
    badUpdate(9, [0x80, 4, 3, 0, 0, 1]) { Peers.encode($0.base(false) + [(0x80, 4, [0, 0, 1])]) },
    badUpdate(10, routes: [40, 192, 0, 2, 0, 1]) { Peers.encode($0.base(false)) },
    badUpdate(11) { peers in
      var list = peers.base(false)
      list[1].value = [9, 1, 0, 0, 0xfd, 0xe9]
      return Peers.encode(list)
    },
    recipe("error.4", 8) { peers in
      peers.hold = 30
      peers.establish()
      peers.notify(true, 4, pause: 30_000_000)
    },
    recipe("error.5.1", 2) { peers in
      peers.send(false, 1, peers.open(false))
      peers.noteOpen()
      // The server answers with a message that does not belong here.
      peers.send(true, 4, [], pause: 300)
      peers.out.expect(ExpectedTransaction("bgp", request: "OPEN \(peers.shown(false))", .unanswered, fields: ["as": String(peers.local)]))
      peers.notify(false, 5, 1)
    },
    recipe("error.5.2", 2) { peers in
      peers.send(false, 1, peers.open(false))
      peers.send(true, 1, peers.open(true), pause: 300)
      peers.noteOpen()
      peers.out.expect(
        ExpectedTransaction("bgp", request: "OPEN \(peers.shown(false))", response: "OPEN \(peers.shown(true))", .ok,
          fields: ["as": String(peers.local), "peer_as": String(peers.remote)]))
      peers.finishTable(true)
      peers.notify(false, 5, 2)
    },
    recipe("error.5.3", 2) { peers in
      peers.establish()
      peers.send(false, 1, peers.open(false), pause: 5_000_000)
      peers.out.expect(ExpectedTransaction("bgp", request: "OPEN \(peers.shown(false))", .unanswered, fields: ["as": String(peers.local)]))
      peers.notify(true, 5, 3)
    },
    cease(1, 5, [0, 1, 1, 0, 0, 0, 2]),
    cease(2, 10, vector8(Array("Maintenance until 06:00 UTC, ticket 4711".utf8)), server: false),
    cease(3), cease(4, 5, vector8(Array("New policy".utf8))), cease(6), cease(8), cease(9, 3, [6, 4]), cease(10, 4),
    recipe("error.6.5", 8) { peers in
      peers.send(false, 1, peers.open(false))
      peers.noteOpen()
      peers.out.expect(ExpectedTransaction("bgp", request: "OPEN \(peers.shown(false))", .unanswered, fields: ["as": String(peers.local)]))
      peers.notify(true, 6, 5)
    },
    recipe("error.6.7", 3) { peers in
      peers.send(false, 1, peers.open(false))
      peers.send(true, 1, peers.open(true), pause: 300)
      peers.noteOpen()
      peers.out.expect(
        ExpectedTransaction("bgp", request: "OPEN \(peers.shown(false))", response: "OPEN \(peers.shown(true))", .ok,
          fields: ["as": String(peers.local), "peer_as": String(peers.remote)]))
      peers.notify(false, 6, 7)
    },
    recipe("error.7.1", 2) { peers in
      peers.extra = [Peers.capability(70)]
      peers.establish()
      peers.send(false, 5, [0, 1, 1, 1, 0], pause: 1000)
      peers.notify(true, 7, 1, [UInt8](repeating: 0xff, count: 16) + [0, 24, 5, 0, 1, 1, 1, 0], after: "ROUTE-REFRESH")
    },
  ]
}
