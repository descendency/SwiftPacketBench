import PacketCraft

/// DNS over UDP and TCP from RFC 1035 and the documents that extend it.
struct DNSModel: ProtocolModel {
  typealias Record = DNSMessage.Record
  typealias Flag = DNSMessage.Flag

  let transport: Conversation.Transport
  let name: String
  let port: UInt16 = 53
  let cases: [ProtocolCase]
  let behaviours: [Behaviour]
  private let recipes: [Recipe]

  init(transport: Conversation.Transport = .udp) {
    self.transport = transport
    let tcp = transport == .tcp
    name = tcp ? "dns-tcp" : "dns"
    recipes = Self.common + (tcp ? Self.streamOnly : Self.datagramOnly)
    cases = recipes.map(\.info)
    behaviours = Self.known(tcp: tcp)
  }

  private struct Recipe: Sendable {
    let info: ProtocolCase
    let build: @Sendable (inout ConversationBuilder) -> Void

    init(
      _ name: String, _ weight: UInt64, ends: Bool = false,
      _ build: @escaping @Sendable (inout ConversationBuilder) -> Void
    ) {
      info = ProtocolCase(name, weight, ends: ends)
      self.build = build
    }
  }

  func build(_ index: Int, _ out: inout ConversationBuilder) { recipes[index].build(&out) }

  // MARK: Record types

  private struct Kind: Sendable {
    let name: String
    let code: UInt16
    let source: String
    let weight: UInt64
    /// The usual owner of such a record, before `example.test`.
    let owner: String
    let data: @Sendable (inout DNSWire) -> Void

    init(
      _ name: String, _ code: UInt16, _ source: String, _ weight: UInt64, _ owner: String = "",
      _ data: @escaping @Sendable (inout DNSWire) -> Void
    ) {
      self.name = name
      self.code = code
      self.source = source
      self.weight = weight
      self.owner = owner
      self.data = data
    }
    func record(_ owner: String, ttl: UInt32 = 300) -> Record {
      Record(name: owner, type: code, ttl: ttl, data: data)
    }
  }

  private static let zone = "example.test"
  private static let digest = (0..<32).map { UInt8($0 * 7) }
  /// Keys and signatures have the right size and layout but prove nothing.
  private static let key = (0..<64).map { UInt8(truncatingIfNeeded: $0 * 5 + 1) }

  private static let soa = Kind("SOA", 6, "RFC 1035", 40) { wire in
    wire.name("ns1.\(zone)")
    wire.name("hostmaster.\(zone)")
    for value: UInt32 in [2_023_111_401, 7200, 900, 1_209_600, 300] { wire.u32(value) }
  }
  private static let signature = Kind("RRSIG", 46, "RFC 4034", 5) { wire in
    wire.u16(1)  // An A record
    wire.raw([13, 3])
    wire.u32(300)
    wire.u32(1_702_000_000)
    wire.u32(1_699_000_000)
    wire.u16(12345)
    wire.name(zone, compressed: false)
    wire.raw(key)
  }
  private static let delegation: @Sendable (inout DNSWire) -> Void = { wire in
    wire.u16(12345)
    wire.raw([13, 2])
    wire.raw(digest)
  }
  private static let publicKey: @Sendable (inout DNSWire) -> Void = { wire in
    wire.u16(257)
    wire.raw([3, 13])
    wire.raw(key)
  }
  private static let certificate: @Sendable (inout DNSWire) -> Void = { wire in
    wire.raw([3, 1, 1])
    wire.raw(digest)
  }
  private static let service: @Sendable (inout DNSWire) -> Void = { wire in
    wire.u16(1)
    wire.name("", compressed: false)
    wire.u16(1)
    wire.sized {
      $0.text("h2")
      $0.text("h3")
    }
    wire.u16(4)
    wire.sized { $0.raw([198, 18, 0, 10]) }
  }

  private static let kinds: [Kind] = [
    Kind("A", 1, "RFC 1035", 5000, "www") { $0.raw([198, 18, 0, 10]) },
    Kind("NS", 2, "RFC 1035", 40) { $0.name("ns1.\(zone)") },
    Kind("CNAME", 5, "RFC 1035", 60, "alias") { $0.name("www.\(zone)") },
    soa,
    Kind("HINFO", 13, "RFC 1035", 1, "host") {
      $0.text("ARM64")
      $0.text("POSIX")
    },
    Kind("MX", 15, "RFC 1035", 120) {
      $0.u16(10)
      $0.name("mail.\(zone)")
    },
    Kind("TXT", 16, "RFC 1035", 250) {
      $0.text("v=spf1 mx -all")
      $0.text("second string")
    },
    Kind("RP", 17, "RFC 1183", 1, "host") {
      $0.name("admin.\(zone)", compressed: false)
      $0.name("contact.\(zone)", compressed: false)
    },
    Kind("AFSDB", 18, "RFC 1183", 1, "cell") {
      $0.u16(1)
      $0.name("afs.\(zone)", compressed: false)
    },
    Kind("AAAA", 28, "RFC 3596", 3000, "www") {
      $0.raw([0x20, 1, 0xd, 0xb8] + Array(repeating: 0, count: 11) + [10])
    },
    Kind("LOC", 29, "RFC 1876", 1, "site") {
      $0.raw([0, 0x12, 0x16, 0x13])
      for value: UInt32 in [2_332_483_648, 2_147_483_648, 10_000_000] { $0.u32(value) }
    },
    Kind("SRV", 33, "RFC 2782", 300, "_ldap._tcp") {
      for value: UInt16 in [0, 100, 389] { $0.u16(value) }
      $0.name("dc1.\(zone)", compressed: false)
    },
    Kind("NAPTR", 35, "RFC 3403", 5, "sip") {
      $0.u16(10)
      $0.u16(20)
      for text in ["s", "SIP+D2U", ""] { $0.text(text) }
      $0.name("_sip._udp.\(zone)", compressed: false)
    },
    Kind("KX", 36, "RFC 2230", 1, "host") {
      $0.u16(5)
      $0.name("kx.\(zone)", compressed: false)
    },
    Kind("CERT", 37, "RFC 4398", 1, "host") {
      $0.u16(1)
      $0.u16(12345)
      $0.u8(13)
      $0.raw(key)
    },
    Kind("DNAME", 39, "RFC 6672", 1, "old") { $0.name("new.\(zone)", compressed: false) },
    Kind("DS", 43, "RFC 4034", 30, "", delegation),
    Kind("SSHFP", 44, "RFC 4255", 5, "host") {
      $0.raw([4, 2])
      $0.raw(digest)
    },
    signature,
    Kind("NSEC", 47, "RFC 4034", 5, "a") {
      $0.name("b.\(zone)", compressed: false)
      $0.types([1, 28, 46, 47])
    },
    Kind("DNSKEY", 48, "RFC 4034", 30, "", publicKey),
    Kind("DHCID", 49, "RFC 4701", 1, "laptop") {
      $0.raw([0, 1, 1])
      $0.raw(digest)
    },
    Kind("NSEC3", 50, "RFC 5155", 5, "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom") {
      $0.raw([1, 0, 0, 0, 0, 20])
      $0.raw(digest.prefix(20))
      $0.types([1, 46])
    },
    Kind("NSEC3PARAM", 51, "RFC 5155", 1) { $0.raw([1, 0, 0, 0, 0]) },
    Kind("TLSA", 52, "RFC 6698", 5, "_443._tcp.www", certificate),
    Kind("SMIMEA", 53, "RFC 8162", 1, "user._smimecert", certificate),
    Kind("CDS", 59, "RFC 7344", 1, "", delegation),
    Kind("CDNSKEY", 60, "RFC 7344", 1, "", publicKey),
    Kind("OPENPGPKEY", 61, "RFC 7929", 1, "user._openpgpkey") { $0.raw(key) },
    Kind("CSYNC", 62, "RFC 7477", 1) {
      $0.u32(2_023_111_401)
      $0.u16(3)
      $0.types([1, 2, 28])
    },
    Kind("ZONEMD", 63, "RFC 8976", 1) {
      $0.u32(2_023_111_401)
      $0.raw([1, 1])
      $0.raw(digest + digest.prefix(16))
    },
    Kind("SVCB", 64, "RFC 9460", 30, "_dns", service),
    Kind("HTTPS", 65, "RFC 9460", 1500, "www", service),
    Kind("EUI48", 108, "RFC 7043", 1, "device") { $0.raw([2, 0, 0, 0, 0, 1]) },
    Kind("EUI64", 109, "RFC 7043", 1, "device") { $0.raw([2, 0, 0, 0, 0, 0, 0, 1]) },
    Kind("URI", 256, "RFC 7553", 1, "_http._tcp") {
      $0.u16(10)
      $0.u16(1)
      $0.raw("https://www.example.test/".utf8)
    },
    Kind("CAA", 257, "RFC 8659", 20) {
      $0.u8(0)
      $0.text("issue")
      $0.raw("ca.example.test".utf8)
    },
    Kind("TYPE65280", 65280, "RFC 3597", 1, "private") { $0.raw([1, 2, 3, 4]) },
  ]
  private static let address = kinds[0]

  private static let codes: [(UInt16, String, String)] = [
    (0, "NOERROR", "RFC 1035"), (1, "FORMERR", "RFC 1035"), (2, "SERVFAIL", "RFC 1035"),
    (3, "NXDOMAIN", "RFC 1035"), (4, "NOTIMP", "RFC 1035"), (5, "REFUSED", "RFC 1035"),
    (6, "YXDOMAIN", "RFC 2136"), (7, "YXRRSET", "RFC 2136"), (8, "NXRRSET", "RFC 2136"),
    (9, "NOTAUTH", "RFC 2136"), (10, "NOTZONE", "RFC 2136"), (11, "DSOTYPENI", "RFC 8490"),
    (16, "BADVERS", "RFC 6891"), (17, "BADKEY", "RFC 8945"), (18, "BADTIME", "RFC 8945"),
    (23, "BADCOOKIE", "RFC 7873"),
  ]

  static func typeNumber(_ name: String) -> UInt16? { kinds.first { $0.name == name }?.code }
  static func codeNumber(_ name: String) -> UInt16? { codes.first { $0.1 == name }?.0 }

  // MARK: Behaviours

  private static func known(tcp: Bool) -> [Behaviour] {
    func list(_ items: [(String, String)]) -> [Behaviour] {
      items.map { Behaviour(name: $0.0, source: $0.1) }
    }
    return kinds.map { Behaviour(name: "type.\($0.name)", source: $0.source) }
      + codes.map { Behaviour(name: "code.\($0.1)", source: $0.2) }
      + list([
        ("type.PTR", "RFC 1035"), ("type.ANY", "RFC 8482"), ("type.APL", "RFC 3123"),
        ("type.HIP", "RFC 8005"),
        ("opcode.QUERY", "RFC 1035"), ("opcode.STATUS", "RFC 1035"), ("opcode.NOTIFY", "RFC 1996"),
        ("opcode.UPDATE", "RFC 2136"), ("opcode.DSO", "RFC 8490"),
        ("class.CH", "RFC 1035"), ("flag.AA", "RFC 1035"), ("flag.RD", "RFC 1035"),
        ("flag.RA", "RFC 1035"), ("flag.AD", "RFC 4035"), ("flag.CD", "RFC 4035"),
        ("edns.size", "RFC 6891"), ("edns.do", "RFC 3225"), ("edns.nsid", "RFC 5001"),
        ("edns.subnet", "RFC 7871"), ("edns.cookie", "RFC 7873"), ("edns.padding", "RFC 7830"),
        ("edns.error", "RFC 8914"), ("signed.answer", "RFC 4035"), ("signed.transaction", "RFC 8945"),
        ("name.compression", "RFC 1035 section 4.1.4"), ("name.root", "RFC 1035"),
        ("name.reverse4", "RFC 1035 section 3.5"), ("name.reverse6", "RFC 3596"),
        ("name.international", "RFC 5890"), ("name.mixedcase", "RFC 4343"),
        ("answer.several", "RFC 1035"), ("answer.alias", "RFC 1034 section 3.6.2"),
        ("answer.nodata", "RFC 2308"), ("answer.negative", "RFC 2308"),
        ("answer.referral", "RFC 1034 section 4.3.2"),
      ])
      + (tcp
        ? list([
          ("stream.reuse", "RFC 7766"), ("stream.pipelining", "RFC 7766"),
          ("stream.reordered", "RFC 7766 section 7"), ("stream.split", "RFC 7766 section 8"),
          ("edns.keepalive", "RFC 7828"), ("type.AXFR", "RFC 5936"), ("type.IXFR", "RFC 1995"),
        ])
        : list([
          ("flag.TC", "RFC 1035"), ("truncated.retry", "RFC 7766 section 5"),
          ("query.pair", "RFC 8305"), ("query.retry", "RFC 1035 section 4.2.1"),
          ("query.unanswered", "RFC 1035 section 4.2.1"),
        ]))
  }

  // MARK: Exchanges

  private static func framed(_ message: DNSMessage, tcp: Bool) -> Content {
    let bytes = message.bytes
    return Content(tcp ? [UInt8(bytes.count >> 8), UInt8(bytes.count & 255)] + bytes : bytes)
  }

  private static func send(
    _ message: DNSMessage, _ out: inout ConversationBuilder, pause: UInt64 = 0
  ) {
    let answer = message.flags & Flag.answer != 0
    let content = framed(message, tcp: out.conversation.transport == .tcp)
    if answer {
      // From a cached answer to a slow recursive lookup.
      out.server(content, pause: pause + out.pick([50, 100, 300, 8000, 30_000]))
      if message.flags & Flag.authoritative != 0 { out.cover("flag.AA") }
      if message.flags & Flag.recursionAvailable != 0 { out.cover("flag.RA") }
      if message.flags & Flag.authentic != 0 { out.cover("flag.AD") }
      out.cover("code.\(codes.first { $0.0 == message.code }!.1)")
      // The answer repeats the name of its question.
      if message.answers.contains(where: { $0.name == message.questions.first?.name && !$0.name.isEmpty }) {
        out.cover("name.compression")
      }
    } else {
      out.client(content, pause: pause)
      if message.flags & Flag.recursionDesired != 0 { out.cover("flag.RD") }
      if message.flags & Flag.checkingDisabled != 0 { out.cover("flag.CD") }
      if message.opcode == 0 { out.cover("opcode.QUERY") }
      if out.turn > 0, out.conversation.transport == .tcp { out.cover("stream.reuse") }
    }
    if message.extra != nil { out.cover("edns.size") }
  }

  private static func query(
    _ name: String, _ type: UInt16, _ out: inout ConversationBuilder, edns: Bool = true
  ) -> DNSMessage {
    DNSMessage(
      id: UInt16(out.number(0..<65536)), flags: Flag.recursionDesired,
      // The stub resolvers of common systems send no EDNS, and measured queries are too short for it.
      questions: [(name, type, 1)], extra: edns && out.fit == nil ? .init() : nil)
  }

  /// The lookup of one host, whose answer another connection then uses.
  static func lookup(_ name: String, _ host: HostAddress, size: Int = 0, _ out: inout ConversationBuilder) {
    let type: UInt16 = host.isIPv6 ? 28 : 1
    let query = query(name, type, &out)
    let record = Record(name: name, type: type) { $0.raw(host.bytes) }
    let reply = answer(query, [record])
    let more = filler(record, max(0, size - reply.bytes.count), &out)
    exchange(query, more.isEmpty ? reply : answer(query, [record] + more), &out)
    out.cover(host.isIPv6 ? "type.AAAA" : "type.A")
  }

  enum Reply {
    case address([UInt8]), missing, texts([String])
  }

  /// One lookup of any name, for traffic that no case describes.
  static func ask(_ name: String, type: UInt16 = 1, _ reply: Reply, _ out: inout ConversationBuilder) {
    let query = query(name, type, &out)
    switch reply {
    case .address(let bytes):
      exchange(query, answer(query, [Record(name: name, type: 1) { $0.raw(bytes) }]), &out)
    case .missing: exchange(query, answer(query, code: 3, authorities: [soa.record(zone)]), &out)
    case .texts(let texts):
      exchange(
        query, answer(query, texts.map { text in Record(name: name, type: 16) { $0.text(text) } }), &out)
    }
  }

  /// Further addresses of the same name, up to a measured size.
  private static func filler(_ record: Record, _ size: Int, _ out: inout ConversationBuilder) -> [Record] {
    let isLong = record.type == 28
    let count = min(size / (isLong ? 28 : 16), 40)
    if count > 0 { out.cover("answer.several") }
    return (0..<max(0, count)).map { number in
      Record(name: record.name, type: record.type) { wire in
        if isLong { wire.raw([0x20, 1, 0xd, 0xb8] + Array(repeating: 0, count: 11) + [UInt8(number + 20)]) }
        else { wire.raw([198, 19, 1, UInt8(number)]) }
      }
    }
  }

  private static func answer(
    _ query: DNSMessage, code: UInt16 = 0, _ answers: [Record] = [], authorities: [Record] = [],
    authoritative: Bool = false
  ) -> DNSMessage {
    var result = query
    result.flags =
      Flag.answer | query.flags & Flag.recursionDesired | query.flags & Flag.checkingDisabled
      | (authoritative ? Flag.authoritative : Flag.recursionAvailable)
    result.code = code
    result.answers = answers
    result.authorities = authorities
    result.additional = []
    result.extra?.options = []
    return result
  }

  /// Records what an analyzer should report. Type names follow the IANA registry.
  private static func expect(
    _ query: DNSMessage, _ reply: DNSMessage?, _ out: inout ConversationBuilder
  ) {
    let question = query.questions[0]
    let type =
      kinds.first { $0.code == question.type }?.name
      ?? [12: "PTR", 251: "IXFR", 252: "AXFR", 255: "ANY"][question.type]!
    let request = "\(type) \(question.name.isEmpty ? "." : question.name)"
    guard let reply else {
      out.expect(ExpectedTransaction("dns", request: request, .unanswered))
      return
    }
    let code = codes.first { $0.0 == reply.code }!.1
    out.expect(
      ExpectedTransaction(
        "dns", request: request, response: "\(code), \(reply.answers.count) answer(s)",
        reply.code == 0 ? .ok : .error))
  }

  private static func exchange(
    _ query: DNSMessage, _ reply: DNSMessage, _ out: inout ConversationBuilder
  ) {
    send(query, &out)
    send(reply, &out)
    expect(query, reply, &out)
  }

  /// A name that differs between lookups, as real clients ask for many hosts.
  private static func host(_ out: inout ConversationBuilder) -> String {
    guard out.fit != nil else { return "host\(out.number(0..<100_000)).\(zone)" }
    return lengthen("h\(out.number(100..<1000))", by: out.upSize())
  }

  /// A name under `test` with further labels, to fill a measured size. A label has at most 63 bytes,
  /// and a name 255.
  static func lengthen(_ name: String, by extra: Int) -> String {
    let extra = max(0, min(extra, 180))
    let labels = stride(from: 0, to: extra, by: 51).map { start in
      // One more byte cannot form a label of its own.
      "." + String(repeating: "n", count: max(1, min(50, extra - start - 1)))
    }
    return name + labels.joined() + ".test"
  }

  private static func join(_ owner: String) -> String { owner.isEmpty ? zone : "\(owner).\(zone)" }

  // MARK: Cases for both transports

  private static let common: [Recipe] = kinds.map { kind in
    Recipe("type.\(kind.name)", kind.weight) { out in
      let name = ["A", "AAAA"].contains(kind.name) ? host(&out) : join(kind.owner)
      let query = query(name, kind.code, &out)
      var records = [kind.record(name)]
      if out.fit != nil, ["A", "AAAA"].contains(kind.name) { records += filler(records[0], out.downSize(), &out) }
      exchange(query, answer(query, records), &out)
      out.cover("type.\(kind.name)")
    }
  } + failures + questions + extensions + zoneChanges

  private static let failures: [Recipe] = [
    Recipe("nxdomain", 600) { out in
      let query = query("missing\(out.number(0..<100_000)).\(zone)", 1, &out)
      exchange(query, answer(query, code: 3, authorities: [soa.record(zone)]), &out)
      out.cover("answer.negative", "type.A")
    },
    Recipe("nodata", 400) { out in
      let query = query("ipv4only.\(zone)", 28, &out)
      exchange(query, answer(query, authorities: [soa.record(zone)]), &out)
      out.cover("answer.nodata", "type.AAAA")
    },
    Recipe("servfail", 60) { out in
      var query = query("broken.\(zone)", 1, &out)
      query.flags |= Flag.checkingDisabled
      var reply = answer(query, code: 2)
      // Extended error 6: DNSSEC Bogus.
      reply.extra?.options = [(15, [0, 6] + Array("bad signature".utf8))]
      exchange(query, reply, &out)
      out.cover("edns.error", "type.A")
    },
    Recipe("refused", 20) { out in
      let query = query("outside.example", 1, &out)
      exchange(query, answer(query, code: 5), &out)
      out.cover("type.A")
    },
    Recipe("formerr", 2) { out in
      // An old server that does not know EDNS (RFC 6891 section 7).
      let query = query("old.\(zone)", 1, &out)
      var reply = answer(query, code: 1)
      reply.extra = nil
      exchange(query, reply, &out)
      out.cover("type.A")
    },
    Recipe("notimp", 1) { out in
      let query = query("old.\(zone)", 65280, &out)
      exchange(query, answer(query, code: 4), &out)
      out.cover("type.TYPE65280")
    },
    Recipe("badvers", 1) { out in
      var query = query("www.\(zone)", 1, &out)
      query.extra?.version = 1
      var reply = answer(query, code: 16)
      reply.extra?.version = 0
      exchange(query, reply, &out)
      out.cover("type.A")
    },
    Recipe("badcookie", 1) { out in
      var query = query("www.\(zone)", 1, &out)
      let cookie: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8]
      query.extra?.options = [(10, cookie)]
      var reply = answer(query, code: 23)
      reply.extra?.options = [(10, cookie + [9, 9, 9, 9, 9, 9, 9, 9])]
      exchange(query, reply, &out)
      query.id = UInt16(out.number(0..<65536))
      query.extra?.options = reply.extra!.options
      var second = answer(query, [address.record("www.\(zone)")])
      second.extra?.options = reply.extra!.options
      exchange(query, second, &out)
      out.cover("edns.cookie", "type.A")
    },
  ]

  private static let questions: [Recipe] = [
    Recipe("reverse4", 500) { out in
      let query = query("\(out.number(1..<255)).2.1.10.in-addr.arpa", 12, &out)
      let record = Record(name: query.questions[0].name, type: 12) { $0.name("client.\(zone)") }
      exchange(query, answer(query, [record]), &out)
      out.cover("type.PTR", "name.reverse4")
    },
    Recipe("reverse6", 60) { out in
      let digits = "20010db8" + String(repeating: "0", count: 23) + "a"
      let name = digits.reversed().map(String.init).joined(separator: ".") + ".ip6.arpa"
      let query = query(name, 12, &out)
      let record = Record(name: name, type: 12) { $0.name("client6.\(zone)") }
      exchange(query, answer(query, [record]), &out)
      out.cover("type.PTR", "name.reverse6")
    },
    Recipe("any", 5) { out in
      let query = query(zone, 255, &out)
      // RFC 8482 answers with one small record in place of the whole set.
      let record = Record(name: zone, type: 13) {
        $0.text("RFC8482")
        $0.text("")
      }
      exchange(query, answer(query, [record]), &out)
      out.cover("type.ANY")
    },
    Recipe("several", 900) { out in
      let query = query(host(&out), 1, &out)
      let records = (1...4).map { number in
        Record(name: query.questions[0].name, type: 1, ttl: 60) { $0.raw([198, 18, 0, UInt8(number)]) }
      }
      exchange(query, answer(query, records), &out)
      out.cover("answer.several", "type.A")
    },
    Recipe("alias", 1500) { out in
      let query = query(host(&out), 1, &out)
      let chain = [
        Record(name: query.questions[0].name, type: 5) { $0.name("edge.cdn.example") },
        Record(name: "edge.cdn.example", type: 5) { $0.name("pop1.cdn.example") },
        address.record("pop1.cdn.example"),
      ]
      exchange(query, answer(query, chain), &out)
      out.cover("answer.alias", "type.A")
    },
    Recipe("international", 10) { out in
      let query = query("xn--bcher-kva.\(zone)", 1, &out)
      exchange(query, answer(query, [address.record("xn--bcher-kva.\(zone)")]), &out)
      out.cover("name.international", "type.A")
    },
    Recipe("mixedcase", 100) { out in
      // Resolvers vary the case to make forged answers harder.
      let query = query("wWw.ExAMplE.tEsT", 1, &out)
      exchange(query, answer(query, [address.record("wWw.ExAMplE.tEsT")]), &out)
      out.cover("name.mixedcase", "type.A")
    },
    Recipe("root", 20) { out in
      var query = query("", 2, &out)
      query.flags = 0
      let records = ["a", "b"].map { letter in
        Record(name: "", type: 2, ttl: 518_400) { $0.name("\(letter).root-servers.example") }
      }
      exchange(query, answer(query, records, authoritative: true), &out)
      out.cover("name.root", "type.NS", "answer.several")
    },
    Recipe("referral", 60) { out in
      var query = query("www.child.\(zone)", 1, &out)
      query.flags = 0
      var reply = answer(
        query, authorities: [Record(name: "child.\(zone)", type: 2) { $0.name("ns1.child.\(zone)") }])
      reply.flags = Flag.answer
      reply.additional = [address.record("ns1.child.\(zone)")]
      exchange(query, reply, &out)
      out.cover("answer.referral", "type.A")
    },
    Recipe("authoritative", 100) { out in
      var query = query("www.\(zone)", 1, &out)
      query.flags = 0
      exchange(query, answer(query, [address.record("www.\(zone)")], authoritative: true), &out)
      out.cover("type.A")
    },
    Recipe("chaos", 1) { out in
      var query = query("version.bind", 16, &out)
      query.questions[0].recordClass = 3
      let record = Record(name: "version.bind", type: 16, recordClass: 3, ttl: 0) { $0.text("bench") }
      exchange(query, answer(query, [record]), &out)
      out.cover("class.CH", "type.TXT")
    },
  ]

  private static let extensions: [Recipe] = [
    Recipe("signed", 300) { out in
      var query = query("www.\(zone)", 1, &out)
      query.extra?.wantsSignatures = true
      var reply = answer(query, [address.record("www.\(zone)"), signature.record("www.\(zone)")])
      reply.flags |= Flag.authentic
      exchange(query, reply, &out)
      out.cover("edns.do", "signed.answer", "type.A", "type.RRSIG")
    },
    Recipe("options", 100) { out in
      var query = query("www.\(zone)", 1, &out)
      // Client subnet 10.1.2.0/24, name server identifier, and padding to 128 bytes.
      query.extra?.options = [(8, [0, 1, 24, 0, 10, 1, 2]), (3, [])]
      let padding = 128 - query.bytes.count - 4
      query.extra?.options.append((12, Array(repeating: 0, count: padding)))
      var reply = answer(query, [address.record("www.\(zone)")])
      reply.extra?.options = [(8, [0, 1, 24, 24, 10, 1, 2]), (3, Array("ns1".utf8))]
      exchange(query, reply, &out)
      out.cover("edns.subnet", "edns.nsid", "edns.padding", "type.A")
    },
    Recipe("no.edns", 200) { out in
      let query = query(host(&out), 1, &out, edns: false)
      exchange(query, answer(query, [address.record(query.questions[0].name)]), &out)
      out.cover("type.A")
    },
  ]

  /// An RFC 2136 update, whose first section names the zone.
  private static func update(_ name: String, _ code: UInt16, _ weight: UInt64) -> Recipe {
    Recipe(name, weight) { out in
      var query = query(zone, 6, &out, edns: false)
      query.flags = 0
      query.opcode = 5
      let client = "client\(out.number(0..<1000)).\(code == 10 ? "elsewhere.example" : zone)"
      // The prerequisite says that no record uses the name, or that an A record exists.
      query.answers = [
        Record(name: client, type: code == 8 ? 1 : 255, recordClass: code == 8 ? 255 : 254, ttl: 0) { _ in }
      ]
      query.authorities = [address.record(client)]
      var reply = answer(query, code: code)
      reply.flags = Flag.answer
      exchange(query, reply, &out)
      out.cover("opcode.UPDATE", "type.SOA")
    }
  }

  private static let zoneChanges: [Recipe] = [
    update("update", 0, 100), update("update.yxdomain", 6, 5), update("update.yxrrset", 7, 2),
    update("update.nxrrset", 8, 2), update("update.notauth", 9, 2), update("update.notzone", 10, 1),
    Recipe("notify", 20) { out in
      var query = query(zone, 6, &out, edns: false)
      query.flags = Flag.authoritative
      query.opcode = 4
      query.answers = [soa.record(zone)]
      exchange(query, answer(query, authoritative: true), &out)
      out.cover("opcode.NOTIFY", "type.SOA")
    },
  ]

  // MARK: Cases for one transport

  private static let datagramOnly: [Recipe] = [
    Recipe("pair", 3000) { out in
      // A client asks for both address families at once from one port.
      let name = host(&out)
      let first = query(name, 1, &out)
      var second = query(name, 28, &out)
      if second.id == first.id { second.id &+= 1 }
      let records = [address.record(name), kinds.first { $0.name == "AAAA" }!.record(name)]
      let replies = [
        answer(first, [records[0]] + (out.fit == nil ? [] : filler(records[0], out.downSize(), &out))),
        answer(second, [records[1]] + (out.fit == nil ? [] : filler(records[1], out.downSize(), &out))),
      ]
      send(first, &out)
      send(second, &out)
      for reply in replies { send(reply, &out) }
      expect(first, replies[0], &out)
      expect(second, replies[1], &out)
      out.cover("query.pair", "type.A", "type.AAAA")
    },
    Recipe("retry", 60) { out in
      let query = query(host(&out), 1, &out)
      send(query, &out)
      send(query, &out, pause: 2_000_000)
      let reply = answer(query, [address.record(query.questions[0].name)])
      send(reply, &out)
      expect(query, reply, &out)
      out.cover("query.retry", "type.A")
    },
    Recipe("unanswered", 60, ends: true) { out in
      let query = query(host(&out), 1, &out)
      send(query, &out)
      send(query, &out, pause: 2_000_000)
      expect(query, nil, &out)
      out.cover("query.unanswered", "query.retry", "type.A")
    },
    Recipe("truncated", 60) { out in
      let query = query("large.\(zone)", 16, &out)
      var reply = answer(query)
      reply.flags |= Flag.truncated
      exchange(query, reply, &out)
      out.cover("flag.TC", "type.TXT")

      let records = (0..<30).map { number in
        Record(name: "large.\(zone)", type: 16) {
          $0.text("record \(number) " + String(repeating: "x", count: 100))
        }
      }
      let full = answer(query, records)
      var retry = Conversation(.tcp, serverPort: 53)
      retry.messages = [
        Message(fromServer: false, framed(query, tcp: true)),
        Message(fromServer: true, framed(full, tcp: true), pause: 200),
      ]
      retry.transactions = [
        ExpectedTransaction(
          "dns", request: "TXT large.\(zone)", response: "NOERROR, 30 answer(s)", .ok)
      ]
      retry.behaviours = ["truncated.retry"]
      out.followUps.append(.init(message: out.lastMessage, conversation: retry))
    },
  ]

  private static let streamOnly: [Recipe] = [
    Recipe("reordered", 200) { out in
      // Both queries leave together. The second is answered from the cache.
      let first = query(host(&out), 1, &out)
      var second = query(host(&out), 1, &out)
      if second.id == first.id { second.id &+= 1 }
      let replies = [first, second].map { answer($0, [address.record($0.questions[0].name)]) }
      send(first, &out)
      send(second, &out)
      send(replies[1], &out)
      send(replies[0], &out, pause: 5000)
      expect(first, replies[0], &out)
      expect(second, replies[1], &out)
      out.cover("stream.pipelining", "stream.reordered", "type.A")
    },
    Recipe("split", 50) { out in
      // Some servers send the length and the message separately.
      let query = query(host(&out), 1, &out)
      exchange(query, answer(query, [address.record(query.questions[0].name)]), &out)
      out.conversation.messages[out.conversation.messages.count - 1].segments = [2]
      out.cover("stream.split", "type.A")
    },
    Recipe("keepalive", 50) { out in
      var query = query(host(&out), 1, &out)
      query.extra?.options = [(11, [])]
      var reply = answer(query, [address.record(query.questions[0].name)])
      // Ten seconds in units of 100 ms.
      reply.extra?.options = [(11, [0, 100])]
      exchange(query, reply, &out)
      out.cover("edns.keepalive", "type.A")
    },
    Recipe("axfr", 20) { out in
      var query = query(zone, 252, &out, edns: false)
      query.flags = 0
      let hosts = (0..<200).map { address.record("node\($0).\(zone)") }
      let groups = [
        [soa.record(zone)] + hosts[..<100], Array(hosts[100...]), [soa.record(zone)],
      ]
      send(query, &out)
      let replies = groups.map { answer(query, $0, authoritative: true) }
      for reply in replies { send(reply, &out) }
      expect(query, replies[0], &out)
      out.cover("type.AXFR", "answer.several")
    },
    Recipe("ixfr", 20) { out in
      var query = query(zone, 251, &out, edns: false)
      query.flags = 0
      func serial(_ value: UInt32) -> Record {
        Record(name: zone, type: 6) { wire in
          wire.name("ns1.\(zone)")
          wire.name("hostmaster.\(zone)")
          for value: UInt32 in [value, 7200, 900, 1_209_600, 300] { wire.u32(value) }
        }
      }
      query.authorities = [serial(1)]
      let replies = [
        [serial(2), serial(1), address.record("removed.\(zone)")],
        [serial(2), address.record("added.\(zone)"), serial(2)],
      ].map { answer(query, $0, authoritative: true) }
      send(query, &out)
      for reply in replies { send(reply, &out) }
      expect(query, replies[0], &out)
      out.cover("type.IXFR", "answer.several")
    },
  ]
}

/// Numbers for the names that expected DNS transactions use.
public enum DNSRegistry {
  public static func typeNumber(_ name: String) -> UInt16? {
    ["PTR": 12, "IXFR": 251, "AXFR": 252, "ANY": 255][name]
      ?? DNSModel.typeNumber(name)
  }
  public static func codeNumber(_ name: String) -> UInt16? { DNSModel.codeNumber(name) }
}
