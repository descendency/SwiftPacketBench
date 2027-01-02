import Foundation
import PacketCraft

/// The names, datagrams and sessions of NetBIOS, by RFC 1001 and RFC 1002.
enum NetBIOS {
  /// A name of up to 15 characters with the byte behind it, as it is in a list.
  static func plain(_ name: String, _ suffix: UInt8) -> [UInt8] {
    Array(name.utf8) + [UInt8](repeating: 0x20, count: 15 - name.utf8.count) + [suffix]
  }
  /// The name as a label with a letter for each half of a byte.
  static func encoded(_ name: String, _ suffix: UInt8) -> [UInt8] {
    // The name for every host is filled up with zeros.
    let bytes = name == "*" ? [0x2A] + [UInt8](repeating: 0, count: 15) : plain(name, suffix)
    return [32] + bytes.flatMap { [0x41 + $0 >> 4, 0x41 + $0 & 15] } + [0]
  }
  /// `FILES<20>`.
  static func text(_ name: String, _ suffix: UInt8) -> String {
    let hex = String(suffix, radix: 16)
    return "\(name)<\(hex.count < 2 ? "0" : "")\(hex)>"
  }
  static func address(_ text: String) -> [UInt8] { text.split(separator: ".").compactMap { UInt8($0) } }

  static let hosts = ["FILES", "PRINT1", "DC01", "ACCOUNTING-PC", "HOST-00042"]
}

/// The name service on UDP port 137, with hosts that ask a server of names.
struct NetBIOSNameModel: ProtocolModel {
  let name = "netbios-ns"
  let port: UInt16 = 137
  let transport = Conversation.Transport.udp
  let hasFixedClientPort = true
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "RFC 1002 4.2.12 and 4.2.13": "query.positive query.several-addresses query.group",
    "RFC 1002 4.2.14": "query.negative", "RFC 1002 4.2.16": "registration.delayed",
    "RFC 1002 4.2.2 to 4.2.6": "registration.accepted registration.active registration.refused",
    "RFC 1002 4.2.4": "refresh.accepted", "RFC 1002 4.2.9 to 4.2.11": "release.accepted",
    "RFC 1002 4.2.17 and 4.2.18": "status.names status.hardware status.groups",
    "RFC 1002 4.2.1.2": "node.B node.P node.M node.H", "RFC 1002 5.1": "query.repeated query.unanswered",
    "RFC 1001 15.1": "query.broadcast",
  ])

  private static func start(_ out: inout ConversationBuilder) { out.conversation.clientPort = 137 }

  private static func question(_ id: UInt16, _ flags: UInt16, _ name: [UInt8], type: UInt16 = 32, extra: [UInt8] = []) -> Content {
    Content(be(id) + be(flags) + be(1 as UInt16) + [0, 0, 0, 0] + be(extra.isEmpty ? 0 : 1 as UInt16) + name + be(type) + be(1 as UInt16) + extra)
  }
  private static func answer(_ id: UInt16, _ flags: UInt16, _ name: [UInt8], type: UInt16 = 32, seconds: UInt32 = 300_000, _ data: [UInt8]) -> Content {
    Content(
      be(id) + be(flags) + be(0 as UInt16) + be(1 as UInt16) + [0, 0, 0, 0] + name + be(type) + be(1 as UInt16) + be(seconds)
        + be(UInt16(data.count)) + data)
  }
  private static func expect(_ out: inout ConversationBuilder, _ request: String, _ response: String?) {
    let outcome: ExpectedTransaction.Outcome = response == nil ? .unanswered : response!.hasPrefix("NOERROR") ? .ok : .error
    out.expect(ExpectedTransaction("dns", request: request, response: response, outcome))
  }
  private static func number(_ out: inout ConversationBuilder) -> UInt16 { UInt16(out.number(0..<0x10000)) }

  private static let nodes: [(String, UInt16)] = [("B", 0), ("P", 0x2000), ("M", 0x4000), ("H", 0x6000)]

  /// A change that a host asks the server for: its opcode, and the one of the answer.
  private static func change(_ out: inout ConversationBuilder, _ code: UInt16, answer replyCode: UInt16, _ result: UInt16, waits: Bool = false) {
    let (id, host) = (number(&out), out.pick(NetBIOS.hosts))
    let name = NetBIOS.encoded(host, 0)
    let node = out.pick(nodes)
    let data = be(node.1) + NetBIOS.address(out.client)
    let flags = code << 11 | (code == 5 ? 0x100 : 0)
    // The record points back to the name in the question.
    let record = [0xC0, 12] + be(32 as UInt16) + be(1 as UInt16) + be(code == 6 ? 0 : 300_000 as UInt32) + be(6 as UInt16) + data
    out.client(question(id, flags, name, extra: record), pause: 20_000)
    if waits {
      out.server(answer(id, 0xBC00, name, seconds: 5, be(flags)), pause: 1_000)
      out.cover("registration.delayed")
    }
    let bits: UInt16 = code == 6 ? 0x8400 : 0x8580
    out.server(answer(id, bits | replyCode << 11 | result, name, seconds: code == 6 ? 0 : 300_000, data), pause: waits ? 1_500_000 : 1_000)
    let status = [0: "NOERROR", 5: "REFUSED", 6: "YXDOMAIN"][result]!
    expect(&out, "NB \(NetBIOS.text(host, 0))", "\(status), 1 answer(s)")
    out.cover("node.\(node.0)")
  }

  private static func query(
    _ out: inout ConversationBuilder, _ suffix: UInt8, _ addresses: [[UInt8]], isGroup: Bool = false, copies: Int = 1
  ) {
    let (id, host) = (number(&out), isGroup ? "WORKGROUP" : out.pick(NetBIOS.hosts))
    let name = NetBIOS.encoded(host, suffix)
    for copy in 0..<copies { out.client(question(id, 0x0100, name), pause: copy == 0 ? 30_000 : 1_500_000) }
    let node = out.pick(nodes)
    out.server(answer(id, 0x8580, name, addresses.flatMap { be(node.1 | (isGroup ? 0x8000 : 0)) + $0 }))
    expect(&out, "NB \(NetBIOS.text(host, suffix))", "NOERROR, \(addresses.count) answer(s)")
    out.cover("query.positive", "node.\(node.0)")
  }

  private static let recipes: [Recipe] = [
    Recipe("query", 400) { out in
      start(&out)
      for _ in 0..<out.exchanges() { query(&out, 0x20, [[10, 1, 0, UInt8(out.number(1..<255))]]) }
    },
    Recipe("query.domain", 100) { out in
      start(&out)
      query(&out, 0x1C, [[10, 1, 0, 2], [10, 1, 0, 3], [10, 1, 0, 4]], isGroup: true)
      out.cover("query.group", "query.several-addresses")
    },
    Recipe("query.negative", 200) { out in
      start(&out)
      let (id, host) = (number(&out), out.pick(["WPAD", "OLDSERVER", "ISATAP"]))
      let name = NetBIOS.encoded(host, 0)
      out.client(question(id, 0x0100, name))
      out.server(answer(id, 0x8583, name, type: 10, seconds: 0, []))
      expect(&out, "NB \(NetBIOS.text(host, 0))", "NXDOMAIN, 0 answer(s)")
      out.cover("query.negative")
    },
    Recipe("query.repeated", 40) { out in
      start(&out)
      query(&out, 0x20, [[10, 1, 0, 9]], copies: 2)
      out.cover("query.repeated")
    },
    Recipe("query.unanswered", 60) { out in
      start(&out)
      let id = number(&out)
      for copy in 0..<3 { out.client(question(id, 0x0100, NetBIOS.encoded("OLDSERVER", 0x20)), pause: copy == 0 ? 0 : 1_500_000) }
      expect(&out, "NB OLDSERVER<20>", nil)
      out.cover("query.unanswered", "query.repeated")
    },
    Recipe("status", 150) { out in
      start(&out)
      let (id, host) = (number(&out), out.pick(NetBIOS.hosts))
      let any = NetBIOS.encoded("*", 0)
      out.client(question(id, 0, any, type: 33))
      let names: [([UInt8], UInt16)] = [
        (NetBIOS.plain(host, 0), 0x0400), (NetBIOS.plain("WORKGROUP", 0), 0x8400), (NetBIOS.plain(host, 0x20), 0x0400),
      ]
      let hardware: [UInt8] = [0x02, 0x50, 0x56] + out.rng.bytes(3)
      let statistics = hardware + [UInt8](repeating: 0, count: 40)
      out.server(answer(id, 0x8400, any, type: 33, seconds: 0, [UInt8(names.count)] + names.flatMap { $0.0 + be($0.1) } + statistics))
      expect(&out, "NBSTAT *<00>", "NOERROR, 3 answer(s)")
      out.cover("status.names", "status.hardware", "status.groups")
    },
    Recipe("registration", 150) { out in
      start(&out)
      change(&out, 5, answer: 5, 0)
      out.cover("registration.accepted")
    },
    Recipe("registration.delayed", 20) { out in
      start(&out)
      change(&out, 5, answer: 5, 0, waits: true)
      out.cover("registration.accepted")
    },
    Recipe("registration.active", 20) { out in
      // Another host has the name.
      start(&out)
      change(&out, 5, answer: 5, 6)
      out.cover("registration.active")
    },
    Recipe("registration.refused", 10) { out in
      start(&out)
      change(&out, 5, answer: 5, 5)
      out.cover("registration.refused")
    },
    Recipe("refresh", 60) { out in
      start(&out)
      change(&out, 8, answer: 5, 0)
      out.cover("refresh.accepted")
    },
    Recipe("release", 40) { out in
      start(&out)
      change(&out, 6, answer: 6, 0)
      out.cover("release.accepted")
    },
  ]
}

/// The datagram service on UDP port 138, which carries what Windows tells about its networks.
struct NetBIOSDatagramModel: ProtocolModel {
  let name = "netbios-dgm"
  let port: UInt16 = 138
  let transport = Conversation.Transport.udp
  let hasFixedClientPort = true
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "RFC 1002 4.4": "datagram.unique datagram.group datagram.broadcast datagram.error datagram.fragments",
    "MS-MAIL 2.2.1": "mailslot.browse mailslot.other",
    "MS-BRWS 2.2":
      "browser.host-announcement browser.announcement-request browser.election browser.backup-list-request "
      + "browser.backup-list browser.become-backup browser.domain-announcement browser.master-announcement "
      + "browser.local-master-announcement",
  ])

  private typealias Name = (name: String, suffix: UInt8)
  private static let workgroup: Name = ("WORKGROUP", 0x1D)

  /// A message to a mailslot, as a transaction of SMB 1.
  private static func mailslot(_ name: String, _ data: [UInt8]) -> [UInt8] {
    let path = Array("\\MAILSLOT\\\(name)\0".utf8)
    let header: [UInt8] = [0xFF, 0x53, 0x4D, 0x42, 0x25] + [UInt8](repeating: 0, count: 27)
    let start = UInt16(header.count + 1 + 34 + 2 + path.count)
    let words: [UInt8] =
      le(0 as UInt16) + le(UInt16(data.count)) + le(0 as UInt16) + le(0 as UInt16) + [0, 0] + le(0 as UInt16) + le(1000 as UInt32)
      + le(0 as UInt16) + le(0 as UInt16) + le(0 as UInt16) + le(UInt16(data.count)) + le(start) + [3, 0] + le(1 as UInt16)
      + le(1 as UInt16) + le(2 as UInt16)
    return header + [UInt8(words.count / 2)] + words + le(UInt16(path.count + data.count)) + path + data
  }

  private static func send(
    _ out: inout ConversationBuilder, type: UInt8 = 0x11, _ from: Name, _ to: Name, _ content: [UInt8], pause: UInt64 = 0
  ) {
    out.conversation.clientPort = 138
    let body = NetBIOS.encoded(from.name, from.suffix) + NetBIOS.encoded(to.name, to.suffix) + content
    let head = [type, 0x0A] + be(UInt16(out.number(1..<0x10000))) + NetBIOS.address(out.client) + be(138 as UInt16)
    out.client(Content(head + be(UInt16(body.count)) + [0, 0] + body), pause: pause)
    let (kind, request) = [0x10: ("unique", "DATAGRAM"), 0x11: ("group", "GROUP_DATAGRAM"), 0x12: ("broadcast", "BROADCAST")][type]!
    out.expect(
      ExpectedTransaction(
        "netbios", request: "\(request) \(NetBIOS.text(to.name, to.suffix))", .ok,
        fields: ["source": NetBIOS.text(from.name, from.suffix), "destination": NetBIOS.text(to.name, to.suffix)]))
    out.cover("datagram.\(kind)")
  }

  private static func browse(
    _ name: String, _ weight: UInt64, type: UInt8 = 0x11, from: UInt8 = 0, to: Name = workgroup,
    _ message: @escaping @Sendable (inout ConversationBuilder, String) -> [UInt8]
  ) -> Recipe {
    Recipe(name, weight) { out in
      for _ in 0..<out.exchanges() {
        let host = out.pick(NetBIOS.hosts)
        send(&out, type: type, (host, from), to, mailslot("BROWSE", message(&out, host)), pause: out.pause())
      }
      out.cover("browser.\(name)", "mailslot.browse")
    }
  }

  private static func announcement(_ code: UInt8, _ name: String, _ kind: UInt32, _ comment: String) -> [UInt8] {
    [code, 0] + le(720_000 as UInt32) + Array(name.utf8) + [UInt8](repeating: 0, count: 16 - name.utf8.count) + [10, 0] + le(kind)
      + [15, 1, 0x55, 0xAA] + Array("\(comment)\0".utf8)
  }

  private static let recipes: [Recipe] = [
    browse("host-announcement", 400) { _, host in announcement(1, host, 0x9003, "") },
    browse("local-master-announcement", 100, to: ("WORKGROUP", 0x1E)) { _, host in announcement(15, host, 0x41003, "File server") },
    browse("domain-announcement", 60) { _, host in announcement(12, "WORKGROUP", 0x8000_1000, host) },
    browse("announcement-request", 60) { _, host in [2, 0] + Array("\(host)\0".utf8) },
    browse("election", 40, to: ("WORKGROUP", 0x1E)) { out, host in
      [8, 1] + le(0x2001_0F03 as UInt32) + le(UInt32(out.number(0..<1_000_000))) + [0, 0, 0, 0] + Array("\(host)\0".utf8)
    },
    browse("backup-list-request", 30) { _, _ in [9, 4] + le(1 as UInt32) },
    browse("backup-list", 30, type: 0x10, to: ("ACCOUNTING-PC", 0)) { _, _ in [10, 2] + le(1 as UInt32) + Array("FILES\0DC01\0".utf8) },
    browse("become-backup", 10) { _, host in [11] + Array("\(host)\0".utf8) },
    browse("master-announcement", 10, type: 0x10, to: ("DC01", 0x1B)) { _, host in [13] + Array("\(host)\0".utf8) },
    Recipe("logon", 40) { out in
      // A domain controller is looked for through another mailslot.
      let host = out.pick(NetBIOS.hosts)
      let message = [7, 0] + Array("\(host)\0\\MAILSLOT\\NET\\GETDC042\0".utf8) + wide("\(host)\0") + le(1 as UInt32) + [0xFF, 0xFF, 0xFF, 0xFF]
      send(&out, (host, 0), ("EXAMPLE", 0x1C), mailslot("NET\\NETLOGON", message))
      out.cover("mailslot.other")
    },
    Recipe("message", 10) { out in
      send(&out, type: 0x12, ("DC01", 3), ("*", 0), Array("Shutdown at noon".utf8))
    },
  ]
}

/// The session service on TCP port 139, with SMB inside.
struct NetBIOSSessionModel: ProtocolModel {
  let name = "netbios-ssn"
  let port: UInt16 = 139
  let transport = Conversation.Transport.tcp
  /// NetBIOS has only IPv4.
  let hasFixedClientPort = true
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "RFC 1002 4.3.2 and 4.3.3": "session.accepted", "RFC 1002 4.3.5": "session.redirected",
    "RFC 1002 4.3.4": "refused.0x80 refused.0x81 refused.0x82 refused.0x83 refused.0x8f",
    "RFC 1002 4.3.7": "session.keep-alive", "RFC 1002 5.3": "session.unanswered", "MS-SMB2 2.1": "content.smb",
  ])

  private static func ask(_ out: inout ConversationBuilder, _ host: String, _ reply: [UInt8]?, _ response: String?, _ isRefused: Bool = false) {
    let body = NetBIOS.encoded(host, 0x20) + NetBIOS.encoded("ACCOUNTING-PC", 0)
    out.client(Content([0x81, 0] + be(UInt16(body.count)) + body))
    if let reply { out.server(Content(reply), pause: 1_000) }
    out.expect(
      ExpectedTransaction(
        "netbios", request: "SESSION \(NetBIOS.text(host, 0x20))", response: response, response == nil ? .unanswered : isRefused ? .error : .ok,
        fields: ["source": "ACCOUNTING-PC<00>", "destination": NetBIOS.text(host, 0x20)]))
  }

  private static func refusal(_ code: UInt8, _ weight: UInt64, _ reason: String) -> Recipe {
    Recipe("refused.0x\(String(code, radix: 16))", weight) { out in
      ask(&out, out.pick(NetBIOS.hosts), [0x83, 0, 0, 1, code], "refused: \(reason)", true)
      out.cover("refused.0x\(String(code, radix: 16))")
      out.conversation.ending = .closedByServer
    }
  }

  /// A whole connection of SMB behind the start of the session.
  private static func smb(_ name: String, _ weight: UInt64, keepsAlive: Bool = false) -> Recipe {
    Recipe("smb.\(name)", weight) { out in
      ask(&out, out.pick(["FILES", "*SMBSERVER"]), [0x82, 0, 0, 0], "accepted")
      if keepsAlive {
        out.client(Content([0x85, 0, 0, 0]), pause: 500_000)
        out.cover("session.keep-alive")
      }
      let model = SMBModel()
      let behaviours = out.conversation.behaviours
      try model.build(model.cases.firstIndex { $0.name == name }!, &out)
      out.conversation.behaviours = behaviours.union(["session.accepted", "content.smb"])
    }
  }

  private static let recipes: [Recipe] = [
    smb("read", 200), smb("read.2.1", 100), smb("browse", 100, keepsAlive: true), smb("kerberos", 60), smb("denied", 30),
    refusal(0x80, 10, "not listening on called name"), refusal(0x81, 5, "not listening for calling name"),
    refusal(0x82, 30, "called name not present"), refusal(0x83, 5, "insufficient resources"), refusal(0x8F, 5, "unspecified error"),
    Recipe("redirected", 5) { out in
      ask(&out, "FILES", [0x84, 0, 0, 6, 10, 1, 0, 7] + be(1139 as UInt16), "redirected to 10.1.0.7:1139")
      out.cover("session.redirected")
    },
    Recipe("unanswered", 10) { out in
      ask(&out, "OLDSERVER", nil, nil)
      out.cover("session.unanswered")
      out.conversation.ending = .reset
    },
  ]
}
