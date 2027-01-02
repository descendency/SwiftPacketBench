import Foundation

/// Writes the forms of XDR (RFC 4506): words of four bytes, and bytes with their length.
struct XDRWriter: Sendable {
  var bytes: [UInt8] = []

  init() {}
  init(_ words: UInt32...) { for word in words { bytes += be(word) } }

  static func + (a: XDRWriter, b: XDRWriter) -> XDRWriter {
    var sum = a
    sum.bytes += b.bytes
    return sum
  }
  func word(_ values: UInt32...) -> XDRWriter { adding(values.flatMap { be($0) }) }
  func long(_ values: UInt64...) -> XDRWriter { adding(values.flatMap { be($0) }) }
  func flag(_ value: Bool) -> XDRWriter { word(value ? 1 : 0) }
  func text(_ value: String) -> XDRWriter { opaque(Array(value.utf8)) }
  func opaque(_ value: [UInt8]) -> XDRWriter { word(UInt32(value.count)).fixed(value) }
  func fixed(_ value: [UInt8]) -> XDRWriter { adding(value + Array(repeating: 0, count: (4 - value.count % 4) % 4)) }
  private func adding(_ more: [UInt8]) -> XDRWriter {
    var copy = self
    copy.bytes += more
    return copy
  }
}

/// The calls and replies of one connection of ONC RPC.
struct RPCDialogue {
  enum Login { case none, system, signed(service: UInt32) }
  /// What the server answers.
  enum Answer {
    case results(XDRWriter)
    /// The server takes the call and does not run it: 1, 2 with its versions, 3, 4 or 5.
    case failure(UInt32, String)
    case mismatch(UInt32, UInt32)
    case denied(UInt32, String)
    case otherRPC
    case none
  }

  var out: ConversationBuilder
  let isStream: Bool
  var login = Login.system
  private var number: UInt32
  private var sequence: UInt32 = 0
  private let context: [UInt8]
  /// Replies that are sent later, to be out of order.
  private var held: [Content] = []
  var holds = false
  /// Splits the next message into parts.
  var parts = 1

  init(_ out: ConversationBuilder, isStream: Bool) {
    self.out = out
    self.isStream = isStream
    number = UInt32(truncatingIfNeeded: self.out.rng.next())
    context = self.out.rng.bytes(16)
  }

  /// A message, with its record mark on a stream.
  private mutating func framed(_ bytes: [UInt8], parts: Int = 1) -> Content {
    guard isStream else {
      if bytes.count > 1_472 { out.cover("message.fragments") }
      return Content(bytes)
    }
    var content = Content()
    let size = (bytes.count / parts + 3) / 4 * 4
    for part in 0..<parts {
      let end = part == parts - 1 ? bytes.count : (part + 1) * size
      let piece = bytes[part * size..<end]
      content.append(be(UInt32(piece.count) | (part == parts - 1 ? 1 << 31 : 0)))
      content.append(piece)
    }
    return content
  }

  private func signed(_ body: XDRWriter, _ service: UInt32) -> XDRWriter {
    let content = XDRWriter(sequence) + body
    let sum: [UInt8] = [4, 4, 4, 0xff, 0xff, 0xff, 0xff, 0xff] + Array(repeating: 0x2A, count: 20)
    switch service {
    case 2: return XDRWriter().opaque(content.bytes).opaque(sum)
    case 3: return XDRWriter().opaque(Array(content.bytes.reversed().map { $0 ^ 0x5C }) + sum)
    default: return body
    }
  }

  /// A credential and a verifier.
  private func proof(procedure: UInt32 = 0) -> XDRWriter {
    switch login {
    case .none: return XDRWriter(0, 0, 0, 0)
    case .system:
      let content = XDRWriter(77).text("desk1").word(1000, 100, 2, 4, 24)
      return XDRWriter(1).opaque(content.bytes).word(0, 0)
    case .signed(let service):
      let content = XDRWriter(1, procedure, sequence, service).opaque(procedure == 1 ? [] : context)
      let sum: [UInt8] = procedure == 1 ? [] : Array(repeating: 0x3B, count: 28)
      return XDRWriter(6).opaque(content.bytes).word(procedure == 1 ? 0 : 6).opaque(sum)
    }
  }

  /// A call with its answer, and the transaction that a monitor should report.
  mutating func ask(
    _ kind: String, _ program: UInt32, _ version: UInt32, _ procedure: UInt32, _ text: String, _ arguments: XDRWriter,
    _ answer: Answer, says response: String? = nil, isError: Bool = false, repeats: Int = 0, pause: UInt64 = 300,
    setup: UInt32 = 0, _ fields: [String: String?] = [:]
  ) {
    number &+= 1
    sequence += 1
    var isProtected = false
    var body = arguments
    if case .signed(let service) = login, setup == 0 {
      body = signed(arguments, service)
      isProtected = service == 3
    }
    let call = XDRWriter(number, 0, 2, program, version, procedure) + proof(procedure: setup) + body
    let message = framed(call.bytes, parts: parts)
    if parts > 1 { out.cover("record.parts") }
    out.client(message)
    for _ in 0..<repeats {
      out.client(message, pause: 1_100_000)
      out.cover("call.repeated")
    }

    var (outcome, said): (ExpectedTransaction.Outcome, String?) = (.error, nil)
    var reply = XDRWriter(number, 1)
    let hasVerifier: Bool
    if case .signed = login { hasVerifier = true } else { hasVerifier = false }
    let accepted = hasVerifier ? XDRWriter(0, 6).opaque(Array(repeating: 0x3C, count: 28)) : XDRWriter(0, 0, 0)
    switch answer {
    case .results(let results):
      (outcome, said) = (isError ? .error : .ok, response ?? "OK")
      var body = results
      if case .signed(let service) = login, setup == 0 { body = signed(results, service) }
      // A monitor without the key sees only that the call was answered.
      if isProtected { (outcome, said) = (.ok, "OK") }
      reply = reply + accepted.word(0) + body
    case .failure(let code, let name):
      said = name
      reply = reply + accepted.word(code)
      out.cover("reply.\(name)")
    case .mismatch(let low, let high):
      said = "PROG_MISMATCH \(low)-\(high)"
      reply = reply + accepted.word(2, low, high)
      out.cover("reply.PROG_MISMATCH")
    case .denied(let code, let name):
      said = name
      reply = reply.word(1, 1, code)
      out.cover("reply.\(name)")
    case .otherRPC:
      said = "RPC_MISMATCH 2-2"
      reply = reply.word(1, 0, 2, 2)
      out.cover("reply.RPC_MISMATCH")
    case .none:
      outcome = .unanswered
      out.cover("call.unanswered")
    }
    if outcome != .unanswered {
      let message = framed(reply.bytes, parts: parts)
      if holds { held.append(message) } else { out.server(message, pause: pause) }
    }
    parts = 1

    var fields = fields
    fields["version"] = String(version)
    switch login {
    case .system: (fields["user"], fields["host"]) = ("1000", "desk1")
    default: break
    }
    out.cover("credential.\(isSigned ? "gss" : hasName ? "sys" : "none")")
    if isProtected { fields["path"] = nil as String? }
    out.expect(
      ExpectedTransaction(
        kind, request: isProtected ? String(text.prefix { $0 != " " }) : text, response: said, outcome, fields: details(fields)))
  }

  /// A call without arguments.
  mutating func ask(
    _ kind: String, _ program: UInt32, _ version: UInt32, _ procedure: UInt32, _ text: String, _ answer: Answer
  ) {
    ask(kind, program, version, procedure, text, XDRWriter(), answer)
  }

  private var isSigned: Bool { if case .signed = login { true } else { false } }
  private var hasName: Bool { if case .system = login { true } else { false } }

  /// Sends the replies that were held back, the last one first.
  mutating func release() {
    holds = false
    out.server(held.reversed().reduce(Content()) { $0 + $1 }, pause: 2_000)
    held = []
    out.cover("call.outstanding")
  }

  /// Sets up or ends a context of Kerberos.
  mutating func setUp(_ kind: String, _ program: UInt32, _ version: UInt32, service: UInt32, ends: Bool = false) {
    login = .signed(service: service)
    if ends {
      ask(kind, program, version, 0, "RPCSEC_GSS_DESTROY", XDRWriter(), .results(XDRWriter()), setup: 3)
      out.cover("gss.destroy")
    } else {
      let token: [UInt8] = [0x60, 0x82, 2, 4] + out.rng.bytes(516)
      let answer: [UInt8] = [0x60, 0x81, 0x99] + out.rng.bytes(153)
      ask(
        kind, program, version, 0, "RPCSEC_GSS_INIT", XDRWriter().opaque(token),
        .results(XDRWriter().opaque(context).word(0, 0, 128).opaque(answer)), setup: 1)
      out.cover("gss.init", ["", "gss.none", "gss.integrity", "gss.privacy"][Int(service)])
    }
  }
}

private let messageBehaviours: [(String, String)] = [
  (
    "RFC 5531",
    "credential.none credential.sys reply.PROG_UNAVAIL reply.PROG_MISMATCH reply.PROC_UNAVAIL reply.GARBAGE_ARGS reply.SYSTEM_ERR "
      + "reply.AUTH_TOOWEAK call.unanswered"
  ),
]
private func behaviours(_ groups: (String, String)...) -> [Behaviour] {
  (messageBehaviours + groups).flatMap { source, names in
    names.split(separator: " ").map { Behaviour(name: String($0), source: source) }
  }
}

extension RPCDialogue {
  /// The errors that every program can answer with. The server knows the versions from 2 to `last`.
  static func failures(last: UInt32) -> [(name: String, weight: UInt64, answer: Answer)] {
    [
      ("PROG_UNAVAIL", 10, .failure(1, "PROG_UNAVAIL")), ("PROG_MISMATCH", 10, .mismatch(2, last)),
      ("PROC_UNAVAIL", 5, .failure(3, "PROC_UNAVAIL")), ("GARBAGE_ARGS", 3, .failure(4, "GARBAGE_ARGS")),
      ("SYSTEM_ERR", 3, .failure(5, "SYSTEM_ERR")), ("AUTH_TOOWEAK", 10, .denied(5, "AUTH_TOOWEAK")),
    ]
  }
}

/// The port mapper and rpcbind, which tell where the services of a host are.
struct PortMapperModel: ProtocolModel {
  let transport: Conversation.Transport
  let port: UInt16 = 111
  var name: String { transport == .udp ? "portmapper" : "portmapper-tcp" }
  var cases: [ProtocolCase] { recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try recipes[index].build(&out) }

  init(transport: Conversation.Transport = .udp) { self.transport = transport }

  var behaviours: [Behaviour] {
    FlowCraft.behaviours(
      ("RFC 1833 section 3", "v2.NULL v2.SET v2.UNSET v2.GETPORT v2.DUMP v2.CALLIT lookup.missing lookup.followed registration.refused"),
      (
        "RFC 1833 section 2",
        "v3.SET v3.UNSET v3.GETADDR v3.DUMP v3.CALLIT v3.GETTIME v3.UADDR2TADDR v3.TADDR2UADDR "
          + "v4.GETADDR v4.GETVERSADDR v4.BCAST v4.INDIRECT v4.GETADDRLIST v4.GETSTAT"
      ), transport == .udp ? ("RFC 5531 section 8", "call.repeated") : ("RFC 5531 section 11", "record.parts"))
  }

  private static let program: UInt32 = 100_000
  static let programs: [String: UInt32] = [
    "portmapper": 100_000, "nfs": 100_003, "mountd": 100_005, "nlockmgr": 100_021, "status": 100_024, "rquotad": 100_011,
    "sadmind": 100_232, "ypserv": 100_004,
  ]

  /// A call of one version, whose name is a behaviour.
  private static func ask(
    _ rpc: inout RPCDialogue, _ version: UInt32, _ procedure: UInt32, _ name: String, _ text: String,
    _ arguments: XDRWriter, _ answer: RPCDialogue.Answer, says: String? = nil, isError: Bool = false,
    repeats: Int = 0, about service: String? = nil
  ) {
    rpc.ask(
      "portmapper", program, version, procedure, text.isEmpty ? name : "\(name) \(text)", arguments, answer, says: says,
      isError: isError, repeats: repeats, ["program": service])
    if case .results = answer { rpc.out.cover("v\(version).\(name)") }
  }

  private static func ask(
    _ rpc: inout RPCDialogue, _ version: UInt32, _ procedure: UInt32, _ name: String, _ answer: RPCDialogue.Answer, says: String? = nil
  ) {
    ask(&rpc, version, procedure, name, "", XDRWriter(), answer, says: says)
  }

  /// A lookup in version 2, with port 0 for a service that is not there.
  private static func find(_ rpc: inout RPCDialogue, _ service: String, _ version: UInt32, tcp: Bool, port: UInt16?) {
    let arguments = XDRWriter(programs[service]!, version, tcp ? 6 : 17, 0)
    ask(
      &rpc, 2, 3, "GETPORT", "\(service) v\(version) \(tcp ? "tcp" : "udp")", arguments, .results(XDRWriter(UInt32(port ?? 0))),
      says: port.map { String($0) } ?? "not registered", isError: port == nil, about: service)
    if port == nil { rpc.out.cover("lookup.missing") }
  }

  /// An address with its port as rpcbind writes it.
  private static func universal(_ address: String, _ port: UInt16) -> String { "\(address).\(port >> 8).\(port & 255)" }
  private static func binding(_ service: String, _ version: UInt32, _ network: String, _ address: String = "", _ owner: String = "") -> XDRWriter {
    XDRWriter(programs[service]!, version).text(network).text(address).text(owner)
  }

  private func recipe(_ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout RPCDialogue) throws -> Void) -> Recipe {
    let isStream = transport == .tcp
    return Recipe(name, weight) { out in
      var rpc = RPCDialogue(out, isStream: isStream)
      // Most callers of the port mapper do not say who they are.
      rpc.login = .none
      try body(&rpc)
      out = rpc.out
    }
  }

  private var recipes: [Recipe] {
    typealias Me = PortMapperModel
    var list: [Recipe] = [
      recipe("null", 50) { Me.ask(&$0, 2, 0, "NULL", .results(XDRWriter())) },
      recipe("lookup", 400) { Me.find(&$0, $0.out.pick(["mountd", "nlockmgr", "status"]), 3, tcp: $0.out.number(0..<2) == 0, port: 20048) },
      recipe("lookup.missing", 60) { Me.find(&$0, "sadmind", 10, tcp: false, port: nil) },
      recipe("lookup.followed", 200) { rpc in
        // The port of the answer is where the next connection goes.
        let port = UInt16(rpc.out.number(32_768..<60_000))
        Me.find(&rpc, "nlockmgr", 4, tcp: true, port: port)
        let owner = rpc.out.rng.bytes(8)
        let next = rpc.out.other("rpc", port: port) { out in
          var lock = RPCDialogue(out, isStream: true)
          let handle = XDRWriter().opaque(Array(repeating: 9, count: 28))
          let range = XDRWriter().text("desk1") + handle + XDRWriter().opaque(owner).word(4711).long(0, 0)
          for (number, arguments) in [(0, XDRWriter()), (2, XDRWriter().opaque([1]).word(0, 1) + range), (4, XDRWriter().opaque([2]) + range)] as [(UInt32, XDRWriter)] {
            lock.ask(
              "rpc", 100_021, 4, number, "nlockmgr v4 \(number == 0 ? "NULL" : "PROCEDURE_\(number)")", arguments,
              .results(number == 0 ? XDRWriter() : XDRWriter().opaque([UInt8(number / 2)]).word(0)), ["program": "nlockmgr"])
          }
          // This one counts for the behaviours of the lookup only.
          lock.out.conversation.behaviours = []
          out = lock.out
        }
        rpc.out.followUps.append(.init(message: rpc.out.lastMessage, conversation: next, ownPort: true))
        rpc.out.cover("lookup.followed")
      },
      recipe("list", 100) {
        let services: [(String, UInt32, UInt32, UInt32)] = [
          ("portmapper", 2, 6, 111), ("portmapper", 2, 17, 111), ("mountd", 3, 6, 20048), ("nfs", 3, 6, 2049), ("nlockmgr", 4, 17, 40111),
        ]
        let results = services.reduce(XDRWriter()) { $0.word(1, Me.programs[$1.0]!, $1.1, $1.2, $1.3) }.word(0)
        Me.ask(&$0, 2, 4, "DUMP", .results(results), says: "5 services")
      },
      recipe("register", 30) {
        $0.login = .system
        let arguments = XDRWriter(Me.programs["status"]!, 1, 17, 40222)
        Me.ask(&$0, 2, 1, "SET", "status v1 udp 40222", arguments, .results(XDRWriter(1)), about: "status")
        Me.ask(&$0, 2, 2, "UNSET", "status v1 udp", arguments, .results(XDRWriter(1)), about: "status")
      },
      recipe("register.refused", 10) {
        Me.ask(
          &$0, 2, 1, "SET", "nfs v3 tcp 31337", XDRWriter(100_003, 3, 6, 31337), .results(XDRWriter(0)), says: "refused",
          isError: true, about: "nfs")
        $0.out.cover("registration.refused")
      },
      recipe("indirect", 20) {
        Me.ask(
          &$0, 2, 5, "CALLIT", "mountd v1 procedure 0", XDRWriter(100_005, 1, 0, 0), .results(XDRWriter(20048, 0)), says: "port 20048",
          about: "mountd")
      },
      recipe("v3.lookup", 100) {
        let (host, network) = ($0.out.server, $0.out.server.contains(":") ? "tcp6" : "tcp")
        let address = Me.universal(host, 2049)
        Me.ask(
          &$0, 3, 3, "GETADDR", "nfs v3 \(network)", Me.binding("nfs", 3, network), .results(XDRWriter().text(address)), says: address,
          about: "nfs")
        Me.ask(
          &$0, 4, 3, "GETADDR", "ypserv v2 \(network)", Me.binding("ypserv", 2, network), .results(XDRWriter().text("")),
          says: "not registered", isError: true, about: "ypserv")
        $0.out.cover("lookup.missing")
      },
      recipe("v4.lookup", 60) {
        let (host, network) = ($0.out.server, $0.out.server.contains(":") ? "udp6" : "udp")
        let address = Me.universal(host, 635)
        Me.ask(
          &$0, 4, 9, "GETVERSADDR", "mountd v3 \(network)", Me.binding("mountd", 3, network), .results(XDRWriter().text(address)),
          says: address, about: "mountd")
        let entry = XDRWriter(1).text(address).text(network).word(1).text("inet").text("udp").word(0)
        Me.ask(
          &$0, 4, 11, "GETADDRLIST", "mountd v3 \(network)", Me.binding("mountd", 3, network), .results(entry), about: "mountd")
      },
      recipe("v3.list", 40) {
        let results = XDRWriter(1) + Me.binding("nfs", 4, "tcp", "0.0.0.0.8.1", "superuser") + XDRWriter(1)
          + Me.binding("portmapper", 4, "local", "/run/rpcbind.sock", "superuser") + XDRWriter(0)
        Me.ask(&$0, 3, 4, "DUMP", .results(results), says: "2 services")
      },
      recipe("v3.register", 10) {
        let binding = Me.binding("rquotad", 2, "udp", "0.0.0.0.3.107", "root")
        Me.ask(&$0, 3, 1, "SET", "rquotad v2 udp 0.0.0.0.3.107", binding, .results(XDRWriter(1)), about: "rquotad")
        Me.ask(&$0, 3, 2, "UNSET", "rquotad v2 udp", binding, .results(XDRWriter(1)), about: "rquotad")
      },
      recipe("v3.tools", 10) {
        Me.ask(&$0, 3, 6, "GETTIME", .results(XDRWriter(1_700_000_000)), says: "1700000000")
        let address = XDRWriter(16).opaque([0, 2, 8, 1, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0])
        Me.ask(&$0, 3, 7, "UADDR2TADDR", "", XDRWriter().text("10.0.0.1.8.1"), .results(address))
        Me.ask(&$0, 3, 8, "TADDR2UADDR", "", address, .results(XDRWriter().text("10.0.0.1.8.1")))
      },
      recipe("v4.indirect", 10) {
        let arguments = XDRWriter(100_005, 3, 0, 0)
        for (version, number, name) in [(3, 5, "CALLIT"), (4, 5, "BCAST"), (4, 10, "INDIRECT")] as [(UInt32, UInt32, String)] {
          Me.ask(
            &$0, version, number, name, "mountd v3 procedure 0", arguments, .results(XDRWriter().text("10.0.0.1.78.80").word(0)),
            says: "10.0.0.1.78.80", about: "mountd")
        }
        Me.ask(&$0, 4, 12, "GETSTAT", .results(XDRWriter().fixed(Array(repeating: 0, count: 3 * 17 * 4))))
      },
      recipe("unanswered", 30) {
        Me.ask(&$0, 2, 4, "DUMP", .none)
      },
    ]
    for (name, weight, answer) in RPCDialogue.failures(last: 4) {
      list.append(
        recipe("failed.\(name)", weight) {
          if name == "AUTH_TOOWEAK" { $0.login = .system }
          Me.ask(
            &$0, name == "PROG_MISMATCH" ? 5 : 2, name == "PROC_UNAVAIL" ? 9 : 4,
            name == "PROC_UNAVAIL" ? "PROCEDURE_9" : "DUMP", answer)
        })
    }
    if transport == .udp {
      list.append(
        recipe("repeated", 30) {
          Me.ask(
            &$0, 2, 3, "GETPORT", "nfs v3 udp", XDRWriter(100_003, 3, 17, 0), .results(XDRWriter(2049)), says: "2049", repeats: 2,
            about: "nfs")
        })
    } else {
      list.append(
        recipe("parts", 10) {
          $0.parts = 2
          Me.find(&$0, "mountd", 3, tcp: true, port: 20048)
        })
    }
    return list
  }
}

/// MOUNT, which hands out the file systems of NFS 2 and 3.
struct MountModel: ProtocolModel {
  let name = "mount"
  let port: UInt16 = 20048
  let transport = Conversation.Transport.udp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = FlowCraft.behaviours(
    ("RFC 1813 appendix I", "v3.NULL v3.MNT v3.DUMP v3.UMNT v3.UMNTALL v3.EXPORT flavor.AUTH_SYS flavor.krb5 flavor.krb5i flavor.krb5p "
      + "status.PERM status.NOENT status.IO status.ACCES status.NOTDIR status.INVAL status.NAMETOOLONG status.NOTSUPP status.SERVERFAULT"),
    ("RFC 1094 appendix A", "v1.MNT v1.UMNT v1.EXPORT v1.refused"), ("RFC 5531 section 8", "call.repeated"))

  private static func ask(
    _ rpc: inout RPCDialogue, _ version: UInt32, _ procedure: UInt32, _ name: String, path: String? = nil,
    _ answer: RPCDialogue.Answer, says: String? = nil, isError: Bool = false, repeats: Int = 0
  ) {
    rpc.ask(
      "mount", 100_005, version, procedure, path.map { "\(name) \($0)" } ?? name, path.map { XDRWriter().text($0) } ?? XDRWriter(), answer,
      says: says, isError: isError, repeats: repeats, ["path": path])
    if case .results = answer, !isError { rpc.out.cover("v\(version).\(name)") }
  }
  private static func recipe(_ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout RPCDialogue) -> Void) -> Recipe {
    Recipe(name, weight) { out in
      var rpc = RPCDialogue(out, isStream: false)
      body(&rpc)
      out = rpc.out
    }
  }

  private static let refusals: [(UInt32, String)] = [
    (1, "PERM"), (2, "NOENT"), (5, "IO"), (13, "ACCES"), (20, "NOTDIR"), (22, "INVAL"), (63, "NAMETOOLONG"), (10004, "NOTSUPP"),
    (10006, "SERVERFAULT"),
  ]

  private static let recipes: [Recipe] = [
    recipe("mount", 400) {
      ask(&$0, 3, 0, "NULL", .results(XDRWriter()))
      let handle = $0.out.rng.bytes(28)
      ask(&$0, 3, 1, "MNT", path: "/export/home", .results(XDRWriter(0).opaque(handle).word(4, 1, 390_003, 390_004, 390_005)))
      $0.out.cover("flavor.AUTH_SYS", "flavor.krb5", "flavor.krb5i", "flavor.krb5p")
    },
    recipe("unmount", 200) { ask(&$0, 3, 3, "UMNT", path: "/export/home", .results(XDRWriter())) },
    recipe("unmount.all", 10) { ask(&$0, 3, 4, "UMNTALL", .results(XDRWriter())) },
    recipe("list", 60) {
      let mounts = XDRWriter(1).text("desk1").text("/export/home").word(1).text("desk2").text("/export/home").word(0)
      ask(&$0, 3, 2, "DUMP", .results(mounts), says: "2 mounts")
    },
    recipe("exports", 150) {
      let exports = XDRWriter(1).text("/export/home").word(1).text("10.0.0.0/8").word(1).text("@trusted").word(0)
        .word(1).text("/export/public").word(0, 0)
      ask(&$0, 3, 5, "EXPORT", .results(exports), says: "2 exports")
    },
    recipe("v1", 40) {
      let handle = $0.out.rng.bytes(32)
      ask(&$0, 1, 1, "MNT", path: "/export/old", .results(XDRWriter(0).fixed(handle)))
      ask(&$0, 1, 5, "EXPORT", .results(XDRWriter(1).text("/export/old").word(0, 0)), says: "1 export")
      ask(&$0, 1, 3, "UMNT", path: "/export/old", .results(XDRWriter()))
    },
    recipe("v1.refused", 20) {
      ask(&$0, 1, 1, "MNT", path: "/root", .results(XDRWriter(13)), says: "EACCES", isError: true)
      $0.out.cover("v1.refused")
    },
    recipe("repeated", 30) {
      let handle = $0.out.rng.bytes(28)
      ask(&$0, 3, 1, "MNT", path: "/export/home", .results(XDRWriter(0).opaque(handle).word(1, 1)), repeats: 1)
      $0.out.cover("flavor.AUTH_SYS")
    },
    recipe("unanswered", 30) { ask(&$0, 3, 1, "MNT", path: "/export/home", .none) },
    recipe("anonymous", 20) {
      $0.login = .none
      ask(&$0, 3, 5, "EXPORT", .results(XDRWriter(0)), says: "0 exports")
    },
  ] + refusals.map { number, name in
    recipe("refused.\(name)", number == 13 ? 60 : 10) {
      ask(&$0, 3, 1, "MNT", path: "/export/\(name.lowercased())", .results(XDRWriter(number)), says: "MNT3ERR_\(name)", isError: true)
      $0.out.cover("status.\(name)")
    }
  } + RPCDialogue.failures(last: 3).map { name, weight, answer in
    recipe("failed.\(name)", weight) {
      let isUnknown = name == "PROC_UNAVAIL"
      ask(&$0, name == "PROG_MISMATCH" ? 4 : 3, isUnknown ? 20 : 5, isUnknown ? "PROCEDURE_20" : "EXPORT", answer)
    }
  }
}
