import Foundation

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// SNMP, versions 1, 2c and 3: polls and changes, and with `traps`, what devices tell on their own.
struct SNMPModel: ProtocolModel {
  var traps = false
  var name: String { traps ? "snmp-trap" : "snmp" }
  var port: UInt16 { traps ? 162 : 161 }
  let transport = Conversation.Transport.udp
  private var recipes: [Recipe] { traps ? Self.notices : Self.polls }
  var cases: [ProtocolCase] { recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try recipes[index].build(&out) }

  var behaviours: [Behaviour] { traps ? Self.trapBehaviours : Self.pollBehaviours }

  /// The errors of version 1, then those that version 2c added.
  private static let errors = [
    "tooBig", "noSuchName", "badValue", "readOnly", "genErr", "noAccess", "wrongType", "wrongLength", "wrongEncoding",
    "wrongValue", "noCreation", "inconsistentValue", "resourceUnavailable", "commitFailed", "undoFailed",
    "authorizationError", "notWritable", "inconsistentName",
  ]
  private static let reports = [
    "usmStatsUnsupportedSecLevels", "usmStatsNotInTimeWindows", "usmStatsUnknownUserNames", "usmStatsUnknownEngineIDs",
    "usmStatsWrongDigests", "usmStatsDecryptionErrors",
  ]
  private static let security = "security.noAuthNoPriv security.authNoPriv security.authPriv"
  private static let pollBehaviours = behaviourList([
    "RFC 1157": "version.1", "RFC 1901": "version.2c", "RFC 3412": "version.3",
    "RFC 3416 section 4.2":
      "operation.GetRequest operation.GetNextRequest operation.GetBulkRequest operation.SetRequest request.several-names "
      + "exception.noSuchObject exception.noSuchInstance exception.endOfMibView",
    "RFC 3416 section 3": errors.map { "error.\($0)" }.joined(separator: " "),
    "RFC 2578 section 7.1":
      "value.integer value.octets value.object value.address value.counter value.gauge value.ticks value.opaque "
      + "value.counter64",
    "RFC 3414": "\(security) engine.discovery " + reports.map { "report.\($0)" }.joined(separator: " "),
    "RFC 7860": "auth.sha256", "RFC 3826": "privacy.aes128",
    "RFC 3417 section 8": "encoding.long-lengths",
    "RFC 1157 section 4": "exchange.unanswered exchange.retransmission",
    "RFC 3430": "session.tcp", "RFC 6353": "session.dtls",
  ])
  private static let standardTraps = [
    "coldStart", "warmStart", "linkDown", "linkUp", "authenticationFailure", "egpNeighborLoss",
  ]
  private static let trapBehaviours = behaviourList([
    "RFC 1157 section 4.1.6": "version.1 " + standardTraps.map { "trap.\($0)" }.joined(separator: " ") + " trap.enterprise",
    "RFC 3416 section 4.2.6": "version.2c operation.SNMPv2-Trap", "RFC 3416 section 4.2.7": "operation.InformRequest",
    "RFC 1157 section 4": "operation.Trap exchange.unanswered",
    "RFC 3414": "version.3 \(security)",
  ])

  // MARK: Messages

  private typealias Name = [UInt64]
  private static let system: Name = [1, 3, 6, 1, 2, 1, 1]
  private static let interface: Name = [1, 3, 6, 1, 2, 1, 2, 2, 1]
  private static let description: Name = system + [1, 0]
  private static let uptime: Name = system + [3, 0]

  private enum Value {
    case null, integer(Int), octets([UInt8]), object(Name), address([UInt8]), counter(UInt64), gauge(UInt64), ticks(UInt64)
    case opaque([UInt8]), counter64(UInt64), missing(Int)

    var bytes: [UInt8] {
      /// An unsigned number with the tag of an application.
      func number(_ tag: UInt8, _ value: UInt64) -> [UInt8] { [tag] + DER.integer(be(value)).dropFirst() }
      return switch self {
      case .null: [5, 0]
      case .integer(let value): DER.integer(value)
      case .octets(let value): DER.tlv(4, value)
      case .object(let name): DER.object(name)
      case .address(let value): DER.tlv(0x40, value)
      case .counter(let value): number(0x41, value)
      case .gauge(let value): number(0x42, value)
      case .ticks(let value): number(0x43, value)
      case .opaque(let value): DER.tlv(0x44, value)
      case .counter64(let value): number(0x46, value)
      case .missing(let kind): [0x80 | UInt8(kind), 0]
      }
    }
    var behaviour: String? {
      switch self {
      case .null: nil
      case .integer: "value.integer"
      case .octets: "value.octets"
      case .object: "value.object"
      case .address: "value.address"
      case .counter: "value.counter"
      case .gauge: "value.gauge"
      case .ticks: "value.ticks"
      case .opaque: "value.opaque"
      case .counter64: "value.counter64"
      case .missing(let kind): "exception." + ["noSuchObject", "noSuchInstance", "endOfMibView"][kind]
      }
    }
  }
  private typealias Binding = (name: Name, value: Value)

  private enum Operation: UInt8 {
    case get = 0xa0, getNext, response, set, trapV1, getBulk, inform, trap, report

    var name: String {
      switch self {
      case .get: "GetRequest"
      case .getNext: "GetNextRequest"
      case .response: "Response"
      case .set: "SetRequest"
      case .trapV1: "Trap"
      case .getBulk: "GetBulkRequest"
      case .inform: "InformRequest"
      case .trap: "SNMPv2-Trap"
      case .report: "Report"
      }
    }
  }

  private static func text(_ name: Name) -> String { name.map(String.init).joined(separator: ".") }

  /// How version 3 protects a message. The engine knows the keys of the user.
  private struct User {
    var name = "monitor"
    var engine: [UInt8] = [0x80, 0, 0x1f, 0x88, 4] + Array("bench-sw1".utf8)
    /// Nil leaves the messages in the clear.
    var authenticates: [UInt8]?
    var encrypts: [UInt8]?
    var boots: UInt32 = 7
    var time: UInt32 = 86_400

    var level: String { encrypts != nil ? "authPriv" : authenticates != nil ? "authNoPriv" : "noAuthNoPriv" }
  }

  /// The dialogue of a monitor with a device.
  private struct Session {
    var out: ConversationBuilder
    var version = 1
    var community = "public"
    var user: User?
    /// The first messages of a manager have longer lengths than needed.
    var hasLongLengths = false

    init(_ out: ConversationBuilder) { self.out = out }

    private var versionName: String { ["1", "2c", "", "3"][version] }

    /// The fields that a monitor should show.
    private func shown(_ user: String?, _ more: [String: String?] = [:]) -> [String: String]? {
      details(
        [
          "version": versionName, "user": user,
          "community": version == 3 ? nil : ["public", "private"].contains(community) ? community : "<hidden>",
        ].merging(more) { $1 })
    }

    mutating func number() -> Int { Int(out.number(1..<1 << 31)) }

    private func wrap(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
      hasLongLengths ? [tag, 0x82] + be(UInt16(body.count)) + body : DER.tlv(tag, body)
    }

    private func data(_ operation: Operation, _ id: Int, _ second: Int, _ third: Int, _ bindings: [Binding]) -> [UInt8] {
      let list = bindings.flatMap { wrap(0x30, DER.object($0.name) + $0.value.bytes) }
      return wrap(operation.rawValue, DER.integer(id) + DER.integer(second) + DER.integer(third) + wrap(0x30, list))
    }

    /// Puts a PDU into a message. `flags` are those of version 3, where 4 asks for a report.
    private mutating func message(_ pdu: [UInt8], _ id: Int, asks: Bool) -> [UInt8] {
      guard version == 3, let user else {
        return wrap(0x30, DER.integer(version) + DER.text(community) + pdu)
      }
      let flags: UInt8 = (user.authenticates != nil ? 1 : 0) | (user.encrypts != nil ? 2 : 0) | (asks ? 4 : 0)
      var scoped = DER.tlv(0x30, DER.tlv(4, user.engine) + DER.text("") + pdu)
      var salt: [UInt8] = []
      if let key = user.encrypts {
        // AES in the mode CFB. The salt and the clock of the engine make the first block (RFC 3826 section 3.1.2).
        salt = out.rng.bytes(8)
        let cipher = BlockCipher(key)
        var (sealed, last) = ([UInt8](), be(user.boots) + be(user.time) + salt)
        for start in stride(from: 0, to: scoped.count, by: 16) {
          cipher.encrypt(&last)
          let part = Array(zip(scoped[start..<min(start + 16, scoped.count)], last).map { $0 ^ $1 })
          sealed += part
          last = part
        }
        scoped = DER.tlv(4, sealed)
        out.cover("privacy.aes128")
      }
      let size = user.authenticates == nil ? 0 : 24
      func build(_ code: [UInt8]) -> [UInt8] {
        let security = DER.tlv(
          0x30,
          DER.tlv(4, user.engine) + DER.integer(Int(user.boots)) + DER.integer(Int(user.time)) + DER.text(user.name)
            + DER.tlv(4, code) + DER.tlv(4, salt))
        let header = DER.tlv(0x30, DER.integer(id) + DER.integer(65_507) + DER.tlv(4, [flags]) + DER.integer(3))
        return DER.tlv(0x30, DER.integer(3) + header + DER.tlv(4, security) + scoped)
      }
      let blank = build([UInt8](repeating: 0, count: size))
      guard let key = user.authenticates else { return blank }
      out.cover("auth.sha256")
      return build(Array(HMAC<SHA256>.authenticationCode(for: blank, using: SymmetricKey(data: key)).prefix(size)))
    }

    private mutating func note(_ bindings: [Binding]) { out.cover(bindings.compactMap(\.value.behaviour)) }

    private mutating func noteVersion() {
      out.cover("version.\(versionName)")
      if let user, version == 3 { out.cover("security.\(user.level)") }
    }

    /// How a device answers.
    struct Answer {
      var bindings: [Binding] = []
      var error = 0
      var index = 0
      var report: Int?
    }

    /// Sends a request and its answer.
    mutating func ask(
      _ operation: Operation, _ bindings: [Binding], second: Int = 0, third: Int = 0, _ answer: Answer?,
      subject: String? = nil, copies: Int = 1, pause: UInt64 = 0
    ) {
      let id = number()
      let isHidden = version == 3 && user?.encrypts != nil
      let request = message(data(operation, id, second, third, bindings), id, asks: true)
      for copy in 0..<copies { out.client(Content(request), pause: copy == 0 ? pause : 2_000_000) }
      if copies > 1 { out.cover("exchange.retransmission") }
      noteVersion()
      let names = bindings.map(\.name)
      let words = [operation.name, subject ?? names.first.map { text($0) + (names.count > 1 ? ", \(names.count - 1) more" : "") }]
      let asked = isHidden ? "encrypted" : words.compactMap { $0 }.joined(separator: " ")
      if !isHidden {
        out.cover("operation.\(operation.name)")
        if operation != .inform, names.count > 1 { out.cover("request.several-names") }
        note(operation == .set ? bindings : [])
      }
      var fields: [String: String?] = [
        "operation": isHidden ? "encrypted" : operation.name, "object": isHidden ? nil : names.first.map(text),
      ]
      let name = user?.name
      guard let answer else {
        out.cover("exchange.unanswered")
        return out.expect(ExpectedTransaction("snmp", request: asked, .unanswered, fields: shown(name, fields)))
      }
      let (reply, response): ([UInt8], String)
      if let report = answer.report {
        // A report travels in the clear unless the engine could read the request.
        let counter: Name = [1, 3, 6, 1, 6, 3, 15, 1, 1, UInt64(report + 1), 0]
        var bare = self
        bare.user?.encrypts = nil
        if report != 1 { bare.user?.authenticates = nil }
        reply = bare.message(bare.data(.report, id, 0, 0, [(counter, .counter(out.number(1..<90)))]), id, asks: false)
        out = bare.out
        response = "Report \(reports[report])"
        out.cover("report.\(reports[report])")
      } else {
        reply = message(data(.response, id, answer.error, answer.index, answer.bindings), id, asks: false)
        response =
          isHidden ? "encrypted"
          : answer.error > 0 ? "\(errors[answer.error - 1]) at \(answer.index)" : "noError, \(answer.bindings.count) binding(s)"
        if !isHidden {
          note(answer.bindings)
          if answer.error > 0 { out.cover("error.\(errors[answer.error - 1])") }
          for case (SNMPModel.description, .octets(let bytes)) in answer.bindings {
            fields["display_string"] = String(decoding: bytes, as: UTF8.self)
          }
        }
      }
      out.server(Content(reply), pause: out.number(300..<30_000))
      let isError = answer.error > 0 || answer.report.map { ![1, 3].contains($0) } ?? false
      out.expect(
        ExpectedTransaction("snmp", request: asked, response: response, isError ? .error : .ok, fields: shown(name, fields)))
    }

    /// Asks for the name and the clock of the engine, without which no message can be protected.
    mutating func discover() {
      let full = user!
      user = User(name: "", engine: [], boots: 0, time: 0)
      let id = number()
      let request = message(data(.get, id, 0, 0, []), id, asks: true)
      out.client(Content(request))
      noteVersion()
      user = User(name: "", engine: full.engine, boots: full.boots, time: full.time)
      let counter: Name = [1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0]
      out.server(
        Content(message(data(.report, id, 0, 0, [(counter, .counter(out.number(1..<90)))]), id, asks: false)), pause: 400)
      user = full
      out.cover("engine.discovery", "operation.GetRequest", "report.usmStatsUnknownEngineIDs")
      out.expect(
        ExpectedTransaction(
          "snmp", request: "GetRequest", response: "Report usmStatsUnknownEngineIDs", .ok,
          fields: shown(nil, ["operation": "GetRequest"])))
    }

    /// Tells something that nothing answers.
    mutating func tell(_ bindings: [Binding], _ subject: String) {
      let id = number()
      let isHidden = version == 3 && user?.encrypts != nil
      out.client(Content(message(data(.trap, id, 0, 0, bindings), id, asks: false)))
      noteVersion()
      if !isHidden { out.cover("operation.SNMPv2-Trap") }
      out.expect(
        ExpectedTransaction(
          "snmp", request: isHidden ? "encrypted" : "SNMPv2-Trap \(subject)", .ok,
          fields: shown(
            user?.name,
            ["operation": isHidden ? "encrypted" : "SNMPv2-Trap", "object": isHidden ? nil : text(bindings[0].name)])))
    }

    /// The trap of version 1, which has a form of its own.
    mutating func tellOld(_ generic: Int, _ specific: Int, _ bindings: [Binding], enterprise: Name, _ subject: String) {
      version = 0
      let list = bindings.flatMap { DER.tlv(0x30, DER.object($0.name) + $0.value.bytes) }
      let pdu = DER.tlv(
        Operation.trapV1.rawValue,
        DER.object(enterprise) + Value.address([10, 9, 0, 1]).bytes + DER.integer(generic) + DER.integer(specific)
          + Value.ticks(out.number(1..<1 << 31)).bytes + DER.tlv(0x30, list))
      out.client(Content(message(pdu, 0, asks: false)))
      noteVersion()
      out.cover("operation.Trap")
      out.expect(
        ExpectedTransaction(
          "snmp", request: "Trap \(subject)", .ok,
          fields: shown(nil, ["operation": "Trap", "object": bindings.first.map { text($0.name) }])))
    }
  }

  // MARK: Polls

  private static let descriptions = [
    "Linux bench 6.1.0 x86_64", "Example Networks OS, Version 15.2(7), RELEASE SOFTWARE", "Hardware: AMD64 - Software: Windows 10.0",
    "Example Printer, FW 2410028",
  ]

  private static func recipe(
    _ name: String, _ weight: UInt64, version: Int = 1, community: String = "public",
    _ body: @escaping @Sendable (inout Session) -> Void
  ) -> Recipe {
    Recipe(name, weight, ends: false) { out in
      var session = Session(out)
      (session.version, session.community) = (version, community)
      body(&session)
      out = session.out
      // Traps and polls share what they do, but not all of it is listed for both.
      out.conversation.behaviours.formIntersection(out.model.behaviours.map(\.name))
    }
  }

  private static func asked(_ names: [Name]) -> [Binding] { names.map { ($0, .null) } }

  private static func describe(_ session: inout Session) {
    let (about, ticks) = (session.out.pick(descriptions), session.out.number(100..<1 << 31))
    session.ask(
      .get, asked([description, uptime]),
      Session.Answer(bindings: [(description, .octets(Array(about.utf8))), (uptime, .ticks(ticks))]))
  }

  /// The counters of an interface.
  private static func counters(_ session: inout Session, pause: UInt64 = 0, copies: Int = 1) {
    let port = session.out.number(1..<49)
    let names = [10, 16, 8].map { interface + [$0, port] }
    session.ask(
      .get, asked(names),
      Session.Answer(bindings: [
        (names[0], .counter(session.out.number(0..<1 << 32))), (names[1], .counter(session.out.number(0..<1 << 32))),
        (names[2], .integer(1)),
      ]), copies: copies, pause: pause)
  }

  /// Goes through a table, one row for each request.
  private static func walk(_ session: inout Session, ending: Value?) {
    let count = session.out.number(3..<9)
    for row in 0..<count {
      let last = interface + [2, row]
      session.ask(
        .getNext, asked([row == 0 ? interface + [2] : last]),
        Session.Answer(bindings: [(interface + [2, row + 1], .octets(Array("Gi0/\(row + 1)".utf8)))]), pause: row == 0 ? 0 : 2_000)
    }
    let last = interface + [2, count]
    session.ask(
      .getNext, asked([last]), ending.map { Session.Answer(bindings: [(last, $0)]) }
        ?? Session.Answer(bindings: asked([last]), error: 2, index: 1), pause: 2_000)
  }

  private static func change(_ session: inout Session, error: Int = 0) {
    let bindings: [Binding] = [(system + [5, 0], .octets(Array("sw1.example.test".utf8)))]
    session.ask(.set, bindings, Session.Answer(bindings: bindings, error: error, index: error > 0 ? 1 : 0))
  }

  /// Version 3 with the keys of a user, which the key log has.
  private static func secured(
    _ name: String, _ weight: UInt64, authenticates: Bool, encrypts: Bool, discovers: Bool = true,
    _ body: @escaping @Sendable (inout Session) -> Void
  ) -> Recipe {
    recipe(name, weight, version: 3) { session in
      var user = User()
      if authenticates { user.authenticates = session.out.rng.bytes(32) }
      if encrypts { user.encrypts = session.out.rng.bytes(16) }
      user.time = UInt32(session.out.number(100..<2_000_000))
      if let key = user.authenticates {
        session.out.logKey("SNMP_KEYS \(hex(key)) \(user.encrypts.map(hex) ?? "-")")
      }
      session.user = user
      if discovers { session.discover() }
      body(&session)
    }
  }

  private static let polls: [Recipe] =
    [
      recipe("describe", 200) { describe(&$0) },
      recipe("describe.private", 60, community: "n0c-read") { describe(&$0) },
      recipe("describe.v1", 60, version: 0) { describe(&$0) },
      recipe("describe.long-lengths", 30) {
        $0.hasLongLengths = true
        describe(&$0)
        $0.out.cover("encoding.long-lengths")
      },
      recipe("counters", 400) { counters(&$0) },
      recipe("counters.poll", 100, community: "n0c-read") {
        for turn in 0..<4 { counters(&$0, pause: turn == 0 ? 0 : 10_000_000) }
      },
      recipe("counters.repeated", 10) { counters(&$0, copies: 2) },
      recipe("walk", 60) { walk(&$0, ending: .missing(2)) },
      recipe("walk.v1", 20, version: 0) { walk(&$0, ending: nil) },
      recipe("bulk", 120) { session in
        let first = interface + [2]
        let count = session.out.number(5..<26)
        session.ask(
          .getBulk, asked([first]), second: 0, third: Int(count),
          Session.Answer(bindings: (1...count).map { (first + [$0], .octets(Array("Gi0/\($0)".utf8))) }))
      },
      recipe("bulk.mixed", 30) { session in
        // The uptime once, and rows of two columns.
        let columns = [interface + [10], interface + [5]]
        session.ask(
          .getBulk, asked([system + [3]] + columns), second: 1, third: 8,
          Session.Answer(
            bindings: [(uptime, .ticks(session.out.number(1..<1 << 31)))]
              + (1...8).flatMap { row -> [Binding] in
                [(columns[0] + [row], .counter(session.out.number(0..<1 << 32))), (columns[1] + [row], .gauge(1_000_000_000))]
              }))
      },
      recipe("values", 20) { session in
        let names: [Name] = [
          system + [2, 0], [1, 3, 6, 1, 2, 1, 4, 20, 1, 1, 10, 9, 0, 1], [1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 1],
          [1, 3, 6, 1, 4, 1, 2021, 10, 1, 6, 1],
        ]
        session.ask(
          .get, asked(names),
          Session.Answer(bindings: [
            (names[0], .object([1, 3, 6, 1, 4, 1, 8072, 3, 2, 10])), (names[1], .address([10, 9, 0, 1])),
            (names[2], .counter64(session.out.rng.next())),
            // A floating-point number inside octets.
            (names[3], .opaque([0x9f, 0x78, 4, 0x3e, 0xcc, 0xcc, 0xcd])),
          ]))
      },
      recipe("missing", 30) { session in
        let names: [Name] = [[1, 3, 6, 1, 4, 1, 99_999, 1, 0], interface + [2, 999]]
        session.ask(.get, asked(names), Session.Answer(bindings: [(names[0], .missing(0)), (names[1], .missing(1))]))
      },
      recipe("set", 30, community: "private") { change(&$0) },
      recipe("unanswered", 40, community: "guess") { session in
        // Most devices do not answer a wrong community.
        session.ask(.get, asked([description]), nil, copies: 3)
      },
      secured("v3", 60, authenticates: true, encrypts: true) { session in
        counters(&session)
        describe(&session)
      },
      secured("v3.signed", 20, authenticates: true, encrypts: false) { describe(&$0) },
      secured("v3.clear", 10, authenticates: false, encrypts: false) { describe(&$0) },
      secured("v3.clock", 5, authenticates: true, encrypts: true, discovers: false) { session in
        // The manager has an old clock, and repeats the request with that of the report.
        session.ask(.get, asked([description]), Session.Answer(report: 1))
        describe(&session)
      },
    ]
    + [(0, 2), (2, 10), (4, 5), (5, 2)].map { report, weight in
      secured("v3.\(reports[report])", UInt64(weight), authenticates: report != 2, encrypts: report == 5) { session in
        session.ask(.get, asked([description]), Session.Answer(report: report))
      }
    }
    + errors.enumerated().map { index, name in
      // Version 1 has only the first five.
      recipe("error.\(name)", 2, version: index < 5 && index > 0 ? 0 : 1, community: "private") { change(&$0, error: index + 1) }
    }

  // MARK: Traps

  private static let trapObject: Name = [1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0]
  private static let enterprise: Name = [1, 3, 6, 1, 4, 1, 99_999, 3]

  /// What a notification of version 2c and later starts with.
  private static func notice(_ trap: Name, _ session: inout Session, _ more: [Binding] = []) -> [Binding] {
    [(uptime, .ticks(session.out.number(1..<1 << 31))), (trapObject, .object(trap))] + more
  }
  private static func standard(_ index: Int) -> Name { [1, 3, 6, 1, 6, 3, 1, 1, 5, UInt64(index + 1)] }
  private static func link(_ index: Int) -> [Binding] {
    [2, 3].contains(index) ? [(interface + [1, 3], .integer(3)), (interface + [8, 3], .integer(index == 2 ? 2 : 1))] : []
  }

  private static let notices: [Recipe] =
    standardTraps.enumerated().flatMap { index, name in
      [
        recipe("v1.\(name)", 5, version: 0) { session in
          session.tellOld(index, 0, link(index), enterprise: enterprise, name)
          session.out.cover("trap.\(name)")
        },
        recipe("v2c.\(name)", [2, 3].contains(index) ? 60 : 10) { session in
          session.tell(notice(standard(index), &session, link(index)), name)
          session.out.cover("trap.\(name)")
        },
      ]
    }
    + [
      recipe("v1.enterprise", 20, version: 0, community: "n0c-trap") { session in
        session.tellOld(
          6, 12, [(enterprise + [1, 0], .octets(Array("fan 2 failed".utf8)))], enterprise: enterprise, text(enterprise) + ".0.12")
        session.out.cover("trap.enterprise")
      },
      recipe("v2c.enterprise", 40, community: "n0c-trap") { session in
        let trap = enterprise + [0, 12]
        session.tell(notice(trap, &session, [(enterprise + [1, 0], .octets(Array("fan 2 failed".utf8)))]), text(trap))
        session.out.cover("trap.enterprise")
      },
      recipe("inform", 20) { session in
        let bindings = notice(standard(2), &session, link(2))
        session.ask(.inform, bindings, Session.Answer(bindings: bindings), subject: "linkDown")
        session.out.cover("trap.linkDown")
      },
      recipe("inform.unanswered", 5) { session in
        session.ask(.inform, notice(standard(2), &session, link(2)), nil, subject: "linkDown")
        session.out.cover("trap.linkDown")
      },
      secured("v3", 10, authenticates: true, encrypts: true, discovers: false) { session in
        session.tell(notice(standard(3), &session, link(3)), "linkUp")
      },
      secured("v3.signed", 5, authenticates: true, encrypts: false, discovers: false) { session in
        session.tell(notice(standard(3), &session, link(3)), "linkUp")
        session.out.cover("trap.linkUp")
      },
      secured("v3.clear", 5, authenticates: false, encrypts: false, discovers: false) { session in
        session.tell(notice(standard(0), &session), "coldStart")
        session.out.cover("trap.coldStart")
      },
    ]
}
