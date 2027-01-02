import Foundation
import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// LDAP version 3 as directories and Active Directory use it. Each case is one connection.
struct LDAPModel: ProtocolModel {
  let name = "ldap"
  let port: UInt16 = 389
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "RFC 4511 section 4":
      "operation.bind operation.unbind operation.search operation.modify operation.add operation.delete "
      + "operation.modify-dn operation.compare operation.abandon operation.extended result.reference "
      + "operation.intermediate session.interleaved session.disconnection-notice session.dropped",
    "RFC 4511 section 4.5.1":
      "scope.base scope.one scope.subtree filter.and filter.or filter.not filter.equality "
      + "filter.substrings filter.greater filter.less filter.present filter.approximate filter.extensible "
      + "search.types-only search.size-limit search.time-limit search.attributes",
    "RFC 5805": "operation.transaction", "RFC 4526": "filter.absolute-true",
    "RFC 4511 section 4.6": "modify.add modify.delete modify.replace", "RFC 4525": "modify.increment",
    "RFC 4513": "bind.simple bind.anonymous bind.unauthenticated session.starttls",
    "RFC 4511 section 4.14.1": "session.implicit-tls",
    "RFC 4422": "bind.EXTERNAL", "RFC 4616": "bind.PLAIN", "RFC 4752": "bind.GSSAPI",
    "RFC 2831": "bind.DIGEST-MD5", "MS-SPNG": "bind.GSS-SPNEGO", "MS-ADTS 3.1.1.3.4.4": "session.sealed", "RFC 4422 3.7": "session.signed",
    "RFC 4121, RFC 3962": "cipher.aes128 cipher.aes256", "RFC 8009": "cipher.aes128-sha256 cipher.aes256-sha384",
    "RFC 4757": "cipher.rc4", "MS-NLMP 3.4": "cipher.ntlm bind.ntlm",
    "RFC 5802": "bind.SCRAM-SHA-1", "RFC 4532": "extended.who-am-i",
    "RFC 3062": "extended.password-modify", "RFC 3909": "extended.cancel", "RFC 2589": "extended.refresh",
    "RFC 2696": "control.paged-results", "RFC 2891": "control.server-sort", "RFC 3296": "control.manage-dsa-it",
    "RFC 4527": "control.pre-read control.post-read", "RFC 4528": "control.assertion",
    "RFC 4370": "control.proxied-authorization", "RFC 4533": "control.sync-request control.sync-state",
    "draft-ietf-ldapext-ldapv3-vlv": "control.virtual-list-view",
    "draft-ietf-ldapext-psearch": "control.persistent-search", "draft-behera-ldap-password-policy": "control.password-policy",
    "MS-ADTS 3.1.1.3.4.1":
      "control.sd-flags control.show-deleted control.tree-delete control.notification control.dirsync "
      + "control.permissive-modify control.extended-dn",
    "MS-ADTS 6.3.3": "cldap.ping",
    "RFC 4511 appendix A":
      "code.0 code.1 code.2 code.3 code.4 code.5 code.6 code.7 code.8 code.10 code.11 code.12 code.13 code.14 "
      + "code.16 code.17 code.18 code.19 code.20 code.21 code.32 code.33 code.34 code.36 code.48 code.49 "
      + "code.50 code.51 code.52 code.53 code.54 code.64 code.65 code.66 code.67 code.68 code.69 code.71 code.80",
  ])

  static let base = "DC=example,DC=test"

  private enum Filter {
    case and([Filter]), or([Filter]), not([Filter]), equals(String, String), substrings(String, String)
    case greater(String, String), less(String, String), present(String), approximate(String, String)
    case extensible(String, String, String)

    var encoded: [UInt8] {
      func pair(_ tag: UInt8, _ name: String, _ value: String) -> [UInt8] {
        DER.tlv(tag, DER.text(name) + DER.text(value))
      }
      switch self {
      case .and(let items): return DER.tlv(0xa0, items.flatMap(\.encoded))
      case .or(let items): return DER.tlv(0xa1, items.flatMap(\.encoded))
      case .not(let items): return DER.tlv(0xa2, items[0].encoded)
      case .equals(let name, let value): return pair(0xa3, name, value)
      case .substrings(let name, let value):
        return DER.tlv(0xa4, DER.text(name) + DER.sequence(DER.text(value, 0x80), DER.text("x", 0x82)))
      case .greater(let name, let value): return pair(0xa5, name, value)
      case .less(let name, let value): return pair(0xa6, name, value)
      case .present(let name): return DER.text(name, 0x87)
      case .approximate(let name, let value): return pair(0xa8, name, value)
      case .extensible(let rule, let name, let value):
        return DER.tlv(0xa9, DER.text(rule, 0x81) + DER.text(name, 0x82) + DER.text(value, 0x83))
      }
    }
    var behaviours: [String] {
      switch self {
      case .and(let items): ["filter.and"] + items.flatMap(\.behaviours)
      case .or(let items): ["filter.or"] + items.flatMap(\.behaviours)
      case .not(let items): ["filter.not"] + items.flatMap(\.behaviours)
      case .equals: ["filter.equality"]
      case .substrings: ["filter.substrings"]
      case .greater: ["filter.greater"]
      case .less: ["filter.less"]
      case .present: ["filter.present"]
      case .approximate: ["filter.approximate"]
      case .extensible: ["filter.extensible"]
      }
    }
  }

  private static let controls: [String: String] = [
    "1.2.840.113556.1.4.319": "paged-results", "1.2.840.113556.1.4.473": "server-sort",
    "2.16.840.1.113730.3.4.2": "manage-dsa-it", "1.3.6.1.1.13.1": "pre-read", "1.3.6.1.1.13.2": "post-read",
    "1.3.6.1.1.12": "assertion", "2.16.840.1.113730.3.4.18": "proxied-authorization",
    "1.3.6.1.4.1.4203.1.9.1.1": "sync-request", "1.3.6.1.4.1.4203.1.9.1.2": "sync-state",
    "1.3.6.1.4.1.42.2.27.8.5.1": "password-policy", "1.2.840.113556.1.4.801": "sd-flags",
    "1.2.840.113556.1.4.417": "show-deleted", "1.2.840.113556.1.4.805": "tree-delete",
    "1.2.840.113556.1.4.528": "notification", "1.2.840.113556.1.4.841": "dirsync",
    "1.2.840.113556.1.4.1413": "permissive-modify", "1.2.840.113556.1.4.529": "extended-dn",
  ]
  private typealias Control = (id: String, value: [UInt8]?)
  private static func control(_ name: String, _ value: [UInt8]? = nil) -> Control {
    (controls.first { $0.value == name }!.key, value)
  }

  private struct Session {
    var out: ConversationBuilder
    var number = 0
    /// The name of the last successful login.
    var user: String?
    /// What a login agreed on for every later message.
    var protection: Protection?
    /// Encrypts messages too, and not only signs them.
    var seals = false
    enum Protection { case kerberos(KerberosContext), ntlm(NTLMProtection) }
    init(_ out: ConversationBuilder) { self.out = out }

    mutating func frame(_ number: Int, _ operation: [UInt8], _ list: [Control] = []) -> Content {
      var body = DER.integer(number) + operation
      if !list.isEmpty {
        body += DER.tlv(
          0xa0,
          list.flatMap { item in
            DER.sequence(DER.text(item.id), item.value.map { DER.tlv(4, $0) } ?? [])
          })
        for item in list { out.cover("control.\(LDAPModel.controls[item.id]!)") }
      }
      let message = DER.tlv(0x30, body)
      let isAnswer = [0x61, 0x64, 0x65, 0x67, 0x69, 0x6b, 0x6d, 0x6f, 0x73, 0x78, 0x79].contains(operation[0])
      switch protection {
      case nil: return Content(message)
      case .kerberos(var context)?:
        let token = context.wrap(message, fromServer: isAnswer, seals: seals, &out.rng)
        protection = .kerberos(context)
        return Content(vector32(token))
      case .ntlm(var context)?:
        let token = context.wrap(message, fromServer: isAnswer)
        protection = .ntlm(context)
        return Content(vector32(token))
      }
    }

    static let names = [5: "compareFalse", 6: "compareTrue", 14: "saslBindInProgress"]

    /// The last message of an operation. Search results come before it.
    mutating func finish(
      _ number: Int, _ tag: UInt8, _ code: Int, text: String = "", more: [UInt8] = [], list: [Control] = []
    ) -> Content {
      out.cover("code.\(code)")
      return frame(number, DER.tlv(tag, DER.enumerated(code) + DER.text("") + DER.text(text) + more), list)
    }

    mutating func note(
      _ operation: String, _ detail: String?, _ code: Int?, text: String = "", entries: Int? = nil,
      user: String? = nil
    ) {
      var response: String?
      var outcome = ExpectedTransaction.Outcome.unanswered
      var fields = ["operation": operation]
      if let code {
        let isFine = code == 0 || Self.names[code] != nil
        outcome = isFine ? .ok : .error
        response =
          code == 0
          ? (entries.map { "success (\($0) entries)" } ?? "success")
          : Self.names[code] ?? (text.isEmpty ? "error(\(code))" : "error(\(code): \(text))")
        fields["result"] = String(code)
        if let user = user ?? self.user, !user.isEmpty { fields["user"] = user }
      }
      let transaction = ExpectedTransaction(
        "ldap", request: detail.map { "\(operation) \($0)" } ?? operation, response: response, outcome, fields: fields)
      if protection != nil && seals { out.expectInside(transaction) } else { out.expect(transaction) }
    }

    // MARK: Operations

    mutating func bind(_ name: String, password: String, _ code: Int = 0, text: String = "") {
      number += 1
      out.cover("operation.bind", name.isEmpty ? "bind.anonymous" : password.isEmpty ? "bind.unauthenticated" : "bind.simple")
      out.client(frame(number, DER.tlv(0x60, DER.integer(3) + DER.text(name) + DER.text(password, 0x80))))
      out.server(finish(number, 0x61, code, text: text))
      if code == 0 { user = name }
      note("BIND", name.isEmpty ? "anonymous" : name, code, text: text, user: name)
    }

    /// A login of several steps. The server answers each but the last with code 14.
    mutating func bind(sasl mechanism: String, _ steps: [(client: [UInt8], server: [UInt8]?)], _ code: Int = 0, text: String = "") {
      out.cover("operation.bind")
      if code == 0 { out.cover("bind.\(mechanism)") }
      for (index, step) in steps.enumerated() {
        number += 1
        let result = index == steps.count - 1 ? code : 14
        out.client(
          frame(
            number,
            DER.tlv(0x60, DER.integer(3) + DER.text("") + DER.tlv(0xa3, DER.text(mechanism) + DER.tlv(4, step.client)))))
        out.server(
          finish(number, 0x61, result, text: result == code ? text : "", more: step.server.map { DER.tlv(0x87, $0) } ?? []))
        if result == 0 { user = "" }
        note("BIND", "SASL", result, text: result == code ? text : "", user: "")
      }
    }

    struct Search {
      var base = LDAPModel.base
      var scope = 2
      var filter = Filter.present("objectClass")
      var attributes = ["cn", "mail", "memberOf"]
      var sizeLimit = 0
      var timeLimit = 0
      var typesOnly = false
      var controls: [Control] = []
      var code = 0
      var text = ""
      var references = 0
      var done: [Control] = []
      var entryControl: Control?
    }

    mutating func request(_ search: Search) -> Content {
      number += 1
      out.cover("operation.search", ["scope.base", "scope.one", "scope.subtree"][search.scope])
      out.cover(search.filter.behaviours)
      if search.sizeLimit > 0 { out.cover("search.size-limit") }
      if search.timeLimit > 0 { out.cover("search.time-limit") }
      if search.typesOnly { out.cover("search.types-only") }
      if !search.attributes.isEmpty { out.cover("search.attributes") }
      let body =
        DER.text(search.base) + DER.enumerated(search.scope) + DER.enumerated(0)
        + DER.integer(search.sizeLimit) + DER.integer(search.timeLimit) + [1, 1, search.typesOnly ? 0xff : 0]
        + search.filter.encoded + DER.tlv(0x30, search.attributes.flatMap { DER.text($0) })
      return frame(number, DER.tlv(0x63, body), search.controls)
    }

    mutating func results(_ search: Search, _ id: Int, entries: Int) -> Content {
      var content = Content()
      for index in 0..<entries {
        let attributes = search.attributes.flatMap { name in
          let value = search.typesOnly ? [] : DER.text("\(name) value \(index)")
          return DER.sequence(DER.text(name), DER.tlv(0x31, value))
        }
        content.append(
          frame(
            id,
            DER.tlv(0x64, DER.text("CN=User \(index),OU=Staff,\(search.base)") + DER.tlv(0x30, attributes)),
            search.entryControl.map { [$0] } ?? []))
      }
      for index in 0..<search.references {
        content.append(frame(id, DER.tlv(0x73, DER.text("ldap://dc\(index).example.test/\(search.base)"))))
        out.cover("result.reference")
      }
      content.append(finish(id, 0x65, search.code, text: search.text, list: search.done))
      return content
    }

    mutating func search(_ search: Search = Search(), entries: Int = 1, pause: UInt64 = 0) {
      out.client(request(search), pause: pause)
      out.server(results(search, number, entries: entries))
      note("SEARCH", search.base, search.code, text: search.text, entries: entries)
    }

    /// Entries that fill about the wanted number of bytes.
    mutating func entries() -> Int { max(1, min(out.downSize(), 1 << 24) / 230) }

    mutating func update(
      _ operation: String, _ behaviour: String, _ tag: UInt8, _ entry: String, _ body: [UInt8],
      _ code: Int = 0, text: String = "", controls: [Control] = [], replies: [Control] = []
    ) {
      number += 1
      out.cover("operation.\(behaviour)")
      out.client(frame(number, DER.tlv(tag, body), controls))
      out.server(finish(number, (tag == 0x4a ? 0x6a : tag) + 1, code, text: text, list: replies))
      note(operation, entry, code, text: text)
    }

    mutating func modify(
      _ entry: String, _ changes: [(Int, String, String)], _ code: Int = 0, text: String = "",
      controls: [Control] = [], replies: [Control] = []
    ) {
      let list = changes.flatMap { kind, name, value in
        out.cover("modify.\(["add", "delete", "replace", "increment"][kind])")
        return DER.sequence(DER.enumerated(kind), DER.sequence(DER.text(name), DER.tlv(0x31, DER.text(value))))
      }
      update(
        "MODIFY", "modify", 0x66, entry, DER.text(entry) + DER.tlv(0x30, list), code, text: text,
        controls: controls, replies: replies)
    }
    mutating func add(_ entry: String, _ code: Int = 0, text: String = "") {
      let list = [("objectClass", "user"), ("cn", "New")].flatMap {
        DER.sequence(DER.text($0.0), DER.tlv(0x31, DER.text($0.1)))
      }
      update("ADD", "add", 0x68, entry, DER.text(entry) + DER.tlv(0x30, list), code, text: text)
    }
    mutating func delete(_ entry: String, _ code: Int = 0, text: String = "", controls: [Control] = []) {
      update("DELETE", "delete", 0x4a, entry, Array(entry.utf8), code, text: text, controls: controls)
    }
    mutating func compare(_ entry: String, _ name: String, _ value: String, _ code: Int, text: String = "") {
      update(
        "COMPARE", "compare", 0x6e, entry, DER.text(entry) + DER.sequence(DER.text(name), DER.text(value)),
        code, text: text)
    }

    mutating func extended(
      _ id: String, _ behaviour: String?, value: [UInt8]? = nil, _ code: Int = 0, text: String = "",
      answer: [UInt8]? = nil
    ) {
      number += 1
      out.cover("operation.extended")
      if let behaviour { out.cover(behaviour) }
      out.client(
        frame(number, DER.tlv(0x77, DER.text(id, 0x80) + (value.map { DER.tlv(0x81, $0) } ?? []))))
      out.server(finish(number, 0x78, code, text: text, more: answer.map { DER.tlv(0x8b, $0) } ?? []))
      note(id == LDAPModel.startTLS ? "STARTTLS" : "EXTENDED", id, code, text: text)
    }

    mutating func unbind() {
      number += 1
      out.cover("operation.unbind")
      out.client(frame(number, [0x42, 0]))
    }
  }

  private static let startTLS = "1.3.6.1.4.1.1466.20037"
  private static let administrator = "CN=Administrator,CN=Users,\(base)"
  private static let alice = "CN=Alice,OU=Staff,\(base)"

  private static func recipe(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Session) throws -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in
      var session = Session(out)
      try body(&session)
      out = session.out
    }
  }

  /// A simple login, the operations and a goodbye.
  private static func bound(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Session) throws -> Void
  ) -> Recipe {
    recipe(name, weight) {
      $0.bind(administrator, password: "secret")
      try body(&$0)
      $0.unbind()
    }
  }

  /// One search that fails.
  private static func failure(_ name: String, _ weight: UInt64, _ code: Int, _ text: String = "", base: String = base) -> Recipe {
    bound("refused.\(name)", weight) { session in
      var search = Session.Search()
      search.base = base
      search.code = code
      search.text = text
      session.search(search, entries: 0)
    }
  }

  private static func sha1(_ key: [UInt8], _ data: some Sequence<UInt8>) -> [UInt8] {
    Array(HMAC<Insecure.SHA1>.authenticationCode(for: Array(data), using: SymmetricKey(data: key)))
  }
  /// The salted password of RFC 5802.
  private static let scram: (salt: [UInt8], password: [UInt8]) = {
    let salt = Array("bench salt".utf8)
    var last = sha1(Array("secret".utf8), salt + [0, 0, 0, 1])
    var sum = last
    for _ in 1..<4096 {
      last = sha1(Array("secret".utf8), last)
      sum = zip(sum, last).map { $0 ^ $1 }
    }
    return (salt, sum)
  }()

  private static let service = KerberosModel.Name.service("ldap", "dc1.example.test")

  /// A Kerberos login after which every message is signed, or encrypted too.
  private static func kerberos(_ name: String, _ weight: UInt64, _ type: Int, seals: Bool, negotiates: Bool) -> Recipe {
    recipe(name, weight) { session in
      let cipher = KerberosCipher(type)
      var context = KerberosContext(
        cipher, service: service, flags: seals ? 0x3a : 0x2a, serverKey: type != 23, &session.out.rng)
      let (request, reply) = (context.request, context.reply)
      if negotiates {
        session.bind(sasl: "GSS-SPNEGO", [(SPNEGO.kerberos(request), SPNEGO.accepted(reply))])
      } else {
        // The server offers signatures (2) and encryption (4), and the client picks one.
        let offer = context.wrap([7, 0, 255, 255], fromServer: true, seals: false, &session.out.rng)
        let choice = context.wrap([seals ? 4 : 2, 0, 255, 255], fromServer: false, seals: false, &session.out.rng)
        session.bind(
          sasl: "GSSAPI",
          [(DER.tlv(0x60, SPNEGO.kerberosID + [1, 0] + request), reply), ([], offer), (choice, nil)])
      }
      session.out.logKey(context.keyLine)
      session.protection = .kerberos(context)
      session.seals = seals
      session.out.cover("cipher.\(cipher.name)")
      work(&session)
    }
  }

  /// An NTLM login with protected messages. Clients without a ticket use it.
  private static func ntlm(_ name: String, _ weight: UInt64, seals: Bool) -> Recipe {
    recipe(name, weight) { session in
      let login = NTLM(host: "DC1", seals: seals, &session.out.rng)
      session.bind(
        sasl: "GSS-SPNEGO",
        [
          (SPNEGO.ntlm(login.negotiate), SPNEGO.more(login.challenge)),
          (SPNEGO.answer(login.authenticate(isEmpty: false)), SPNEGO.accepted()),
        ])
      session.out.expect(login.expected())
      session.out.logKey("NTLM_HASH \(hex(NTLM.hash))")
      session.protection = .ntlm(NTLMProtection(login.sessionKey, seals: seals))
      session.seals = seals
      session.out.cover("bind.ntlm", "cipher.ntlm")
      work(&session)
    }
  }

  /// What a client does with a protected connection.
  private static func work(_ session: inout Session) {
    session.out.cover(session.seals ? "session.sealed" : "session.signed")
    for number in 0..<min(session.out.exchanges(), 20) {
      let entries = session.entries()
      session.search(entries: entries, pause: number == 0 ? 0 : session.out.pause())
    }
    session.modify(alice, [(2, "sn", "New")])
    session.unbind()
  }

  /// A login and searches for every account, group and computer of the domain.
  static func survey(entries: Int, _ out: inout ConversationBuilder) {
    var session = Session(out)
    session.bind(alice, password: "secret")
    let filters: [Filter] = [
      .and([.equals("objectCategory", "person"), .equals("objectClass", "user")]), .equals("objectClass", "group"),
      .equals("objectClass", "computer"), .present("servicePrincipalName"), .equals("adminCount", "1"),
      .equals("objectClass", "trustedDomain"),
    ]
    for (index, filter) in filters.enumerated() {
      var search = Session.Search()
      search.filter = filter
      search.attributes = ["cn", "memberOf", "servicePrincipalName"]
      session.search(search, entries: max(1, entries / (index + 1)), pause: 300_000)
    }
    session.unbind()
    out = session.out
  }

  private static let recipes: [Recipe] = [
    bound("search", 300) { session in
      var search = Session.Search()
      search.filter = .and([.equals("objectCategory", "person"), .equals("sAMAccountName", "alice")])
      for number in 0..<min(session.out.exchanges(), 200) {
        let entries = session.entries()
        session.search(search, entries: entries, pause: number == 0 ? 0 : session.out.pause())
      }
    },
    recipe("root", 200) { session in
      // Clients ask for the capabilities of the server before they log in.
      session.bind("", password: "")
      var search = Session.Search()
      search.base = ""
      search.scope = 0
      search.attributes = ["supportedSASLMechanisms", "defaultNamingContext"]
      session.search(search)
      session.unbind()
    },
    recipe("starttls", 100) { session in
      session.extended(startTLS, "session.starttls")
      var inner = session
      try session.out.secure(ConversationBuilder.upgrade(modern: session.out.number(0..<4) > 0)) { out in
        inner.out = out
        inner.bind(administrator, password: "secret")
        let entries = inner.entries()
        inner.search(entries: entries)
        inner.unbind()
        out = inner.out
      }
    },
    kerberos("sealed", 200, 18, seals: true, negotiates: true),
    kerberos("sealed.gssapi", 40, 18, seals: true, negotiates: false),
    kerberos("sealed.aes128", 10, 17, seals: true, negotiates: true),
    kerberos("sealed.aes128-sha256", 5, 19, seals: true, negotiates: true),
    kerberos("sealed.aes256-sha384", 10, 20, seals: true, negotiates: false),
    kerberos("sealed.rc4", 10, 23, seals: true, negotiates: true),
    ntlm("sealed.ntlm", 30, seals: true),
    kerberos("signed", 50, 18, seals: false, negotiates: false),
    ntlm("signed.ntlm", 10, seals: false),
    recipe("login.gssapi", 60) { session in
      var context = KerberosContext(KerberosCipher(18), service: service, flags: 0x2a, &session.out.rng)
      session.out.logKey(context.keyLine)
      // The last two messages agree on no security layer.
      let offer = context.wrap([1, 0, 0, 0], fromServer: true, seals: false, &session.out.rng)
      let choice = context.wrap([1, 0, 0, 0], fromServer: false, seals: false, &session.out.rng)
      session.bind(
        sasl: "GSSAPI",
        [(DER.tlv(0x60, SPNEGO.kerberosID + [1, 0] + context.request), context.reply), ([], offer), (choice, nil)])
      session.search()
      session.unbind()
    },
    recipe("login.digest", 3) { session in
      let nonce = Data(session.out.rng.bytes(12)).base64EncodedString()
      let digest = hex(session.out.rng.bytes(16))
      session.bind(
        sasl: "DIGEST-MD5",
        [
          ([], Array("realm=\"example.test\",nonce=\"\(nonce)\",qop=\"auth\",charset=utf-8,algorithm=md5-sess".utf8)),
          (
            Array(
              "username=\"alice\",realm=\"example.test\",nonce=\"\(nonce)\",nc=00000001,cnonce=\"c\",qop=auth,digest-uri=\"ldap/dc1.example.test\",response=\(digest)"
                .utf8), Array("rspauth=\(digest)".utf8)
          ),
        ])
      session.search()
      session.unbind()
    },
    recipe("login.plain", 5) { session in
      session.bind(sasl: "PLAIN", [(Array("\0alice\0secret".utf8), nil)])
      session.unbind()
    },
    recipe("login.scram", 3) { session in
      // The proof is real. The salt is fixed, since its 4,096 rounds take time.
      let nonce = Data(session.out.rng.bytes(12)).base64EncodedString()
      let first = "n=alice,r=\(nonce)"
      let challenge = "r=\(nonce)server,s=\(Data(scram.salt).base64EncodedString()),i=4096"
      let last = "c=biws,r=\(nonce)server"
      let message = Array("\(first),\(challenge),\(last)".utf8)
      let key = sha1(scram.password, "Client Key".utf8)
      let proof = zip(key, sha1(Array(Insecure.SHA1.hash(data: key)), message)).map { $0 ^ $1 }
      let answer = sha1(sha1(scram.password, "Server Key".utf8), message)
      session.bind(
        sasl: "SCRAM-SHA-1",
        [
          (Array("n,,\(first)".utf8), Array(challenge.utf8)),
          (
            Array("\(last),p=\(Data(proof).base64EncodedString())".utf8),
            Array("v=\(Data(answer).base64EncodedString())".utf8)
          ),
        ])
      session.unbind()
    },
    recipe("login.external", 5) { session in
      session.bind(sasl: "EXTERNAL", [([], nil)])
      session.unbind()
    },
    recipe("login.unauthenticated", 3) { session in
      session.bind(alice, password: "", 53, text: "Unauthenticated bind is not allowed")
      session.unbind()
    },
    recipe("login.failed", 60) { session in
      session.bind(alice, password: "guess", 49, text: "80090308: LdapErr: DSID-0C09044E, data 52e")
      session.unbind()
    },
    recipe("login.weak", 5) { session in
      session.bind(alice, password: "secret", 8, text: "Signing is required")
      session.bind(alice, password: "secret", 13, text: "Use TLS")
      session.bind(alice, password: "secret", 48)
      session.bind(sasl: "SCRAM-SHA-1", [(Array("n,,n=alice,r=abc".utf8), nil)], 7, text: "Unknown mechanism")
      session.unbind()
    },
    bound("filters", 40) { session in
      var search = Session.Search()
      search.filter = .or([
        .substrings("cn", "ali"), .greater("whenCreated", "20230101000000.0Z"), .less("logonCount", "5"),
        .not([.present("mail")]), .approximate("sn", "smith"),
        .extensible("1.2.840.113556.1.4.1941", "memberOf", "CN=Staff,\(base)"),
      ])
      search.scope = 1
      session.search(search, entries: 3)
      search.typesOnly = true
      search.timeLimit = 30
      session.search(search, entries: 2)
    },
    bound("paged", 100) { session in
      for page in 0..<3 {
        var search = Session.Search()
        let cookie: [UInt8] = page == 0 ? [] : Array(repeating: UInt8(page), count: 16)
        let next: [UInt8] = page == 2 ? [] : Array(repeating: UInt8(page + 1), count: 16)
        search.controls = [control("paged-results", DER.sequence(DER.integer(100), DER.tlv(4, cookie)))]
        search.done = [control("paged-results", DER.sequence(DER.integer(0), DER.tlv(4, next)))]
        session.search(search, entries: page == 2 ? 20 : 100)
      }
    },
    bound("active-directory", 60) { session in
      var search = Session.Search()
      search.references = 3
      search.controls = [
        control("sd-flags", DER.sequence(DER.integer(7))), control("show-deleted"),
        control("extended-dn", DER.sequence(DER.integer(1))),
      ]
      session.search(search, entries: 4)
      search = Session.Search()
      search.controls = [control("dirsync", DER.sequence(DER.integer(1), DER.integer(65536), DER.tlv(4, [])))]
      search.done = [control("dirsync", DER.sequence(DER.integer(0), DER.integer(0), DER.tlv(4, [1, 2, 3, 4])))]
      session.search(search, entries: 5)
      session.modify(alice, [(0, "member", "CN=Bob,\(base)")], controls: [control("permissive-modify")])
      session.delete("OU=Old,\(base)", controls: [control("tree-delete")])
    },
    bound("sorted", 5) { session in
      var search = Session.Search()
      search.controls = [control("server-sort", DER.sequence(DER.sequence(DER.text("cn"))))]
      session.search(search, entries: 3)
    },
    bound("synchronize", 10) { session in
      var search = Session.Search()
      search.controls = [control("sync-request", DER.sequence(DER.enumerated(1)))]
      search.entryControl = control(
        "sync-state", DER.sequence(DER.enumerated(1), DER.tlv(4, Array(repeating: 9, count: 16))))
      let request = session.request(search)
      session.out.client(request)
      // The refresh phase ends with an intermediate message before the result.
      let note = session.frame(
        session.number, DER.tlv(0x79, DER.text("1.3.6.1.4.1.4203.1.9.1.4", 0x80) + DER.tlv(0x81, DER.tlv(0xa1, [1, 1, 0xff]))))
      session.out.server(note)
      session.out.server(session.results(search, session.number, entries: 2))
      session.out.cover("operation.intermediate")
      session.note("SEARCH", search.base, 0, entries: 2)
    },
    bound("manage", 60) { session in
      let entry = "CN=New,OU=Staff,\(base)"
      session.add(entry)
      session.modify(
        entry, [(0, "mail", "new@example.test"), (1, "title", "Old"), (2, "sn", "Name"), (3, "uidNumber", "1")])
      session.compare(entry, "sn", "Name", 6)
      session.compare(entry, "sn", "Other", 5)
      let moved = DER.text(entry) + DER.text("CN=Moved") + [1, 1, 0xff] + DER.text("OU=Old,\(base)", 0x80)
      session.update("MODIFY_DN", "modify-dn", 0x6c, entry, moved)
      session.delete("CN=Moved,OU=Old,\(base)")
    },
    bound("careful-update", 3) { session in
      let entry = DER.tlv(0x64, DER.text(alice) + DER.tlv(0x30, DER.sequence(DER.text("sn"), DER.tlv(0x31, DER.text("Old")))))
      session.modify(
        alice, [(2, "sn", "New")],
        controls: [
          control("assertion", Filter.equals("sn", "Old").encoded),
          control("pre-read", DER.sequence(DER.text("sn"))), control("post-read", DER.sequence(DER.text("sn"))),
          control("proxied-authorization", Array("dn:\(alice)".utf8)), control("manage-dsa-it"),
        ], replies: [control("pre-read", entry), control("post-read", entry)])
    },
    recipe("password", 10) { session in
      session.bind(alice, password: "secret")
      session.extended("1.3.6.1.4.1.4203.1.11.3", "extended.who-am-i", answer: Array("dn:\(alice)".utf8))
      session.extended(
        "1.3.6.1.4.1.4203.1.11.1", "extended.password-modify",
        value: DER.sequence(DER.text("secret", 0x81), DER.text("better", 0x82)))
      session.extended("1.2.3.4.5", nil, 2, text: "Unknown operation")
      session.unbind()
    },
    bound("interleaved", 40) { session in
      var first = Session.Search()
      first.base = "OU=Large,\(base)"
      let second = Session.Search()
      let one = session.request(first)
      let two = session.request(second)
      let last = session.number
      session.out.client(one + two)
      session.out.server(session.results(second, last, entries: 1))
      session.out.server(session.results(first, last - 1, entries: 20))
      session.note("SEARCH", second.base, 0, entries: 1)
      session.note("SEARCH", first.base, 0, entries: 20)
      session.out.cover("session.interleaved")
    },
    bound("abandoned", 10) { session in
      var search = Session.Search()
      search.controls = [control("notification")]
      session.out.client(session.request(search))
      session.note("SEARCH", search.base, nil)
      let target = session.number
      session.number += 1
      session.out.client(
        session.frame(session.number, [0x50] + DER.integer(target).dropFirst()), pause: session.out.pause())
      session.out.cover("operation.abandon")
    },
    bound("size-limit", 20) { session in
      var search = Session.Search()
      search.sizeLimit = 10
      search.code = 4
      session.search(search, entries: 10)
    },
    recipe("disconnected", 10) { session in
      session.bind(administrator, password: "secret")
      session.out.server(
        session.frame(
          0, DER.tlv(0x78, DER.enumerated(52) + DER.text("") + DER.text("Shutting down") + DER.text("1.3.6.1.4.1.1466.20036", 0x8a))),
        pause: session.out.pause())
      session.out.cover("session.disconnection-notice", "code.52")
      session.out.conversation.ending = .closedByServer
    },
    recipe("dropped", 10) { session in
      session.bind(administrator, password: "secret")
      let search = Session.Search()
      session.out.client(session.request(search))
      session.note("SEARCH", search.base, nil)
      session.out.cover("session.dropped")
      session.out.conversation.ending = .resetByServer
    },
    failure("operations", 10, 1, "000004DC: LdapErr: DSID-0C090A5C, a successful bind must be completed"),
    failure("time", 5, 3), failure("referral", 10, 10, "Referral"), failure("limit", 3, 11),
    failure("control", 3, 12), failure("missing", 40, 32, "No such object", base: "OU=None,\(base)"),
    failure("alias", 1, 33), failure("name", 5, 34, base: "not a name"), failure("alias-target", 1, 36),
    failure("access", 20, 50), failure("busy", 3, 51), failure("loop", 1, 54),
    failure("matching", 2, 18), failure("other", 2, 80),
    bound("refused.updates", 10) { session in
      session.modify(alice, [(1, "title", "x")], 16)
      session.modify(alice, [(0, "color", "red")], 17)
      session.modify(alice, [(2, "userPassword", "a")], 19, text: "Password is too short")
      session.modify(alice, [(0, "mail", "a@example.test")], 20)
      session.modify(alice, [(2, "uidNumber", "x")], 21)
      session.modify(alice, [(1, "sn", "x")], 65)
      session.modify(alice, [(2, "cn", "x")], 67)
      session.modify("CN=Schema,\(base)", [(2, "objectClass", "x")], 69)
      session.add("CN=A=B,\(base)", 64)
      session.add(alice, 68)
      session.delete("OU=Staff,\(base)", 66)
      let moved = DER.text(alice) + DER.text("CN=Alice") + [1, 1, 0xff] + DER.text("DC=other,DC=test", 0x80)
      session.update("MODIFY_DN", "modify-dn", 0x6c, alice, moved, 71)
    },
  ]
}

/// The negotiation tokens of RFC 4178.
enum SPNEGO {
  static let kerberosID = DER.object([1, 2, 840, 113554, 1, 2, 2])
  private static let id = DER.object([1, 3, 6, 1, 5, 5, 2])
  private static let ntlmID = DER.object([1, 3, 6, 1, 4, 1, 311, 2, 2, 10])

  static func offer(_ mechanism: [UInt8], _ token: [UInt8]?) -> [UInt8] {
    let body = DER.context(0, DER.sequence(mechanism)) + (token.map { DER.context(2, DER.tlv(4, $0)) } ?? [])
    return DER.tlv(0x60, id + DER.context(0, DER.sequence(body)))
  }
  static func kerberos(_ ticket: [UInt8]) -> [UInt8] {
    offer(kerberosID, DER.tlv(0x60, kerberosID + [1, 0] + ticket))
  }
  static func ntlm(_ token: [UInt8]? = nil) -> [UInt8] { offer(ntlmID, token) }
  static func more(_ token: [UInt8]) -> [UInt8] {
    DER.context(
      1, DER.sequence(DER.context(0, DER.enumerated(1)), DER.context(1, ntlmID), DER.context(2, DER.tlv(4, token))))
  }
  static func answer(_ token: [UInt8]) -> [UInt8] { DER.context(1, DER.sequence(DER.context(2, DER.tlv(4, token)))) }
  static func accepted(_ token: [UInt8]? = nil) -> [UInt8] {
    DER.context(
      1, DER.sequence(DER.context(0, DER.enumerated(0)), token.map { DER.context(2, DER.tlv(4, $0)) } ?? []))
  }
}
