import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for names and directories.
  static let directories: [String: Check] = [
    "dns": Check(
      scope: dnsScope, loose: ["type", "signed", "answer.several"],
      observe: { flow, _ in dns(flow.datagrams.compactMap { flow in (flow.layer as? DNS).map { (flow.fromServer, $0) } }) }),
    "dns-tcp": Check(
      scope: dnsScope.union(["stream.pipelining", "stream.reordered", "stream.reuse", "stream.split"]),
      loose: ["type", "signed", "answer.several", "stream.reuse"], observe: dnsStream),
    "ldap": Check(
      scope: [
        "operation", "code", "bind", "scope", "search", "filter", "modify", "control", "extended", "result", "session", "cipher",
      ],
      loose: ["bind"], observe: ldap),
    "kerberos": Check(
      scope: kerberosScope,
      observe: { flow, record in
        var messages = [KerberosMessage]()
        converse(flow, record) { bytes, _ in
          guard bytes.count > 4, let message = KerberosMessage.parse(bytes) else { return .incomplete }
          messages.append(message)
          return .took(4 + bytes.prefix(4).reduce(0) { $0 << 8 | Int($1) })
        }
        return kerberos(messages)
      }),
    "kerberos-udp": Check(
      scope: kerberosScope,
      observe: { flow, _ in kerberos(flow.datagrams.compactMap { ($0.layer as? Kerberos)?.message }) }),
    "smb": Check(
      scope: [
        "async", "command", "compound", "context", "create", "dialect", "encryption", "info", "ioctl", "lock", "login",
        "negotiate", "oplock", "read", "rpc", "pipe", "session.logoff", "session.reauthenticated", "session.several-users",
        "share", "signing", "status", "write",
      ],
      loose: ["create", "info", "read", "write"], observe: smb),
  ]

  private static let kerberosScope: Set<String> = [
    "message", "error", "etype", "name", "ticket", "option", "padata", "address",
  ]

  private static let dnsScope: Set<String> = [
    "type", "code", "opcode", "class", "flag", "edns", "signed", "name", "answer",
  ]

  private static func dnsStream(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var found: [(fromServer: Bool, message: DNS)] = []
    converse(flow, record) { bytes, fromServer in
      guard case .message(let message, let count)? = try? DNSTCPFramer.parse(bytes) else { return .incomplete }
      found.append((fromServer, message))
      return .took(count)
    }
    var shown = dns(found)
    let queries = found.filter { !$0.fromServer }.map(\.message.id)
    let replies = found.filter(\.fromServer).map(\.message.id)
    if queries.count > 1 { shown.insert("stream.reuse") }
    // The length of a message arrives before the message, which the framer has to wait for.
    if !replies.isEmpty, flow.segments.contains(where: { $0.fromServer && $0.size == 2 }) { shown.insert("stream.split") }
    if zip(found, found.dropFirst()).contains(where: { !$0.fromServer && !$1.fromServer }) {
      shown.insert("stream.pipelining")
    }
    // One query may have several replies in a row.
    let order = replies.enumerated().filter { $0.offset == 0 || replies[$0.offset - 1] != $0.element }.map(\.element)
    if order.count == queries.count, order != queries { shown.insert("stream.reordered") }
    return shown
  }

  private static func dns(_ messages: [(fromServer: Bool, message: DNS)]) -> Set<String> {
    var shown = Set<String>()
    for (_, message) in messages {
      let question = message.questions.first
      let name = question?.name ?? ""
      if let question { shown.insert("type.\(question.typeName)") }
      if question?.recordClass == 3 { shown.insert("class.CH") }
      for record in message.answers + message.authorities + message.additionals where record.type != 41 && !record.rdata.isEmpty {
        // Private types have no other meaning than their bytes.
        if case .other = message.content(of: record), record.type < 65280 {
          shown.insert("type.\(record.typeName) unread")
        } else {
          shown.insert("type.\(record.typeName)")
        }
      }
      if let edns = message.edns0 {
        shown.insert("edns.size")
        if edns.dnssecOK { shown.insert("edns.do") }
        for option in edns.options {
          switch option {
          case .nameServerIdentifier: shown.insert("edns.nsid")
          case .clientSubnet: shown.insert("edns.subnet")
          case .cookie: shown.insert("edns.cookie")
          case .keepalive: shown.insert("edns.keepalive")
          case .padding: shown.insert("edns.padding")
          case .extendedError: shown.insert("edns.error")
          case .other: shown.insert("edns.unread")
          }
        }
      }
      if message.isResponse {
        shown.insert("code.\(message.responseCodeName)")
        if message.authoritativeAnswer { shown.insert("flag.AA") }
        if message.recursionAvailable { shown.insert("flag.RA") }
        if message.authenticData { shown.insert("flag.AD") }
        if message.truncated { shown.insert("flag.TC") }
        if !name.isEmpty, message.answers.contains(where: { $0.name == name }) { shown.insert("name.compression") }
        guard message.opcode == 0 else { continue }
        let types = message.answers.map(\.type)
        if Set(types).count < types.count { shown.insert("answer.several") }
        if types.contains(5), question?.type != 5 { shown.insert("answer.alias") }
        if types.contains(46) { shown.insert("signed.answer") }
        if types.isEmpty {
          let authority = message.authorities.first?.type
          if authority == 6 { shown.insert(message.extendedResponseCode == 3 ? "answer.negative" : "answer.nodata") }
          if authority == 2 { shown.insert("answer.referral") }
        }
      } else {
        shown.insert("opcode.\(message.opcodeName)")
        if message.recursionDesired { shown.insert("flag.RD") }
        if message.checkingDisabled { shown.insert("flag.CD") }
        if question?.type == 2, name.isEmpty { shown.insert("name.root") }
        if name.hasSuffix(".in-addr.arpa") { shown.insert("name.reverse4") }
        if name.hasSuffix(".ip6.arpa") { shown.insert("name.reverse6") }
        if name.hasPrefix("xn--") { shown.insert("name.international") }
        if name.contains(where: \.isUppercase) { shown.insert("name.mixedcase") }
      }
    }
    return shown
  }

  private static func ldap(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    var mechanism: String?
    var isLoggedIn = false
    /// Operations without a result yet.
    var open: [Int] = []

    let keys = ServiceKeys(record.keyLog ?? [])
    var login = ServiceLogin(keys)

    func note(_ message: LDAPMessage) {
      for control in message.controls {
        if case .other = control.content { shown.insert("control.\(control.oid) unread") }
        shown.insert("control.\(control.name ?? control.oid)")
      }
      guard let body = message.body else { return _ = shown.insert("operation.unread") }
      if let result = body.result {
        shown.insert("code.\(result.code)")
        if let place = open.firstIndex(of: message.messageID) {
          if place > 0 { shown.insert("session.interleaved") }
          open.remove(at: place)
        }
      }
      switch body {
      case .bind(_, let name, let credentials):
        shown.insert("operation.bind")
        open.append(message.messageID)
        switch credentials {
        case .simple(let password):
          shown.insert(name.isEmpty ? "bind.anonymous" : password.isEmpty ? "bind.unauthenticated" : "bind.simple")
        case .sasl(let name, let token):
          mechanism = name
          login.take(token)
        case .other: shown.insert("bind.unread")
        }
      case .bindResult(let result, let token):
        isLoggedIn = result.code == 0
        login.take(token)
        if isLoggedIn, login.cipher == "ntlm" { shown.insert("bind.ntlm") }
        if isLoggedIn, let mechanism { shown.insert("bind.\(mechanism)") }
      case .unbind: shown.insert("operation.unbind")
      case .search(let search):
        open.append(message.messageID)
        shown.insert("operation.search")
        shown.insert(["scope.base", "scope.one", "scope.subtree", "scope.subordinates"][search.scope.rawValue])
        if search.sizeLimit > 0 { shown.insert("search.size-limit") }
        if search.timeLimit > 0 { shown.insert("search.time-limit") }
        if search.typesOnly { shown.insert("search.types-only") }
        if !search.attributes.isEmpty { shown.insert("search.attributes") }
        filter(search.filter)
      case .reference: shown.insert("result.reference")
      case .modify(_, let changes):
        shown.insert("operation.modify")
        for change in changes { shown.insert("modify.\(change.kind)") }
      case .add: shown.insert("operation.add")
      case .delete: shown.insert("operation.delete")
      case .modifyName: shown.insert("operation.modify-dn")
      case .compare: shown.insert("operation.compare")
      case .abandon(let number):
        shown.insert("operation.abandon")
        open.removeAll { $0 == number }
      case .extended(let oid, _):
        shown.insert("operation.extended")
        let name = LDAPMessage.extendedOperationName(oid)
        if name == "start-tls" { shown.insert("session.starttls") } else if let name { shown.insert("extended.\(name)") }
      case .extendedResult(_, let oid, _):
        if let oid, LDAPMessage.extendedOperationName(oid) == "notice-of-disconnection" {
          shown.insert("session.disconnection-notice")
        }
      case .intermediate: shown.insert("operation.intermediate")
      default: break
      }
    }
    func filter(_ item: LDAPFilter) {
      switch item {
      case .and(let list):
        shown.insert("filter.and")
        list.forEach(filter)
      case .or(let list):
        shown.insert("filter.or")
        list.forEach(filter)
      case .not(let item):
        shown.insert("filter.not")
        filter(item)
      case .equals: shown.insert("filter.equality")
      case .substrings: shown.insert("filter.substrings")
      case .greaterOrEqual: shown.insert("filter.greater")
      case .lessOrEqual: shown.insert("filter.less")
      case .present: shown.insert("filter.present")
      case .approximatelyEquals: shown.insert("filter.approximate")
      case .matches: shown.insert("filter.extensible")
      }
    }

    converse(flow, record) { bytes, fromServer in
      if isLoggedIn, mechanism != nil, bytes.first != 0x30 {
        guard let message = SASLProtectedMessage.parse(bytes) else { return .incomplete }
        guard let (text, isSealed) = login.open(message.token, fromServer), let inner = LDAPMessage.parse(text) else {
          shown.insert("session.unread")
          return .took(message.bytesConsumed)
        }
        shown.insert(isSealed ? "session.sealed" : "session.signed")
        if let cipher = login.cipher { shown.insert("cipher.\(cipher)") }
        note(inner)
        return .took(message.bytesConsumed)
      }
      guard let message = LDAPMessage.parse(bytes) else { return .incomplete }
      note(message)
      if fromServer, shown.contains("session.starttls"), case .extendedResult(let result, _, _)? = message.body,
        result.code == 0, !isLoggedIn {
        return .secures(message.bytesConsumed)
      }
      return .took(message.bytesConsumed)
    }
    if !open.isEmpty { shown.insert("session.dropped") }
    return shown
  }

  // MARK: Kerberos

  private static func kerberos(_ messages: [KerberosMessage]) -> Set<String> {
    var shown = Set<String>()
    /// The service of the last request, to see a referral to another realm.
    var asked: KerberosName?
    func note(_ name: KerberosName?) {
      guard let name else { return }
      shown.insert([1: "name.principal", 2: "name.service-instance", 3: "name.service-host", 10: "name.enterprise"][name.type] ?? "name.unread")
    }
    func note(_ items: [KerberosPreauthentication]) {
      for item in items {
        shown.insert("padata.\(item.name ?? String(item.type))")
        // The parts with signatures of a certificate login are random in this traffic.
        if case .other = item.content, item.type != 16, item.type != 17 { shown.insert("padata.\(item.type) unread") }
      }
    }
    for message in messages {
      switch message.contents {
      case .request(let request):
        shown.insert(message.messageType == .asReq ? "message.AS-REQ" : "message.TGS-REQ")
        note(request.client)
        note(request.service)
        note(request.preauthentication)
        for name in request.options.names { shown.insert("option.\(name)") }
        if request.addresses.contains(where: { $0.description != nil }) { shown.insert("address.client") }
        asked = request.service
      case .reply(let reply):
        shown.insert(message.messageType == .asRep ? "message.AS-REP" : "message.TGS-REP")
        note(reply.ticket.service)
        note(reply.preauthentication)
        shown.insert("etype.\(reply.ticket.encrypted.encryptionType)")
        shown.insert("etype.\(reply.encrypted.encryptionType)")
        if asked?.parts.first != "krbtgt", reply.ticket.service.parts.first == "krbtgt" { shown.insert("ticket.referral") }
      case .failure(let failure):
        shown.formUnion(["message.KRB-ERROR", "error.\(failure.code)"])
        note(failure.preauthentication)
      default: shown.insert("message.unread")
      }
    }
    return shown
  }

  // MARK: SMB

  static func smbKeys(_ record: ExpectedFlow) -> [UInt64: Data] {
    var keys: [UInt64: Data] = [:]
    for line in record.keyLog ?? [] {
      let parts = line.split(separator: " ")
      guard parts.count == 3, parts[0] == "SMB_SESSION" else { continue }
      keys[bytes(hex: parts[1]).reversed().reduce(0) { $0 << 8 | UInt64($1) }] = bytes(hex: parts[2])
    }
    return keys
  }

  private static func smb(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var connection = SMB2Connection(sessionKeys: smbKeys(record))
    var requests: [UInt64: SMB2Contents] = [:]
    var users = [String]()
    var shown = Set<String>()
    var files: [SMB2FileID: (read: MovedParts, written: MovedParts)] = [:]
    /// Which trees are pipes.
    var pipes = Set<UInt32>()

    func note(_ received: SMB2Connection.Received) {
      let message = received.message
      switch received.protection {
      case .none: break
      case .signed(let algorithm, let isValid):
        let name = [.hmacSHA256: "hmac-sha256", .aesCMAC: "aes-cmac", .aesGMAC: "aes-gmac"][algorithm]!
        shown.insert(isValid == true ? "signing.\(name)" : "signing.\(name) unchecked")
      case .encrypted(let cipher):
        shown.insert("encryption." + [.aes128CCM: "aes-128-ccm", .aes128GCM: "aes-128-gcm", .aes256GCM: "aes-256-gcm", .aes256CCM: "aes-256-ccm"][cipher]!)
      }
      guard let contents = message.contents, let command = message.command else { return _ = shown.insert("command.unread") }
      if message.isResponse {
        shown.insert("status.0x" + String(format: "%08x", message.status))
        if message.asyncID != nil {
          if message.status == 0x103 { shown.insert("async.pending") }
          if message.status == 0xC000_0120 { shown.insert("async.cancelled") }
        }
        reply(contents, to: requests[message.messageID])
        if case .treeConnectReply(let share) = contents, share.kind == .pipe { pipes.insert(message.treeID) }
        move(contents, requests[message.messageID], isPipe: pipes.contains(message.treeID))
        if case .failure = contents, command == .sessionSetup { shown.insert("login.failed") }
      } else {
        shown.insert("command." + commandNames[Int(command.rawValue)])
        if command != .cancel { requests[message.messageID] = contents }
        request(contents)
      }
    }

    func note(_ contexts: [SMB2NegotiateContext]) {
      for context in contexts {
        switch context {
        case .preauthentication: shown.insert("context.preauth")
        case .encryption: shown.insert("context.encryption")
        case .compression: shown.insert("context.compression")
        case .serverName: shown.insert("context.netname")
        case .signing: shown.insert("context.signing")
        case .transport: shown.insert("context.transport")
        case .remoteMemory: shown.insert("context.rdma")
        case .other: shown.insert("context.unread")
        }
      }
    }

    func request(_ contents: SMB2Contents) {
      switch contents {
      case .negotiate(let offer): note(offer.contexts)
      case .sessionSetup(let token, _, _):
        guard let login = SPNEGOToken.parse(token), let inner = login.token else { return _ = shown.insert("login.unread") }
        if case .authenticate(_, let user, _, _, _, _)? = NTLMMessage.parse(inner) {
          shown.insert("login.ntlm")
          users.append(user ?? "")
        } else if case .application? = KerberosMessage.parse(token: inner)?.contents {
          shown.insert("login.kerberos")
        }
      case .create(let open):
        shown.insert(["create.superseded", "create.open", "create.new", "create.open-or-new", "create.overwrite", "create.overwrite"][Int(open.disposition.rawValue)])
        if open.isDirectory { shown.insert("create.directory") }
        if open.deletesOnClose { shown.insert("create.delete-on-close") }
        if open.oplock == .exclusive { shown.insert("oplock.exclusive") }
        for context in open.contexts {
          switch context {
          case .lease: shown.insert("create.lease")
          case .durableHandle, .durableHandleV2: shown.insert("create.durable")
          case .maximalAccess: shown.insert("create.maximal-access")
          case .previousVersion(let time?) where time.timeIntervalSince1970 > 0: shown.insert("create.previous-version")
          default: shown.insert("create.unread")
          }
        }
      case .read(_, let offset, let length):
        if offset > 0 { shown.insert("read.several") }
        if length > 65536 { shown.insert("read.large") }
      case .write(_, let offset, _): if offset > 0 { shown.insert("write.several") }
      case .lock(_, let locks): for lock in locks { shown.insert("lock.\(lock.kind)") }
      case .setInfo(_, let level, _, let data): information(data, level, isChange: true)
      default: break
      }
    }

    func move(_ reply: SMB2Contents, _ request: SMB2Contents?, isPipe: Bool) {
      switch (reply, request) {
      case (.createReply(let answer), _):
        if !isPipe { files[answer.file] = (MovedParts(size: answer.size), MovedParts(size: answer.size)) }
      case (.readReply(let data), .read(let file, let offset, _)?):
        if isPipe { shown.insert("pipe.messages") }
        files[file]?.read.add(offset, data.count)
      case (.writeReply, .write(_, 0, let data)?) where isPipe:
        if case .pipe(let call)? = SMB2ControlData.parse(data, code: 0x0011_C017, isReply: false), case .bind = call.body {
          shown.insert("rpc.bind")
        }
      case (.writeReply, .write(let file, let offset, let data)?): files[file]?.written.add(offset, data.count)
      case (.empty, .setInfo(let file, let level, _, let data)?):
        if case .endOfFile(let size)? = SMB2Information.parse(data, level) { files[file]?.written.resize(size) }
      default: break
      }
    }

    func information(_ data: Data, _ level: SMB2InformationLevel, isChange: Bool) {
      switch SMB2Information.parse(data, level) {
      case .basic: shown.insert("info.basic")
      case .standard: shown.insert("info.standard")
      case .rename: shown.insert("info.rename")
      case .disposition: shown.insert("info.disposition")
      case .endOfFile: shown.insert("info.end-of-file")
      case .all: shown.insert("info.file-all")
      case .volume: shown.insert("info.volume")
      case .volumeSize: shown.insert("info.size")
      case .volumeAttributes: shown.insert("info.attributes")
      case .security(let descriptor) where descriptor.owner != nil: shown.insert(isChange ? "info.security-set" : "info.security")
      default: shown.insert("info.unread")
      }
    }

    func reply(_ contents: SMB2Contents, to request: SMB2Contents?) {
      switch (contents, request) {
      case (.negotiateReply(let answer), _): note(answer.contexts)
      case (.sessionSetupReply(_, let flags), _):
        if flags.contains(.guest) { shown.insert("login.guest") }
        if flags.contains(.anonymous) { shown.insert("login.anonymous") }
        if flags.contains(.encrypts) { shown.insert("encryption.session") }
      case (.treeConnectReply(let share), _): shown.insert("share.\(share.kind)")
      case (.output(let data), .queryInfo(_, let level, _, _)?): information(data, level, isChange: false)
      case (.output(let data), .queryDirectory(_, let level, _)?):
        if SMB2DirectoryEntry.parse(data, level: level)?.isEmpty != false { shown.insert("command.QUERY_DIRECTORY unread") }
      case (.output(let data), .changeNotify?):
        if SMB2Change.parse(data)?.isEmpty != false { shown.insert("command.CHANGE_NOTIFY unread") }
      case (.controlReply(_, let code, let output), .control(_, _, let input)?):
        let (asked, answered) = (SMB2ControlData.parse(input, code: code, isReply: false), SMB2ControlData.parse(output, code: code, isReply: true))
        guard let name = SMB2ControlData.name(code), let asked, let answered else { return _ = shown.insert("ioctl.unread") }
        if case .other = asked { shown.insert("ioctl.unread") }
        if case .other = answered { shown.insert("ioctl.unread") }
        shown.insert("ioctl.\(name)")
        if case .pipe(let call) = asked, case .bind(let contexts) = call.body, contexts.allSatisfy({ $0.interface.name != nil }),
          case .pipe(let answer) = answered, case .bindAnswer = answer.body
        {
          shown.insert("rpc.bind")
        }
      case (.failure, .control(_, let code, _)?):
        // No output to look at.
        if SMB2ControlData.name(code)?.hasSuffix("reparse-point") == true { shown.insert("ioctl.reparse-point") }
      case (.oplockBreak, _): shown.insert("oplock.break")
      case (.empty, _): break
      default: break
      }
    }

    converse(flow, record) { bytes, fromServer in
      guard let frame = SMB2Message.unframeNetBIOS(bytes) else { return .incomplete }
      switch connection.receive(frame.payload, fromServer: fromServer) {
      case .messages(let list):
        list.forEach(note)
        if list.count > 1, !fromServer {
          shown.insert(list[1].message.flags & 4 != 0 ? "compound.related" : "compound.unrelated")
        }
        if list.contains(where: { $0.message.command == .logoff }) { shown.insert("session.logoff") }
      case .oldNegotiate(let old): if old.dialects.contains("SMB 2.002") { shown.insert("negotiate.smb1") }
      case .sealed, nil: shown.insert("command.unread")
      }
      return .took(frame.bytesConsumed)
    }
    let names: [UInt16: String] = [0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1"]
    if let dialect = connection.dialect { shown.insert("dialect.\(names[dialect]!)") }
    for file in files.values {
      if file.read.isPartial { shown.insert("read.parts") }
      if file.read.goesBack { shown.insert("read.unordered") }
      if file.written.goesBack && !file.written.repeats { shown.insert("write.unordered") }
      if file.written.repeats { shown.insert("write.rewritten") }
      if file.written.isCut { shown.insert("write.truncated") }
      if let first = file.written.first, file.written.size > 0 {
        shown.insert(first == file.written.size ? "write.append" : "write.patched")
      }
    }
    let known = Set(users)
    if known.count > 1 { shown.insert("session.several-users") }
    if known.count < users.count { shown.insert("session.reauthenticated") }
    return shown
  }

  private static let commandNames = [
    "NEGOTIATE", "SESSION_SETUP", "LOGOFF", "TREE_CONNECT", "TREE_DISCONNECT", "CREATE", "CLOSE", "FLUSH", "READ",
    "WRITE", "LOCK", "IOCTL", "CANCEL", "ECHO", "QUERY_DIRECTORY", "CHANGE_NOTIFY", "QUERY_INFO", "SET_INFO",
    "OPLOCK_BREAK",
  ]
}

/// The keys of services and users in a key log.
struct ServiceKeys {
  var kerberos: [KerberosKey] = []
  var ntlm: [Data] = []

  init(_ lines: [String]) {
    for line in lines {
      let words = line.split(separator: " ")
      if words.first == "KERBEROS_KEY", words.count == 3, let type = Int32(words[1]),
        let key = KerberosKey(encryptionType: type, bytes: DecodeCoverage.bytes(hex: words[2])) {
        kerberos.append(key)
      }
      if words.first == "NTLM_HASH", words.count == 2 { ntlm.append(DecodeCoverage.bytes(hex: words[1])) }
    }
  }
}

/// A login of GSS-API in LDAP, for opening the messages after it.
struct ServiceLogin {
  private let keys: ServiceKeys
  private var kerberos: KerberosSecurityContext?
  private var ntlm: NTLMSecurityContext?
  private var challenge: Data?
  init(_ keys: ServiceKeys) { self.keys = keys }

  /// The cipher that protects messages.
  var cipher: String? {
    if ntlm != nil { return "ntlm" }
    return kerberos.flatMap { [17: "aes128", 18: "aes256", 19: "aes128-sha256", 20: "aes256-sha384", 23: "rc4"][$0.encryptionType] }
  }

  mutating func take(_ token: Data?) {
    guard let token, !token.isEmpty else { return }
    let inner = SPNEGOToken.parse(token)?.token ?? token
    if let message = NTLMMessage.parse(inner) {
      switch message {
      case .challenge: challenge = inner
      case .authenticate:
        guard let challenge else { return }
        ntlm = NTLMSecurityContext(challenge: challenge, authenticate: inner, passwordHashes: keys.ntlm)
      default: break
      }
      return
    }
    switch KerberosMessage.parse(token: inner)?.contents {
    case .application(let request)?: kerberos = KerberosSecurityContext(request: request, serviceKeys: keys.kerberos)
    case .applicationReply(let reply)?: _ = kerberos?.receive(reply)
    default: break
    }
  }

  mutating func open(_ token: Data, _ fromServer: Bool) -> (text: Data, isSealed: Bool)? {
    if ntlm != nil {
      guard let text = ntlm?.unwrap(token, fromServer: fromServer) else { return nil }
      return (text, text != token.dropFirst(16))
    }
    guard let text = kerberos?.unwrap(token) else { return nil }
    return (text, GSSWrapToken(token)?.isSealed ?? true)
  }
}

/// How the parts of a file were moved.
struct MovedParts {
  /// The size before the move.
  let size: UInt64
  private(set) var first: UInt64?
  private(set) var goesBack = false
  /// Some byte was moved twice.
  private(set) var repeats = false
  /// The file became shorter than what was written.
  private(set) var isCut = false
  private var ranges: [Range<UInt64>] = []
  private var end: UInt64 = 0
  init(size: UInt64) { self.size = size }

  mutating func add(_ place: UInt64, _ count: Int) {
    let range = place..<place + UInt64(count)
    if first == nil { first = place } else if place < end { goesBack = true }
    if ranges.contains(where: { $0.overlaps(range) }) { repeats = true }
    if let last = ranges.last, last.upperBound == place { ranges[ranges.count - 1] = last.lowerBound..<range.upperBound } else { ranges.append(range) }
    end = range.upperBound
  }
  mutating func resize(_ size: UInt64) { if ranges.contains(where: { $0.upperBound > size }) { isCut = true } }

  /// Some bytes of the file were not moved.
  var isPartial: Bool {
    var reached: UInt64 = 0
    for range in ranges.sorted(by: { $0.lowerBound < $1.lowerBound }) {
      if range.lowerBound > reached { return true }
      reached = max(reached, range.upperBound)
    }
    return first != nil && reached < size
  }
}
