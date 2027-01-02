import Foundation
import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// One SMB 2 or 3 connection. NTLM logins, signatures and encryption are computed for real.
struct SMBSession {
  enum Command: UInt16, CaseIterable {
    case negotiate, sessionSetup, logoff, treeConnect, treeDisconnect, create, close, flush, read, write
    case lock, ioctl, cancel, echo, queryDirectory, changeNotify, queryInfo, setInfo, oplockBreak

    /// The name in the specification without its prefix.
    var name: String {
      switch self {
      case .negotiate: "NEGOTIATE"
      case .sessionSetup: "SESSION_SETUP"
      case .logoff: "LOGOFF"
      case .treeConnect: "TREE_CONNECT"
      case .treeDisconnect: "TREE_DISCONNECT"
      case .create: "CREATE"
      case .close: "CLOSE"
      case .flush: "FLUSH"
      case .read: "READ"
      case .write: "WRITE"
      case .lock: "LOCK"
      case .ioctl: "IOCTL"
      case .cancel: "CANCEL"
      case .echo: "ECHO"
      case .queryDirectory: "QUERY_DIRECTORY"
      case .changeNotify: "CHANGE_NOTIFY"
      case .queryInfo: "QUERY_INFO"
      case .setInfo: "SET_INFO"
      case .oplockBreak: "OPLOCK_BREAK"
      }
    }
  }

  enum Status: UInt32 {
    case success = 0
    case pending = 0x103
    case bufferOverflow = 0x8000_0005
    case noMoreFiles = 0x8000_0006
    case invalidParameter = 0xc000_000d
    case endOfFile = 0xc000_0011
    case moreProcessing = 0xc000_0016
    case accessDenied = 0xc000_0022
    case nameNotFound = 0xc000_0034
    case nameCollision = 0xc000_0035
    case pathNotFound = 0xc000_003a
    case sharingViolation = 0xc000_0043
    case quotaExceeded = 0xc000_0044
    case lockNotGranted = 0xc000_0055
    case deletePending = 0xc000_0056
    case logonFailure = 0xc000_006d
    case accountRestriction = 0xc000_006e
    case passwordExpired = 0xc000_0071
    case accountDisabled = 0xc000_0072
    case diskFull = 0xc000_007f
    case isDirectory = 0xc000_00ba
    case notSupported = 0xc000_00bb
    case badNetworkName = 0xc000_00cc
    case directoryNotEmpty = 0xc000_0101
    case cancelled = 0xc000_0120
    case fileClosed = 0xc000_0128
    case sessionDeleted = 0xc000_0203
    case accountLocked = 0xc000_0234
    case notCovered = 0xc000_0257

    var isError: Bool { rawValue >> 30 == 3 && self != .moreProcessing }
    /// Replies that keep their normal layout.
    var hasBody: Bool { self == .success || self == .moreProcessing || self == .bufferOverflow }
    var hexadecimal: String { "0x" + hex(be(rawValue)) }
  }

  enum Signing: UInt16 { case hmac = 0, cmac = 1, gmac = 2 }
  enum Cipher: UInt16 {
    case ccm128 = 1, gcm128 = 2, gcm256 = 4
    var name: String { self == .ccm128 ? "aes-128-ccm" : self == .gcm128 ? "aes-128-gcm" : "aes-256-gcm" }
  }

  /// One request with its reply.
  struct Call {
    var command: Command
    var request: Content
    var reply: Content
    var detail: String?
    var status = Status.success
    var fields: [String: String] = [:]
    /// The file that it is about, and for its data the place and the bytes.
    var file: [UInt8]?
    var place = 0
    var data: Content?
    /// The size that an opened file has, or the new one.
    var size: Int?
    /// Units of 64 KiB that the call may move.
    var charge: UInt16 = 1
    init(
      _ command: Command, _ request: Content, _ reply: Content, detail: String? = nil,
      status: Status = .success, fields: [String: String] = [:], charge: UInt16 = 1
    ) {
      (self.command, self.request, self.reply, self.detail) = (command, request, reply, detail)
      (self.status, self.fields, self.charge) = (status, fields, charge)
    }
  }

  static let time: UInt64 = 133_444_736_000_000_000
  static let failure = Content(le(UInt16(9)) + [0, 0, 0, 0, 0, 0, 0])
  static let host = "FILES"

  var out: ConversationBuilder
  var dialect: UInt16 = 0x0311
  var signing = Signing.gmac
  var cipher: Cipher?
  var next: UInt64 = 0
  var session: UInt64 = 0
  var tree: UInt32 = 0
  var user: [String: String] = [:]
  var shares: [UInt32: String] = [:]
  private var key = [UInt8]()
  private var digest = [UInt8](repeating: 0, count: 64)
  /// The digest after the negotiation. Every login continues from it.
  private var negotiatedDigest = [UInt8](repeating: 0, count: 64)
  /// Both sides of the negotiation, as a client repeats them to detect a downgrade.
  private(set) var offered = [UInt8]()
  private(set) var accepted = [UInt8]()
  private var isEncrypted = false
  private var signs = false
  private var files: UInt64 = 0

  /// What was moved of an open file. A pipe has no contents.
  private struct Moved {
    var read, written: MovedFile
  }
  private var moved: [[UInt8]: Moved] = [:]
  private var opened: [UInt8] = []
  /// What the Windows programs say that a case moves.
  var programs: [[UInt8]: String] = [:]
  private mutating func noteFile(_ call: Call) -> [String: String] {
    guard let handle = call.file else { return [:] }
    let file = handle == Self.any ? opened : handle
    let worked = !call.status.isError
    switch call.command {
    case .create where worked:
      opened = file
      guard shares[tree]?.hasSuffix("IPC$") != true else { return [:] }
      let empty = MovedFile(name: call.detail ?? "", size: call.size ?? 0)
      moved[file] = Moved(read: empty, written: empty)
    case .read where worked: moved[file]?.read.add(call.data!, at: call.place)
    case .write where worked: moved[file]?.written.add(call.data!, at: call.place)
    case .setInfo where worked: if let size = call.size { moved[file]?.written.resize(size) }
    case .close:
      guard let file = moved.removeValue(forKey: file) else { return [:] }
      var fields = [String: String]()
      fields["received_file"] = file.read.text
      fields["sent_file"] = file.written.text
      fields["executable"] = programs.removeValue(forKey: handle == Self.any ? opened : handle)
      return fields
    default: break
    }
    return [:]
  }

  init(_ out: ConversationBuilder) { self.out = out }

  // MARK: Keys

  private enum Use { case signing, client, server }

  /// The key derivation of NIST SP 800-108 in counter mode.
  private func derive(_ use: Use, _ size: Int = 16) -> [UInt8] {
    let old = dialect < 0x0311
    let label =
      switch use {
      case .signing: old ? "SMB2AESCMAC" : "SMBSigningKey"
      case .client: old ? "SMB2AESCCM" : "SMBC2SCipherKey"
      case .server: old ? "SMB2AESCCM" : "SMBS2CCipherKey"
      }
    let context =
      switch use {
      case .signing: Array("SmbSign\0".utf8)
      case .client: Array("ServerIn \0".utf8)
      case .server: Array("ServerOut\0".utf8)
      }
    let input = be(UInt32(1)) + Array(label.utf8) + [0, 0] + (old ? context : digest) + be(UInt32(size * 8))
    return Array(HashKind.sha256.hmac(key, input)[..<size])
  }

  /// SMB 2 and 3.0 have one method each. Later versions choose.
  private var method: Signing { dialect < 0x0300 ? .hmac : dialect < 0x0311 ? .cmac : signing }

  private mutating func remember(_ message: Content) {
    guard dialect == 0x0311 else { return }
    digest = Array(SHA512.hash(data: digest + message.bytes))
  }

  private func signature(_ message: [UInt8], _ id: UInt64, server: Bool, cancel: Bool = false) throws -> [UInt8] {
    if dialect < 0x0300 { return Array(HashKind.sha256.hmac(key, message)[..<16]) }
    let secret = derive(.signing)
    if method == .hmac { return Array(HashKind.sha256.hmac(secret, message)[..<16]) }
    if method == .cmac { return BlockCipher(secret).authenticate(message) }
    let nonce = le(id) + [(server ? 1 : 0) | (cancel ? 2 : 0), 0, 0, 0]
    let box = try AES.GCM.seal([UInt8](), using: SymmetricKey(data: secret), nonce: AES.GCM.Nonce(data: nonce), authenticating: message)
    return Array(box.tag)
  }

  // MARK: Messages

  struct Header {
    var id: UInt64
    var status = Status.success
    var isReply = false
    var related = false
    var asynchronous: UInt64?
    var tree: UInt32
    var signs = false
    var charge: UInt16 = 1
  }

  /// A message with its header. In a chain, all but the last fill up to eight bytes.
  func message(_ command: Command, _ header: Header, _ body: Content, last: Bool = true) throws -> Content {
    var body = body
    let size = 64 + body.count
    let padding = last ? 0 : (8 - size % 8) % 8
    if padding > 0 { body.append(fill: 0, count: padding) }
    var flags: UInt32 = header.isReply ? 1 : 0
    if header.asynchronous != nil { flags |= 2 }
    if header.related { flags |= 4 }
    if header.signs { flags |= 8 }
    var bytes: [UInt8] = [0xfe, 0x53, 0x4d, 0x42] + le(UInt16(64))
    bytes += le(dialect >= 0x0210 && command != .negotiate ? header.charge : 0)
    bytes += le(header.status.rawValue) + le(command.rawValue) + le(UInt16(32)) + le(flags)
    bytes += le(UInt32(last ? 0 : size + padding)) + le(header.id)
    bytes += header.asynchronous.map { le($0) } ?? (le(UInt32(0xfeff)) + le(header.tree))
    bytes += le(session) + Array(repeating: 0, count: 16)
    guard header.signs else { return Content(bytes) + body }
    let tag = try signature(
      bytes + body.bytes, header.id, server: header.isReply, cancel: command == .cancel)
    bytes.replaceSubrange(48..<64, with: tag)
    return Content(bytes) + body
  }

  /// Adds the length, and encrypts if the session asks for it.
  private mutating func framed(_ content: Content, server: Bool) throws -> Content {
    var content = content
    if isEncrypted, let cipher {
      let secret = derive(server ? .server : .client, cipher == .gcm256 ? 32 : 16)
      let nonce = out.rng.bytes(cipher == .ccm128 ? 11 : 12)
      let rest =
        nonce + Array(repeating: 0, count: 16 - nonce.count) + le(UInt32(content.count)) + [0, 0, 1, 0]
        + le(session)
      let sealed: (tag: [UInt8], data: [UInt8])
      if cipher == .ccm128 {
        sealed = BlockCipher(secret).seal(content.bytes, nonce: nonce, authenticating: rest)
      } else {
        let box = try AES.GCM.seal(
          content.bytes, using: SymmetricKey(data: secret), nonce: AES.GCM.Nonce(data: nonce),
          authenticating: rest)
        sealed = (Array(box.tag), Array(box.ciphertext))
      }
      content = Content([0xfd, 0x53, 0x4d, 0x42] + sealed.tag + rest + sealed.data)
    }
    return Content(be(UInt32(content.count))) + content
  }

  mutating func send(_ content: Content, server: Bool, pause: UInt64 = 0) throws {
    let content = try framed(content, server: server)
    if server { out.server(content, pause: pause) } else { out.client(content, pause: pause) }
  }

  static func text(_ status: Status) -> String {
    "\(status.isError ? "ERR" : "OK") (\(status.hexadecimal))"
  }

  func shown(_ call: Call) -> String { call.detail.map { "\(call.command.name) \($0)" } ?? call.command.name }

  /// The values that a log should show for a call.
  func facts(_ call: Call, _ tree: UInt32) -> [String: String] {
    var fields = user.merging(call.fields) { $1 }
    fields["command"] = call.command.name
    fields["status"] = call.status.hexadecimal
    fields["dialect"] = "0x" + hex(be(dialect))
    if call.command != .treeConnect { fields["share"] = shares[tree] } else { fields["share"] = call.detail }
    return fields
  }

  /// A monitor cannot read encrypted calls without the key of the session.
  mutating func note(_ call: Call, answered: Bool = true) {
    out.cover("command.\(call.command.name)")
    if answered { out.cover("status.\(call.status.hexadecimal)") }
    var fields = facts(call, tree).merging(noteFile(call)) { $1 }
    if !answered { fields = user.merging(["command": call.command.name, "dialect": fields["dialect"]!]) { $1 } }
    let record = ExpectedTransaction(
      "smb", request: shown(call), response: answered ? Self.text(call.status) : nil,
      !answered ? .unanswered : call.status.isError ? .error : .ok, fields: fields)
    if isEncrypted { out.expectInside(record) } else { out.expect(record) }
  }

  mutating func take(_ charge: UInt16 = 1) -> UInt64 {
    defer { next += UInt64(charge) }
    return next
  }

  /// Calls that travel in one packet of each direction.
  mutating func run(_ calls: [Call], related: Bool = false, pause: UInt64 = 0) throws {
    var request = Content()
    var reply = Content()
    for (index, call) in calls.enumerated() {
      let last = index == calls.count - 1
      var header = Header(id: take(call.charge), tree: tree, charge: call.charge)
      header.signs = signs && !isEncrypted
      header.related = related && index > 0
      request.append(try message(call.command, header, call.request, last: last))
      header.isReply = true
      header.status = call.status
      reply.append(try message(call.command, header, call.status.hasBody ? call.reply : Self.failure, last: last))
    }
    try send(request, server: false, pause: pause)
    try send(reply, server: true)
    for call in calls { note(call) }
    if calls.count > 1 { out.cover(related ? "compound.related" : "compound.unrelated") }
    noteProtection()
  }

  func protection() -> String? {
    if isEncrypted { return "encryption.\(cipher!.name)" }
    guard signs else { return nil }
    return signingName
  }
  private var signingName: String {
    switch method {
    case .hmac: "signing.hmac-sha256"
    case .cmac: "signing.aes-cmac"
    case .gmac: "signing.aes-gmac"
    }
  }
  private mutating func noteProtection() { if let name = protection() { out.cover(name) } }

  mutating func run(_ call: Call, pause: UInt64 = 0) throws { try run([call], pause: pause) }

  // MARK: Start of a connection

  private static func context(_ type: UInt16, _ data: [UInt8]) -> [UInt8] {
    le(type) + le(UInt16(data.count)) + [0, 0, 0, 0] + data
  }
  private static func contexts(_ items: [[UInt8]]) -> [UInt8] {
    var result = [UInt8]()
    for item in items {
      while result.count % 8 != 0 { result.append(0) }
      result += item
    }
    return result
  }

  static let dialects: [UInt16: String] = [
    0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1",
  ]

  /// The client offers every dialect up to the chosen one.
  mutating func negotiate(old: Bool = false) throws {
    let chosen = dialect
    let list = Self.dialects.keys.sorted().filter { $0 <= chosen }
    let guid = out.rng.bytes(16)
    let capabilities: UInt32 = chosen >= 0x0300 ? 0x7f : chosen == 0x0210 ? 7 : 1
    if old {
      // An SMB 1 message that asks for SMB 2.
      let names: [UInt8] = ["NT LM 0.12", "SMB 2.002", "SMB 2.???"].flatMap { [2] + Array($0.utf8) + [0] }
      let old: [UInt8] =
        [0xff, 0x53, 0x4d, 0x42, 0x72, 0, 0, 0, 0, 0x18, 0x53, 0xc8] + Array(repeating: 0, count: 12)
        + [0xff, 0xff, 0xff, 0xfe, 0, 0, 0, 0]
      let count: [UInt8] = [0] + le(UInt16(names.count))
      try send(Content(old + count + names), server: false)
      try send(try negotiated(0x02ff, [], Header(id: 0, isReply: true, tree: 0)), server: true)
      out.cover("negotiate.smb1")
      next = 1
    }
    var offer = [UInt8]()
    var answer = [UInt8]()
    if chosen == 0x0311 {
      let signings: [UInt16] = signing == .gmac ? [2, 1, 0] : [signing.rawValue]
      let ciphers: [UInt16] = [4, 3, 2, 1]
      offer = Self.contexts([
        Self.context(1, le(UInt16(1)) + le(UInt16(32)) + le(UInt16(1)) + out.rng.bytes(32)),
        Self.context(2, le(UInt16(ciphers.count)) + ciphers.flatMap { le($0) }),
        Self.context(3, le(UInt16(1)) + [0, 0, 0, 0, 0, 0] + le(UInt16(1))),
        Self.context(5, wide("files.example.test")),
        Self.context(8, le(UInt16(signings.count)) + signings.flatMap { le($0) }),
      ])
      answer = Self.contexts([
        Self.context(1, le(UInt16(1)) + le(UInt16(32)) + le(UInt16(1)) + out.rng.bytes(32)),
        Self.context(2, le(UInt16(1)) + le((cipher ?? .gcm128).rawValue)),
        Self.context(8, le(UInt16(1)) + le(signing.rawValue)),
      ])
      out.cover("context.preauth", "context.encryption", "context.compression", "context.netname", "context.signing")
    }
    var body = le(UInt16(36)) + le(UInt16(list.count)) + le(UInt16(1)) + [0, 0] + le(capabilities) + guid
    let names = list.flatMap { le($0) }
    let start = (64 + 36 + names.count + 7) / 8 * 8
    body += chosen == 0x0311 ? le(UInt32(start)) + le(UInt16(5)) + [0, 0] : Array(repeating: 0, count: 8)
    body += names
    if chosen == 0x0311 { body += Array(repeating: 0, count: start - 64 - body.count) + offer }
    var header = Header(id: take(), tree: 0)
    let request = try message(.negotiate, header, Content(body))
    header.isReply = true
    let reply = try negotiated(chosen, answer, header)
    try send(request, server: false)
    try send(reply, server: true)
    remember(request)
    remember(reply)
    negotiatedDigest = digest
    offered = le(capabilities) + guid + le(UInt16(1)) + le(UInt16(list.count)) + list.flatMap { le($0) }
    note(Call(.negotiate, Content(), Content()))
    out.cover("dialect.\(Self.dialects[chosen]!)")
  }

  private mutating func negotiated(_ dialect: UInt16, _ contexts: [UInt8], _ header: Header) throws -> Content {
    let blob = SPNEGO.ntlm()
    let guid = out.rng.bytes(16)
    var body = le(UInt16(65)) + le(UInt16(1)) + le(dialect) + le(UInt16(contexts.isEmpty ? 0 : 3)) + guid
    let large: UInt32 = dialect >= 0x0210 ? 1 << 23 : 1 << 16
    // Version 3.1.1 names its cipher in a context instead of the bit for encryption.
    let capabilities: UInt32 = dialect >= 0x0311 ? 0x2f : dialect >= 0x0300 ? 0x6f : dialect == 0x0210 ? 7 : 1
    accepted = le(capabilities) + guid + le(UInt16(1)) + le(dialect)
    body += le(capabilities) + le(large) + le(large) + le(large)
    body += le(Self.time) + le(UInt64(0)) + le(UInt16(128)) + le(UInt16(blob.count))
    let start = (128 + blob.count + 7) / 8 * 8
    body += le(UInt32(contexts.isEmpty ? 0 : start)) + blob
    if !contexts.isEmpty { body += Array(repeating: 0, count: start - 64 - body.count) + contexts }
    return try message(.negotiate, header, Content(body))
  }

  private func setup(_ blob: [UInt8]) -> Content {
    Content(
      le(UInt16(25)) + [0, 1] + le(UInt32(1)) + le(UInt32(0)) + le(UInt16(88)) + le(UInt16(blob.count))
        + le(UInt64(0)) + blob)
  }
  private func setupReply(_ blob: [UInt8], flags: UInt16) -> Content {
    Content(le(UInt16(9)) + le(flags) + le(UInt16(72)) + le(UInt16(blob.count)) + blob)
  }

  enum Login { case ntlm, kerberos, guest, anonymous }

  /// One step of a login. The final answer is signed with the new key.
  private mutating func step(
    _ request: [UInt8], _ reply: [UInt8], _ status: Status, flags: UInt16 = 0, detail: String? = nil, last: Bool,
    fresh: UInt64
  ) throws {
    var header = Header(id: take(), tree: 0)
    let sent = try message(.sessionSetup, header, setup(request))
    if session == 0 { session = fresh }
    if last {
      // The keys depend on every message before the final answer.
      remember(sent)
      if !key.isEmpty { out.logKey("SMB_SESSION \(hex(le(session))) \(hex(key))") }
    }
    header.isReply = true
    header.status = status
    header.signs = last && !key.isEmpty && status == .success
    let body = status.hasBody ? setupReply(reply, flags: flags) : Self.failure
    let answer = try message(.sessionSetup, header, body)
    try send(sent, server: false)
    try send(answer, server: true)
    if !last {
      remember(sent)
      remember(answer)
    }
    note(Call(.sessionSetup, Content(), Content(), detail: detail, status: status))
    if header.signs {
      out.cover(signingName)
    }
  }

  mutating func login(
    _ kind: Login = .ntlm, user name: String = "alice", status: Status = .success, signs wants: Bool = false,
    encrypts: Bool = false
  ) throws {
    session = 0
    tree = 0
    key = []
    user = [:]
    digest = negotiatedDigest
    let fresh = UInt64(out.number(1..<1 << 31)) << 32 | 0x41
    if kind == .kerberos {
      key = out.rng.bytes(16)
      let ticket = KerberosModel.request(.service("cifs", "files.example.test"), mutual: true, &out.rng)
      let token = SPNEGO.kerberos(ticket)
      try step(token, SPNEGO.accepted(KerberosModel.reply(&out.rng)), .success, flags: encrypts ? 4 : 0, last: true, fresh: fresh)
      out.cover("login.kerberos")
    } else {
      var ntlm = NTLM(&out.rng)
      let isEmpty = kind == .anonymous
      if isEmpty { ntlm.user = "" ; ntlm.domain = "" } else { ntlm.user = name }
      user = ["target": "EXAMPLE"]
      try step(SPNEGO.ntlm(ntlm.negotiate), SPNEGO.more(ntlm.challenge), .moreProcessing, last: false, fresh: fresh)
      let answer = ntlm.authenticate(isEmpty: isEmpty)
      if !isEmpty {
        user = ["target": "EXAMPLE", "domain": ntlm.domain, "user": name, "host": "WS01"]
        out.logKey("NTLM_KEY \(hex(ntlm.serverChallenge)) \(hex(ntlm.key))")
      }
      if status == .success, kind == .ntlm { key = ntlm.sessionKey }
      // The answer to an anonymous login has no user to show.
      try step(
        SPNEGO.answer(answer), status == .success ? SPNEGO.accepted() : [], status,
        flags: kind == .guest ? 1 : isEmpty ? 2 : encrypts ? 4 : 0,
        detail: isEmpty ? nil : "\(ntlm.domain)\\\(name)", last: true, fresh: fresh)
      let seen = ntlm.expected(isEmpty: isEmpty, accepted: !status.isError)
      if isEncrypted { out.expectInside(seen) } else { out.expect(seen) }
      out.cover("login.ntlm")
      if kind == .guest && status == .success { out.cover("login.guest") }
      if isEmpty { out.cover("login.anonymous") }
    }
    if status != .success {
      out.cover("login.failed")
      return
    }
    signs = wants && !key.isEmpty
    if encrypts {
      isEncrypted = true
      out.cover("encryption.session")
    }
  }

  // MARK: Shares and files

  static func share(_ name: String) -> String { "\\\\files.example.test\\\(name)" }

  mutating func connect(_ name: String, status: Status = .success) throws {
    let path = wide(Self.share(name))
    let isPipe = name == "IPC$"
    let new = UInt32(shares.count + 1)
    let before = signs
    // SMB 3.1.1 protects this call even when nothing else is signed.
    if dialect == 0x0311 && !key.isEmpty { signs = true }
    let request = Content(le(UInt16(9)) + [0, 0] + le(UInt16(72)) + le(UInt16(path.count)) + path)
    let reply = Content(
      le(UInt16(16)) + [isPipe ? 2 : 1, 0] + le(UInt32(isPipe ? 0x30 : 0)) + le(UInt32(0)) + le(UInt32(0x001f_01ff)))
    let call = Call(.treeConnect, request, reply, detail: Self.share(name), status: status)
    var header = Header(id: take(), tree: 0)
    header.signs = signs && !isEncrypted
    try send(try message(.treeConnect, header, request), server: false)
    header.isReply = true
    header.status = status
    header.tree = status == .success ? new : 0
    try send(try message(.treeConnect, header, status.hasBody ? reply : Self.failure), server: true)
    note(call)
    noteProtection()
    signs = before
    if status == .success {
      tree = new
      shares[new] = Self.share(name)
      out.cover(isPipe ? "share.pipe" : "share.disk")
    }
  }

  private static let empty = Content(le(UInt16(4)) + [0, 0])

  mutating func disconnect() throws {
    try run(Call(.treeDisconnect, Self.empty, Self.empty))
    shares[tree] = nil
    tree = 0
  }
  mutating func logoff() throws {
    tree = 0
    try run(Call(.logoff, Self.empty, Self.empty))
    out.cover("session.logoff")
    (session, key, signs, isEncrypted, user) = (0, [], false, false, [:])
  }
  mutating func echo() throws { try run(Call(.echo, Self.empty, Self.empty)) }
  mutating func flush(_ file: [UInt8]) throws {
    try run(Call(.flush, Content(le(UInt16(24)) + [0, 0, 0, 0, 0, 0] + file), Self.empty))
  }

  static let any = [UInt8](repeating: 0xff, count: 16)

  struct Open {
    /// 0 supersedes, 1 opens, 2 creates, 3 opens or creates, 4 and 5 overwrite.
    var disposition: UInt32 = 1
    var directory = false
    var deletes = false
    var oplock: UInt8 = 0
    var contexts: [(String, [UInt8])] = []
    var size = 0
    var status = Status.success
  }

  mutating func file() -> [UInt8] {
    files += 1
    return le(files) + le(UInt64(0xffff_ffff_0000_0000) + files)
  }

  func create(_ name: String, _ open: Open = Open(), file: [UInt8]) -> Call {
    let text = wide(name)
    var chain = [UInt8]()
    for (index, item) in open.contexts.enumerated() {
      // Each starts at a multiple of eight, with its name and data inside.
      var one = le(UInt16(16)) + le(UInt16(4)) + [0, 0] + le(UInt16(24)) + le(UInt32(item.1.count))
      one += Array(item.0.utf8) + [0, 0, 0, 0] + item.1
      if index < open.contexts.count - 1 { while one.count % 8 != 0 { one.append(0) } }
      chain += le(UInt32(index < open.contexts.count - 1 ? one.count + 4 : 0)) + one
    }
    let start = (120 + text.count + 7) / 8 * 8
    var body = le(UInt16(57)) + [0, open.oplock] + le(UInt32(2)) + le(UInt64(0)) + le(UInt64(0))
    body += le(UInt32(open.deletes ? 0x0011_0080 : 0x0012_0089)) + le(UInt32(open.directory ? 0x10 : 0x80))
    body += le(UInt32(7)) + le(open.disposition)
    body += le(UInt32((open.directory ? 1 : 0x40) | (open.deletes ? 0x1000 : 0)))
    body += le(UInt16(120)) + le(UInt16(text.count))
    body += le(UInt32(chain.isEmpty ? 0 : start)) + le(UInt32(chain.count)) + text
    if !chain.isEmpty { body += Array(repeating: 0, count: start - 64 - body.count) }
    // The variable part has at least one byte.
    if chain.isEmpty && text.isEmpty { body.append(0) }
    body += chain
    let action: UInt32 = [0: 0, 1: 1, 2: 2, 3: 2, 4: 3, 5: 3][open.disposition]!
    var reply = le(UInt16(89)) + [open.oplock, 0] + le(action)
    for _ in 0..<4 { reply += le(Self.time) }
    reply += le(UInt64((open.size + 4095) / 4096 * 4096)) + le(UInt64(open.size))
    reply += le(UInt32(open.directory ? 0x10 : 0x20)) + le(UInt32(0)) + file + le(UInt32(0)) + le(UInt32(0))
    var call = Call(
      .create, Content(body), Content(reply), detail: name.isEmpty ? nil : name, status: open.status,
      fields: name.isEmpty ? [:] : ["filename": name])
    (call.file, call.size) = (file, open.size)
    return call
  }

  func close(_ file: [UInt8]) -> Call {
    var call = Call(
      .close, Content(le(UInt16(24)) + [0, 0, 0, 0, 0, 0] + file),
      Content(le(UInt16(60)) + Array(repeating: 0, count: 58)))
    call.file = file
    return call
  }

  private static func charge(_ size: Int) -> UInt16 { UInt16(max(0, size - 1) / 65536 + 1) }

  func read(_ file: [UInt8], at offset: Int, _ size: Int, status: Status = .success, data: Content? = nil) -> Call {
    var body = le(UInt16(49)) + [0x50, 0] + le(UInt32(max(size, 1))) + le(UInt64(offset)) + file
    body += Array(repeating: 0, count: 17)
    let data = data ?? Content(fill: 0x72, count: size)
    let reply = Content(le(UInt16(17)) + [80, 0] + le(UInt32(data.count)) + Array(repeating: 0, count: 8)) + data
    var call = Call(.read, Content(body), reply, status: status, charge: dialect >= 0x0210 ? Self.charge(size) : 1)
    (call.file, call.place, call.data) = (file, offset, data)
    return call
  }

  func write(_ file: [UInt8], at offset: Int, _ data: Content, status: Status = .success) -> Call {
    var body = le(UInt16(49)) + le(UInt16(112)) + le(UInt32(data.count)) + le(UInt64(offset)) + file
    body += Array(repeating: 0, count: 16)
    let reply = le(UInt16(17)) + [0, 0] + le(UInt32(data.count)) + Array(repeating: 0, count: 8)
    var call = Call(
      .write, Content(body) + data, Content(reply), status: status,
      charge: dialect >= 0x0210 ? Self.charge(data.count) : 1)
    (call.file, call.place, call.data) = (file, offset, data)
    return call
  }

  /// The largest call. SMB 2.0.2 has no larger ones than 64 KiB.
  var block: Int { dialect >= 0x0210 ? 1 << 20 : 1 << 16 }

  static func locks(_ file: [UInt8], _ flags: UInt32, status: Status = .success) -> Call {
    Call(
      .lock,
      Content(le(UInt16(48)) + le(UInt16(1)) + le(UInt32(0)) + file + le(UInt64(0)) + le(UInt64(100)) + le(flags) + le(UInt32(0))),
      empty, status: status)
  }

  static func control(
    _ code: UInt32, on file: [UInt8] = any, _ input: [UInt8], _ output: [UInt8], status: Status = .success
  ) -> Call {
    var body = le(UInt16(57)) + [0, 0] + le(code) + file + le(UInt32(120)) + le(UInt32(input.count)) + le(UInt32(0))
    body += le(UInt32(0)) + le(UInt32(0)) + le(UInt32(65536)) + le(UInt32(1)) + le(UInt32(0)) + input
    var reply = le(UInt16(49)) + [0, 0] + le(code) + file + le(UInt32(112)) + le(UInt32(0)) + le(UInt32(112))
    reply += le(UInt32(output.count)) + le(UInt32(0)) + le(UInt32(0)) + output
    return Call(.ioctl, Content(body), Content(reply), status: status)
  }

  static func buffered(_ output: [UInt8]) -> Content {
    Content(le(UInt16(9)) + le(UInt16(72)) + le(UInt32(output.count)) + output)
  }

  static func directory(_ file: [UInt8], pattern: String = "*", _ names: [String], status: Status = .success) -> Call {
    let text = wide(pattern)
    let request = le(UInt16(33)) + [37, 0] + le(UInt32(0)) + file + le(UInt16(96)) + le(UInt16(text.count)) + le(UInt32(65536)) + text
    var list = [UInt8]()
    for (index, name) in names.enumerated() {
      let own = wide(name)
      var entry = le(UInt32(0))
      for _ in 0..<4 { entry += le(time) }
      entry += le(UInt64(1200)) + le(UInt64(4096)) + le(UInt32(name.contains(".") && name.count > 2 ? 0x20 : 0x10))
      entry += le(UInt32(own.count)) + le(UInt32(0)) + [0, 0] + Array(repeating: 0, count: 26) + le(UInt64(index + 10)) + own
      while index < names.count - 1 && (entry.count + 4) % 8 != 0 { entry.append(0) }
      list += le(UInt32(index < names.count - 1 ? entry.count + 4 : 0)) + entry
    }
    return Call(.queryDirectory, Content(request), buffered(list), status: status)
  }

  static func query(_ type: UInt8, _ level: UInt8, _ file: [UInt8], extra: UInt32 = 0, _ output: [UInt8], status: Status = .success) -> Call {
    var request = le(UInt16(41)) + [type, level] + le(UInt32(65536)) + Array(repeating: 0, count: 8)
    request += le(extra) + le(UInt32(0)) + file + [0]
    return Call(.queryInfo, Content(request), buffered(output), status: status)
  }

  static func change(_ type: UInt8, _ level: UInt8, _ file: [UInt8], extra: UInt32 = 0, _ value: [UInt8], status: Status = .success) -> Call {
    let request = le(UInt16(33)) + [type, level] + le(UInt32(value.count)) + le(UInt16(96)) + [0, 0] + le(extra) + file + value
    return Call(.setInfo, Content(request), Content(le(UInt16(2))), status: status)
  }

  static func resize(_ file: [UInt8], _ size: Int) -> Call {
    var call = change(1, 20, file, le(UInt64(size)))
    (call.file, call.size) = (file, size)
    return call
  }

  /// A request that waits until something happens. An interim reply comes first.
  mutating func watch(_ file: [UInt8], cancels: Bool) throws {
    let body = Content(le(UInt16(32)) + [0, 0] + le(UInt32(4096)) + file + le(UInt32(0x17)) + le(UInt32(0)))
    var header = Header(id: take(), tree: tree)
    header.signs = signs && !isEncrypted
    try send(try message(.changeNotify, header, body), server: false)
    var reply = header
    reply.isReply = true
    reply.asynchronous = 7
    reply.status = .pending
    reply.signs = false
    try send(try message(.changeNotify, reply, Self.failure), server: true)
    out.cover("async.pending", "status.\(Status.pending.hexadecimal)")
    var call = Call(.changeNotify, body, Content())
    if cancels {
      var stop = header
      stop.asynchronous = 7
      try send(try message(.cancel, stop, Self.empty), server: false, pause: out.pause())
      out.cover("command.CANCEL", "async.cancelled")
      call.status = .cancelled
      reply.status = .cancelled
      try send(try message(.changeNotify, reply, Self.failure), server: true)
    } else {
      let name = wide("new.txt")
      reply.status = .success
      let list = le(UInt32(0)) + le(UInt32(1)) + le(UInt32(name.count)) + name
      try send(try message(.changeNotify, reply, Self.buffered(list)), server: true, pause: out.pause())
    }
    note(call)
  }

  /// The server takes back a cached lock.
  mutating func breakOplock(_ file: [UInt8]) throws {
    let body = Content(le(UInt16(24)) + [1, 0, 0, 0, 0, 0] + file)
    var header = Header(id: .max, isReply: true, tree: 0)
    header.signs = false
    let old = session
    session = 0
    try send(try message(.oplockBreak, header, body), server: true, pause: out.pause())
    session = old
    try run(Call(.oplockBreak, body, body))
    out.cover("oplock.break")
  }

  /// A request that never gets its answer.
  mutating func lose(_ call: Call) throws {
    let header = Header(id: take(), tree: tree)
    try send(try message(call.command, header, call.request), server: false)
    note(call, answered: false)
    out.cover("session.dropped")
    out.conversation.ending = .resetByServer
  }
}

/// The three messages of an NTLM version 2 login.
struct NTLM {
  var user = "alice"
  var domain = "EXAMPLE"
  let serverChallenge: [UInt8]
  /// What the server stores for the password, already bound to the user name.
  let key: [UInt8]
  private let clientChallenge: [UInt8]
  private let flags: UInt32
  let host: String
  /// The key that the client chose, if it protects messages with it.
  private let chosen: [UInt8]

  init(_ rng: inout FixtureRandom) {
    serverChallenge = rng.bytes(8)
    clientChallenge = rng.bytes(8)
    key = rng.bytes(16)
    (flags, host, chosen) = (0xa288_8205, SMBSession.host, [])
  }

  /// A login of alice, whose password is `secret`, to a server that wants signed or encrypted messages.
  init(host: String, seals: Bool, _ rng: inout FixtureRandom) {
    serverChallenge = rng.bytes(8)
    clientChallenge = rng.bytes(8)
    key = Array(HMAC<Insecure.MD5>.authenticationCode(for: wide("ALICEEXAMPLE"), using: SymmetricKey(data: Self.hash)))
    chosen = rng.bytes(16)
    (flags, self.host) = (0xe288_8215 | (seals ? 0x20 : 0), host)
  }

  /// The MD4 hash of alice's password, which the domain stores.
  static let hash: [UInt8] = [
    0x87, 0x8d, 0x80, 0x14, 0x60, 0x6c, 0xda, 0x29, 0x67, 0x7a, 0x44, 0xef, 0xa1, 0x35, 0x3f, 0xc7,
  ]

  private static let mark = Array("NTLMSSP\0".utf8)
  private static let version: [UInt8] = [10, 0, 0x61, 0x4a, 0, 0, 0, 15]

  var negotiate: [UInt8] {
    Self.mark + le(UInt32(1)) + le(flags) + Array(repeating: 0, count: 16) + Self.version
  }

  private var info: [UInt8] {
    let items: [(UInt16, [UInt8])] = [
      (2, wide("EXAMPLE")), (1, wide(host)), (4, wide("example.test")),
      (3, wide("\(host.lowercased()).example.test")), (7, le(SMBSession.time)), (0, []),
    ]
    return items.flatMap { le($0.0) + le(UInt16($0.1.count)) + $0.1 }
  }

  private static func field(_ size: Int, _ start: Int) -> [UInt8] {
    le(UInt16(size)) + le(UInt16(size)) + le(UInt32(start))
  }

  var challenge: [UInt8] {
    let name = wide("EXAMPLE")
    let info = info
    return Self.mark + le(UInt32(2)) + Self.field(name.count, 56) + le(flags) + serverChallenge
      + Array(repeating: 0, count: 8) + Self.field(info.count, 56 + name.count) + Self.version + name + info
  }

  private func mac(_ key: [UInt8], _ data: [UInt8]) -> [UInt8] {
    Array(HMAC<Insecure.MD5>.authenticationCode(for: data, using: SymmetricKey(data: key)))
  }
  private var temporary: [UInt8] {
    [1, 1, 0, 0, 0, 0, 0, 0] + le(SMBSession.time) + clientChallenge + [0, 0, 0, 0] + info + [0, 0, 0, 0]
  }
  private var proof: [UInt8] { mac(key, serverChallenge + temporary) }
  private var baseKey: [UInt8] { mac(key, proof) }
  var sessionKey: [UInt8] { chosen.isEmpty ? baseKey : chosen }
  private var sentKey: [UInt8] {
    guard !chosen.isEmpty else { return [] }
    var stream = RC4(baseKey)
    return stream.apply(chosen)
  }

  func authenticate(isEmpty: Bool) -> [UInt8] {
    let parts = [
      isEmpty ? [0] : Array(repeating: 0, count: 24), isEmpty ? [] : proof + temporary, wide(domain), wide(user),
      wide("WS01"), sentKey,
    ]
    var place = 72
    var fields = [[UInt8]]()
    for part in parts {
      fields.append(Self.field(part.count, place))
      place += part.count
    }
    return Self.mark + le(UInt32(3)) + fields[0] + fields[1] + fields[2] + fields[3] + fields[4] + fields[5]
      + le(flags) + Self.version + parts.flatMap { $0 }
  }
}

/// The messages that an NTLM login protects (MS-NLMP section 3.4).
struct NTLMProtection {
  private var streams: [RC4]
  private let keys: [[UInt8]]
  private var numbers: [UInt32] = [0, 0]
  let seals: Bool

  init(_ key: [UInt8], seals: Bool) {
    self.seals = seals
    let sides = ["client-to-server", "server-to-client"]
    func derive(_ side: String, _ purpose: String) -> [UInt8] {
      Array(Insecure.MD5.hash(data: key + Array("session key to \(side) \(purpose) key magic constant\0".utf8)))
    }
    keys = sides.map { derive($0, "signing") }
    streams = sides.map { RC4(derive($0, "sealing")) }
  }

  mutating func wrap(_ message: [UInt8], fromServer: Bool) -> [UInt8] {
    let side = fromServer ? 1 : 0
    defer { numbers[side] += 1 }
    let number = le(numbers[side])
    let code = Array(HMAC<Insecure.MD5>.authenticationCode(for: number + message, using: SymmetricKey(data: keys[side])))
    let content = seals ? streams[side].apply(message) : message
    return [1, 0, 0, 0] + streams[side].apply(Array(code.prefix(8))) + number + content
  }
}
