import Foundation
import PacketCraft

/// SMB 2 and 3 file sharing. Each case is one connection.
struct SMBModel: ProtocolModel {
  let name = "smb"
  let port: UInt16 = 445
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "MS-SMB2 2.2.1": SMBSession.Command.allCases.map { "command.\($0.name)" }.joined(separator: " "),
    "MS-SMB2 2.2.3": "dialect.2.0.2 dialect.2.1 dialect.3.0 dialect.3.0.2 dialect.3.1.1",
    "MS-SMB2 3.3.5.3.1": "negotiate.smb1",
    "MS-SMB2 2.2.3.1":
      "context.preauth context.encryption context.compression context.netname context.signing context.rdma "
      + "context.transport",
    "MS-SMB2 2.2.5":
      "login.ntlm login.kerberos login.guest login.anonymous login.failed session.logoff session.reauthenticated "
      + "session.several-users session.bound session.dropped",
    "MS-SMB2 3.1.4.1": "signing.hmac-sha256 signing.aes-gmac signing.aes-cmac",
    "MS-SMB2 3.1.4.3": "encryption.aes-128-gcm encryption.aes-256-gcm encryption.aes-128-ccm encryption.session encryption.share",
    "MS-SMB2 2.2.42": "compression.lznt1 compression.lz77",
    "MS-SMB2 2.2.10": "share.disk share.pipe share.printer",
    "MS-SMB2 2.2.13":
      "create.open create.new create.overwrite create.directory create.delete-on-close create.lease "
      + "create.durable create.maximal-access create.previous-version oplock.exclusive",
    "MS-SMB2 2.2.19": "read.several read.large read.parts read.unordered",
    "MS-SMB2 2.2.21": "write.several write.unordered write.rewritten write.patched write.append write.truncated",
    "MS-SMB2 2.2.26": "lock.shared lock.exclusive lock.unlock",
    "MS-SMB2 2.2.31":
      "ioctl.dfs-referral ioctl.pipe-transceive ioctl.validate-negotiate ioctl.copy-chunk "
      + "ioctl.resume-key ioctl.network-interfaces ioctl.reparse-point ioctl.trim",
    "MS-RPCE": "rpc.bind pipe.messages",
    "MS-SMB2 2.2.35": "async.pending async.cancelled", "MS-SMB2 2.2.23": "oplock.break lease.break",
    "MS-FSCC 2.4":
      "info.file-all info.standard info.rename info.disposition info.end-of-file info.basic info.streams",
    "MS-FSCC 2.5": "info.volume info.size info.attributes", "MS-DTYP": "info.security info.security-set",
    "MS-SMB2 2.2.37.1": "info.quota",
    "MS-SMB2 3.2.4.1.4": "compound.related compound.unrelated",
    "MS-ERREF":
      "status.0x00000000 status.0x00000103 status.0x80000005 status.0x80000006 status.0xc000000d "
      + "status.0xc0000011 status.0xc0000016 status.0xc0000022 status.0xc0000034 status.0xc0000035 "
      + "status.0xc000003a status.0xc0000043 status.0xc0000044 status.0xc0000055 status.0xc0000056 "
      + "status.0xc000006d status.0xc000006e status.0xc0000071 status.0xc0000072 status.0xc000007f "
      + "status.0xc00000ba status.0xc00000bb status.0xc00000cc status.0xc0000101 status.0xc0000120 "
      + "status.0xc0000128 status.0xc0000203 status.0xc0000234 status.0xc0000257",
  ])

  private typealias Session = SMBSession

  private static func recipe(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout SMBSession) throws -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in
      var session = SMBSession(out)
      try body(&session)
      out = session.out
    }
  }

  /// A login, one share, the calls and a goodbye.
  private static func share(
    _ name: String, _ weight: UInt64, dialect: UInt16 = 0x0311, signs: Bool = false, encrypts: SMBSession.Cipher? = nil,
    share: String = "Documents", _ body: @escaping @Sendable (inout SMBSession) throws -> Void
  ) -> Recipe {
    recipe(name, weight) { session in
      session.dialect = dialect
      session.cipher = encrypts
      try session.negotiate()
      try session.login(out: signs, encrypts != nil)
      try session.connect(share)
      try body(&session)
      try session.disconnect()
      try session.logoff()
    }
  }

  private static func download(_ session: inout SMBSession, _ name: String = "reports\\summary.docx") throws {
    let size = max(1, min(session.out.downSize(), 1 << 28))
    let file = session.file()
    var open = Session.Open()
    open.size = size
    try session.run(session.create(name, open, file: file))
    session.out.cover("create.open")
    var place = 0
    let block = session.block
    while place < size {
      let part = min(block, size - place)
      try session.run(session.read(file, at: place, part))
      if place > 0 { session.out.cover("read.several") }
      if part > 65536 { session.out.cover("read.large") }
      place += part
    }
    try session.run(session.close(file))
  }

  private static func upload(_ session: inout SMBSession, _ name: String = "reports\\new.docx", limit: Int = 1 << 28) throws {
    let size = max(1, min(session.out.upSize(), limit))
    let file = session.file()
    var open = Session.Open()
    open.disposition = 2
    try session.run(session.create(name, open, file: file))
    session.out.cover("create.new")
    try session.run(Session.resize(file, size))
    session.out.cover("info.end-of-file")
    var place = 0
    let block = session.block
    while place < size {
      let part = min(block, size - place)
      try session.run(session.write(file, at: place, Content(fill: 0x77, count: part)))
      if place > 0 { session.out.cover("write.several") }
      place += part
    }
    try session.flush(file)
    try session.run(session.close(file))
  }

  /// Reads these places of a file.
  private static func read(_ session: inout SMBSession, _ name: String, _ size: Int, _ places: [(Int, Int)]) throws {
    let bytes = session.out.rng.bytes(size / 1000 + 1000)
    let file = session.file()
    var open = Session.Open()
    open.size = size
    try session.run(session.create(name, open, file: file))
    session.out.cover("create.open")
    for (place, count) in places {
      // Every place of the file has the same bytes each time.
      let data = Content((place..<place + count).lazy.map { bytes[$0 / 1000] ^ UInt8(truncatingIfNeeded: $0) })
      try session.run(session.read(file, at: place, count, data: data))
      if place > 0 { session.out.cover("read.several") }
      if count > 65536 { session.out.cover("read.large") }
    }
    try session.run(session.close(file))
  }

  /// Opens a file to write to it. It is new if it has no size.
  private static func write(
    _ session: inout SMBSession, _ name: String, size: Int = 0, _ body: (inout SMBSession, [UInt8]) throws -> Void
  ) throws {
    let file = session.file()
    var open = Session.Open()
    (open.disposition, open.size) = (size == 0 ? 2 : 1, size)
    try session.run(session.create(name, open, file: file))
    try body(&session, file)
    try session.run(session.close(file))
  }
  private static func put(_ session: inout SMBSession, _ file: [UInt8], _ place: Int, _ count: Int) throws {
    try session.run(session.write(file, at: place, Content(session.out.rng.bytes(count))))
    if place > 0 { session.out.cover("write.several") }
  }

  /// One failed attempt to open a file.
  private static func fail(_ session: inout SMBSession, _ name: String, _ status: SMBSession.Status, _ change: (inout SMBSession.Open) -> Void = { _ in }) throws {
    var open = Session.Open()
    open.status = status
    change(&open)
    try session.run(session.create(name, open, file: session.file()))
  }

  private static func refused(_ name: String, _ weight: UInt64, _ status: SMBSession.Status) -> Recipe {
    recipe("login.\(name)", weight) { session in
      try session.negotiate()
      try session.login(status: status)
    }
  }

  private static func rpc(_ type: UInt8, _ body: [UInt8]) -> [UInt8] {
    [5, 0, type, 3, 0x10, 0, 0, 0] + le(UInt16(16 + body.count)) + [0, 0] + le(UInt32(1)) + body
  }
  private static let transfer: [UInt8] = [
    4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0,
  ]
  /// Starts a remote procedure call with the service that a pipe leads to.
  private static func bind(_ service: [UInt8], _ version: UInt8) -> [UInt8] {
    rpc(
      11,
      le(UInt16(4280)) + le(UInt16(4280)) + le(UInt32(0)) + [1, 0, 0, 0, 0, 0, 1, 0] + service
        + [version, 0, 0, 0] + transfer)
  }
  private static func bound(_ pipe: String) -> [UInt8] {
    rpc(
      12,
      le(UInt16(4280)) + le(UInt16(4280)) + le(UInt32(0x1234)) + le(UInt16(13)) + Array("\\PIPE\\\(pipe)\0".utf8) + [0]
        + [1, 0, 0, 0, 0, 0, 0, 0] + transfer)
  }
  /// The server service, version 3.0.
  private static let serverService: [UInt8] = [
    0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 1, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88,
  ]
  /// The service control manager, version 2.0 (MS-SCMR section 1.9).
  private static let serviceManager: [UInt8] = [
    0x81, 0xbb, 0x7a, 0x36, 0x44, 0x98, 0xf1, 0x35, 0xad, 0x32, 0x98, 0xf0, 0x38, 0, 0x10, 3,
  ]

  /// Copies a program to the administrative share, and opens the service manager that could start it.
  static func deploy(_ program: Content, _ truth: String?, _ out: inout ConversationBuilder) throws {
    var session = Session(out)
    try session.negotiate()
    try session.login(user: "administrator")
    try session.connect("ADMIN$")
    let file = session.file()
    var open = Session.Open()
    open.disposition = 2
    try session.run(session.create("update.exe", open, file: file))
    session.programs[file] = truth
    try session.run(session.write(file, at: 0, program))
    try session.run(session.close(file))
    try session.disconnect()
    try session.connect("IPC$")
    let pipe = session.file()
    try session.run(session.create("svcctl", file: pipe))
    try session.run(Session.control(0x0011_c017, on: pipe, bind(serviceManager, 2), bound("svcctl")))
    try session.run(session.close(pipe))
    try session.disconnect()
    try session.logoff()
    out = session.out
  }

  private static let recipes: [Recipe] = [
    share("read", 200) { session in
      for number in 0..<min(session.out.exchanges(), 100) { try download(&session, "reports\\file\(number).docx") }
    },
    share("write", 120) { try upload(&$0) },
    // Most programs do not move a whole file from its start to its end.
    share("read.preview", 60) { session in
      // The start and the end of a large file tell its type and its length.
      let size = 3_000_000
      try read(&session, "holiday.mov", size, [(0, 65_536), (size - 65_536, 65_536), (4096, 8192), (1_000_000, 300_000)])
      session.out.cover("read.parts", "read.unordered")
    },
    share("read.program", 10) { session in
      // Windows reads the headers first.
      var program = WindowsProgram()
      program.system = (10, 0)
      let size = Int(session.out.number(10_000..<200_000))
      let bytes = program.content(size, &session.out.rng)
      let file = session.file()
      var open = Session.Open()
      open.size = size
      try session.run(session.create("tools\\setup.exe", open, file: file))
      session.programs[file] = program.truth
      session.out.cover("create.open", "read.several")
      for (place, count) in [(0, 4096), (4096, size - 4096)] {
        try session.run(session.read(file, at: place, count, data: bytes.slice(place, count)))
        if count > 65536 { session.out.cover("read.large") }
      }
      try session.run(session.close(file))
    },
    share("read.resumed", 10) { session in
      try read(&session, "setup.iso", 900_000, [(500_000, 200_000), (700_000, 200_000)])
      session.out.cover("read.parts")
    },
    share("read.unordered", 30) { session in
      // The client asks for several blocks at once, and some of them twice.
      try read(
        &session, "database.mdb", 400_000,
        [(200_000, 100_000), (0, 100_000), (300_000, 100_000), (50_000, 100_000), (100_000, 100_000)])
      session.out.cover("read.unordered")
    },
    share("write.unordered", 30) { session in
      // The header with the sizes comes last.
      try write(&session, "backup.zip") { session, file in
        for place in [70_000, 140_000, 512] { try put(&session, file, place, place == 512 ? 69_488 : 70_000) }
        try put(&session, file, 0, 512)
      }
      session.out.cover("write.unordered", "create.new")
    },
    share("write.rewritten", 30) { session in
      try write(&session, "report.docx") { session, file in
        try put(&session, file, 0, 100_000)
        try put(&session, file, 100_000, 30_000)
        try put(&session, file, 0, 64)
        try put(&session, file, 99_000, 2000)
      }
      session.out.cover("write.rewritten", "create.new")
    },
    share("write.patched", 20) { session in
      try write(&session, "mail.pst", size: 200_000) { session, file in
        try put(&session, file, 4096, 512)
        try put(&session, file, 150_000, 4096)
      }
      session.out.cover("write.patched", "create.open")
    },
    share("write.append", 20) { session in
      try write(&session, "access.log", size: 50_000) { session, file in
        try put(&session, file, 50_000, 300)
        try put(&session, file, 50_300, 200)
      }
      session.out.cover("write.append", "create.open")
    },
    share("write.truncated", 10) { session in
      try write(&session, "notes.txt") { session, file in
        try put(&session, file, 0, 9000)
        try session.run(Session.resize(file, 6000))
        session.out.cover("info.end-of-file")
      }
      session.out.cover("write.truncated", "create.new")
    },
    share("write.full", 5) { session in
      try write(&session, "movie.mp4") { session, file in
        try put(&session, file, 0, 30_000)
        try put(&session, file, 30_000, 20_000)
        try session.run(session.write(file, at: 50_000, Content(fill: 0x77, count: 50_000), status: .diskFull))
      }
      session.out.cover("create.new")
    },
    share("read.parts", 10) { session in
      let (one, two) = (session.file(), session.file())
      var open = Session.Open()
      open.size = 250_000
      try session.run(session.create("video.mp4", open, file: one))
      open = Session.Open()
      open.disposition = 2
      try session.run(session.create("copy.mp4", open, file: two))
      for part in 0..<3 {
        let size = min(100_000, 250_000 - part * 100_000)
        try session.run(session.read(one, at: part * 100_000, size))
        try session.run(session.write(two, at: part * 100_000, Content(fill: 0x72, count: size)))
      }
      try session.run([session.close(one), session.close(two)])
      session.out.cover("create.open", "create.new", "read.several", "read.large", "write.several")
    },
    share("read.2.1", 30, dialect: 0x0210) { try download(&$0) },
    share("read.2.0.2", 5, dialect: 0x0202) { try download(&$0) },
    share("read.3.0", 20, dialect: 0x0300) { try download(&$0) },
    share("read.3.0.2", 20, dialect: 0x0302) { try download(&$0) },
    share("signed", 60, signs: true) { session in
      try fail(&session, "missing.txt", .nameNotFound)
      try upload(&session, limit: 1 << 20)
    },
    share("signed.2.1", 20, dialect: 0x0210, signs: true) { try upload(&$0, limit: 1 << 20) },
    share("signed.3.0", 10, dialect: 0x0300, signs: true) { try upload(&$0, limit: 1 << 18) },
    share("encrypted.3.0", 10, dialect: 0x0302, encrypts: .ccm128) { try upload(&$0, limit: 1 << 18) },
    share("encrypted", 60, encrypts: .gcm128) { try upload(&$0, limit: 1 << 22) },
    share("encrypted.256", 10, encrypts: .gcm256) { try upload(&$0, limit: 1 << 20) },
    recipe("kerberos", 300) { session in
      try session.negotiate()
      try session.login(.kerberos, signs: true)
      try session.connect("Users")
      let root = session.file()
      try session.run(
        [session.create("", directory, file: root), Session.query(2, 5, SMBSession.any, attributes), session.close(SMBSession.any)],
        related: true)
      session.out.cover("info.attributes", "create.open")
      try session.disconnect()
      try session.logoff()
    },
    recipe("signed.hmac", 10) { session in
      session.signing = .hmac
      try session.negotiate()
      try session.login(signs: true)
      try session.connect("Documents")
      try session.echo()
      try session.logoff()
    },
    recipe("upgrade", 20) { session in
      try session.negotiate(old: true)
      try session.login()
      try session.logoff()
    },
    recipe("guest", 5) { session in
      try session.negotiate()
      try session.login(.guest)
      try session.connect("Public")
      try download(&session)
      try session.logoff()
    },
    recipe("anonymous", 10) { session in
      try session.negotiate()
      try session.login(.anonymous)
      try session.connect("IPC$")
      try session.logoff()
    },
    recipe("users", 5) { session in
      try session.negotiate()
      try session.login(user: "alice")
      try session.logoff()
      try session.login(user: "bob")
      session.out.cover("session.several-users")
      try session.logoff()
    },
    share("browse", 150) { session in
      let root = session.file()
      try session.run(
        [
          session.create("", directory, file: root),
          Session.directory(SMBSession.any, [".", "..", "archive", "report.txt", "summary.docx"]),
        ], related: true)
      try session.run(Session.directory(root, [], status: .noMoreFiles))
      try session.run(session.close(root))
      session.out.cover("create.open")
    },
    share("properties", 80) { session in
      let file = session.file()
      try session.run(session.create("report.txt", file: file))
      let stamps = (0..<4).flatMap { _ in le(SMBSession.time) }
      let standard = le(UInt64(4096)) + le(UInt64(1200)) + le(UInt32(1)) + [0, 0, 0, 0]
      let name = wide("\\report.txt")
      let all =
        stamps + le(UInt32(0x20)) + le(UInt32(0)) + standard + le(UInt64(10)) + le(UInt32(0)) + le(UInt32(0x120089))
        + le(UInt64(0)) + le(UInt32(0)) + le(UInt32(0)) + le(UInt32(name.count)) + name
      try session.run(Session.query(1, 18, file, all))
      try session.run(Session.query(1, 18, file, Array(all[..<104]), status: .bufferOverflow))
      try session.run(Session.query(1, 5, file, standard))
      let label = wide("Data")
      try session.run(
        Session.query(2, 1, file, le(SMBSession.time) + le(UInt32(0x1234_5678)) + le(UInt32(label.count)) + [1, 0] + label))
      try session.run(
        Session.query(2, 7, file, le(UInt64(1 << 28)) + le(UInt64(1 << 27)) + le(UInt64(1 << 27)) + le(UInt32(8)) + le(UInt32(512))))
      // A security descriptor with the owner Everyone.
      let descriptor: [UInt8] = [1, 0, 0, 0x80, 20, 0, 0, 0] + Array(repeating: 0, count: 12) + [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
      try session.run(Session.query(3, 0, file, extra: 1, descriptor))
      try session.run(Session.change(3, 0, file, extra: 1, descriptor, status: .accessDenied))
      try session.run(Session.change(1, 4, file, stamps + le(UInt32(0x21)) + le(UInt32(0))))
      session.out.cover(
        "info.file-all", "info.standard", "info.volume", "info.size", "info.security", "info.security-set",
        "info.basic", "create.open")
      try session.run(session.close(file))
    },
    share("organize", 40) { session in
      let folder = session.file()
      var open = Session.Open()
      open.directory = true
      open.disposition = 2
      try session.run(session.create("archive", open, file: folder))
      try session.run(session.close(folder))
      let file = session.file()
      open = Session.Open()
      open.deletes = true
      try session.run(session.create("report.txt", open, file: file))
      let name = wide("archive\\report.txt")
      try session.run(Session.change(1, 10, file, Array(repeating: 0, count: 16) + le(UInt32(name.count)) + name))
      try session.run(Session.change(1, 13, file, [1]))
      try session.run(session.close(file))
      session.out.cover(
        "create.directory", "create.new", "create.open", "create.delete-on-close", "info.rename", "info.disposition")
    },
    share("office", 60) { session in
      let file = session.file()
      var open = Session.Open()
      open.oplock = 0xff
      // Lease key, read and handle and write caching, and a durable handle.
      open.contexts = [
        ("RqLs", session.out.rng.bytes(16) + le(UInt32(7)) + le(UInt32(0)) + le(UInt64(0))),
        ("DHnQ", Array(repeating: 0, count: 16)), ("MxAc", []),
      ]
      open.disposition = 5
      try session.run(session.create("shared.xlsx", open, file: file))
      try session.run(SMBSession.locks(file, 0x12))
      try session.run(SMBSession.locks(file, 0x11, status: .lockNotGranted))
      try session.run(SMBSession.locks(file, 4))
      session.out.cover(
        "create.lease", "create.durable", "create.maximal-access", "create.overwrite", "lock.exclusive",
        "lock.shared", "lock.unlock")
      try session.run(session.close(file))
    },
    share("oplock", 5, dialect: 0x0202) { session in
      let file = session.file()
      var open = Session.Open()
      open.oplock = 8
      try session.run(session.create("shared.txt", open, file: file))
      session.out.cover("oplock.exclusive", "create.open")
      try session.breakOplock(file)
      try session.run(session.close(file))
    },
    share("previous-version", 2) { session in
      let file = session.file()
      var open = Session.Open()
      open.contexts = [("TWrp", le(SMBSession.time - 864_000_000_000))]
      try session.run(session.create("report.txt", open, file: file))
      session.out.cover("create.previous-version", "create.open")
      try session.run(session.close(file))
    },
    share("watch", 40) { session in
      let folder = session.file()
      try session.run(session.create("", directory, file: folder))
      session.out.cover("create.open")
      try session.watch(folder, cancels: false)
      try session.watch(folder, cancels: true)
      try session.run(session.close(folder))
    },
    share("pipe", 60, share: "IPC$") { session in
      let pipe = session.file()
      try session.run(session.create("srvsvc", file: pipe))
      try session.run(Session.control(0x0011_c017, on: pipe, bind(serverService, 3), bound("srvsvc")))
      session.out.cover("ioctl.pipe-transceive", "rpc.bind", "create.open")
      try session.run(session.close(pipe))
    },
    share("pipe.messages", 30, share: "IPC$") { session in
      // The calls can also be written to the pipe and read from it, always at its start.
      let pipe = session.file()
      try session.run(session.create("srvsvc", file: pipe))
      for _ in 0..<2 {
        try session.run(session.write(pipe, at: 0, Content(bind(serverService, 3))))
        let answer = bound("srvsvc")
        try session.run(session.read(pipe, at: 0, answer.count, data: Content(answer)))
      }
      session.out.cover("pipe.messages", "rpc.bind", "create.open")
      try session.run(session.close(pipe))
    },
    share("dfs", 60, share: "IPC$") { session in
      let path = "\\example.test\\data"
      var entry = DFSReferral.Entry(version: 4)
      entry.timeToLive = 300
      entry.path = path
      entry.alternatePath = path
      entry.networkAddress = "\\files\\data"
      var referral = DFSReferral([entry])
      referral.pathConsumed = UInt16(path.utf16.count * 2)
      try session.run(
        Session.control(DFSReferral.controlCode, le(UInt16(4)) + wide(path) + [0, 0], Array(try referral.encode())))
      try session.run(
        Session.control(DFSReferral.controlCode, le(UInt16(4)) + wide("\\none") + [0, 0], [], status: .notCovered))
      session.out.cover("ioctl.dfs-referral")
    },
    share("validated", 20, dialect: 0x0302, signs: true) { session in
      // The negotiation again, now under a signature.
      try session.run(Session.control(0x0014_0204, session.offered, session.accepted))
      session.out.cover("ioctl.validate-negotiate")
    },
    share("copy", 20) { session in
      let one = session.file()
      let two = session.file()
      try session.run(session.create("source.bin", file: one))
      var open = Session.Open()
      open.disposition = 2
      try session.run(session.create("copy.bin", open, file: two))
      let key = session.out.rng.bytes(24)
      try session.run(Session.control(0x0014_0078, on: one, [], key + le(UInt32(0)) + le(UInt32(0))))
      let chunk = le(UInt64(0)) + le(UInt64(0)) + le(UInt32(65536)) + le(UInt32(0))
      try session.run(
        Session.control(0x0014_40f2, on: two, key + le(UInt32(1)) + le(UInt32(0)) + chunk, le(UInt32(1)) + le(UInt32(0)) + le(UInt32(65536))))
      // The server names its other addresses.
      let address = le(UInt16(2)) + [0, 0, 198, 18, 0, 9] + Array(repeating: 0, count: 120)
      try session.run(
        Session.control(0x0014_01fc, [], le(UInt32(0)) + le(UInt32(1)) + le(UInt32(1)) + le(UInt32(0)) + le(UInt64(10_000_000_000)) + address))
      session.out.cover(
        "ioctl.resume-key", "ioctl.copy-chunk", "ioctl.network-interfaces", "create.open", "create.new")
      try session.run([session.close(one), session.close(two)])
    },
    share("denied", 60) { session in
      try fail(&session, "secret.docx", .accessDenied)
      try fail(&session, "missing.txt", .nameNotFound)
      try fail(&session, "none\\missing.txt", .pathNotFound)
      try fail(&session, "report.txt", .nameCollision) { $0.disposition = 2 }
      try fail(&session, "open.docx", .sharingViolation)
      try fail(&session, "gone.txt", .deletePending)
      try fail(&session, "archive", .isDirectory)
      try fail(&session, "a", .invalidParameter)
    },
    share("full", 5) { session in
      let file = session.file()
      try session.run(session.create("log.txt", file: file))
      session.out.cover("create.open")
      let data = Content(fill: 0x77, count: 100)
      try session.run(session.write(file, at: 0, data, status: .diskFull))
      try session.run(session.write(file, at: 0, data, status: .quotaExceeded))
      try session.run(session.read(file, at: 9000, 100, status: .endOfFile))
      try session.run(Session.control(0x0009_00a4, on: file, [], [], status: .notSupported))
      session.out.cover("ioctl.reparse-point")
      try session.run(session.close(file))
      try session.run(session.read(file, at: 0, 100, status: .fileClosed))
      let folder = session.file()
      var open = Session.Open()
      open.directory = true
      open.deletes = true
      try session.run(session.create("archive", open, file: folder))
      session.out.cover("create.delete-on-close", "create.directory")
      try session.run(Session.change(1, 13, folder, [1], status: .directoryNotEmpty))
      try session.run(session.close(folder))
    },
    recipe("no-share", 10) { session in
      try session.negotiate()
      try session.login()
      try session.connect("None", status: .badNetworkName)
      try session.connect("Admin$", status: .accessDenied)
      try session.logoff()
    },
    recipe("expired", 5) { session in
      try session.negotiate()
      try session.login()
      try session.connect("Documents")
      try fail(&session, "report.txt", .sessionDeleted)
      try session.login()
      session.out.cover("session.reauthenticated")
      try session.logoff()
    },
    recipe("dropped", 10) { session in
      try session.negotiate()
      try session.login()
      try session.connect("Documents")
      try session.lose(session.create("report.txt", file: session.file()))
    },
    refused("failed", 60, .logonFailure), refused("locked", 5, .accountLocked), refused("disabled", 5, .accountDisabled),
    refused("expired", 5, .passwordExpired), refused("restricted", 3, .accountRestriction),
  ]

  private static let directory: SMBSession.Open = {
    var open = SMBSession.Open()
    open.directory = true
    return open
  }()
  private static let attributes: [UInt8] = le(UInt32(0x00c7_00ff)) + le(UInt32(255)) + le(UInt32(8)) + wide("NTFS")
}

extension SMBSession {
  fileprivate mutating func login(out signs: Bool, _ encrypts: Bool) throws {
    try login(.ntlm, signs: signs, encrypts: encrypts)
  }
}
