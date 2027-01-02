import Foundation

/// NFS versions 2, 3 and 4 on the port that clients know.
struct NFSModel: ProtocolModel {
  let transport: Conversation.Transport
  let port: UInt16 = 2049
  var name: String { transport == .tcp ? "nfs" : "nfs-udp" }
  var cases: [ProtocolCase] { recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try recipes[index].build(&out) }

  init(transport: Conversation.Transport = .tcp) { self.transport = transport }

  private static let procedures = [
    "NULL", "GETATTR", "SETATTR", "LOOKUP", "ACCESS", "READLINK", "READ", "WRITE", "CREATE", "MKDIR", "SYMLINK", "MKNOD",
    "REMOVE", "RMDIR", "RENAME", "LINK", "READDIR", "READDIRPLUS", "FSSTAT", "FSINFO", "PATHCONF", "COMMIT",
  ]
  /// A procedure that can fail in this way.
  private static let errors: [(number: UInt32, name: String, procedure: UInt32)] = [
    (1, "PERM", 2), (2, "NOENT", 3), (5, "IO", 6), (6, "NXIO", 6), (13, "ACCES", 6), (17, "EXIST", 8), (18, "XDEV", 14),
    (19, "NODEV", 11), (20, "NOTDIR", 3), (21, "ISDIR", 6), (22, "INVAL", 2), (27, "FBIG", 7), (28, "NOSPC", 7), (30, "ROFS", 9),
    (31, "MLINK", 15), (63, "NAMETOOLONG", 8), (66, "NOTEMPTY", 13), (69, "DQUOT", 7), (70, "STALE", 1), (71, "REMOTE", 3),
    (10001, "BADHANDLE", 1), (10002, "NOT_SYNC", 2), (10003, "BAD_COOKIE", 16), (10004, "NOTSUPP", 15), (10005, "TOOSMALL", 16),
    (10006, "SERVERFAULT", 1), (10007, "BADTYPE", 11), (10008, "JUKEBOX", 6),
  ]
  private static let v2Names = [
    "NULL", "GETATTR", "SETATTR", "ROOT", "LOOKUP", "READLINK", "READ", "WRITECACHE", "WRITE", "CREATE", "REMOVE", "RENAME", "LINK",
    "SYMLINK", "MKDIR", "RMDIR", "READDIR", "STATFS",
  ]
  private static let operations: [UInt32: String] = [
    3: "ACCESS", 4: "CLOSE", 5: "COMMIT", 6: "CREATE", 8: "DELEGRETURN", 9: "GETATTR", 10: "GETFH", 12: "LOCK", 14: "LOCKU",
    15: "LOOKUP", 18: "OPEN", 20: "OPEN_CONFIRM", 22: "PUTFH", 24: "PUTROOTFH", 25: "READ", 26: "READDIR", 28: "REMOVE", 29: "RENAME",
    30: "RENEW", 32: "SAVEFH", 34: "SETATTR", 35: "SETCLIENTID", 36: "SETCLIENTID_CONFIRM", 38: "WRITE", 42: "EXCHANGE_ID",
    43: "CREATE_SESSION", 44: "DESTROY_SESSION", 53: "SEQUENCE", 57: "DESTROY_CLIENTID", 58: "RECLAIM_COMPLETE", 69: "SEEK",
  ]

  var behaviours: [Behaviour] {
    let list = behaviourList([
      "RFC 5531":
        "credential.sys reply.PROG_UNAVAIL reply.PROG_MISMATCH reply.PROC_UNAVAIL reply.GARBAGE_ARGS reply.SYSTEM_ERR reply.AUTH_TOOWEAK "
        + "reply.RPC_MISMATCH call.unanswered",
      "RFC 1813 section 3": Self.procedures.map { "v3.\($0)" }.joined(separator: " ")
        + " creation.unchecked creation.guarded creation.exclusive stability.UNSTABLE stability.DATA_SYNC stability.FILE_SYNC",
      "RFC 1813 section 2.6": Self.errors.map { "status.\($0.name)" }.joined(separator: " "),
      "RFC 1094": "v2.NULL v2.GETATTR v2.LOOKUP v2.READ v2.WRITE v2.CREATE v2.REMOVE v2.RENAME v2.STATFS v2.refused",
    ])
    guard transport == .tcp else { return list + behaviourList(["RFC 5531 section 8": "call.repeated message.fragments"]) }
    return list
      + behaviourList([
        "RFC 5531 section 11": "record.parts call.outstanding",
        "RFC 2203": "credential.gss gss.init gss.destroy gss.none gss.integrity gss.privacy reply.RPCSEC_GSS_CREDPROBLEM",
        "RFC 7530, RFC 8881 and RFC 7862": "v4.NULL minor.0 minor.1 minor.2 v4.refused "
          + Self.operations.sorted { $0.key < $1.key }.map { "operation.\($0.value)" }.joined(separator: " "),
        "RFC 8881 section 12": "operation.LAYOUTGET", "RFC 8881 section 2.10.3.1": "session.callback", "RFC 8276": "operation.GETXATTR",
      ])
  }

  // MARK: Version 3

  /// Files that a connection has seen, by handle. A monitor can name them as well.
  private struct Files {
    var rpc: RPCDialogue
    var names: [[UInt8]: String] = [:]
    let root: [UInt8]

    init(_ rpc: RPCDialogue) {
      self.rpc = rpc
      root = self.rpc.out.rng.bytes(28)
    }

    mutating func handle(_ name: String) -> [UInt8] {
      let handle = rpc.out.rng.bytes(rpc.out.pick([28, 36, 44]))
      names[handle] = name
      return handle
    }

    static func attributes(_ type: UInt32 = 1, size: UInt64 = 5_000) -> XDRWriter {
      XDRWriter(type, type == 2 ? 0o755 : 0o644, 1, 1000, 100).long(size, size).word(0, 0).long(77, 4_242)
        .word(1_699_000_000, 1, 1_699_500_000, 2, 1_699_500_000, 3)
    }
    static func present(_ type: UInt32 = 1, size: UInt64 = 5_000) -> XDRWriter { XDRWriter(1) + attributes(type, size: size) }
    static var change: XDRWriter {
      XDRWriter(1).long(4_096).word(1_699_000_000, 1, 1_699_000_000, 1) + present(2, size: 4_096)
    }
    /// The mode, and the time of the server.
    static let wanted = XDRWriter(1, 0o640, 0, 0, 0, 1, 1)
    static let verifier: [UInt8] = [0x65, 0x50, 0, 1, 0, 0, 0, 2]

    mutating func ask(
      _ procedure: UInt32, _ rest: String, _ arguments: XDRWriter, _ results: XDRWriter?, says: String? = nil, path: String?,
      failure: (UInt32, String)? = nil, repeats: Int = 0, pause: UInt64 = 300
    ) {
      let name = NFSModel.procedures[Int(procedure)]
      let text = ([name] + [path, rest.isEmpty ? nil : rest].compactMap { $0 }).joined(separator: " ")
      var answer = RPCDialogue.Answer.none
      if let failure {
        // An error still tells the attributes that the client may know.
        let after: XDRWriter =
          switch procedure {
          case 1: XDRWriter()
          case 3, 4, 5, 6, 16, 17: XDRWriter(0)
          case 14: XDRWriter(0, 0, 0, 0)
          case 15: XDRWriter(0, 0, 0)
          default: XDRWriter(0, 0)
          }
        answer = .results(XDRWriter(failure.0) + after)
        rpc.out.cover("status.\(failure.1)")
      } else if let results {
        answer = .results(procedure == 0 ? results : XDRWriter(0) + results)
        rpc.out.cover("v3.\(name)")
      }
      rpc.ask(
        "nfs", 100_003, 3, procedure, text, arguments, answer, says: failure.map { "NFS3ERR_\($0.1)" } ?? says, isError: failure != nil,
        repeats: repeats, pause: pause, ["path": path])
    }

    mutating func find(_ name: String, in directory: [UInt8]? = nil, type: UInt32 = 1) -> [UInt8] {
      let handle = handle(name)
      ask(
        3, "", XDRWriter().opaque(directory ?? root).text(name), XDRWriter().opaque(handle) + Self.present(type) + Self.present(2),
        path: name)
      return handle
    }
    mutating func read(_ handle: [UInt8], _ offset: UInt64, _ count: Int, isEnd: Bool) {
      ask(
        6, "\(count) at \(offset)", XDRWriter().opaque(handle).long(offset).word(UInt32(count)),
        Self.present(size: offset + UInt64(count)).word(UInt32(count), isEnd ? 1 : 0).opaque(Array(repeating: 0x20, count: count)),
        says: "\(count) byte\(count == 1 ? "" : "s")", path: names[handle])
    }
    mutating func write(_ handle: [UInt8], _ offset: UInt64, _ count: Int, _ stability: UInt32) {
      ask(
        7, "\(count) at \(offset)",
        XDRWriter().opaque(handle).long(offset).word(UInt32(count), stability).opaque(Array(repeating: 0x41, count: count)),
        Self.change.word(UInt32(count), stability).fixed(Self.verifier), says: "\(count) byte\(count == 1 ? "" : "s")", path: names[handle])
      rpc.out.cover("stability.\(["UNSTABLE", "DATA_SYNC", "FILE_SYNC"][Int(stability)])")
    }
    /// 0 makes or keeps a file, 1 makes a new one, and 2 does so once even if the call comes twice.
    mutating func create(_ name: String, _ how: UInt32) -> [UInt8] {
      let handle = handle(name)
      let more = how == 2 ? XDRWriter(2).fixed([1, 2, 3, 4, 5, 6, 7, 8]) : XDRWriter(how) + Self.wanted
      ask(
        8, "", XDRWriter().opaque(root).text(name) + more, XDRWriter(1).opaque(handle) + Self.present(size: 0) + Self.change, path: name)
      rpc.out.cover("creation.\(["unchecked", "guarded", "exclusive"][Int(how)])")
      return handle
    }
  }

  private func recipe(_ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Files) throws -> Void) -> Recipe {
    let isStream = transport == .tcp
    return Recipe(name, weight) { out in
      var files = Files(RPCDialogue(out, isStream: isStream))
      try body(&files)
      out = files.rpc.out
    }
  }

  private var recipes: [Recipe] {
    let isStream = transport == .tcp
    // UDP carries at most 8 KiB in one call, as old clients did. Only IPv4 splits that into fragments here.
    let block = { @Sendable (files: Files) in isStream ? 65_536 : files.rpc.out.client.contains(":") ? 1_024 : 8_192 }
    var list: [Recipe] = [
      recipe("null", 20) { $0.ask(0, "", XDRWriter(), XDRWriter(), path: nil) },
      recipe("read", 400) {
        let (block, file) = (block($0), $0.find("report.txt"))
        $0.ask(4, "", XDRWriter().opaque(file).word(0x3F), Files.present().word(0x1F), path: "report.txt")
        let size = min($0.rpc.out.downSize(), 4 * block)
        for start in stride(from: 0, to: size, by: block) {
          let count = min(block, size - start)
          $0.read(file, UInt64(start), count, isEnd: start + count == size)
        }
      },
      recipe("write", 300) {
        let (block, file) = (block($0), $0.create("result.dat", 0))
        let size = min($0.rpc.out.upSize(), 4 * block)
        for start in stride(from: 0, to: size, by: block) { $0.write(file, UInt64(start), min(block, size - start), 0) }
        $0.ask(21, "", XDRWriter().opaque(file).long(0).word(0), Files.change.fixed(Files.verifier), path: "result.dat")
        $0.ask(1, "", XDRWriter().opaque(file), Files.attributes(size: UInt64(size)), path: "result.dat")
      },
      recipe("write.safe", 60) {
        let file = $0.create("journal", 1)
        $0.write(file, 0, 512, 2)
        $0.write(file, 512, 1, 1)
      },
      recipe("create.once", 30) {
        let file = $0.create("lock", 2)
        $0.ask(
          2, "", (XDRWriter().opaque(file) + Files.wanted).word(1, 1_699_500_000, 3), Files.change, path: "lock")
      },
      recipe("directory", 100) {
        let folder = $0.handle("results")
        $0.ask(
          9, "", XDRWriter().opaque($0.root).text("results") + Files.wanted, XDRWriter(1).opaque(folder) + Files.present(2) + Files.change,
          path: "results")
        let page = XDRWriter().opaque(folder).long(0).fixed(Array(repeating: 0, count: 8))
        let (first, second) = ($0.handle("a.txt"), $0.handle("b.txt"))
        let names = Files.present(2).fixed(Files.verifier).word(1).long(4_242).text(".").long(1).word(1).long(4_243).text("a.txt").long(2)
        $0.ask(16, "", page.word(4096), names.word(0, 1), says: "2 names", path: "results")
        var entries = Files.present(2).fixed(Files.verifier)
        for (index, item) in [(first, "a.txt"), (second, "b.txt")].enumerated() {
          entries = (entries.word(1).long(UInt64(4_243 + index)).text(item.1).long(UInt64(index + 2)) + Files.present()).word(1).opaque(item.0)
        }
        $0.ask(17, "", page.word(1024, 8192), entries.word(0, 1), says: "2 names", path: "results")
        // The names of these handles are known from the list.
        $0.read(second, 0, 100, isEnd: true)
        $0.ask(13, "", XDRWriter().opaque($0.root).text("results"), nil, path: "results", failure: (66, "NOTEMPTY"))
        for name in ["a.txt", "b.txt"] { $0.ask(12, "", XDRWriter().opaque(folder).text(name), Files.change, path: name) }
        $0.ask(13, "", XDRWriter().opaque($0.root).text("results"), Files.change, path: "results")
      },
      recipe("links", 40) {
        let link = $0.handle("current")
        $0.ask(
          10, "-> releases/42", XDRWriter().opaque($0.root).text("current") + Files.wanted.text("releases/42"),
          XDRWriter(1).opaque(link) + Files.present(5) + Files.change, path: "current")
        $0.ask(5, "", XDRWriter().opaque(link), Files.present(5).text("releases/42"), says: "releases/42", path: "current")
        let file = $0.find("data.bin")
        $0.ask(
          15, "", XDRWriter().opaque(file).opaque($0.root).text("copy.bin"), Files.present() + Files.change, path: "copy.bin")
        $0.ask(
          14, "-> data.old", XDRWriter().opaque($0.root).text("data.bin").opaque($0.root).text("data.old"), Files.change + Files.change,
          path: "data.bin")
      },
      recipe("nodes", 10) {
        let (place, wanted) = (XDRWriter().opaque($0.root), Files.wanted)
        $0.ask(
          11, "", place.text("null").word(4) + wanted.word(1, 3), XDRWriter(0, 0) + Files.change, path: "null")
        $0.ask(11, "", place.text("queue").word(7) + wanted, XDRWriter(0, 0) + Files.change, path: "queue")
      },
      recipe("volume", 60) {
        let root = XDRWriter().opaque($0.root)
        $0.ask(
          19, "", root, Files.present(2).word(1_048_576, 65_536, 512, 1_048_576, 65_536, 512, 4_096).long(1 << 43).word(0, 1, 0x1B),
          path: nil)
        $0.ask(20, "", root, Files.present(2).word(32_000, 255, 1, 1, 0, 1), path: nil)
        $0.ask(
          18, "", root, Files.present(2).long(1 << 40, 1 << 38, 1 << 38, 1 << 26, 1 << 25, 1 << 25).word(0), path: nil)
      },
      recipe("unanswered", 20) { $0.ask(1, "", XDRWriter().opaque($0.root), nil, path: nil) },
      Self.version2(isStream),
    ]
    let statuses: [Recipe] = Self.errors.map { number, name, procedure in
      recipe("refused.\(name)", number == 2 ? 150 : number == 13 ? 30 : 5) { try Self.refuse(&$0, number, name, procedure) }
    }
    list += statuses
    for (name, weight, answer) in RPCDialogue.failures(last: 4) {
      list.append(
        recipe("failed.\(name)", weight) {
          let isUnknown = name == "PROC_UNAVAIL"
          // Another program on the same port is the one for access lists.
          if name == "PROG_UNAVAIL" {
            $0.rpc.ask(
              "rpc", 100_227, 3, 1, "nfs_acl v3 PROCEDURE_1", XDRWriter().opaque($0.root).word(1), answer, ["program": "nfs_acl"])
          } else {
            $0.rpc.ask(
              "nfs", 100_003, name == "PROG_MISMATCH" ? 5 : 3, isUnknown ? 30 : 0, isUnknown ? "PROCEDURE_30" : "NULL", answer)
          }
        })
    }
    list.append(recipe("failed.RPC_MISMATCH", 3) { $0.rpc.ask("nfs", 100_003, 3, 0, "NULL", .otherRPC) })
    guard isStream else {
      list.append(
        recipe("repeated", 40) { $0.ask(1, "", XDRWriter().opaque($0.root), Files.attributes(2), path: nil, repeats: 2) })
      return list
    }
    return list + [
      recipe("outstanding", 150) {
        let file = $0.find("image.iso")
        $0.rpc.holds = true
        for index in 0..<4 { $0.read(file, UInt64(index) * 8_192, 8_192, isEnd: false) }
        $0.rpc.release()
      },
      recipe("parts", 10) {
        $0.rpc.parts = 3
        _ = $0.find("report.txt")
      },
    ] + Self.signed + Self.version4
  }

  /// A call that the server refuses, each with arguments that fit its procedure.
  private static func refuse(_ files: inout Files, _ number: UInt32, _ name: String, _ procedure: UInt32) throws {
    let (own, root) = (files.rpc.out.rng.bytes(28), XDRWriter().opaque(files.root))
    let place = root.text("data.bin")
    let handle = XDRWriter().opaque(own)
    let page = handle.long(99).fixed(Files.verifier).word(64)
    let (arguments, rest, path): (XDRWriter, String, String?) =
      switch procedure {
      case 1: (handle, "", nil)
      case 2: ((handle + Files.wanted).word(1, 5, 5), "", nil)
      case 6: (handle.long(0).word(4_096), "4096 at 0", nil)
      case 7: (handle.long(8_192).word(100, 2).opaque(Array(repeating: 0x41, count: 100)), "100 at 8192", nil)
      case 8: (place.word(1) + Files.wanted, "", "data.bin")
      case 9: (place + Files.wanted, "", "data.bin")
      case 11: (place.word(7) + Files.wanted, "", "data.bin")
      case 14: (place.opaque(own).text("moved.bin"), "-> moved.bin", "data.bin")
      case 15: (handle + place, "", "data.bin")
      case 16: (page, "", nil)
      default: (place, "", "data.bin")
      }
    if procedure == 7 { files.rpc.out.cover("stability.FILE_SYNC") }
    if procedure == 8 { files.rpc.out.cover("creation.guarded") }
    files.ask(procedure, rest, arguments, nil, path: path, failure: (number, name))
  }

  // MARK: Protected calls

  private static let signed: [Recipe] = [(1, "signed.caller"), (2, "signed.contents"), (3, "sealed")].map { service, name in
    Recipe(name, 30) { out in
      var files = Files(RPCDialogue(out, isStream: true))
      files.rpc.setUp("nfs", 100_003, 3, service: UInt32(service))
      if service == 3 {
        // Only the procedure can be seen.
        files.rpc.ask(
          "nfs", 100_003, 3, 3, "LOOKUP", XDRWriter().opaque(files.root).text("salary.ods"),
          .results(XDRWriter(0).opaque(files.root) + XDRWriter(0, 0)))
        files.rpc.out.cover("v3.LOOKUP")
      } else {
        let file = files.find("salary.ods")
        files.read(file, 0, 1_000, isEnd: true)
      }
      files.rpc.setUp("nfs", 100_003, 3, service: UInt32(service), ends: true)
      out = files.rpc.out
    }
  } + [
    Recipe("signed.expired", 5) { out in
      var files = Files(RPCDialogue(out, isStream: true))
      files.rpc.login = .signed(service: 1)
      files.rpc.out.cover("gss.none")
      files.rpc.ask("nfs", 100_003, 3, 0, "NULL", .denied(13, "RPCSEC_GSS_CREDPROBLEM"))
      out = files.rpc.out
    }
  ]

  // MARK: Version 2

  private static func version2(_ isStream: Bool) -> Recipe {
    Recipe("v2", 60) { out in
      var rpc = RPCDialogue(out, isStream: isStream)
      let (root, file) = (rpc.out.rng.bytes(32), rpc.out.rng.bytes(32))
      let attributes = XDRWriter(1, 0o100644, 1, 1000, 100, 5_000, 4_096, 0, 10, 77, 4_242, 1, 2, 3, 4, 5, 6)
      let wanted = XDRWriter(0o644, .max, .max, .max, .max, .max, .max, .max)
      func ask(_ number: UInt32, _ names: [String], _ arguments: XDRWriter, _ results: XDRWriter?, failure: (UInt32, String)? = nil) {
        let name = v2Names[Int(number)]
        rpc.ask(
          "nfs", 100_003, 2, number, ([name] + (names.isEmpty ? [] : [names.joined(separator: " -> ")])).joined(separator: " "), arguments,
          .results(results ?? XDRWriter(failure!.0)), says: failure.map { "NFSERR_\($0.1)" }, isError: failure != nil,
          ["path": names.first])
        rpc.out.cover(failure == nil ? "v2.\(name)" : "v2.refused")
      }
      let handle = XDRWriter().fixed(file)
      ask(0, [], XDRWriter(), XDRWriter())
      ask(17, [], XDRWriter().fixed(root), XDRWriter(0, 8_192, 4_096, 100_000, 50_000, 40_000))
      ask(4, ["old.txt"], XDRWriter().fixed(root).text("old.txt"), XDRWriter(0).fixed(file) + attributes)
      ask(4, ["none.txt"], XDRWriter().fixed(root).text("none.txt"), nil, failure: (2, "NOENT"))
      ask(1, [], handle, XDRWriter(0) + attributes)
      ask(6, [], handle.word(0, 1_024, 0), (XDRWriter(0) + attributes).opaque(Array(repeating: 0x20, count: 1_024)))
      ask(9, ["new.txt"], XDRWriter().fixed(root).text("new.txt") + wanted, XDRWriter(0).fixed(file) + attributes)
      ask(8, [], handle.word(0, 0, 0).opaque(Array(repeating: 0x41, count: 600)), XDRWriter(0) + attributes)
      ask(11, ["new.txt", "kept.txt"], XDRWriter().fixed(root).text("new.txt").fixed(root).text("kept.txt"), XDRWriter(0))
      ask(10, ["kept.txt"], XDRWriter().fixed(root).text("kept.txt"), XDRWriter(0))
      out = rpc.out
    }
  }

  // MARK: Version 4

  /// An operation with its arguments and its results.
  private typealias Step = (code: UInt32, arguments: XDRWriter, results: XDRWriter)

  private struct Compounds {
    var rpc: RPCDialogue
    let minor: UInt32
    let root, file, session: [UInt8]
    let state = Array(repeating: UInt8(0x51), count: 16)
    private var sequence: UInt32 = 0

    init(_ rpc: RPCDialogue, minor: UInt32) {
      (self.rpc, self.minor) = (rpc, minor)
      root = self.rpc.out.rng.bytes(28)
      file = self.rpc.out.rng.bytes(44)
      session = self.rpc.out.rng.bytes(16)
    }

    func put(_ handle: [UInt8]) -> Step { (22, XDRWriter().opaque(handle), XDRWriter()) }
    func get(_ handle: [UInt8]) -> Step { (10, XDRWriter(), XDRWriter().opaque(handle)) }
    func look(_ name: String) -> Step { (15, XDRWriter().text(name), XDRWriter()) }
    var attributes: Step { (9, XDRWriter(2, 0x10, 0x30), XDRWriter(2, 0x10, 0x30).opaque(Array(repeating: 1, count: 16))) }
    static let change = XDRWriter(1).long(5, 6)

    /// `text` is what a monitor should show after the word COMPOUND.
    mutating func ask(_ text: String, path: String? = nil, _ steps: [Step], failure: (UInt32, String)? = nil) {
      var steps = steps
      if minor > 0, ![42, 43, 44, 57].contains(steps[0].code) {
        sequence += 1
        let start = XDRWriter().fixed(session).word(sequence, 0, 0, 1)
        steps.insert((53, start, XDRWriter().fixed(session).word(sequence, 0, 29, 29, 0)), at: 0)
      }
      let call = steps.reduce(XDRWriter().text("").word(minor, UInt32(steps.count))) { $0.word($1.code) + $1.arguments }
      // The last operation fails, and ends the list.
      var results = XDRWriter(failure?.0 ?? 0).text("").word(UInt32(steps.count))
      for (index, step) in steps.enumerated() {
        let fails = failure != nil && index == steps.count - 1
        results = results.word(step.code, fails ? failure!.0 : 0) + (fails ? XDRWriter() : step.results)
      }
      rpc.ask(
        "nfs", 100_003, 4, 1, "COMPOUND \(text)", call, .results(results), says: failure.map { "NFS4ERR_\($0.1)" }, isError: failure != nil,
        ["path": path])
      rpc.out.cover(steps.map { "operation.\(NFSModel.operations[$0.code]!)" } + ["minor.\(minor)"])
      if failure != nil { rpc.out.cover("v4.refused") }
    }

    /// Opens a file. Only version 4.0 numbers the calls of an owner.
    func open(_ name: String, creates: Bool) -> Step {
      var arguments = XDRWriter(minor == 0 ? 1 : 0, creates ? 2 : 1, 0).long(0x1234).text("open id:\(name)")
      arguments = creates ? arguments.word(1, 1, 2, 0, 2).opaque(be(UInt32(0o644))) : arguments.word(0)
      let results = XDRWriter().word(1).fixed(Array(state.dropFirst(4))) + Self.change.word(minor == 0 ? 2 : 4, 0, 0)
      return (18, arguments.word(0).text(name), results)
    }
    var close: Step { (4, XDRWriter(3).fixed(state), XDRWriter().fixed(state)) }
    func read(_ count: Int) -> Step {
      (25, XDRWriter().fixed(state).long(0).word(UInt32(count)), XDRWriter(1).opaque(Array(repeating: 0x20, count: count)))
    }
    func write(_ count: Int) -> Step {
      (
        38, XDRWriter().fixed(state).long(0).word(0).opaque(Array(repeating: 0x41, count: count)),
        XDRWriter(UInt32(count), 0).fixed(Files.verifier)
      )
    }
  }

  private static let version4: [Recipe] = [
    Recipe("v4.session", 40) { out in
      var nfs = Compounds(RPCDialogue(out, isStream: true), minor: 1)
      nfs.rpc.ask("nfs", 100_003, 4, 0, "NULL", .results(XDRWriter()))
      nfs.rpc.out.cover("v4.NULL")
      let client = XDRWriter().long(0x6550_0001_0000_0002)
      nfs.ask(
        "EXCHANGE_ID",
        [(42, XDRWriter().long(1).text("Linux NFSv4.1 desk1").word(0x101, 0, 0), client.word(1, 0x2_0001, 0).long(0).text("host1").text("host1").word(0))])
      let channel = XDRWriter(0, 1_049_620, 1_049_480, 7_584, 8, 64, 0)
      nfs.ask(
        "CREATE_SESSION",
        [
          (
            43, client.word(1, 3) + channel + channel.word(0x4000_0000, 1, 0),
            XDRWriter().fixed(nfs.session).word(1, 3) + channel + channel
          )
        ])
      nfs.ask("RECLAIM_COMPLETE", [(58, XDRWriter(0), XDRWriter())])
      nfs.ask("DESTROY_SESSION", [(44, XDRWriter().fixed(nfs.session), XDRWriter())])
      nfs.ask("DESTROY_CLIENTID", [(57, client, XDRWriter())])
      out = nfs.rpc.out
    },
    Recipe("v4.0", 60) { out in
      var nfs = Compounds(RPCDialogue(out, isStream: true), minor: 0)
      let client = XDRWriter().long(0x6550_0001_0000_0003)
      nfs.ask(
        "SETCLIENTID",
        [(35, XDRWriter().fixed(Files.verifier).text("Linux NFSv4.0 desk1").word(0x4000_0000).text("tcp").text("10.0.0.5.156.64").word(1), client.fixed(Files.verifier))])
      nfs.ask("SETCLIENTID_CONFIRM", [(36, client.fixed(Files.verifier), XDRWriter())])
      nfs.ask(
        "LOOKUP GETATTR export", path: "export",
        [(24, XDRWriter(), XDRWriter()), nfs.look("export"), nfs.get(nfs.root), nfs.attributes])
      nfs.ask(
        "OPEN GETATTR notes.txt", path: "notes.txt",
        [nfs.put(nfs.root), nfs.open("notes.txt", creates: false), nfs.get(nfs.file), nfs.attributes])
      nfs.ask("OPEN_CONFIRM", [nfs.put(nfs.file), (20, XDRWriter().fixed(nfs.state).word(2), XDRWriter().fixed(nfs.state))])
      nfs.ask("READ 1000 at 0", [nfs.put(nfs.file), nfs.read(1_000)])
      nfs.ask("CLOSE GETATTR", [nfs.put(nfs.file), nfs.close, nfs.attributes])
      nfs.ask("RENEW", [(30, client, XDRWriter())])
      out = nfs.rpc.out
    },
    Recipe("v4.1", 150) { out in
      var nfs = Compounds(RPCDialogue(out, isStream: true), minor: 1)
      nfs.ask(
        "LOOKUP LOOKUP GETATTR home/alice", path: "home/alice",
        [(24, XDRWriter(), XDRWriter()), nfs.look("home"), nfs.look("alice"), nfs.get(nfs.root), nfs.attributes])
      nfs.ask(
        "ACCESS GETATTR", [nfs.put(nfs.root), (3, XDRWriter(0x1F), XDRWriter(0x1F, 0x1F)), nfs.attributes])
      nfs.ask(
        "OPEN ACCESS GETATTR plan.md", path: "plan.md",
        [
          nfs.put(nfs.root), nfs.open("plan.md", creates: true), nfs.get(nfs.file), (3, XDRWriter(0x2D), XDRWriter(0x2D, 0x2D)),
          nfs.attributes,
        ])
      let size = min(nfs.rpc.out.upSize(), 200_000)
      nfs.ask("WRITE GETATTR \(size) at 0", [nfs.put(nfs.file), nfs.write(size), nfs.attributes])
      nfs.ask("COMMIT", [nfs.put(nfs.file), (5, XDRWriter().long(0).word(0), XDRWriter().fixed(Files.verifier))])
      let owner = XDRWriter(1, 0).fixed(nfs.state).word(0).long(0x1234).text("lock id:1")
      nfs.ask(
        "LOCK", [nfs.put(nfs.file), (12, XDRWriter(2, 0).long(0, .max) + owner, XDRWriter().fixed(nfs.state))])
      nfs.ask(
        "LOCKU", [nfs.put(nfs.file), (14, XDRWriter(2, 0).fixed(nfs.state).long(0, .max), XDRWriter().fixed(nfs.state))])
      nfs.ask("CLOSE", [nfs.put(nfs.file), nfs.close])
      out = nfs.rpc.out
    },
    Recipe("v4.names", 50) { out in
      var nfs = Compounds(RPCDialogue(out, isStream: true), minor: 2)
      let page = XDRWriter().long(0).fixed(Array(repeating: 0, count: 8)).word(8_170, 32_680, 2, 0x18, 0x30)
      nfs.ask(
        "READDIR", [nfs.put(nfs.root), (26, page, XDRWriter().fixed(Files.verifier).word(1).long(3).text("a").word(0).opaque([]).word(0, 1))])
      nfs.ask(
        "CREATE GETATTR drafts", path: "drafts",
        [nfs.put(nfs.root), (6, XDRWriter(2).text("drafts").word(2, 0, 2).opaque(be(UInt32(0o755))), Compounds.change.word(0)), nfs.get(nfs.file), nfs.attributes])
      nfs.ask(
        "SETATTR", [nfs.put(nfs.file), (34, XDRWriter().fixed(nfs.state).word(2, 0, 2).opaque(be(UInt32(0o700))), XDRWriter(0))])
      nfs.ask(
        "RENAME drafts -> final", path: "drafts -> final",
        [nfs.put(nfs.root), (32, XDRWriter(), XDRWriter()), nfs.put(nfs.root), (29, XDRWriter().text("drafts").text("final"), Compounds.change + Compounds.change)])
      nfs.ask("REMOVE final", path: "final", [nfs.put(nfs.root), (28, XDRWriter().text("final"), Compounds.change)])
      nfs.ask("SEEK", [nfs.put(nfs.file), (69, XDRWriter().fixed(nfs.state).long(0).word(0), XDRWriter(0).long(4_096))])
      nfs.ask("DELEGRETURN", [nfs.put(nfs.file), (8, XDRWriter().fixed(nfs.state), XDRWriter())])
      out = nfs.rpc.out
    },
    Recipe("v4.refused", 30) { out in
      var nfs = Compounds(RPCDialogue(out, isStream: true), minor: 1)
      for (number, name) in [(2, "NOENT"), (13, "ACCESS"), (10008, "DELAY"), (70, "STALE")] as [(UInt32, String)] {
        nfs.ask("LOOKUP secret", path: "secret", [nfs.put(nfs.root), nfs.look("secret")], failure: (number, name))
      }
      nfs.rpc.ask("nfs", 100_003, 4, 1, "COMPOUND", XDRWriter(1 << 30), .failure(4, "GARBAGE_ARGS"))
      out = nfs.rpc.out
    },
  ]
}
