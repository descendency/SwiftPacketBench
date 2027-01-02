import PacketCraft

/// A Windows program with the headers of Microsoft's "PE Format" and no working code.
struct WindowsProgram: Sendable {
  enum Machine: UInt16, Sendable {
    case i386 = 0x014c, amd64 = 0x8664, arm64 = 0xaa64
    /// Number that no machine has.
    case odd = 0x01db
    var text: String { ["i386": "I386", "amd64": "AMD64", "arm64": "ARM64"]["\(self)"] ?? "\(rawValue)" }
  }
  enum Subsystem: UInt16, Sendable {
    case native = 1, gui, console, efi = 10, odd = 99
    var text: String {
      switch self {
      case .native: "NATIVE"
      case .gui: "WINDOWS_GUI"
      case .console: "WINDOWS_CUI"
      case .efi: "EFI_APPLICATION"
      case .odd: "99"
      }
    }
  }
  /// The data directories, by their place in the format.
  enum Table: Int, Sendable, CaseIterable {
    case exports = 0, imports, certificates = 4, debug = 6, dotnet = 14
  }

  var machine = Machine.amd64
  var isWide = true
  var isLibrary = false
  var isSystem = false
  var subsystem = Subsystem.gui
  /// The oldest Windows that runs it.
  var system: (UInt16, UInt16) = (6, 0)
  var compiled: UInt32 = 1_690_000_000
  var aslr = true, dep = true, integrity = false, seh = true, guarded = false
  var tables: Set<Table> = [.imports, .debug]
  var sections = [".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc"]
  /// Where the header of Windows is.
  var offset = 0xf0

  enum Damage: Sendable {
    /// The file ends in the table of sections.
    case cut
    /// The optional header is missing, or is of no known kind.
    case noOptional, badOptional
    /// The offset points behind the end of the file, as in a program for DOS with data there.
    case far
  }
  var damage: Damage?

  private var flags: UInt16 {
    var flags: UInt16 = subsystem == .gui || subsystem == .console ? 0x8000 : 0
    if aslr { flags |= 0x40 }
    if aslr && isWide { flags |= 0x20 }
    if integrity { flags |= 0x80 }
    if dep { flags |= 0x100 }
    if !seh { flags |= 0x400 }
    if guarded { flags |= 0x4000 }
    return flags
  }

  /// The program with filler in its sections, of at least its headers.
  func content(_ size: Int, _ rng: inout FixtureRandom) -> Content {
    // The header of DOS with its few fields that matter, and the usual program behind it.
    var bytes: [UInt8] = Array("MZ".utf8) + [0x90, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0xff, 0xff, 0, 0, 0xb8] + [0, 0, 0, 0, 0, 0, 0, 0x40]
    bytes += Array(repeating: 0, count: 60 - bytes.count)
    bytes += le(UInt32(damage == .far ? 0x0100_0000 : offset))
    let stub: [UInt8] =
      [0x0e, 0x1f, 0xba, 0x0e, 0, 0xb4, 9, 0xcd, 0x21, 0xb8, 1, 0x4c, 0xcd, 0x21]
      + Array("This program cannot be run in DOS mode.\r\r\n$".utf8)
    bytes += (stub + Array(repeating: 0, count: max(0, offset - 64 - stub.count))).prefix(offset - 64)
    if damage == .far {
      var content = Content(bytes)
      content.append(fill: 0x90, count: max(64, size - bytes.count))
      return content
    }
    let optional = damage == .noOptional ? [] : optionalHeader(size)
    bytes += Array("PE".utf8) + [0, 0] + le(machine.rawValue) + le(UInt16(sections.count)) + le(compiled)
    bytes += le(UInt32(0)) + le(UInt32(0)) + le(UInt16(optional.count))
    var traits: UInt16 = damage == .noOptional ? 0 : 0x0002
    traits |= isWide ? 0x0020 : 0x0100
    if isLibrary { traits |= 0x2000 }
    if isSystem { traits |= 0x1000 }
    bytes += le(traits) + optional
    for (number, name) in sections.enumerated() {
      let kind: UInt32 = name == ".text" || name == "UPX1" ? 0x6000_0020 : name == ".data" ? 0xc000_0040 : 0x4000_0040
      bytes += Array(name.utf8) + Array(repeating: 0, count: 8 - name.utf8.count)
      bytes += le(UInt32(0x1000)) + le(UInt32(0x1000 * (number + 1))) + le(UInt32(0x200))
      bytes += le(UInt32(0x400 + 0x200 * number)) + Array(repeating: 0, count: 12) + le(kind)
    }
    if damage == .cut { return Content(bytes.dropLast(50)) }
    // Sections begin at multiples of 512 bytes.
    bytes += Array(repeating: 0, count: (512 - bytes.count % 512) % 512)
    var content = Content(bytes)
    content.append(rng.bytes(512))
    content.append(fill: 0xcc, count: size - content.count)
    return content
  }

  private func optionalHeader(_ size: Int) -> [UInt8] {
    let magic: UInt16 = damage == .badOptional ? 0x0107 : isWide ? 0x020b : 0x010b
    // The kind, the version of the linker, and the sizes and places of code and data.
    var bytes = le(magic) + [14, 36] + le(UInt32(0x1000)) + le(UInt32(0x2000)) + le(UInt32(0)) + le(UInt32(0x1234))
    bytes += le(UInt32(0x1000)) + (isWide ? le(UInt64(0x1_4000_0000)) : le(UInt32(0x2000)) + le(UInt32(0x40_0000)))
    bytes += le(UInt32(0x1000)) + le(UInt32(0x200)) + le(system.0) + le(system.1) + le(UInt32(0)) + le(system.0) + le(system.1)
    bytes += le(UInt32(0)) + le(UInt32(0x1000 * (sections.count + 1))) + le(UInt32(0x400)) + le(UInt32(0))
    bytes += le(subsystem.rawValue) + le(flags)
    for size in [0x10_0000, 0x1000, 0x10_0000, 0x1000] { bytes += isWide ? le(UInt64(size)) : le(UInt32(size)) }
    bytes += le(UInt32(0)) + le(UInt32(16))
    for place in 0..<16 {
      let isThere = Table(rawValue: place).map(tables.contains) ?? (place == 5)
      // The certificates are behind everything else, and their place is that in the file.
      bytes += isThere ? le(UInt32(place == 4 ? max(0x400, size - 8) : 0x2000 + place * 64)) + le(UInt32(place == 4 ? 8 : 40)) : le(UInt64(0))
    }
    return bytes
  }

  /// What a monitor should say about it, in the order of the columns of `pe.log`. `nil` if it is no program for
  /// Windows.
  var truth: String? {
    guard damage != .far else { return nil }
    let start = "\(machine.text) \(compiled)"
    let names = damage == .cut || sections.isEmpty || sections.count > 96 ? "-" : sections.joined(separator: ",")
    let kind = (damage == .noOptional ? [] : ["exe"]) + (isLibrary ? ["dll"] : [])
    func list(_ names: [String]) -> String { names.isEmpty ? "-" : names.joined(separator: ",") }
    if damage == .noOptional || damage == .badOptional { return "\(start) - - \(list(kind)) - \(names)" }
    let traits = [
      (isWide, "64bit"), (aslr, "aslr"), (dep, "dep"), (integrity, "integrity"), (seh, "seh"),
    ].filter(\.0).map(\.1)
    let shown = Table.allCases.filter(tables.contains).map { "\($0)" }
    return "\(start) \(system.0).\(system.1) \(subsystem.text) \(list(kind + traits)) \(list(shown)) \(names)"
  }
}

/// Windows programs that are loaded over HTTP.
struct ProgramModel: ProtocolModel {
  let name = "pe"
  let port: UInt16 = 80
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "PE Format, COFF File Header":
      "machine.i386 machine.amd64 machine.arm64 machine.unknown kind.program kind.library kind.driver sections.packed",
    "PE Format, Optional Header":
      "format.pe32 format.pe32+ subsystem.gui subsystem.console subsystem.native subsystem.efi subsystem.unknown "
      + "protection.aslr protection.dep protection.integrity protection.no-seh protection.none "
      + "table.exports table.imports table.certificates table.debug table.dotnet system.old",
    "RFC 9110": "transfer.download transfer.upload transfer.several",
    "no specification":
      "malformed.dos malformed.cut malformed.sections malformed.no-optional-header malformed.optional-header",
  ])

  private static func move(_ program: WindowsProgram, _ name: String, upload: Bool = false, _ out: inout ConversationBuilder) {
    let content = program.content(upload ? out.upSize() : out.downSize(), &out.rng)
    let type = "application/vnd.microsoft.portable-executable"
    if upload {
      out.visit("PUT", "/builds/\(name)", [("Content-Type", type)], body: content, status: 201, type: "text/plain",
                answer: Content("stored\n"), "executable", program.truth)
    } else {
      out.visit("GET", "/downloads/\(name)", type: type, answer: content, "executable", program.truth)
    }
    out.cover(upload ? "transfer.upload" : "transfer.download")
    if out.turn > 0 { out.cover("transfer.several") }
    switch program.damage {
    case .far: return out.cover("malformed.dos")
    case .cut: out.cover("malformed.cut")
    case .noOptional: out.cover("malformed.no-optional-header")
    case .badOptional: out.cover("malformed.optional-header")
    case nil: break
    }
    if program.sections.count > 96 { out.cover("malformed.sections") }
    if program.sections.first == "UPX0" { out.cover("sections.packed") }
    out.cover(program.machine == .odd ? "machine.unknown" : "machine.\(program.machine)")
    out.cover(program.isSystem ? "kind.driver" : program.isLibrary ? "kind.library" : "kind.program")
    guard program.damage != .noOptional, program.damage != .badOptional else { return }
    out.cover(program.isWide ? "format.pe32+" : "format.pe32", "subsystem.\(program.subsystem == .odd ? "unknown" : "\(program.subsystem)")")
    let protections = [
      (program.aslr, "aslr"), (program.dep, "dep"), (program.integrity, "integrity"), (!program.seh, "no-seh"),
    ].filter(\.0).map { "protection.\($0.1)" }
    out.cover(protections.isEmpty ? ["protection.none"] : protections)
    out.cover(program.tables.map { "table.\($0)" })
    if program.system.0 < 5 { out.cover("system.old") }
  }

  private static func recipe(
    _ name: String, _ weight: UInt64, _ file: String, upload: Bool = false, _ set: @escaping @Sendable (inout WindowsProgram) -> Void
  ) -> Recipe {
    Recipe(name, weight, ends: false) { out in
      var program = WindowsProgram()
      // Compilers write the time of the build.
      program.compiled = UInt32(1_600_000_000 + out.number(0..<99_000_000))
      set(&program)
      move(program, file, upload: upload, &out)
    }
  }

  private static let recipes: [Recipe] = [
    recipe("program", 400, "setup.exe") { $0.tables.insert(.certificates) },
    recipe("program.32", 200, "tool.exe") { program in
      (program.machine, program.isWide, program.subsystem) = (.i386, false, .console)
      program.sections = [".text", ".rdata", ".data", ".rsrc", ".reloc"]
    },
    recipe("program.arm64", 30, "setup-arm64.exe") { ($0.machine, $0.system, $0.guarded) = (.arm64, (10, 0), true) },
    recipe("library", 200, "codec.dll") { program in
      program.isLibrary = true
      program.tables.insert(.exports)
      program.offset = 0x108
    },
    recipe("library.dotnet", 100, "Report.dll") { program in
      (program.machine, program.isWide, program.isLibrary, program.subsystem) = (.i386, false, true, .console)
      (program.seh, program.tables, program.offset) = (false, [.imports, .debug, .dotnet], 0x80)
      program.sections = [".text", ".rsrc", ".reloc"]
      program.system = (4, 0)
    },
    recipe("driver", 20, "filter.sys") { program in
      (program.isSystem, program.subsystem, program.integrity) = (true, .native, true)
      (program.system, program.tables) = ((10, 0), [.imports, .certificates, .debug])
      program.sections = [".text", ".rdata", ".data", ".pdata", "PAGE", "INIT", ".rsrc", ".reloc"]
    },
    recipe("firmware", 5, "boot.efi") { program in
      (program.subsystem, program.system, program.aslr, program.dep) = (.efi, (0, 0), false, false)
      (program.tables, program.sections) = ([], [".text", ".data", ".reloc"])
    },
    recipe("packed", 30, "game.exe") { program in
      (program.machine, program.isWide, program.aslr, program.dep, program.seh) = (.i386, false, false, false, true)
      (program.system, program.tables, program.offset) = ((4, 0), [.imports], 0x80)
      program.sections = ["UPX0", "UPX1", ".rsrc"]
    },
    recipe("unprotected", 20, "legacy.exe") { program in
      (program.machine, program.isWide, program.aslr, program.dep) = (.i386, false, false, false)
      (program.system, program.tables, program.offset) = ((4, 10), [.imports], 0x40)
    },
    recipe("upload", 30, "nightly.exe", upload: true) { $0.subsystem = .console },
    recipe("unknown", 5, "odd.exe") { ($0.machine, $0.subsystem, $0.system) = (.odd, .odd, (77, 7)) },
    recipe("dos", 10, "edit.exe") { $0.damage = .far },
    recipe("malformed.cut", 5, "part.exe") { $0.damage = .cut },
    recipe("malformed.sections", 5, "many.exe") { $0.sections = (0..<97).map { ".s\($0)" } },
    recipe("malformed.no-optional-header", 5, "object.exe") { $0.damage = .noOptional },
    recipe("malformed.optional-header", 5, "image.exe") { $0.damage = .badOptional },
  ]
}
