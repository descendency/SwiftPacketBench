import Foundation

/// The RESP_GET_DFS_REFERRAL message, written from MS-DFSC sections 2.2.4 and 2.2.5.
public struct DFSReferral: Codable, Sendable, Equatable {
  /// The SMB2 control code which carries this message.
  public static let controlCode: UInt32 = 0x0006_0194

  public struct Entry: Codable, Sendable, Equatable {
    public var version: UInt16
    public var serverType: UInt16 = 0
    public var flags: UInt16 = 0
    /// Version 2 only.
    public var proximity: UInt32 = 0
    /// Versions 2 to 4.
    public var timeToLive: UInt32 = 0
    /// Version 1 stores its string inside the entry.
    public var shareName: String?
    public var path: String?
    public var alternatePath: String?
    public var networkAddress: String?
    public var siteGUID: Data?
    public var specialName: String?
    public var expandedNames: [String]?
    /// Bytes after the known fields which the entry size includes.
    public var padding = Data()
    /// Stored string offsets, in field order. Encoding chooses them when absent.
    public var offsets: [UInt16]?

    public init(version: UInt16) { self.version = version }

    var listsNames: Bool { version >= 3 && flags & 2 != 0 }
  }

  public var pathConsumed: UInt16 = 0
  public var flags: UInt32 = 0
  public var entries: [Entry]
  /// The bytes after the last entry, kept so shared strings and padding survive.
  public var stringBuffer: Data?

  public init(_ entries: [Entry]) { self.entries = entries }

  private static func string(in data: Data, at start: Int) throws -> (String, end: Int) {
    var units = [UInt16]()
    var place = start
    while place >= 0, place + 1 < data.count {
      let unit = UInt16(data[place]) | UInt16(data[place + 1]) << 8
      place += 2
      if unit == 0 {
        let text = String(decoding: units, as: UTF16.self)
        // Unpaired surrogates would not survive a round trip.
        guard Array(text.utf16) == units else { throw CraftError.invalidFixture }
        return (text, place)
      }
      units.append(unit)
    }
    throw CraftError.invalidFixture
  }

  private static func bytes(_ text: String) throws -> Data {
    guard !text.utf16.contains(0) else { throw CraftError.invalidFixture }
    return text.utf16.reduce(into: Data()) { $0 += le($1) } + Data(count: 2)
  }

  public static func decode(_ data: Data) throws -> Self {
    let data = Data(data)
    var input = ByteReader(data, littleEndian: true)
    var result = Self([])
    result.pathConsumed = try input.integer()
    let count = Int(try input.integer(UInt16.self))
    result.flags = try input.integer()
    var starts = [Int]()
    for _ in 0..<count {
      starts.append(input.position)
      result.entries.append(try entry(&input))
    }
    let end = input.position
    result.stringBuffer = try input.take(input.remaining)
    // Every entry in one response uses the same version.
    guard Set(result.entries.map(\.version)).count <= 1 else { throw CraftError.invalidFixture }
    for index in result.entries.indices {
      guard let offsets = result.entries[index].offsets else { continue }
      func read(_ field: Int) throws -> (String, end: Int) {
        let place = starts[index] + Int(offsets[field])
        guard place >= end else { throw CraftError.invalidFixture }
        return try string(in: data, at: place)
      }
      if result.entries[index].listsNames {
        result.entries[index].specialName = try read(0).0
        var names = [String]()
        let wanted = result.entries[index].expandedNames?.count ?? 0
        if wanted > 0 {
          var place = starts[index] + Int(offsets[1])
          guard place >= end else { throw CraftError.invalidFixture }
          for _ in 0..<wanted {
            let (name, next) = try string(in: data, at: place)
            names.append(name)
            place = next
          }
        }
        result.entries[index].expandedNames = names
      } else {
        result.entries[index].path = try read(0).0
        result.entries[index].alternatePath = try read(1).0
        result.entries[index].networkAddress = try read(2).0
      }
    }
    return result
  }

  private static func entry(_ input: inout ByteReader) throws -> Entry {
    let start = input.position
    let version: UInt16 = try input.integer()
    guard (1...4).contains(version) else { throw CraftError.invalidFixture }
    let size = Int(try input.integer(UInt16.self))
    var entry = Entry(version: version)
    entry.serverType = try input.integer()
    entry.flags = try input.integer()
    if version == 1 {
      let body = try input.take(size - 8)
      let (name, end) = try string(in: body, at: 0)
      entry.shareName = name
      entry.padding = Data(body.dropFirst(end))
      return entry
    }
    if version == 2 { entry.proximity = try input.integer() }
    entry.timeToLive = try input.integer()
    if entry.listsNames {
      let special: UInt16 = try input.integer()
      let count: UInt16 = try input.integer()
      entry.offsets = [special, try input.integer()]
      // Each name needs at least its terminator.
      guard Int(count) * 2 <= input.remaining else { throw CraftError.invalidFixture }
      entry.expandedNames = Array(repeating: "", count: Int(count))
    } else {
      entry.offsets = [try input.integer(), try input.integer(), try input.integer()]
      if version > 2 { entry.siteGUID = try input.take(16) }
    }
    entry.padding = try input.take(size - (input.position - start))
    return entry
  }

  public func encode() throws -> Data {
    guard Set(entries.map(\.version)).count <= 1, let count = UInt16(exactly: entries.count) else {
      throw CraftError.invalidFixture
    }
    let sizes = try entries.map(Self.size)
    let end = 8 + sizes.reduce(0, +)
    var strings = stringBuffer ?? Data()
    var places = [Data: Int]()
    var start = 8
    var wire = Data(le(pathConsumed) + le(count) + le(flags))
    for (entry, size) in zip(entries, sizes) {
      func place(_ text: Data) throws -> UInt16 {
        // Equal strings are stored once.
        let position = places[text] ?? strings.count
        if places.updateValue(position, forKey: text) == nil { strings += text }
        guard let offset = UInt16(exactly: end + position - start) else { throw CraftError.invalidFixture }
        return offset
      }
      guard let stored = UInt16(exactly: size) else { throw CraftError.invalidFixture }
      wire += le(entry.version) + le(stored) + le(entry.serverType) + le(entry.flags)
      if entry.version == 1 {
        guard let name = entry.shareName else { throw CraftError.invalidFixture }
        wire += try Self.bytes(name)
      } else {
        if entry.version == 2 { wire += le(entry.proximity) }
        wire += le(entry.timeToLive)
        var offsets = entry.offsets ?? []
        if stringBuffer == nil || entry.offsets == nil {
          guard stringBuffer == nil else { throw CraftError.invalidFixture }
          if entry.listsNames {
            guard let name = entry.specialName, let others = entry.expandedNames else {
              throw CraftError.invalidFixture
            }
            offsets = [
              try place(try Self.bytes(name)),
              others.isEmpty ? 0 : try place(try others.reduce(into: Data()) { $0 += try Self.bytes($1) }),
            ]
          } else {
            guard let path = entry.path, let address = entry.networkAddress else {
              throw CraftError.invalidFixture
            }
            offsets = try [path, entry.alternatePath ?? path, address].map { try place(try Self.bytes($0)) }
          }
        }
        guard offsets.count == (entry.listsNames ? 2 : 3) else { throw CraftError.invalidFixture }
        if entry.listsNames {
          guard let names = UInt16(exactly: entry.expandedNames?.count ?? 0) else {
            throw CraftError.invalidFixture
          }
          wire += le(offsets[0]) + le(names) + le(offsets[1])
        } else {
          wire += offsets.reduce(into: Data()) { $0 += le($1) }
          if entry.version > 2 {
            let site = entry.siteGUID ?? Data(count: 16)
            guard site.count == 16 else { throw CraftError.invalidFixture }
            wire += site
          }
        }
      }
      wire += entry.padding
      start += size
    }
    wire += strings
    // Stored offsets must still lead to the strings in this value.
    if stringBuffer != nil {
      guard try Self.decode(wire) == self else { throw CraftError.invalidFixture }
    }
    return wire
  }

  private static func size(_ entry: Entry) throws -> Int {
    switch entry.version {
    case 1: return 8 + (try bytes(entry.shareName ?? "")).count + entry.padding.count
    case 2: return 22 + entry.padding.count
    case 3, 4: return (entry.listsNames ? 18 : 34) + entry.padding.count
    default: throw CraftError.invalidFixture
    }
  }
}
