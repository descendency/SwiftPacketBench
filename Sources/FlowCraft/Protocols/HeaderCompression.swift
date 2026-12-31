/// One header field. Compression must not store the secret ones (RFC 7541 section 7.1.3).
struct HeaderField {
  var name: String
  var value: String
  var isSecret = false
  init(_ name: String, _ value: String, secret: Bool = false) {
    (self.name, self.value, isSecret) = (name, value, secret)
  }
  /// The size that both header tables count.
  var size: Int { name.utf8.count + value.utf8.count + 32 }
}

enum HeaderCoding {
  /// An integer that begins in the low bits of a byte.
  static func integer(_ value: Int, prefix: Int, _ first: UInt8) -> [UInt8] {
    let limit = 1 << prefix - 1
    if value < limit { return [first | UInt8(value)] }
    var result = [first | UInt8(limit)]
    var rest = value - limit
    while rest >= 128 {
      result.append(UInt8(rest & 127 | 128))
      rest >>= 7
    }
    return result + [UInt8(rest)]
  }

  /// A string whose length has the given prefix. The bit above it marks Huffman codes.
  static func string(_ text: String, prefix: Int = 7, _ first: UInt8 = 0, noting seen: (String) -> Void) -> [UInt8] {
    let plain = Array(text.utf8)
    let bits = plain.reduce(0) { $0 + Int(HeaderTables.huffman[Int($1)].bits) }
    guard (bits + 7) / 8 < plain.count else {
      seen("raw")
      return integer(plain.count, prefix: prefix, first) + plain
    }
    seen("huffman")
    var result = integer((bits + 7) / 8, prefix: prefix, first | 1 << prefix)
    var (buffer, count) = (UInt64(0), 0)
    for byte in plain {
      let entry = HeaderTables.huffman[Int(byte)]
      buffer = buffer << entry.bits | UInt64(entry.code)
      count += Int(entry.bits)
      while count >= 8 {
        count -= 8
        result.append(UInt8(truncatingIfNeeded: buffer >> count))
      }
    }
    // Ones fill the last byte.
    if count > 0 { result.append(UInt8(truncatingIfNeeded: buffer << (8 - count) | 0xff >> count)) }
    return result
  }
}

/// The encoder of one HTTP/2 direction.
struct HPACK {
  private var table: [HeaderField] = []
  private var size = 0
  private var limit = 4096
  private var announced = 4096
  /// What the encoder used since the last call of `take`.
  private(set) var seen: Set<String> = []

  mutating func take() -> Set<String> {
    defer { seen = [] }
    return seen
  }

  /// The peer allows less memory. The next header block says so.
  mutating func resize(_ size: Int) { limit = size }

  private mutating func trim() {
    while size > limit {
      size -= table.removeLast().size
      seen.insert("hpack.eviction")
    }
  }

  mutating func encode(_ fields: [HeaderField]) -> [UInt8] {
    var result = [UInt8]()
    if limit != announced {
      result += HeaderCoding.integer(limit, prefix: 5, 0x20)
      announced = limit
      seen.insert("hpack.resize")
      trim()
    }
    for field in fields {
      if !field.isSecret {
        if let index = HeaderTables.hpack.firstIndex(where: { $0.name == field.name && $0.value == field.value }) {
          result += HeaderCoding.integer(index + 1, prefix: 7, 0x80)
          seen.insert("hpack.static")
          continue
        }
        if let index = table.firstIndex(where: { $0.name == field.name && $0.value == field.value }) {
          result += HeaderCoding.integer(index + 62, prefix: 7, 0x80)
          seen.insert("hpack.dynamic")
          continue
        }
      }
      let index =
        HeaderTables.hpack.firstIndex { $0.name == field.name }.map { $0 + 1 }
        ?? table.firstIndex { $0.name == field.name }.map { $0 + 62 } ?? 0
      // Paths and lengths rarely repeat, so they would only push out better entries.
      let changes = [":path", "content-length", "content-range", "etag"].contains(field.name)
      if field.isSecret {
        result += HeaderCoding.integer(index, prefix: 4, 0x10)
        seen.insert("hpack.never-indexed")
      } else if changes || field.size > limit {
        result += HeaderCoding.integer(index, prefix: 4, 0)
        seen.insert("hpack.without-indexing")
      } else {
        result += HeaderCoding.integer(index, prefix: 6, 0x40)
        seen.insert("hpack.incremental")
      }
      func note(_ name: String) { seen.insert("hpack.\(name)") }
      if index == 0 { result += HeaderCoding.string(field.name, noting: note) }
      result += HeaderCoding.string(field.value, noting: note)
      if !field.isSecret && !changes && field.size <= limit {
        table.insert(field, at: 0)
        size += field.size
        trim()
      }
    }
    return result
  }
}

/// The encoder of one HTTP/3 direction. It never evicts, so every reference stays valid.
struct QPACK {
  /// The size that the peer allows, or zero for static references only.
  var capacity = 0
  private var isAnnounced = false
  private var table: [HeaderField] = []
  private var size = 0
  private(set) var seen: Set<String> = []

  mutating func take() -> Set<String> {
    defer { seen = [] }
    return seen
  }

  /// Copies the oldest entry, as an encoder does before that one leaves the table.
  mutating func duplicate() -> [UInt8] {
    guard let first = table.first else { return [] }
    seen.insert("qpack.duplicate")
    let index = table.count - 1
    table.append(first)
    size += first.size
    return HeaderCoding.integer(index, prefix: 5, 0)
  }

  /// Returns bytes for the encoder stream and the field section itself.
  mutating func encode(_ fields: [HeaderField]) -> (instructions: [UInt8], section: [UInt8], isDynamic: Bool) {
    var instructions = [UInt8]()
    var lines = [UInt8]()
    if capacity > 0 && !isAnnounced {
      instructions += HeaderCoding.integer(capacity, prefix: 5, 0x20)
      isAnnounced = true
      seen.insert("qpack.capacity")
    }
    let base = table.count
    var required = 0
    func note(_ name: String) { seen.insert("qpack.\(name)") }
    for field in fields {
      if !field.isSecret,
        let index = HeaderTables.qpack.firstIndex(where: { $0.name == field.name && $0.value == field.value })
      {
        lines += HeaderCoding.integer(index, prefix: 6, 0xc0)
        note("static")
        continue
      }
      let name = HeaderTables.qpack.firstIndex { $0.name == field.name }
      if capacity > 0 && !field.isSecret && field.name != ":path" {
        var place = table.lastIndex { $0.name == field.name && $0.value == field.value }
        if place == nil && size + field.size <= capacity {
          if let name {
            instructions += HeaderCoding.integer(name, prefix: 6, 0xc0)
            note("insert.name-reference")
          } else {
            instructions += HeaderCoding.string(field.name, prefix: 5, 0x40, noting: note)
            note("insert.literal")
          }
          instructions += HeaderCoding.string(field.value, noting: note)
          place = table.count
          table.append(field)
          size += field.size
        }
        if let place {
          required = max(required, place + 1)
          if place < base {
            lines += HeaderCoding.integer(base - 1 - place, prefix: 6, 0x80)
            note("dynamic")
          } else {
            lines += HeaderCoding.integer(place - base, prefix: 4, 0x10)
            note("post-base")
          }
          continue
        }
      }
      if field.isSecret { note("never-indexed") }
      if let name {
        lines += HeaderCoding.integer(name, prefix: 4, field.isSecret ? 0x70 : 0x50)
        note("name-reference")
      } else {
        lines += HeaderCoding.string(field.name, prefix: 3, field.isSecret ? 0x30 : 0x20, noting: note)
        note("literal")
      }
      lines += HeaderCoding.string(field.value, noting: note)
    }
    // The count wraps at twice the number of entries that could fit.
    let count = required == 0 ? 0 : required % (2 * (capacity / 32)) + 1
    let start =
      required == 0
      ? [0]
      : base >= required
        ? HeaderCoding.integer(base - required, prefix: 7, 0)
        : HeaderCoding.integer(required - base - 1, prefix: 7, 0x80)
    return (instructions, HeaderCoding.integer(count, prefix: 8, 0) + start + lines, required > 0)
  }
}
