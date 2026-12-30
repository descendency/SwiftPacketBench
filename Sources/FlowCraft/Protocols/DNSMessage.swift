/// A DNS message in the form of RFC 1035 section 4, with EDNS from RFC 6891.
struct DNSMessage {
  struct Record {
    var name: String
    var type: UInt16
    var recordClass: UInt16 = 1
    var ttl: UInt32 = 300
    var data: (inout DNSWire) -> Void
  }
  struct Extension {
    var size: UInt16 = 1232
    var version: UInt8 = 0
    var wantsSignatures = false
    var options: [(code: UInt16, bytes: [UInt8])] = []
  }
  enum Flag {
    static let answer: UInt16 = 0x8000
    static let authoritative: UInt16 = 0x0400
    static let truncated: UInt16 = 0x0200
    static let recursionDesired: UInt16 = 0x0100
    static let recursionAvailable: UInt16 = 0x0080
    static let authentic: UInt16 = 0x0020
    static let checkingDisabled: UInt16 = 0x0010
  }

  var id: UInt16
  var flags: UInt16 = 0
  var opcode: UInt16 = 0
  /// Values above 15 need `extra`.
  var code: UInt16 = 0
  var questions: [(name: String, type: UInt16, recordClass: UInt16)] = []
  var answers: [Record] = []
  var authorities: [Record] = []
  var additional: [Record] = []
  var extra: Extension?

  var bytes: [UInt8] {
    var wire = DNSWire()
    wire.u16(id)
    wire.u16(flags | opcode << 11 | code & 15)
    for count in [
      questions.count, answers.count, authorities.count,
      additional.count + (extra == nil ? 0 : 1),
    ] { wire.u16(UInt16(count)) }
    for question in questions {
      wire.name(question.name)
      wire.u16(question.type)
      wire.u16(question.recordClass)
    }
    for record in answers + authorities + additional {
      wire.name(record.name)
      wire.u16(record.type)
      wire.u16(record.recordClass)
      wire.u32(record.ttl)
      wire.sized { record.data(&$0) }
    }
    if let extra {
      wire.u8(0)
      wire.u16(41)
      wire.u16(extra.size)
      wire.u8(UInt8(code >> 4))
      wire.u8(extra.version)
      wire.u16(extra.wantsSignatures ? 0x8000 : 0)
      wire.sized { wire in
        for option in extra.options {
          wire.u16(option.code)
          wire.sized { $0.raw(option.bytes) }
        }
      }
    }
    return wire.bytes
  }
}

struct DNSWire {
  private(set) var bytes: [UInt8] = []
  private var places: [String: Int] = [:]

  mutating func u8(_ value: UInt8) { bytes.append(value) }
  mutating func u16(_ value: UInt16) { bytes += [UInt8(value >> 8), UInt8(value & 255)] }
  mutating func u32(_ value: UInt32) {
    u16(UInt16(value >> 16))
    u16(UInt16(value & 0xffff))
  }
  mutating func raw(_ value: some Sequence<UInt8>) { bytes += value }
  /// A character string with its length.
  mutating func text(_ value: String) {
    u8(UInt8(value.utf8.count))
    raw(value.utf8)
  }
  mutating func sized(_ body: (inout DNSWire) -> Void) {
    let start = bytes.count
    u16(0)
    body(&self)
    let size = bytes.count - start - 2
    bytes[start] = UInt8(size >> 8)
    bytes[start + 1] = UInt8(size & 255)
  }

  /// A name without its final dot. RFC 3597 section 4 forbids pointers in the data of newer types.
  mutating func name(_ name: String, compressed: Bool = true) {
    var rest = name[...]
    while !rest.isEmpty {
      if compressed, let place = places[String(rest)] {
        u16(0xc000 | UInt16(place))
        return
      }
      if bytes.count < 0x4000, places[String(rest)] == nil { places[String(rest)] = bytes.count }
      let label = rest.prefix { $0 != "." }
      text(String(label))
      rest = rest[label.endIndex...].dropFirst()
    }
    u8(0)
  }

  /// The type bitmap of RFC 4034 section 4.1.2, for types below 256.
  mutating func types(_ values: [Int]) {
    let size = values.max()! / 8 + 1
    var map = [UInt8](repeating: 0, count: size)
    for value in values { map[value / 8] |= 0x80 >> UInt8(value % 8) }
    u8(0)
    u8(UInt8(size))
    raw(map)
  }
}
