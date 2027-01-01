import Foundation

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// Time requests to servers and between peers, with the control messages of ntpq and ntpdc.
struct NTPModel: ProtocolModel {
  let name = "ntp"
  let port: UInt16 = 123
  let transport = Conversation.Transport.udp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  private static let clocks = [
    "GOES", "GPS", "GAL", "PPS", "IRIG", "WWVB", "DCF", "HBG", "MSF", "JJY", "LORC", "TDF", "CHU", "WWV", "WWVH",
    "NIST", "ACTS", "USNO", "PTB",
  ]
  private static let kisses = [
    "ACST", "AUTH", "AUTO", "BCST", "CRYP", "DENY", "DROP", "RSTR", "INIT", "MCST", "NKEY", "RATE", "RMOT", "STEP",
  ]
  private static let operations: [UInt8: String] = [
    1: "READSTAT", 2: "READVAR", 3: "WRITEVAR", 4: "READCLOCK", 5: "WRITECLOCK", 6: "SETTRAP", 8: "CONFIGURE",
    9: "SAVECONFIG", 10: "READMRU", 11: "READORDLIST", 12: "REQNONCE", 31: "UNSETTRAP",
  ]
  private static let failures = [
    1: "authentication", 2: "format", 3: "opcode", 4: "association", 5: "variable", 6: "value", 7: "prohibited",
  ]

  let behaviours = behaviourList([
    "RFC 5905 section 7.3":
      "version.1 version.2 version.3 version.4 mode.client mode.server mode.symmetric-active "
      + "mode.symmetric-passive mode.broadcast leap.none leap.insert leap.delete leap.unsynchronized "
      + "stratum.primary stratum.secondary stratum.unsynchronized "
      + clocks.map { "source.\($0)" }.joined(separator: " "),
    "RFC 5905 section 7.4": kisses.map { "kiss.\($0)" }.joined(separator: " "),
    "RFC 5905 section 7.5": "extension.unknown",
    "RFC 5905 section 7.3 and RFC 8573": "auth.md5 auth.sha1 auth.aes-cmac auth.crypto-nak",
    "RFC 5905 section 13": "poll.burst poll.repeated poll.unanswered",
    "RFC 4330 section 5": "client.minimal",
    "RFC 5906": "auth.autokey",
    "RFC 8915 section 5":
      "nts.unique-identifier nts.cookie nts.placeholder nts.authenticator nts.encrypted-cookies kiss.NTSN "
      + "nts.key-establishment",
    "RFC 9769": "mode.interleaved",
    "RFC 9327":
      "mode.control " + operations.sorted { $0.key < $1.key }.map { "control.\($0.value)" }.joined(separator: " ")
      + " control.ASYNCMSG control.fragments control.authenticated "
      + failures.sorted { $0.key < $1.key }.map { "control-error.\($0.value)" }.joined(separator: " "),
    "ntpdc of the reference implementation": "mode.private private.MON_GETLIST_1 private.PEER_LIST private.error",
  ])

  /// The 48 bytes that begin every time message.
  private struct Header {
    var leap: UInt8 = 0
    var version: UInt8 = 4
    var mode: UInt8
    var stratum: UInt8 = 0
    var poll: UInt8 = 6
    var precision: UInt8 = 0
    var delay: UInt32 = 0
    var dispersion: UInt32 = 0
    var source: [UInt8] = [0, 0, 0, 0]
    var reference: UInt64 = 0
    var origin: UInt64 = 0
    var receive: UInt64 = 0
    var transmit: UInt64 = 0

    var bytes: [UInt8] {
      [leap << 6 | version << 3 | mode, stratum, poll, precision] + be(delay) + be(dispersion) + source
        + be(reference) + be(origin) + be(receive) + be(transmit)
    }
  }

  private static let modes: [UInt8: String] = [
    1: "symmetric-active", 2: "symmetric-passive", 3: "client", 4: "server",
  ]

  /// 14 November 2023 with a random fraction.
  private static func now(_ out: inout ConversationBuilder) -> UInt64 {
    (3_908_988_800 + out.number(0..<86400)) << 32 | out.number(1..<1 << 32)
  }
  private static func milliseconds(_ count: UInt64) -> UInt64 { count << 32 / 1000 }

  /// How the server and its answer differ from the usual.
  private struct Options {
    var version: UInt8 = 4
    var clientMode: UInt8 = 3
    var leap: UInt8 = 0
    var stratum: UInt8 = 2
    var clock: String?
    var kiss: String?
    var minimal = false
    var answered = true
    var pause: UInt64 = 0
    /// Adds a code or extension fields to a message.
    var sign: (([UInt8], _ reply: Bool, inout ConversationBuilder) -> [UInt8])?
  }

  private static func poll(_ options: Options, _ out: inout ConversationBuilder) {
    var request = Header(version: options.version, mode: options.clientMode, transmit: now(&out))
    if options.clientMode == 1 {
      request.stratum = 3
      request.source = [198, 51, 100, 7]
      request.reference = request.transmit - milliseconds(90_000)
      request.precision = 0xe9
    } else if !options.minimal {
      request.precision = 0x20
    } else {
      request.poll = 0
    }
    if options.version < 4 { request.leap = 3 }
    let first = options.sign?(request.bytes, false, &out) ?? request.bytes
    out.client(Content(first), pause: options.pause)
    out.cover("version.\(options.version)", "mode.\(modes[options.clientMode]!)")
    if options.minimal { out.cover("client.minimal") }
    let text = "\(modes[options.clientMode]!) v\(options.version)"
    guard options.answered else {
      out.cover("poll.unanswered")
      return out.expect(ExpectedTransaction("ntp", request: text, .unanswered))
    }

    var reply = Header(
      leap: options.leap, version: options.version, mode: options.clientMode + 1,
      stratum: options.stratum, precision: 0xe9)
    reply.origin = request.transmit
    reply.receive = request.transmit + milliseconds(out.number(1..<40))
    reply.transmit = reply.receive + milliseconds(1)
    var shown: String
    var source: String?
    if let kiss = options.kiss {
      (reply.stratum, reply.leap) = (0, 3)
      reply.source = Array(kiss.utf8)
      shown = "kiss \(kiss)"
      out.cover("kiss.\(kiss)")
    } else if options.stratum == 1 {
      let clock = options.clock ?? "GPS"
      reply.source = Array((clock + "\0\0\0").utf8.prefix(4))
      shown = "stratum 1 \(clock)"
      source = clock
      out.cover("source.\(clock)", "stratum.primary")
    } else {
      reply.source = [198, 51, 100, UInt8(out.number(1..<255))]
      source = reply.source.map(String.init).joined(separator: ".")
      shown = "stratum \(options.stratum) \(source!)"
      out.cover(options.stratum == 16 ? "stratum.unsynchronized" : "stratum.secondary")
    }
    if options.kiss == nil {
      reply.delay = UInt32(out.number(20..<6000))
      reply.dispersion = UInt32(out.number(20..<3000))
      reply.reference = reply.receive - milliseconds(out.number(1000..<900_000))
    }
    out.server(Content(options.sign?(reply.bytes, true, &out) ?? reply.bytes), pause: 60)
    out.cover("mode.\(modes[reply.mode]!)", "leap.\(["none", "insert", "delete", "unsynchronized"][Int(reply.leap)])")
    out.expect(
      ExpectedTransaction(
        "ntp", request: text, response: shown, options.kiss == nil ? .ok : .error,
        fields: details(["stratum": String(reply.stratum), "ref_id": source])))
  }

  private static func time(_ name: String, _ weight: UInt64, _ change: @escaping @Sendable (inout Options) -> Void)
    -> Recipe
  {
    Recipe(name, weight, ends: false) { out in
      var options = Options()
      change(&options)
      poll(options, &out)
    }
  }

  // MARK: Authentication

  private static let secret = Array("bench-ntp-secret".utf8)

  private static func code(_ kind: String, _ message: [UInt8]) -> [UInt8] {
    switch kind {
    case "md5": Array(Insecure.MD5.hash(data: secret + message))
    case "sha1": Array(Insecure.SHA1.hash(data: secret + message))
    default: BlockCipher(secret).authenticate(message)
    }
  }
  private static func signed(_ kind: String, _ number: UInt32, _ weight: UInt64) -> Recipe {
    Recipe("signed.\(kind)", weight, ends: false) { out in
      logKey(number, kind, &out)
      poll(Options(sign: { message, _, _ in message + be(number) + code(kind, message) }), &out)
      out.cover("auth.\(kind)")
    }
  }
  private static func logKey(_ number: UInt32, _ kind: String, _ out: inout ConversationBuilder) {
    let line = "NTP_KEY \(number) \(kind) \(hex(secret))"
    if !out.conversation.keyLog.contains(line) { out.logKey(line) }
  }

  private static func field(_ kind: UInt16, _ value: [UInt8]) -> [UInt8] {
    let padding = [UInt8](repeating: 0, count: (4 - value.count % 4) % 4)
    return be(kind) + be(UInt16(value.count + padding.count + 4)) + value + padding
  }

  /// AES-SIV-CMAC-256 with a nonce (RFC 5297): the code, then the encrypted text.
  static func siv(_ key: [UInt8], _ text: [UInt8], nonce: [UInt8], authenticating extra: [UInt8]) -> [UInt8] {
    let code = BlockCipher(Array(key[..<16]))
    func doubled(_ value: [UInt8]) -> [UInt8] {
      var result = value
      for index in 0..<16 { result[index] = value[index] << 1 | (index < 15 ? value[index + 1] >> 7 : 0) }
      if value[0] & 0x80 != 0 { result[15] ^= 0x87 }
      return result
    }
    func mixed(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] { zip(a, b).map { $0 ^ $1 } }
    var state = code.authenticate([UInt8](repeating: 0, count: 16))
    for part in [extra, nonce] { state = mixed(doubled(state), code.authenticate(part)) }
    let last: [UInt8]
    if text.count >= 16 {
      last = Array(text.dropLast(16)) + mixed(Array(text.suffix(16)), state)
    } else {
      last = mixed(doubled(state), text + [0x80] + [UInt8](repeating: 0, count: 15 - text.count))
    }
    let tag = code.authenticate(last)
    var counter = tag
    counter[8] &= 0x7f
    counter[12] &= 0x7f
    let cipher = BlockCipher(Array(key[16...]))
    var result = text
    for start in stride(from: 0, to: text.count, by: 16) {
      var block = counter
      cipher.encrypt(&block)
      for index in start..<min(start + 16, text.count) { result[index] ^= block[index - start] }
      for place in (0..<16).reversed() {
        counter[place] &+= 1
        if counter[place] != 0 { break }
      }
    }
    return tag + result
  }

  /// Network Time Security. The keys come from an earlier TLS connection.
  private static func secured(_ name: String, _ weight: UInt64, missing: Int = 0, refused: Bool = false) -> Recipe {
    Recipe(name, weight, ends: false) { out in
      let keys = [out.rng.bytes(32), out.rng.bytes(32)]
      let identifier = out.rng.bytes(32)
      func seal(_ message: [UInt8], _ inner: [UInt8], _ key: [UInt8], _ nonce: [UInt8]) -> [UInt8] {
        let hidden = siv(key, inner, nonce: nonce, authenticating: message)
        return message + field(0x0404, be(UInt16(16)) + be(UInt16(hidden.count)) + nonce + hidden)
      }
      out.logKey("NTS_KEYS \(hex(identifier)) \(hex(keys[0])) \(hex(keys[1]))")
      poll(
        Options(
          kiss: refused ? "NTSN" : nil, minimal: true,
          sign: { message, reply, out in
            var message = message + field(0x0104, identifier)
            if !reply {
              message += field(0x0204, out.rng.bytes(100))
              for _ in 0..<missing { message += field(0x0304, [UInt8](repeating: 0, count: 100)) }
              return seal(message, [], keys[0], out.rng.bytes(16))
            }
            if refused { return message }
            let cookies = (0...missing).flatMap { _ in field(0x0204, out.rng.bytes(100)) }
            return seal(message, cookies, keys[1], out.rng.bytes(16))
          }), &out)
      out.cover("nts.unique-identifier", "nts.cookie", "nts.authenticator")
      if missing > 0 { out.cover("nts.placeholder") }
      if !refused { out.cover("nts.encrypted-cookies") }
    }
  }

  // MARK: Control

  private static func control(
    _ operation: UInt8, _ request: String = "", association: UInt16 = 0, status: UInt16 = 0x0615,
    _ response: [UInt8] = [], error: Int = 0, signed: Bool = false, _ out: inout ConversationBuilder
  ) {
    let sequence = UInt16(out.turn + 1)
    func message(_ flags: UInt8, _ status: UInt16, _ offset: Int, _ data: [UInt8]) -> [UInt8] {
      let padding = [UInt8](repeating: 0, count: (4 - data.count % 4) % 4)
      return [0x16, flags | operation] + be(sequence) + be(status) + be(association) + be(UInt16(offset))
        + be(UInt16(data.count)) + data + padding
    }
    var first = message(0, 0, 0, Array(request.utf8))
    if signed {
      // The code covers whole blocks of eight bytes.
      while first.count % 8 != 0 { first.append(0) }
      logKey(9, "sha1", &out)
      first += be(UInt32(9)) + code("sha1", first)
      out.cover("control.authenticated")
    }
    out.client(Content(first))
    let name = operations[operation] ?? "OPCODE_\(operation)"
    let text = "control \(name)"
    out.cover("mode.control")
    if operations[operation] != nil { out.cover("control.\(name)") }
    if error > 0 {
      out.server(Content(message(0xc0, UInt16(error) << 8, 0, [])), pause: 80)
      out.cover("control-error.\(failures[error]!)")
      return out.expect(ExpectedTransaction("ntp", request: text, response: "error \(failures[error]!)", .error))
    }
    var place = 0
    repeat {
      let size = min(468, response.count - place)
      let more = place + size < response.count
      out.server(Content(message(more ? 0xa0 : 0x80, status, place, Array(response[place..<place + size]))), pause: 80)
      if more { out.cover("control.fragments") }
      place += size
    } while place < response.count
    out.expect(ExpectedTransaction("ntp", request: text, response: "\(response.count) bytes", .ok))
  }

  private static func command(
    _ operation: UInt8, _ weight: UInt64 = 2, ask: String = "", reply: String = "", association: UInt16 = 0,
    error: Int = 0, signed: Bool = false
  ) -> Recipe {
    let name = error > 0 ? "control-error.\(failures[error]!)" : "control.\(operations[operation]!)"
    return Recipe(name, weight, ends: false) { out in
      control(
        operation, ask, association: association, Array(reply.utf8), error: error, signed: signed, &out)
    }
  }

  private static let variables =
    "version=\"ntpd 4.2.8p17@1.4004-o\", processor=\"x86_64\", system=\"Linux/6.1.0\", leap=0, stratum=2, "
    + "precision=-23, rootdelay=1.204, rootdisp=23.118, refid=198.51.100.7, "
    + "reftime=0xe8fe8f20.5a1c8a3e, clock=0xe8fe8f9c.0d8a5be1, peer=41021, tc=6, mintc=3, offset=0.021, "
    + "frequency=-12.440, sys_jitter=0.034, clk_jitter=0.012, clk_wander=0.002, tai=37, "
    + "leapsec=201701010000, expire=202406280000"

  /// Messages of ntpdc. Its list of recent clients is known from reflection attacks.
  private static func list(_ code: UInt8, _ name: String, items: Int, size: Int, _ out: inout ConversationBuilder) {
    out.client(Content([0x17, 0, 3, code] + [UInt8](repeating: 0, count: 44)))
    let limit = size == 0 ? 1 : 500 / size
    var sent = 0
    var sequence: UInt8 = 0
    repeat {
      let count = min(limit, items - sent)
      sent += count
      var body = [sent < items ? 0xd7 : 0x97, sequence, 3, code] as [UInt8]
      body += items == 0 ? [0x40, 0, 0, 0] : be(UInt16(count)) + be(UInt16(size))
      for index in 0..<count {
        let host: [UInt8] = [10, 1, 0, UInt8(sent - count + index + 1)]
        body +=
          size == 32
          ? host + be(UInt16(123)) + [3, 5] + [UInt8](repeating: 0, count: 24)
          : be(UInt32(64)) + be(UInt32(1000)) + be(UInt32(0)) + be(UInt32(9)) + host + [10, 2, 0, 1] + be(UInt32(1))
            + be(UInt16(123)) + [3, 4] + [UInt8](repeating: 0, count: 40)
      }
      out.server(Content(body), pause: 40)
      sequence += 1
    } while sent < items
    out.cover("mode.private")
    out.cover(items == 0 ? "private.error" : "private.\(name)")
    out.expect(
      ExpectedTransaction(
        "ntp", request: "private \(code)", response: items == 0 ? "error 4" : "\(items) items",
        items == 0 ? .error : .ok))
  }

  private static let recipes: [Recipe] =
    [
      time("poll", 900) { _ in },
      time("poll.minimal", 300) { $0.minimal = true },
      time("poll.v3", 60) { $0.version = 3 },
      time("poll.v2", 3) { $0.version = 2 },
      time("poll.v1", 2) { $0.version = 1 },
      time("leap.insert", 5) { $0.leap = 1 },
      time("leap.delete", 2) { $0.leap = 2 },
      time("server.unsynchronized", 10) { ($0.leap, $0.stratum) = (3, 16) },
      time("symmetric", 20) { $0.clientMode = 1 },
      time("unanswered", 40) { $0.answered = false },
      Recipe("burst", 60, ends: false) { out in
        for number in 0..<8 { poll(Options(pause: number == 0 ? 0 : 2_000_000), &out) }
        out.cover("poll.burst")
      },
      Recipe("repeated", 80, ends: false) { out in
        // Most clients wait longer, but a monitor would then see separate flows.
        for number in 0..<3 { poll(Options(pause: number == 0 ? 0 : 16_000_000), &out) }
        out.cover("poll.repeated")
      },
      signed("md5", 1, 15), signed("sha1", 2, 10), signed("aes-cmac", 3, 5),
      Recipe("signed.unknown-key", 2, ends: false) { out in
        logKey(4, "md5", &out)
        poll(
          Options(sign: { message, reply, _ in
            reply ? message + [0, 0, 0, 0] : message + be(UInt32(4)) + code("md5", message)
          }), &out)
        out.cover("auth.md5", "auth.crypto-nak")
      },
      Recipe("extension", 4, ends: false) { out in
        poll(Options(sign: { message, _, _ in message + field(0x2005, [UInt8](repeating: 0, count: 24)) }), &out)
        out.cover("extension.unknown")
      },
      secured("nts", 60), secured("nts.more-cookies", 10, missing: 3), secured("nts.refused", 3, refused: true),
      Recipe("control.READSTAT", 5, ends: false) { out in
        let peers: [UInt8] = [41021, 41022, 41023].flatMap { be(UInt16($0)) + [0x96, 0x1a] }
        control(1, "", peers, &out)
      },
      command(2, 10, reply: variables), command(3, ask: "tai=37", signed: true),
      command(4, reply: "device=\"NMEA GPS Clock\", timecode=\"$GPRMC,221320\", poll=12, noreply=0, badformat=0"),
      command(5, ask: "fudgetime1=0.1", signed: true), command(6, signed: true),
      command(8, ask: "server ntp2.example.test", reply: "Config Succeeded", signed: true),
      command(9, ask: "ntp.conf.saved", reply: "Configuration saved to ntp.conf.saved", signed: true),
      command(
        10, 3, ask: "nonce=e8fe8f9c0d8a5be1, frags=32",
        reply: (0..<9).map { index in
          "addr.\(index)=10.1.0.\(index + 1):123, last.\(index)=0xe8fe8f9c.0d8a5be1, "
            + "first.\(index)=0xe8fe0000.00000000, ct.\(index)=9, mv.\(index)=35, rs.\(index)=0x0"
        }.joined(separator: ", ")),
      command(11, ask: "ifstats", reply: "addr.0=\"10.2.0.1:123\", en.0=1, name.0=\"eth0\"", signed: true),
      command(12, reply: "nonce=e8fe8f9c0d8a5be1a4c7"), command(31, signed: true),
      command(3, ask: "tai=37", error: 1), command(2, ask: "=,=", error: 2), command(13, error: 3),
      command(2, association: 999, error: 4), command(2, ask: "nosuch", error: 5),
      command(3, ask: "tai=x", error: 6, signed: true), command(9, ask: "/etc/passwd", error: 7, signed: true),
      Recipe("private.monitor", 3, ends: false) {
        list(42, "MON_GETLIST_1", items: Int($0.number(1..<60)), size: 72, &$0)
      },
      Recipe("private.peers", 2, ends: false) { list(0, "PEER_LIST", items: 4, size: 32, &$0) },
      Recipe("private.refused", 3, ends: false) { list(42, "MON_GETLIST_1", items: 0, size: 0, &$0) },
    ]
    + clocks.map { clock in
      time("source.\(clock)", clock == "GPS" ? 60 : clock == "PPS" ? 20 : 3) { ($0.stratum, $0.clock) = (1, clock) }
    }
    + kisses.map { kiss in time("kiss.\(kiss)", kiss == "RATE" ? 10 : 1) { $0.kiss = kiss } }
}
