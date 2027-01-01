import Foundation
import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// The ciphers of Kerberos: AES with SHA-1 (RFC 3962), AES with SHA-2 (RFC 8009) and RC4 (RFC 4757).
struct KerberosCipher: Sendable {
  enum Hash: Sendable { case sha1, sha256, sha384, md5 }
  let type: Int
  let name: String
  let keySize: Int
  let hash: Hash
  /// How many bytes of a checksum are sent.
  let checksumSize: Int

  static let all: [KerberosCipher] = [
    KerberosCipher(type: 17, name: "aes128", keySize: 16, hash: .sha1, checksumSize: 12),
    KerberosCipher(type: 18, name: "aes256", keySize: 32, hash: .sha1, checksumSize: 12),
    KerberosCipher(type: 19, name: "aes128-sha256", keySize: 16, hash: .sha256, checksumSize: 16),
    KerberosCipher(type: 20, name: "aes256-sha384", keySize: 32, hash: .sha384, checksumSize: 24),
    KerberosCipher(type: 23, name: "rc4", keySize: 16, hash: .md5, checksumSize: 16),
  ]
  init(type: Int, name: String, keySize: Int, hash: Hash, checksumSize: Int) {
    (self.type, self.name, self.keySize, self.hash, self.checksumSize) = (type, name, keySize, hash, checksumSize)
  }
  init(_ type: Int) { self = Self.all.first { $0.type == type }! }

  func code(_ key: [UInt8], _ data: [UInt8]) -> [UInt8] {
    let key = SymmetricKey(data: key)
    return switch hash {
    case .sha1: Array(HMAC<Insecure.SHA1>.authenticationCode(for: data, using: key))
    case .sha256: Array(HMAC<SHA256>.authenticationCode(for: data, using: key))
    case .sha384: Array(HMAC<SHA384>.authenticationCode(for: data, using: key))
    case .md5: Array(HMAC<Insecure.MD5>.authenticationCode(for: data, using: key))
    }
  }

  /// The key that the service has in its key table. It is the same in every capture.
  var serviceKey: [UInt8] { Array(SHA512.hash(data: Array("ldap/dc1.example.test \(type)".utf8)).prefix(keySize)) }

  /// The bytes of a short text spread over a block, with ones' complement sums (RFC 3961 section 5.1).
  static func fold(_ text: [UInt8], to size: Int) -> [UInt8] {
    let bits = text.count * 8
    func common(_ a: Int, _ b: Int) -> Int { b == 0 ? a : common(b, a % b) }
    let total = text.count * size / common(text.count, size)
    var sums = [Int](repeating: 0, count: size)
    for place in 0..<total {
      // Each copy is turned thirteen bits further to the right.
      let turned = (place / text.count) * 13
      var byte = 0
      for bit in 0..<8 {
        let source = ((place % text.count * 8 + bit - turned) % bits + bits) % bits
        byte = byte << 1 | Int(text[source / 8] >> UInt8(7 - source % 8) & 1)
      }
      sums[place % size] += byte
    }
    var carry = 0
    repeat {
      for place in (0..<size).reversed() {
        let sum = sums[place] + carry
        sums[place] = sum & 255
        carry = sum >> 8
      }
    } while carry > 0
    return sums.map { UInt8($0) }
  }

  /// The key for one purpose: 0x99 to sign, 0xaa to encrypt and 0x55 for the checksum of encrypted data.
  func derive(_ key: [UInt8], usage: UInt32, _ purpose: UInt8) -> [UInt8] {
    let label = be(usage) + [purpose]
    switch hash {
    case .sha1:
      let cipher = BlockCipher(key)
      var block = Self.fold(label, to: 16)
      var result = [UInt8]()
      while result.count < keySize {
        cipher.encrypt(&block)
        result += block
      }
      return Array(result.prefix(keySize))
    case .sha256, .sha384:
      let size = purpose == 0xaa ? keySize : checksumSize
      return Array(code(key, [0, 0, 0, 1] + label + [0] + be(UInt32(size * 8))).prefix(size))
    case .md5: return key
    }
  }

  func encrypt(_ data: [UInt8], key: [UInt8], usage: UInt32, _ rng: inout FixtureRandom) -> [UInt8] {
    Sealer(self, key, usage).seal(data, &rng)
  }

  func sign(_ data: [UInt8], key: [UInt8], usage: UInt32) -> [UInt8] {
    Array(code(derive(key, usage: usage, 0x99), data).prefix(checksumSize))
  }

  /// Encrypts for one purpose.
  struct Sealer {
    private let cipher: KerberosCipher
    private let block: BlockCipher?
    private let signing: [UInt8]

    init(_ cipher: KerberosCipher, _ key: [UInt8], _ usage: UInt32) {
      self.cipher = cipher
      if cipher.hash == .md5 {
        block = nil
        signing = cipher.code(key, le(usage))
      } else {
        block = BlockCipher(cipher.derive(key, usage: usage, 0xaa))
        signing = cipher.derive(key, usage: usage, 0x55)
      }
    }

    func seal(_ data: [UInt8], _ rng: inout FixtureRandom) -> [UInt8] {
      guard let block else {
        let plain = rng.bytes(8) + data
        let checksum = cipher.code(signing, plain)
        var stream = RC4(cipher.code(signing, checksum))
        return checksum + stream.apply(plain)
      }
      let plain = rng.bytes(16) + data
      let start = [UInt8](repeating: 0, count: 16)
      let padded = plain + [UInt8](repeating: 0, count: (16 - plain.count % 16) % 16)
      let chained = block.chained(padded, from: start)
      // The last two blocks change places, and the shorter one comes last (RFC 3962 section 5).
      let last = padded.count - 16
      let sealed = Array(chained[..<(last - 16)] + chained[last...] + chained[(last - 16)..<last]).prefix(plain.count)
      let checksum = cipher.code(signing, cipher.hash == .sha1 ? plain : start + sealed)
      return Array(sealed) + checksum.prefix(cipher.checksumSize)
    }
  }
}

/// A login of Kerberos as GSS-API runs it, and the messages that it protects (RFC 4121). Who has the key of the
/// service can read everything.
struct KerberosContext {
  let cipher: KerberosCipher
  /// What the client sends: a ticket and the proof that it is theirs.
  let request: [UInt8]
  let reply: [UInt8]
  /// The key that the service chose, or that of the client.
  private let key: [UInt8]
  private let hasServerKey: Bool
  private var numbers: [UInt64] = [0, 0]
  private let sealers: [KerberosCipher.Sealer]

  /// - Parameter flags: what the client asks for, as RFC 4121 section 4.1.1.1 lists it. Two is an answer, 16
  ///   are encrypted messages and 32 are signed ones.
  init(
    _ cipher: KerberosCipher, service: KerberosModel.Name, flags: UInt32, serverKey: Bool = true,
    _ rng: inout FixtureRandom
  ) {
    func keyed(_ key: [UInt8]) -> [UInt8] {
      DER.sequence(DER.context(0, DER.integer(cipher.type)), DER.context(1, DER.tlv(4, key)))
    }
    func sealed(_ data: [UInt8]) -> [UInt8] {
      DER.sequence(DER.context(0, DER.integer(cipher.type)), DER.context(1, DER.integer(2)), DER.context(2, DER.tlv(4, data)))
    }
    let time = DER.text("20231114221320Z", 0x18)
    let realm = DER.text(KerberosModel.realm, 0x1b)
    let client = KerberosModel.Name.user("alice").encoded
    let sessionKey = rng.bytes(cipher.keySize)
    let clientKey = rng.bytes(cipher.keySize)
    // The groups of the user, which the domain signs. They are random here.
    let groups = DER.sequence(
      DER.context(0, DER.integer(1)),
      DER.context(1, DER.tlv(4, DER.sequence(DER.sequence(DER.context(0, DER.integer(128)), DER.context(1, DER.tlv(4, rng.bytes(720))))))))
    let ticket = DER.tlv(
      0x63,
      DER.sequence(
        DER.context(0, [3, 5, 0, 0x40, 0xa1, 0, 0]), DER.context(1, keyed(sessionKey)), DER.context(2, realm),
        DER.context(3, client), DER.context(4, DER.sequence(DER.context(0, DER.integer(1)), DER.context(1, DER.text("")))),
        DER.context(5, time), DER.context(7, DER.text("20231115081320Z", 0x18)), DER.context(10, DER.tlv(0x30, groups))))
    let binding = le(UInt32(16)) + [UInt8](repeating: 0, count: 16) + le(flags)
    let proof = DER.tlv(
      0x62,
      DER.sequence(
        DER.context(0, DER.integer(5)), DER.context(1, realm), DER.context(2, client),
        DER.context(3, DER.sequence(DER.context(0, DER.integer(0x8003)), DER.context(1, DER.tlv(4, binding)))),
        DER.context(4, DER.integer(7)), DER.context(5, time), DER.context(6, keyed(clientKey)),
        DER.context(7, DER.integer(0))))
    request = DER.tlv(
      0x6e,
      DER.sequence(
        DER.context(0, DER.integer(5)), DER.context(1, DER.integer(14)),
        DER.context(2, [3, 5, 0, flags & 2 != 0 ? 0x20 : 0, 0, 0, 0]),
        DER.context(
          3,
          DER.tlv(
            0x61,
            DER.sequence(
              DER.context(0, DER.integer(5)), DER.context(1, realm), DER.context(2, service.encoded),
              DER.context(3, sealed(cipher.encrypt(ticket, key: cipher.serviceKey, usage: 2, &rng)))))),
        DER.context(4, sealed(cipher.encrypt(proof, key: sessionKey, usage: 11, &rng)))))

    let ownKey = rng.bytes(cipher.keySize)
    let answer = DER.tlv(
      0x7b,
      DER.sequence(
        DER.context(0, time), DER.context(1, DER.integer(7)), serverKey ? DER.context(2, keyed(ownKey)) : [],
        DER.context(3, DER.integer(0))))
    reply = DER.tlv(
      0x60,
      SPNEGO.kerberosID + [2, 0]
        + DER.tlv(
          0x6f,
          DER.sequence(
            DER.context(0, DER.integer(5)), DER.context(1, DER.integer(15)),
            DER.context(2, sealed(cipher.encrypt(answer, key: sessionKey, usage: 12, &rng))))))
    let key = serverKey ? ownKey : clientKey
    (self.cipher, self.key, hasServerKey) = (cipher, key, serverKey)
    sealers = [24, 22].map { KerberosCipher.Sealer(cipher, key, $0) }
  }

  /// The line of a key log that opens the connection.
  var keyLine: String { "KERBEROS_KEY \(cipher.type) \(hex(cipher.serviceKey))" }

  /// One protected message.
  mutating func wrap(_ message: [UInt8], fromServer: Bool, seals: Bool, _ rng: inout FixtureRandom) -> [UInt8] {
    let side = fromServer ? 1 : 0
    defer { numbers[side] += 1 }
    if cipher.type == 23 { return wrapRC4(message, side, seals: seals, &rng) }
    let flags = UInt8(side | (seals ? 2 : 0) | (hasServerKey ? 4 : 0))
    func header(_ extra: Int, _ turned: Int) -> [UInt8] {
      [5, 4, flags, 0xff] + be(UInt16(extra)) + be(UInt16(turned)) + be(numbers[side])
    }
    guard seals else {
      let checksum = cipher.sign(message + header(0, 0), key: key, usage: fromServer ? 23 : 25)
      return header(checksum.count, 0) + message + checksum
    }
    // Windows turns the checksum and the sealed copy of the header to the front.
    let turned = 16 + cipher.checksumSize
    let sealed = sealers[side].seal(message + header(0, 0), &rng)
    return header(0, turned) + sealed.suffix(turned) + sealed.dropLast(turned)
  }

  /// The older format of RFC 4757 section 7.3.
  private func wrapRC4(_ message: [UInt8], _ side: Int, seals: Bool, _ rng: inout FixtureRandom) -> [UInt8] {
    let zero: [UInt8] = [0, 0, 0, 0]
    let header: [UInt8] = [2, 1, 0x11, 0] + (seals ? [0x10, 0] : [0xff, 0xff]) + [0xff, 0xff]
    var content = rng.bytes(8) + message + [1]
    let digest = Array(Insecure.MD5.hash(data: le(UInt32(13)) + header + content))
    let checksum = Array(cipher.code(cipher.code(key, Array("signaturekey\0".utf8)), digest).prefix(8))
    let number = be(UInt32(truncatingIfNeeded: numbers[side]))
    if seals {
      var stream = RC4(cipher.code(cipher.code(key.map { $0 ^ 0xf0 }, zero), number))
      content = stream.apply(content)
    }
    var stream = RC4(cipher.code(cipher.code(key, zero), checksum))
    let sequence = stream.apply(number + [UInt8](repeating: side == 1 ? 0xff : 0, count: 4))
    return DER.tlv(0x60, SPNEGO.kerberosID + header + sequence + checksum + content)
  }
}
