import Foundation
import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  @preconcurrency import Crypto
#endif

/// A hash with the derivations that TLS builds on it.
enum HashKind: Sendable {
  case sha256, sha384

  var size: Int { self == .sha256 ? 32 : 48 }

  func digest(_ bytes: [UInt8]) -> [UInt8] {
    self == .sha256 ? Array(SHA256.hash(data: bytes)) : Array(SHA384.hash(data: bytes))
  }

  func hmac(_ key: [UInt8], _ bytes: [UInt8]) -> [UInt8] {
    let key = SymmetricKey(data: key)
    return self == .sha256
      ? Array(HMAC<SHA256>.authenticationCode(for: bytes, using: key))
      : Array(HMAC<SHA384>.authenticationCode(for: bytes, using: key))
  }

  /// HKDF-Expand-Label of RFC 8446 section 7.1, for output of at most one block.
  func expand(_ secret: [UInt8], _ label: String, _ context: [UInt8] = [], count: Int) -> [UInt8] {
    precondition(count <= size)
    let name = Array("tls13 \(label)".utf8)
    let info = be(UInt16(count)) + [UInt8(name.count)] + name + [UInt8(context.count)] + context
    return Array(hmac(secret, info + [1])[..<count])
  }

  func derive(_ secret: [UInt8], _ label: String, _ transcript: [UInt8]) -> [UInt8] {
    expand(secret, label, digest(transcript), count: size)
  }

  /// The TLS 1.2 PRF of RFC 5246 section 5.
  func prf(_ secret: [UInt8], _ label: String, _ seed: [UInt8], count: Int) -> [UInt8] {
    let seed = Array(label.utf8) + seed
    var chain = seed
    var result = [UInt8]()
    while result.count < count {
      chain = hmac(secret, chain)
      result += hmac(secret, chain + seed)
    }
    return Array(result[..<count])
  }
}

/// An authenticated cipher with a fixed key.
struct Sealer: Sendable {
  enum Kind: Sendable { case gcm, chacha }
  let kind: Kind
  let key: SymmetricKey

  init(_ kind: Kind, key: [UInt8]) {
    self.kind = kind
    self.key = SymmetricKey(data: key)
  }

  /// The ciphertext followed by its 16-byte tag.
  func seal(_ plain: [UInt8], nonce: [UInt8], authenticating header: [UInt8]) throws -> [UInt8] {
    switch kind {
    case .gcm:
      let box = try AES.GCM.seal(
        plain, using: key, nonce: AES.GCM.Nonce(data: nonce), authenticating: header)
      return Array(box.ciphertext) + Array(box.tag)
    case .chacha:
      let box = try ChaChaPoly.seal(
        plain, using: key, nonce: ChaChaPoly.Nonce(data: nonce), authenticating: header)
      return Array(box.ciphertext) + Array(box.tag)
    }
  }
}

enum Fingerprint {
  static func md5(_ text: String) -> String { hex(Array(Insecure.MD5.hash(data: Array(text.utf8)))) }
  static func sha256(_ bytes: [UInt8]) -> [UInt8] { Array(SHA256.hash(data: bytes)) }
}

func hex(_ bytes: [UInt8]) -> String {
  let digits = Array("0123456789abcdef".utf8)
  return String(decoding: bytes.flatMap { [digits[Int($0 >> 4)], digits[Int($0 & 15)]] }, as: UTF8.self)
}

/// A list with a length in front of it.
func vector8(_ bytes: [UInt8]) -> [UInt8] { [UInt8(bytes.count)] + bytes }
func vector16(_ bytes: [UInt8]) -> [UInt8] { be(UInt16(bytes.count)) + bytes }
func vector24(_ bytes: [UInt8]) -> [UInt8] { [UInt8(bytes.count >> 16)] + be(UInt16(bytes.count & 0xffff)) + bytes }
func vector32(_ bytes: [UInt8]) -> [UInt8] { be(UInt32(bytes.count)) + bytes }

extension FixtureRandom {
  mutating func bytes(_ count: Int) -> [UInt8] {
    var result = [UInt8]()
    result.reserveCapacity(count + 8)
    while result.count < count { result += be(next()) }
    return Array(result[..<count])
  }
}

/// Public keys. Random bytes serve where every value is a valid key.
enum PublicKey {
  static func p256(_ rng: inout FixtureRandom) -> [UInt8] {
    while true {
      if let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: rng.bytes(32)) {
        return Array(key.publicKey.x963Representation)
      }
    }
  }
  static func p384(_ rng: inout FixtureRandom) -> [UInt8] {
    while true {
      if let key = try? P384.KeyAgreement.PrivateKey(rawRepresentation: rng.bytes(48)) {
        return Array(key.publicKey.x963Representation)
      }
    }
  }
  /// An odd number with the top bit set, as an RSA modulus and most Diffie-Hellman values are.
  static func integer(bits: Int, _ rng: inout FixtureRandom) -> [UInt8] {
    var bytes = rng.bytes(bits / 8)
    bytes[0] |= 0x80
    bytes[bytes.count - 1] |= 1
    return bytes
  }
}

/// Big-endian bytes.
func be<T: FixedWidthInteger>(_ value: T) -> [UInt8] { withUnsafeBytes(of: value.bigEndian, Array.init) }

/// The hash and the size of a file, as a monitor should report it.
struct FileDigest: Sendable {
  private var hash = SHA256()
  private(set) var count = 0

  mutating func add(_ content: Content) {
    for part in content.parts {
      switch part {
      case .bytes(let bytes): hash.update(data: bytes)
      case .fill(let byte, let count):
        let block = [UInt8](repeating: byte, count: min(count, 1 << 16))
        var left = count
        while left > 0 {
          hash.update(data: block[..<min(left, block.count)])
          left -= block.count
        }
      }
    }
    count += content.count
  }
  func text(name: String? = nil) -> String? {
    guard count > 0 else { return nil }
    return ([hex(Array(hash.finalize())), "\(count)"] + [name].compactMap { $0 }).joined(separator: " ")
  }
}

/// A file of which any part may be moved, in any order and more than once.
struct MovedFile: Sendable {
  let name: String
  /// How large it is, as the server says.
  var size = 0
  private var parts: [(place: Int, content: Content)] = []
  /// The hash while every part follows the one before it.
  private var digest: FileDigest? = FileDigest()

  init(name: String, size: Int = 0) { (self.name, self.size) = (name, size) }

  mutating func add(_ content: Content, at place: Int) {
    if digest?.count == place { digest!.add(content) } else { digest = nil }
    parts.append((place, content))
  }
  /// Cuts the file, or makes it longer.
  mutating func resize(_ size: Int) {
    self.size = size
    for index in parts.indices {
      let (place, content) = parts[index]
      guard place + content.count > size else { continue }
      digest = nil
      var bytes = [UInt8]()
      if size > place { content.copy(from: 0, count: size - place, to: &bytes) }
      parts[index].content = Content(bytes)
    }
  }

  /// What a monitor should report: the hash if it saw everything, the size, and the name. The size of a
  /// file that was moved in part has the number of bytes that were moved in front.
  var text: String? {
    var seen = 0
    var end = 0
    for part in parts.sorted(by: { $0.place < $1.place }) where !part.content.parts.isEmpty {
      seen += max(0, part.place + part.content.count - max(end, part.place))
      end = max(end, part.place + part.content.count)
    }
    guard seen > 0 else { return nil }
    let total = max(size, end)
    let name = name.isEmpty ? "" : " \(name)"
    guard seen == total else { return "- \(seen)/\(total)\(name)" }
    if let digest { return digest.text()! + name }
    var bytes = [UInt8](repeating: 0, count: total)
    for part in parts {
      var piece = [UInt8]()
      part.content.copy(from: 0, count: part.content.count, to: &piece)
      bytes.replaceSubrange(part.place..<part.place + piece.count, with: piece)
    }
    var whole = FileDigest()
    whole.add(Content(bytes))
    return whole.text()! + name
  }
}
