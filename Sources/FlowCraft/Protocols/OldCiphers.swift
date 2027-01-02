import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// Moves the bits of a number, whose first bit counts as 1.
private struct Permutation: Sendable {
  /// What each value of each input byte adds to the output.
  private let parts: [UInt64]

  init(_ order: [Int], of width: Int) {
    var parts = [UInt64](repeating: 0, count: 8 * 256)
    for (place, source) in order.enumerated() {
      let bit = 64 - width + source - 1
      for value in 0..<256 where value >> (7 - bit % 8) & 1 == 1 {
        parts[bit / 8 * 256 + value] |= 1 << UInt64(order.count - 1 - place)
      }
    }
    self.parts = parts
  }

  func callAsFunction(_ value: UInt64) -> UInt64 {
    parts.withUnsafeBufferPointer { parts in
      var result: UInt64 = 0
      for index in 0..<8 { result |= parts[index * 256 + Int(value >> UInt64(56 - 8 * index) & 255)] }
      return result
    }
  }
}

/// Triple DES (FIPS 46-3) for generated records of old versions of TLS.
struct TripleDES {
  /// The round keys of three passes.
  private var keys = [UInt64]()

  private static let first = Permutation(
    [58, 60, 62, 64, 57, 59, 61, 63].flatMap { start in (0..<8).map { start - 8 * $0 } }, of: 64)
  private static let last = Permutation(
    (0..<8).flatMap { row in [40, 8, 48, 16, 56, 24, 64, 32].map { $0 - row } }, of: 64)
  private static let expansion = Permutation(
    (0..<8).flatMap { group in (0..<6).map { (4 * group + $0 + 31) % 32 + 1 } }, of: 32)
  private static let mixing = Permutation(
    [
      16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25,
    ], of: 32)
  private static let choice = Permutation(
    [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
    ], of: 64)
  private static let compression = Permutation(
    [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
    ], of: 56)
  /// The digit for each input of the eight substitutions.
  private static let digits: [UInt8] = [
    "e04fd7142ef2bd813aa66ccb599503784f1ce882d46921b7f5cb937e3aa0560d",
    "f31d84e76fb2384e9c7021dac6095ba50de87ab1a34fd4125b86c76c90352ef9",
    "ad0790e96334f65a12d8c57ebc4b2f81d16a4d9086f93807b41f2ec35ba5e27c",
    "7dd8eb35066f90a31427825cb1ca4ef9a36f9006cab17dd8f91435eb5c27824e",
    "2ecb421c74a7bd6185503ffad309e8964b281cb7a1de728df69fc0596a3405e3",
    "ca1fa4f2972c698506d13d4ee07b53b894e3f25c2985cf3a7b0e41a716d0b86d",
    "4db02be7f40981da3ec3957c52af6816164bbdd8c1347ae7a9f5608f0e52932c",
    "d12f8d486af3b714ac9536eb500ec97272b14e1794cae82d0f6ca9d0f335568b",
  ].flatMap { $0.map { UInt8($0.hexDigitValue!) } }

  init(_ key: [UInt8]) {
    precondition(key.count == 24)
    for pass in 0..<3 {
      let part = key[(pass * 8)..<(pass * 8 + 8)].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
      var halves = Self.choice(part)
      var (c, d) = (halves >> 28, halves & 0xfff_ffff)
      var rounds = [UInt64]()
      for round in 0..<16 {
        let turn = UInt64([0, 1, 8, 15].contains(round) ? 1 : 2)
        c = (c << turn | c >> (28 - turn)) & 0xfff_ffff
        d = (d << turn | d >> (28 - turn)) & 0xfff_ffff
        halves = c << 28 | d
        rounds.append(Self.compression(halves))
      }
      // The second pass decrypts.
      keys += pass == 1 ? rounds.reversed() : rounds
    }
  }

  private func encrypt(_ block: UInt64) -> UInt64 {
    var block = block
    for pass in 0..<3 {
      block = Self.first(block)
      var (left, right) = (block >> 32, block & 0xffff_ffff)
      for round in 0..<16 {
        let mixed = Self.expansion(right) ^ keys[pass * 16 + round]
        var output: UInt64 = 0
        for box in 0..<8 { output = output << 4 | UInt64(Self.digits[box * 64 + Int(mixed >> UInt64(42 - 6 * box) & 63)]) }
        (left, right) = (right, left ^ Self.mixing(output))
      }
      block = Self.last(right << 32 | left)
    }
    return block
  }

  /// Whole blocks in CBC mode.
  func chained(_ data: [UInt8], from start: [UInt8]) -> [UInt8] {
    var state = start.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
    var result = [UInt8]()
    result.reserveCapacity(data.count)
    for place in stride(from: 0, to: data.count, by: 8) {
      state = encrypt(state ^ data[place..<place + 8].reduce(UInt64(0)) { $0 << 8 | UInt64($1) })
      result += be(state)
    }
    return result
  }
}

struct RC4 {
  private var table = (0..<256).map { UInt8($0) }
  private var (a, b) = (0, 0)

  init(_ key: [UInt8]) {
    var other = 0
    for index in 0..<256 {
      other = (other + Int(table[index]) + Int(key[index % key.count])) & 255
      table.swapAt(index, other)
    }
  }

  mutating func apply(_ data: [UInt8]) -> [UInt8] {
    data.map { byte in
      a = (a + 1) & 255
      b = (b + Int(table[a])) & 255
      table.swapAt(a, b)
      return byte ^ table[(Int(table[a]) + Int(table[b])) & 255]
    }
  }
}

/// The hashes of TLS before version 1.2.
enum OldTLS {
  enum Hash: Sendable {
    case md5, sha1, sha256, sha384
    var size: Int { [.md5: 16, .sha1: 20, .sha256: 32, .sha384: 48][self]! }

    func digest(_ bytes: [UInt8]) -> [UInt8] {
      switch self {
      case .md5: Array(Insecure.MD5.hash(data: bytes))
      case .sha1: Array(Insecure.SHA1.hash(data: bytes))
      case .sha256: Array(SHA256.hash(data: bytes))
      case .sha384: Array(SHA384.hash(data: bytes))
      }
    }
    func hmac(_ key: [UInt8], _ bytes: [UInt8]) -> [UInt8] {
      // Every key here is shorter than a block.
      let block = self == .sha384 ? 128 : 64
      func padded(_ pad: UInt8) -> [UInt8] { (key + Array(repeating: 0, count: block - key.count)).map { $0 ^ pad } }
      return digest(padded(0x5c) + digest(padded(0x36) + bytes))
    }
    /// The code of SSL 3.0 (RFC 6101 section 5.2.3.1).
    func ssl3(_ key: [UInt8], _ bytes: [UInt8]) -> [UInt8] {
      let count = self == .md5 ? 48 : 40
      return digest(key + Array(repeating: 0x5c, count: count) + digest(key + Array(repeating: 0x36, count: count) + bytes))
    }
  }

  /// The pseudorandom function of RFC 2246 section 5.
  static func prf(_ secret: [UInt8], _ label: String, _ seed: [UInt8], count: Int) -> [UInt8] {
    let seed = Array(label.utf8) + seed
    func chain(_ hash: Hash, _ key: [UInt8]) -> [UInt8] {
      var (link, result) = (seed, [UInt8]())
      while result.count < count {
        link = hash.hmac(key, link)
        result += hash.hmac(key, link + seed)
      }
      return result
    }
    let half = secret.count / 2
    return zip(chain(.md5, Array(secret[..<half])), chain(.sha1, Array(secret[half...]))).prefix(count).map { $0 ^ $1 }
  }

  /// The key block of SSL 3.0 (RFC 6101 section 6.2.2).
  static func ssl3Keys(_ secret: [UInt8], _ seed: [UInt8], count: Int) -> [UInt8] {
    var result = [UInt8]()
    for letter in "ABCDEFGHIJ" where result.count < count {
      let salt = Array(repeating: letter.asciiValue!, count: result.count / 16 + 1)
      result += Hash.md5.digest(secret + Hash.sha1.digest(salt + secret + seed))
    }
    return Array(result[..<count])
  }

  /// The Finished message of SSL 3.0 (RFC 6101 section 5.6.9).
  static func ssl3Finished(_ secret: [UInt8], _ transcript: [UInt8], fromServer: Bool) -> [UInt8] {
    let sender = Array((fromServer ? "SRVR" : "CLNT").utf8)
    return [(Hash.md5, 48), (.sha1, 40)].flatMap { hash, count -> [UInt8] in
      let inner = hash.digest(transcript + sender + secret + Array(repeating: 0x36, count: count))
      return hash.digest(secret + Array(repeating: 0x5c, count: count) + inner)
    }
  }
}
