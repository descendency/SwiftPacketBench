/// AES-128 for the modes that CryptoKit does not have. It is for generated data and
/// not for secrets, since its table lookups take different times.
struct BlockCipher {
  private var keys = [UInt8]()

  private static let table: [UInt8] = {
    func rotated(_ value: UInt8, _ count: UInt8) -> UInt8 { value << count | value >> (8 - count) }
    var table = [UInt8](repeating: 0x63, count: 256)
    var (p, q) = (UInt8(1), UInt8(1))
    // The powers of 3 with their inverses visit every number but zero.
    repeat {
      p = p ^ double(p)
      q ^= q << 1
      q ^= q << 2
      q ^= q << 4
      if q & 0x80 != 0 { q ^= 9 }
      table[Int(p)] = q ^ rotated(q, 1) ^ rotated(q, 2) ^ rotated(q, 3) ^ rotated(q, 4) ^ 0x63
    } while p != 1
    return table
  }()
  private static func double(_ value: UInt8) -> UInt8 { value << 1 ^ (value & 0x80 != 0 ? 0x1b : 0) }

  init(_ key: [UInt8]) {
    precondition(key.count == 16)
    keys = key
    var constant: UInt8 = 1
    for index in 4..<44 {
      var word = Array(keys[(index * 4 - 4)...])
      if index % 4 == 0 {
        word = [word[1], word[2], word[3], word[0]].map { Self.table[Int($0)] }
        word[0] ^= constant
        constant = Self.double(constant)
      }
      for place in 0..<4 { keys.append(keys[index * 4 - 16 + place] ^ word[place]) }
    }
  }

  func encrypt(_ block: inout [UInt8]) {
    var next = block
    for place in 0..<16 { block[place] ^= keys[place] }
    for round in 1...10 {
      // The rows move while the bytes are replaced.
      for place in 0..<16 { next[place] = Self.table[Int(block[(place + place % 4 * 4) % 16])] }
      if round < 10 {
        for column in stride(from: 0, to: 16, by: 4) {
          let (a, b, c, d) = (next[column], next[column + 1], next[column + 2], next[column + 3])
          let all = a ^ b ^ c ^ d
          next[column] = a ^ all ^ Self.double(a ^ b)
          next[column + 1] = b ^ all ^ Self.double(b ^ c)
          next[column + 2] = c ^ all ^ Self.double(c ^ d)
          next[column + 3] = d ^ all ^ Self.double(d ^ a)
        }
      }
      for place in 0..<16 { block[place] = next[place] ^ keys[round * 16 + place] }
    }
  }

  /// The chained value of data that is zero filled to whole blocks.
  private func chain(_ data: [UInt8], from start: [UInt8]) -> [UInt8] {
    var state = start
    var place = 0
    while place < data.count {
      for index in 0..<min(16, data.count - place) { state[index] ^= data[place + index] }
      encrypt(&state)
      place += 16
    }
    return state
  }

  /// AES-CMAC (RFC 4493).
  func authenticate(_ message: [UInt8]) -> [UInt8] {
    func shifted(_ value: [UInt8]) -> [UInt8] {
      var result = value
      for index in 0..<16 { result[index] = value[index] << 1 | (index < 15 ? value[index + 1] >> 7 : 0) }
      if value[0] & 0x80 != 0 { result[15] ^= 0x87 }
      return result
    }
    var mask = [UInt8](repeating: 0, count: 16)
    encrypt(&mask)
    mask = shifted(mask)
    let start = message.isEmpty ? 0 : (message.count - 1) / 16 * 16
    var last = Array(message[start...])
    if last.count < 16 {
      mask = shifted(mask)
      last.append(0x80)
      while last.count < 16 { last.append(0) }
    }
    let state = chain(Array(message[..<start]), from: [UInt8](repeating: 0, count: 16))
    return chain(zip(last, mask).map { $0 ^ $1 }, from: state)
  }

  /// AES-CCM with an 11-byte nonce and a 16-byte tag (RFC 3610).
  func seal(_ data: [UInt8], nonce: [UInt8], authenticating extra: [UInt8]) -> (tag: [UInt8], data: [UInt8]) {
    precondition(nonce.count == 11 && !extra.isEmpty && extra.count < 0xff00)
    var state = [0x7b] + nonce + be(UInt32(data.count))
    encrypt(&state)
    state = chain(data, from: chain(be(UInt16(extra.count)) + extra, from: state))
    var result = data
    func stream(_ counter: UInt32) -> [UInt8] {
      var block = [3] + nonce + be(counter)
      encrypt(&block)
      return block
    }
    let first = stream(0)
    for start in stride(from: 0, to: data.count, by: 16) {
      let block = stream(UInt32(start / 16 + 1))
      for index in start..<min(start + 16, data.count) { result[index] ^= block[index - start] }
    }
    return (zip(state, first).map { $0 ^ $1 }, result)
  }
}
