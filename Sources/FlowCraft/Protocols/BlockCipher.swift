/// AES for the modes that CryptoKit does not have. It is for generated data and
/// not for secrets, since its table lookups take different times.
struct BlockCipher {
  private var keys = [UInt8]()
  private let rounds: Int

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
    let size = key.count / 4
    precondition(size == 4 || size == 8)
    keys = key
    rounds = size + 6
    var constant: UInt8 = 1
    for index in size..<4 * (rounds + 1) {
      var word = Array(keys[(index * 4 - 4)...])
      if size == 8 && index % 8 == 4 { word = word.map { Self.table[Int($0)] } }
      if index % size == 0 {
        word = [word[1], word[2], word[3], word[0]].map { Self.table[Int($0)] }
        word[0] ^= constant
        constant = Self.double(constant)
      }
      for place in 0..<4 { keys.append(keys[(index - size) * 4 + place] ^ word[place]) }
    }
  }

  func encrypt(_ block: inout [UInt8]) {
    var next = block
    for place in 0..<16 { block[place] ^= keys[place] }
    for round in 1...rounds {
      // The rows move while the bytes are replaced.
      for place in 0..<16 { next[place] = Self.table[Int(block[(place + place % 4 * 4) % 16])] }
      if round < rounds {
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

  /// AES-CCM (RFC 3610).
  func seal(
    _ data: [UInt8], nonce: [UInt8], authenticating extra: [UInt8], tag: Int = 16
  ) -> (tag: [UInt8], data: [UInt8]) {
    // The bytes that the nonce leaves hold the length and the counter.
    let size = 15 - nonce.count
    precondition((3...4).contains(size) && !extra.isEmpty && extra.count < 0xff00)
    var state = [UInt8(0x40 | (tag - 2) << 2 | size - 1)] + nonce + be(UInt32(data.count)).suffix(size)
    encrypt(&state)
    state = chain(data, from: chain(be(UInt16(extra.count)) + extra, from: state))
    var result = data
    func stream(_ counter: UInt32) -> [UInt8] {
      var block = [UInt8(size - 1)] + nonce + be(counter).suffix(size)
      encrypt(&block)
      return block
    }
    let first = stream(0)
    for start in stride(from: 0, to: data.count, by: 16) {
      let block = stream(UInt32(start / 16 + 1))
      for index in start..<min(start + 16, data.count) { result[index] ^= block[index - start] }
    }
    return (zip(state, first).prefix(tag).map { $0 ^ $1 }, result)
  }

  /// Whole blocks in CBC mode.
  func chained(_ data: [UInt8], from start: [UInt8]) -> [UInt8] {
    var result = [UInt8]()
    result.reserveCapacity(data.count)
    var state = start
    for place in stride(from: 0, to: data.count, by: 16) {
      for index in 0..<16 { state[index] ^= data[place + index] }
      encrypt(&state)
      result += state
    }
    return result
  }
}

/// The start of a ChaCha20 key stream (RFC 8439 section 2.3), as QUIC uses it for headers.
func chachaMask(_ key: [UInt8], sample: [UInt8]) -> [UInt8] {
  func words(_ bytes: [UInt8]) -> [UInt32] {
    stride(from: 0, to: bytes.count, by: 4).map { place in
      (0..<4).reduce(0) { $0 | UInt32(bytes[place + $1]) << (8 * $1) }
    }
  }
  let start = words(Array("expand 32-byte k".utf8)) + words(key) + words(sample)
  var state = start
  func turn(_ value: UInt32, _ count: UInt32) -> UInt32 { value << count | value >> (32 - count) }
  func quarter(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
    state[a] &+= state[b]
    state[d] = turn(state[d] ^ state[a], 16)
    state[c] &+= state[d]
    state[b] = turn(state[b] ^ state[c], 12)
    state[a] &+= state[b]
    state[d] = turn(state[d] ^ state[a], 8)
    state[c] &+= state[d]
    state[b] = turn(state[b] ^ state[c], 7)
  }
  for _ in 0..<10 {
    for column in 0..<4 { quarter(column, column + 4, column + 8, column + 12) }
    for column in 0..<4 {
      quarter(column, (column + 1) % 4 + 4, (column + 2) % 4 + 8, (column + 3) % 4 + 12)
    }
  }
  return zip(state, start).prefix(2).flatMap { le($0 &+ $1) }
}
