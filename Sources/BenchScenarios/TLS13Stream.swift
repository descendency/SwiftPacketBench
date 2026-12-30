import Foundation
import PacketCraft
import SwiftPacket

/// Offline TLS 1.3 decryption of both directions of one connection, following RFC 8446.
/// Secrets come from a key log written by an endpoint.
public enum TLS13Stream {
  public enum Epoch: String, Codable, Sendable { case clear, early, handshake, application }

  public struct Record: Codable, Sendable, Equatable {
    public let reverse: Bool
    /// Position and size of the whole record in its half-stream.
    public let offset: Int
    public let length: Int
    public let epoch: Epoch
    /// The sequence number since the last key change.
    public let sequence: UInt64
    /// The inner content type for a protected record.
    public let contentType: UInt8
    public let content: Data
    /// Zero bytes added after the content type.
    public let padding: Int
  }

  private struct Outer {
    let offset: Int
    let type: UInt8
    let version: UInt16
    let fragment: Data
  }

  private static func records(_ stream: Data) throws -> [Outer] {
    let bytes = Data(stream)
    var result = [Outer]()
    var place = 0
    while place < bytes.count {
      guard bytes.count - place >= 5 else { throw CraftError.invalidFixture }
      let size = Int(bytes[place + 3]) << 8 | Int(bytes[place + 4])
      // Section 5.2 allows 256 bytes beyond the plaintext limit.
      guard (20...23).contains(bytes[place]), size <= 16384 + 256, size <= bytes.count - place - 5 else {
        throw CraftError.invalidFixture
      }
      result.append(
        Outer(
          offset: place, type: bytes[place],
          version: UInt16(bytes[place + 1]) << 8 | UInt16(bytes[place + 2]),
          fragment: Data(bytes[place + 5..<place + 5 + size])))
      place += 5 + size
    }
    return result
  }

  /// Handshake messages can span records.
  private struct Messages {
    private var pending = Data()

    var isEmpty: Bool { pending.isEmpty }

    mutating func append(_ content: Data) -> [(type: UInt8, body: Data)] {
      pending += content
      var result = [(UInt8, Data)]()
      while pending.count >= 4 {
        let head = [UInt8](pending.prefix(4))
        let size = Int(head[1]) << 16 | Int(head[2]) << 8 | Int(head[3])
        guard pending.count >= 4 + size else { break }
        result.append((head[0], Data(pending.dropFirst(4).prefix(size))))
        pending = Data(pending.dropFirst(4 + size))
      }
      return result
    }
  }

  private struct Hello {
    let random: Data
    let cipherSuite: UInt16
    let isRetry: Bool
  }

  private static func serverHello(_ body: Data) throws -> Hello {
    guard body.count >= 35 else { throw CraftError.invalidFixture }
    let suite = 35 + Int(body[34])
    guard body.count >= suite + 2 else { throw CraftError.invalidFixture }
    let random = Data(body[2..<34])
    return Hello(
      random: random, cipherSuite: UInt16(body[suite]) << 8 | UInt16(body[suite + 1]),
      isRetry: random == TLSServerHello.helloRetryRequestRandom)
  }

  /// Every record must authenticate. A missing secret, gap or damaged record fails the operation.
  public static func decrypt(client: Data, server: Data, keyLog: SSLKeyLog) throws -> [Record] {
    let sent = try records(client)
    let received = try records(server)
    // Reassembly keeps state, so each record must be visited exactly once.
    func opening(_ outer: [Outer]) -> [(type: UInt8, body: Data)] {
      var messages = Messages()
      var result = [(type: UInt8, body: Data)]()
      for record in outer.prefix(while: { $0.type != 23 }) where record.type == 22 {
        result += messages.append(record.fragment)
      }
      return result
    }
    guard sent.first?.type == 22, let start = opening(sent).first, start.type == 1,
      start.body.count >= 34
    else { throw CraftError.invalidFixture }
    let random = Data(start.body[2..<34])
    let replies = try opening(received).filter { $0.type == 2 }.map { try serverHello($0.body) }
    guard let chosen = replies.last, !chosen.isRetry,
      let cipher = TLS13AEAD(cipherSuite: chosen.cipherSuite)
    else { throw CraftError.invalidFixture }

    func half(_ outer: [Outer], reverse: Bool) throws -> [Record] {
      var secret = Data()
      var keys: TLS13TrafficKeys?
      var epoch = Epoch.clear
      var number: UInt64 = 0
      var messages = Messages()
      func enter(_ next: Epoch, _ label: SSLKeyLogLabel) throws {
        guard let value = keyLog.secret(forClientRandom: random, label: label) else {
          throw CraftError.invalidFixture
        }
        try use(value)
        epoch = next
      }
      func use(_ value: Data) throws {
        guard messages.isEmpty, let next = TLS13TrafficKeys(trafficSecret: value, aead: cipher) else {
          throw CraftError.invalidFixture
        }
        secret = value
        keys = next
        number = 0
      }
      var result = [Record]()
      for record in outer {
        func add(_ epoch: Epoch, _ type: UInt8, _ content: Data, padding: Int = 0) {
          result.append(
            Record(
              reverse: reverse, offset: record.offset, length: record.fragment.count + 5, epoch: epoch,
              sequence: epoch == .clear ? 0 : number, contentType: type, content: content,
              padding: padding))
        }
        if record.type != 23 {
          // Middleboxes may see an unprotected change_cipher_spec at any point in the handshake.
          let compatible = record.type == 20 && record.fragment == Data([1])
          guard compatible || epoch == .clear else { throw CraftError.invalidFixture }
          add(.clear, record.type, record.fragment)
          continue
        }
        if epoch == .clear {
          let early = !reverse
            && keyLog.secret(forClientRandom: random, label: .clientEarlyTrafficSecret) != nil
          if early {
            try enter(.early, .clientEarlyTrafficSecret)
          } else {
            try enter(.handshake, reverse ? .serverHandshakeTrafficSecret : .clientHandshakeTrafficSecret)
          }
        }
        guard
          let plain = keys?.decryptRecord(
            contentType: record.type, legacyVersion: record.version, ciphertext: record.fragment,
            sequenceNumber: number)
        else { throw CraftError.invalidFixture }
        // Only application data may be empty.
        guard (21...23).contains(plain.contentType), plain.contentType == 23 || !plain.plaintext.isEmpty else {
          throw CraftError.invalidFixture
        }
        // The rest is one content type byte and the 16-byte tag.
        add(epoch, plain.contentType, plain.plaintext, padding: record.fragment.count - plain.plaintext.count - 17)
        number += 1
        guard plain.contentType == 22 else {
          guard messages.isEmpty else { throw CraftError.invalidFixture }
          continue
        }
        for message in messages.append(plain.plaintext) {
          switch (message.type, epoch) {
          case (5, .early): try enter(.handshake, .clientHandshakeTrafficSecret)
          case (20, .handshake):
            try enter(.application, reverse ? .serverTrafficSecret0 : .clientTrafficSecret0)
          case (24, .application):
            try use(
              TLS13TrafficKeys.hkdfExpandLabel(
                prk: secret, label: "traffic upd", length: cipher.usesSHA384 ? 48 : 32,
                useSHA384: cipher.usesSHA384))
          default: break
          }
        }
      }
      return result
    }
    return try half(sent, reverse: false) + half(received, reverse: true)
  }
}
