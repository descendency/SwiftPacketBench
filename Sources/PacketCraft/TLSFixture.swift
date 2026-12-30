import Foundation

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

// RFC 8446 external-PSK fixture using TLS_AES_128_GCM_SHA256 and psk_ke.
// There is no socket, credential input or production key material.
enum TLSFixture {
  static func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

  private static func mac(_ key: Data, _ data: Data) -> Data {
    Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
  }

  private static func expand(
    _ secret: Data, _ label: String, _ context: Data = Data(), size: Int = 32
  ) -> Data {
    let name = Data("tls13 \(label)".utf8)
    var info = Data(be(UInt16(size)))
    info.append(UInt8(name.count))
    info += name
    info.append(UInt8(context.count))
    info += context
    // All fixture keys fit in a single HKDF expansion block.
    return mac(secret, info + Data([1])).prefix(size)
  }

  private static func vector(_ bytes: Data) -> Data { Data(be(UInt16(bytes.count))) + bytes }
  private static func ext(_ type: UInt16, _ bytes: Data) -> Data { Data(be(type)) + vector(bytes) }
  private static func message(_ type: UInt8, _ bytes: Data) -> Data {
    Data([type, 0]) + vector(bytes)
  }
  private static func clear(_ bytes: Data) -> Data { Data([22, 3, 3]) + vector(bytes) }
  private static func finished(_ secret: Data, _ transcript: Data) -> Data {
    mac(expand(secret, "finished"), hash(transcript))
  }

  private static func seal(_ content: Data, type: UInt8, secret: Data, number: UInt8) throws -> Data
  {
    let key = SymmetricKey(data: expand(secret, "key", size: 16))
    var iv = expand(secret, "iv", size: 12)
    iv[11] ^= number
    let header = Data([23, 3, 3] + be(UInt16(content.count + 17)))
    let box = try AES.GCM.seal(
      content + Data([type]), using: key, nonce: AES.GCM.Nonce(data: iv), authenticating: header)
    return header + box.ciphertext + box.tag
  }

  static func make(_ session: UInt32, https: Bool = false) throws -> [Handshake.Flight] {
    let zeros = Data(count: 32)
    let psk = hash(Data("SwiftPacketBench external PSK".utf8))
    let early = mac(zeros, psk)
    let empty = hash(Data())
    let binderKey = expand(early, "ext binder", empty)
    let host = Data("session-\(session).example.test".utf8)
    let alpn = ext(16, vector(Data([8]) + Data("http/1.1".utf8)))
    var extensions = ext(0, vector(Data([0]) + vector(host))) + alpn
    extensions += ext(43, Data([2, 3, 4])) + ext(45, Data([1, 0]))
    let identities = vector(vector(Data("bench".utf8)) + Data(count: 4))
    extensions += ext(41, identities + vector(Data([32]) + zeros))
    let context = https ? "https-\(session)" : String(session)
    let prefix = Data([3, 3]) + hash(Data("client-\(context)".utf8))
    let client = message(1, prefix + Data([0, 0, 2, 0x13, 1, 1, 0]) + vector(extensions))
    // Lengths cover the whole ClientHello. The binder transcript ends before the binder list.
    var transcript = client.dropLast(32) + finished(binderKey, client.dropLast(35))
    let hello = clear(transcript)
    let selected = ext(43, Data([3, 4])) + ext(41, Data([0, 0]))
    let random = hash(Data("server-\(context)".utf8))
    let server = message(2, Data([3, 3]) + random + Data([0, 0x13, 1, 0]) + vector(selected))
    transcript += server
    let handshake = mac(expand(early, "derived", empty), zeros)
    let clientKey = expand(handshake, "c hs traffic", hash(transcript))
    let serverKey = expand(handshake, "s hs traffic", hash(transcript))
    let encryptedExtensions = message(8, vector(alpn))
    transcript += encryptedExtensions
    let serverFinished = message(20, finished(serverKey, transcript))
    transcript += serverFinished
    let clientFinished = message(20, finished(clientKey, transcript))
    let master = mac(expand(handshake, "derived", empty), zeros)
    let clientApp = expand(master, "c ap traffic", hash(transcript))
    let serverApp = expand(master, "s ap traffic", hash(transcript))
    let close = Data([1, 0])
    var flights: [Handshake.Flight] = [
      .init(false, hello), .init(true, clear(server)),
      .init(
        true, try seal(encryptedExtensions + serverFinished, type: 22, secret: serverKey, number: 0)
      ),
      .init(false, try seal(clientFinished, type: 22, secret: clientKey, number: 0)),
    ]
    if https {
      let http = HTTPSFixture.messages(host: String(decoding: host, as: UTF8.self), id: session)
      flights.append(.init(false, try seal(http.request, type: 23, secret: clientApp, number: 0)))
      flights.append(.init(true, try seal(http.response, type: 23, secret: serverApp, number: 0)))
    }
    let next: UInt8 = https ? 1 : 0
    flights.append(.init(false, try seal(close, type: 21, secret: clientApp, number: next)))
    flights.append(.init(true, try seal(close, type: 21, secret: serverApp, number: next)))
    return flights
  }
}
