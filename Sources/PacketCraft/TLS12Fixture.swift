import Foundation

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

// A synthetic TLS 1.2 endpoint pair for the visible certificate path.
// All private inputs are test-only. The issuing and leaf signing keys were
// discarded after creating the public DER chain and eight signed parameters.
enum TLS12Fixture {
  private static let certificates = [
    "MIIBxDCCAWmgAwIBAgIBAjAKBggqhkjOPQQDAjAhMR8wHQYDVQQDDBZQYWNrZXRCZW5jaCBGaXh0dXJlIENBMB4XDTcwMDEwMTAwMDAwMFoXDTQ1MTIzMTIzNTk1OVowHTEbMBkGA1UEAwwSYmVuY2guZXhhbXBsZS50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEL40nxFuWnyJZa6f3lHr2lrn/Ixc/YVlajKy4rIXP7WVfwMrL/GVSyOZkUC4YQH4aDbVsro72gf2dLngKeq5BoKOBlTCBkjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAdBgNVHQ4EFgQUmTOEAIpexm3WRoxrDNrH9o7oYh8wHwYDVR0jBBgwFoAUM51baYPeck8Dq80iVdeGCFu71nswHQYDVR0RBBYwFIISYmVuY2guZXhhbXBsZS50ZXN0MBMGA1UdJQQMMAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0kAMEYCIQCIHTxClnEGWIcY3O6hg+bbERhv/BVOlIcX5lkrC+CMkwIhAJKbeVv9xETOMLnlwKfclexdSrrDa6W95QLbGyJYe09V",
    "MIIBkzCCATqgAwIBAgIBATAKBggqhkjOPQQDAjAhMR8wHQYDVQQDDBZQYWNrZXRCZW5jaCBGaXh0dXJlIENBMB4XDTcwMDEwMTAwMDAwMFoXDTQ1MTIzMTIzNTk1OVowITEfMB0GA1UEAwwWUGFja2V0QmVuY2ggRml4dHVyZSBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABN65PY9cJcqsx7GaJfyTrtQcz3dCFAJSaKU02iiHmB37UkHViK8S29G7P5Wyi03wzoC8KQEYQgWNA2qlnnuVe6ajYzBhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBQznVtpg95yTwOrzSJV14YIW7vWezAfBgNVHSMEGDAWgBQznVtpg95yTwOrzSJV14YIW7vWezAKBggqhkjOPQQDAgNHADBEAiAYfbKRRTHI/ZwT6gn6+jiiwkBv5hJrzKjunOF7Z4bPzQIgNf9mwaRpkN1XflzVRdPquURg6QzKXPNEqXROwoJX6fg=",
  ]
  private static let signatures = [
    "MEUCIFscuPQQD0bOBHrTP2aSaUIjJN56UySmAyS2q7KDVLqnAiEA2bnIlnT1up9okgHq1V4EgkkBf0JbY2UklkFE7YtoSvw=",
    "MEUCIGX/42DkW3byRwT7VJIPoi0Q2lNWmE/uzRnAW9t+fFe5AiEAz+2SHbDm3Q+5ugOJXhmEXjqIIb9TmgkrzHWa920swtg=",
    "MEUCIQDSgiQC+g2jtC4l34YgOy2qxQVxz8HJbQmw5U9ZhHvwGQIgIAd9R9tunlgqICy3Wk0ORkbS2nUIM8ORTWE9DGqiRCM=",
    "MEUCIDYqrFrvrB8e1QgCCNam2+Gmu8fLPqUM3xnBKoXcDyM/AiEA78mQ8XHvSfDHezSmgHjzELSKfQkGhN0lGnq4oKE9nHE=",
    "MEQCIFAhPvdmOHBY3kXlph2b2h4qrHxUdMiu2LUM9Y1rRHJ7AiAqgCsoZ++keIdGKihlEvUJPO+wpBx/lc+k56t3h5+Bvw==",
    "MEUCIQDByNHsDYDl4vbABx8vRFbHnzEGZ+LQo6BEFuddd19CkAIgPrFfUQVm7cGptnK/vc8c9HZKBJS5YcuZTF1gbh7bKxc=",
    "MEYCIQCIJDXxwCmA3oufbu9wJGsbYYZh71avV4ZJ5qnosAUOFwIhAJskogF1CPOjLoZlxDTz8MOwl03F5z2gGbbr73zbV79i",
    "MEYCIQDd0uTft0ukhLP74cC2M3v0Y0BK+a3UF+DU4SgcGy5SVgIhAORyVCTIsJd0Ha02fguetxlHmLKZphoQ1kzMclppmZzm",
  ]

  private static let fixtures = signatures.indices.map { index in
    Result { try build(index) }
  }

  static func make(_ session: UInt32) throws -> [Handshake.Flight] {
    try fixtures[Int(session % UInt32(fixtures.count))].get()
  }

  // All variable-width fields below belong to fixed, bounded fixtures.
  private static func vector(_ data: Data) -> Data { Data(be(UInt16(data.count))) + data }
  private static func longVector(_ data: Data) -> Data { Data([0]) + vector(data) }
  private static func ext(_ id: UInt16, _ body: Data) -> Data { Data(be(id)) + vector(body) }
  private static func message(_ type: UInt8, _ body: Data) -> Data {
    Data([type]) + longVector(body)
  }
  private static func record(_ type: UInt8, _ data: Data) -> Data {
    Data([type, 3, 3]) + vector(data)
  }

  private static func prf(_ secret: Data, _ label: String, _ seed: Data, count: Int) -> Data {
    let key = SymmetricKey(data: secret)
    func mac(_ bytes: Data) -> Data {
      Data(HMAC<SHA256>.authenticationCode(for: bytes, using: key))
    }
    let bytes = Data(label.utf8) + seed
    var a = bytes
    var result = Data()
    while result.count < count {
      a = mac(a)
      result += mac(a + bytes)
    }
    return result.prefix(count)
  }

  private struct Writer {
    let key: SymmetricKey
    let salt: Data
    var number: UInt64 = 0

    // Each TLS 1.2 AES-GCM record carries an explicit eight-byte nonce.
    mutating func seal(_ type: UInt8, _ plaintext: Data) throws -> Data {
      let explicit = Data(be(number))
      let nonce = try AES.GCM.Nonce(data: salt + explicit)
      let aad = explicit + Data([type, 3, 3]) + Data(be(UInt16(plaintext.count)))
      let box = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
      number += 1
      return record(type, explicit + box.ciphertext + box.tag)
    }
  }

  private static func build(_ index: Int) throws -> [Handshake.Flight] {
    func input(_ label: String) -> Data {
      TLSFixture.hash(Data("packetbench-tls12-\(index)-\(label)".utf8))
    }
    func decode(_ text: String) throws -> Data {
      guard let bytes = Data(base64Encoded: text) else { throw CraftError.invalidFixture }
      return bytes
    }
    let name = Data("bench.example.test".utf8)
    let clientRandom = input("client random")
    let serverRandom = input("server random")
    let alpn = ext(16, vector(Data([8]) + Data("http/1.1".utf8)))
    let ems = ext(23, Data())
    let pointFormats = ext(11, Data([1, 0]))
    let renegotiationInfo = ext(0xff01, Data([0]))
    var offer = ext(0, vector(Data([0]) + vector(name)))
    offer += ext(10, Data([0, 2, 0, 23])) + pointFormats
    offer += ext(13, Data([0, 2, 4, 3])) + alpn + ems + renegotiationInfo
    let clientPrefix = Data([3, 3]) + clientRandom + Data([0, 0, 2, 0xc0, 0x2b, 1, 0])
    let clientHello = message(1, clientPrefix + vector(offer))
    let serverPrefix = Data([3, 3]) + serverRandom + Data([0, 0xc0, 0x2b, 0])
    let accepted = ext(0, Data()) + pointFormats + alpn + ems + renegotiationInfo
    let serverHello = message(2, serverPrefix + vector(accepted))
    let chain = try certificates.map { longVector(try decode($0)) }.reduce(Data(), +)
    let certificate = message(11, longVector(chain))

    let client = try P256.KeyAgreement.PrivateKey(rawRepresentation: input("client key"))
    let server = try P256.KeyAgreement.PrivateKey(rawRepresentation: input("server key"))
    let params = Data([3, 0, 23, 65]) + server.publicKey.x963Representation
    let signature = try decode(signatures[index])
    let serverKey = message(12, params + Data([4, 3]) + vector(signature))
    let done = message(14, Data())
    let clientKey = message(16, Data([65]) + client.publicKey.x963Representation)

    var transcript = [clientHello, serverHello, certificate, serverKey, done, clientKey].reduce(
      Data(), +)
    let shared = try client.sharedSecretFromKeyAgreement(with: server.publicKey)
    let master = shared.withUnsafeBytes {
      prf(Data($0), "extended master secret", TLSFixture.hash(transcript), count: 48)
    }
    let block = prf(master, "key expansion", serverRandom + clientRandom, count: 40)
    var outgoing = Writer(key: SymmetricKey(data: block.prefix(16)), salt: Data(block[32..<36]))
    var incoming = Writer(key: SymmetricKey(data: block[16..<32]), salt: Data(block.suffix(4)))
    let clientFinished = message(
      20, prf(master, "client finished", TLSFixture.hash(transcript), count: 12))
    transcript += clientFinished
    let serverFinished = message(
      20, prf(master, "server finished", TLSFixture.hash(transcript), count: 12))
    let change = record(20, Data([1]))
    let http = HTTPSFixture.messages(host: "bench.example.test", id: UInt32(index))
    return [
      .init(false, record(22, clientHello)),
      .init(true, record(22, serverHello)),
      .init(true, record(22, certificate)),
      .init(true, record(22, serverKey + done)),
      .init(false, record(22, clientKey)),
      .init(false, change),
      .init(false, try outgoing.seal(22, clientFinished)),
      .init(true, change),
      .init(true, try incoming.seal(22, serverFinished)),
      .init(false, try outgoing.seal(23, http.request)),
      .init(true, try incoming.seal(23, http.response)),
      .init(false, try outgoing.seal(21, Data([1, 0]))),
      .init(true, try incoming.seal(21, Data([1, 0]))),
    ]
  }
}

enum HTTPSFixture {
  static func messages(host: String, id: UInt32) -> (request: Data, response: Data) {
    let body = Data("packet-\(id)".utf8)
    let request = "GET /fixtures/\(id) HTTP/1.1\r\nHost: \(host)\r\nConnection: close\r\n\r\n"
    let response =
      "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
    return (Data(request.utf8), Data(response.utf8) + body)
  }
}
