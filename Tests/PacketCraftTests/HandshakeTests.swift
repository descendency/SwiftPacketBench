import Foundation
import PacketCraft
import SwiftPacketCore
import Testing

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

private func digest(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

private func tag(_ key: SymmetricKey, _ bytes: Data) -> Data {
  Data(HMAC<SHA256>.authenticationCode(for: bytes, using: key))
}

// Use the platform HKDF API as a second implementation of the fixture's key schedule.
private func derive(_ key: SymmetricKey, _ label: String, context: Data = Data(), size: Int = 32)
  -> SymmetricKey
{
  let name = Array(("tls13 " + label).utf8)
  let info = Data([0, UInt8(size), UInt8(name.count)] + name + [UInt8(context.count)]) + context
  return HKDF<SHA256>.expand(pseudoRandomKey: key, info: info, outputByteCount: size)
}

private func unseal(_ record: Data, key: SymmetricKey, sequence: UInt8 = 0) throws -> Data {
  var nonce = derive(key, "iv", size: 12).withUnsafeBytes { Data($0) }
  nonce[11] ^= sequence
  let box = try AES.GCM.SealedBox(combined: nonce + record.dropFirst(5))
  return try AES.GCM.open(
    box, using: derive(key, "key", size: 16), authenticating: record.prefix(5))
}

@Test(arguments: [UInt32(0), 123, .max], [Handshake.tls, .https13])
func tlsTranscript(session: UInt32, profile: Handshake) throws {
  let flights = try profile.flights(session: session)
  let wire = flights.map(\.bytes)
  let https = profile == .https13
  let senders = [false, true, true, false, false, true] + (https ? [false, true] : [])
  try #require(flights.map(\.server) == senders)
  #expect(try profile.flights(session: session).map(\.bytes) == wire)
  for record in wire {
    try #require(record.count >= 5)
    #expect(Int(record[3]) * 256 + Int(record[4]) == record.count - 5)
  }
  let client = Data(wire[0].dropFirst(5))
  let server = Data(wire[1].dropFirst(5))
  let zeros = Data(count: 32)
  let psk = SymmetricKey(data: digest(Data("SwiftPacketBench external PSK".utf8)))
  let early = SymmetricKey(data: HKDF<SHA256>.extract(inputKeyMaterial: psk, salt: zeros))
  let binder = derive(early, "ext binder", context: digest(Data()))
  #expect(client.suffix(32) == tag(derive(binder, "finished"), digest(client.dropLast(35))))
  func advance(_ key: SymmetricKey) -> SymmetricKey {
    let salt = derive(key, "derived", context: digest(Data())).withUnsafeBytes { Data($0) }
    return SymmetricKey(
      data: HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: zeros), salt: salt))
  }
  let hs = advance(early)
  let transcript = client + server
  let sk = derive(hs, "s hs traffic", context: digest(transcript))
  let ck = derive(hs, "c hs traffic", context: digest(transcript))
  let decrypted = try unseal(wire[2], key: sk)
  let extensions = Data(decrypted.dropLast(37))
  #expect(extensions.first == 8)
  #expect(extensions.suffix(8) == Data("http/1.1".utf8))
  let serverFinished =
    Data([20, 0, 0, 32]) + tag(derive(sk, "finished"), digest(transcript + extensions))
  #expect(decrypted == extensions + serverFinished + Data([22]))
  let serverHash = digest(transcript + extensions + serverFinished)
  let expected = Data([20, 0, 0, 32]) + tag(derive(ck, "finished"), serverHash) + Data([22])
  #expect(try unseal(wire[3], key: ck) == expected)
  let master = advance(hs)
  for (index, label) in [(4, "c ap traffic"), (5, "s ap traffic")] {
    let secret = derive(master, label, context: serverHash)
    if https {
      let payload = try unseal(wire[index], key: secret)
      #expect(payload.last == 23)
      let text = String(decoding: payload.dropLast(), as: UTF8.self)
      if index == 4 {
        #expect(
          text.contains(
            "GET /fixtures/\(session) HTTP/1.1\r\nHost: session-\(session).example.test"))
      } else {
        #expect(text.hasSuffix("\r\n\r\npacket-\(session)"))
      }
      #expect(try unseal(wire[index + 2], key: secret, sequence: 1) == Data([1, 0, 21]))
    } else {
      #expect(try unseal(wire[index], key: secret) == Data([1, 0, 21]))
    }
  }
  var damaged = wire[2]
  damaged[6] ^= 1
  #expect(throws: (any Error).self) { try unseal(damaged, key: sk) }
}

private func field(_ data: Data) -> Data {
  var length = UInt32(data.count).bigEndian
  return withUnsafeBytes(of: &length) { Data($0) } + data
}

@Test(arguments: Array(UInt32(0)..<8), [Handshake.ssh, .sshSession])
func sshTranscript(session: UInt32, profile: Handshake) throws {
  let flights = try profile.flights(session: session)
  try #require(
    flights.prefix(8).map(\.server) == [false, true, false, true, false, true, true, false])
  let wire = flights.map(\.bytes)
  #expect(try profile.flights(session: session).map(\.bytes) == wire)
  var packets: [Data] = []
  for frame in wire.prefix(8).dropFirst(2) {
    try #require(frame.count >= 16)
    #expect(frame.count % 8 == 0)
    #expect(frame.prefix(4).reduce(0) { $0 * 256 + Int($1) } == frame.count - 4)
    let padding = Int(frame[4])
    try #require(padding >= 4 && padding < frame.count - 5)
    packets.append(Data(frame.dropFirst(5).dropLast(padding)))
  }
  #expect(packets.compactMap(\.first) == [20, 20, 30, 31, 21, 21])
  #expect(packets.suffix(2).allSatisfy { $0 == Data([21]) })
  let client = try Curve25519.KeyAgreement.PrivateKey(
    rawRepresentation: digest(Data("ssh-\(session)-client".utf8)))
  #expect(packets[2] == Data([30]) + field(client.publicKey.rawRepresentation))
  let reply = packets[3]
  try #require(reply.count == 179)
  let hostBlob = Data(reply[5..<56])
  let host = try Curve25519.Signing.PublicKey(rawRepresentation: hostBlob.suffix(32))
  let server = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: reply[60..<92])
  let secret = try client.sharedSecretFromKeyAgreement(with: server)
  var mpint = secret.withUnsafeBytes { Data($0) }
  while mpint.first == 0 { mpint.removeFirst() }
  if let byte = mpint.first, byte > 127 { mpint = Data([0]) + mpint }
  let parts: [Data] = [
    wire[0].dropLast(2), wire[1].dropLast(2), packets[0], packets[1], hostBlob,
    client.publicKey.rawRepresentation, server.rawRepresentation, mpint,
  ]
  let transcript = parts.map(field).reduce(Data(), +)
  let signature = reply.suffix(64)
  #expect(host.isValidSignature(signature, for: digest(transcript)))
  #expect(!host.isValidSignature(signature, for: digest(transcript + Data([0]))))
  if profile == .sshSession {
    try verifyChannel(
      Array(flights.dropFirst(8)), shared: field(mpint), hash: digest(transcript), session: session)
  } else {
    #expect(flights.count == 8)
  }
}

// The TLS 1.2 PRF in these fixtures needs at most two SHA-256 blocks.
private func referencePRF(_ secret: Data, label: String, seed: Data, size: Int) -> Data {
  let text = Data(label.utf8) + seed
  let key = SymmetricKey(data: secret)
  let first = tag(key, text)
  let second = tag(key, first)
  return (tag(key, first + text) + tag(key, second + text)).prefix(size)
}

@Test(arguments: Array(UInt32(0)..<8))
func certificateAndEncryptedSession(session: UInt32) throws {
  let flights = try Handshake.https12.flights(session: session)
  try #require(
    flights.map(\.server) == [
      false, true, true, true, false, false, false, true, true, false, true, false, true,
    ])
  let records = flights.map(\.bytes)
  for record in records {
    try #require(record.count >= 5)
    #expect(record[1..<3] == Data([3, 3]))
    #expect(Int(record[3]) * 256 + Int(record[4]) == record.count - 5)
  }
  #expect(records.compactMap(\.first) == [22, 22, 22, 22, 22, 20, 22, 20, 22, 23, 23, 21, 21])
  #expect(records[5] == Data([20, 3, 3, 0, 1, 1]) && records[7] == records[5])
  let tls = try TLSDecoder.parse(records[0] + records[1] + records[2])
  try #require(tls.certificates.count == 2)
  let leaf = tls.certificates[0]
  let ca = tls.certificates[1]
  #expect(leaf.subject.commonName == tls.serverName && leaf.issuer == ca.subject && ca.isSelfIssued)
  #expect(leaf.authorityKeyIdentifier == ca.subjectKeyIdentifier)
  #expect(leaf.isCA == false && ca.isCA == true)
  let root = try P256.Signing.PublicKey(
    derRepresentation: #require(
      Data(
        base64Encoded:
          "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3rk9j1wlyqzHsZol/JOu1BzPd0IUAlJopTTaKIeYHftSQdWIrxLb0bs/lbKLTfDOgLwpARhCBY0DaqWee5V7pg=="
      )))
  let signingKey = try P256.Signing.PublicKey(
    derRepresentation: #require(
      Data(
        base64Encoded:
          "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEL40nxFuWnyJZa6f3lHr2lrn/Ixc/YVlajKy4rIXP7WVfwMrL/GVSyOZkUC4YQH4aDbVsro72gf2dLngKeq5BoA=="
      )))
  // Both fixed certificates have two-byte DER lengths for the outer SEQUENCE
  // and the TBSCertificate. Verify their signatures against a pinned fixture CA.
  for cert in [leaf, ca] {
    let der = Data(cert.der)
    try #require(der.count > 8 && der[1] == 0x82 && der[5] == 0x82)
    let end = 8 + Int(der[6]) * 256 + Int(der[7])
    try #require(der.count > end + 15)
    let sig = try P256.Signing.ECDSASignature(derRepresentation: Data(der.dropFirst(end + 15)))
    #expect(root.isValidSignature(sig, for: Data(der[4..<end])))
  }
  #expect(leaf.der.range(of: signingKey.derRepresentation) != nil)
  let hello = try #require(tls.clientHello)
  let response = try #require(tls.serverHello)
  let exchange = Data(records[3].dropFirst(9))
  try #require(exchange.count >= 77)
  #expect(exchange.prefix(4) == Data([3, 0, 23, 65]))
  #expect(exchange[69..<71] == Data([4, 3]))
  let signature = try P256.Signing.ECDSASignature(
    derRepresentation: Data(exchange[73..<(exchange.count - 4)]))
  #expect(
    signingKey.isValidSignature(
      signature, for: hello.random + response.random + exchange.prefix(69)))
  let client = try P256.KeyAgreement.PrivateKey(
    rawRepresentation: digest(Data("packetbench-tls12-\(session)-client key".utf8)))
  #expect(records[4].suffix(65) == client.publicKey.x963Representation)
  let peer = try P256.KeyAgreement.PublicKey(x963Representation: Data(exchange[4..<69]))
  let shared = try client.sharedSecretFromKeyAgreement(with: peer)
  var transcript = records.prefix(5).map { $0.dropFirst(5) }.reduce(Data(), +)
  let master = referencePRF(
    shared.withUnsafeBytes { Data($0) }, label: "extended master secret", seed: digest(transcript),
    size: 48)
  let block = referencePRF(
    master, label: "key expansion", seed: response.random + hello.random, size: 40)
  func decrypt(_ i: Int, sequence: UInt8) throws -> Data {
    let fromServer = flights[i].server
    let start = fromServer ? 16 : 0
    let key = SymmetricKey(data: block[start..<(start + 16)])
    let salt = fromServer ? block[36..<40] : block[32..<36]
    let wire = records[i]
    try #require(wire.count >= 29)
    let explicit = Data(count: 7) + Data([sequence])
    #expect(wire[5..<13] == explicit)
    let size = wire.count - 29
    let aad = explicit + wire.prefix(3) + Data([UInt8(size >> 8), UInt8(truncatingIfNeeded: size)])
    let box = try AES.GCM.SealedBox(combined: Data(salt) + wire.dropFirst(5))
    return try AES.GCM.open(box, using: key, authenticating: aad)
  }
  for (i, label) in [(6, "client finished"), (8, "server finished")] {
    let finished = try decrypt(i, sequence: 0)
    #expect(
      finished == Data([20, 0, 0, 12])
        + referencePRF(master, label: label, seed: digest(transcript), size: 12))
    transcript += finished
  }
  let request = String(decoding: try decrypt(9, sequence: 1), as: UTF8.self)
  let reply = String(decoding: try decrypt(10, sequence: 1), as: UTF8.self)
  #expect(request.contains("GET /fixtures/\(session) HTTP/1.1\r\nHost: bench.example.test"))
  #expect(reply.hasSuffix("packet-\(session)"))
  #expect(try decrypt(11, sequence: 2) == Data([1, 0]))
  #expect(try decrypt(12, sequence: 2) == Data([1, 0]))
}

private func verifyChannel(_ flights: [Handshake.Flight], shared: Data, hash: Data, session: UInt32)
  throws
{
  let order = [
    false, true, false, true, false, true, false, true, false, true, false, true, true, true, false,
    false,
  ]
  try #require(flights.map(\.server) == order)
  let material = Array("ABCD".utf8).map { digest(shared + hash + Data([$0]) + hash) }
  var nonces = [Data(material[0].prefix(12)), Data(material[1].prefix(12))]
  var messages: [Data] = []
  for flight in flights {
    let side = flight.server ? 1 : 0
    let wire = flight.bytes
    let length = wire.prefix(4).reduce(0) { $0 * 256 + Int($1) }
    try #require(length == wire.count - 20 && length % 16 == 0)
    let key = SymmetricKey(data: material[side + 2].prefix(16))
    let authenticated = try AES.GCM.SealedBox(combined: nonces[side] + wire.dropFirst(4))
    let plaintext = try AES.GCM.open(authenticated, using: key, authenticating: wire.prefix(4))
    let pad = Int(try #require(plaintext.first))
    try #require((4..<(length - 1)).contains(pad))
    messages.append(Data(plaintext.dropFirst().dropLast(pad)))
    // Independent big-endian byte increment, keeping the four-byte prefix.
    for i in (4..<12).reversed() {
      nonces[side][i] &+= 1
      if nonces[side][i] != 0 { break }
    }
  }
  #expect(
    messages.compactMap(\.first) == [5, 6, 50, 52, 90, 91, 98, 99, 94, 94, 96, 96, 98, 97, 97, 1])
  let auth = messages[2]
  func string(_ text: String) -> Data { field(Data(text.utf8)) }
  let algorithm = string("ssh-ed25519")
  let user = try Curve25519.Signing.PrivateKey(
    rawRepresentation: digest(Data("packetbench test identity".utf8)))
  let publicBlob = field(algorithm + field(user.publicKey.rawRepresentation))
  let prefix = Data([50]) + string("fixture") + string("ssh-connection")
  let request = prefix + string("publickey") + Data([1]) + algorithm + publicBlob
  let signature = Data(auth.suffix(64))
  #expect(auth == request + field(algorithm + field(signature)))
  #expect(user.publicKey.isValidSignature(signature, for: field(hash) + request))
  #expect(!user.publicKey.isValidSignature(signature, for: request))
  #expect(messages[0] == Data([5]) + string("ssh-userauth"))
  #expect(messages[1] == Data([6]) + string("ssh-userauth"))
  #expect(messages[3] == Data([52]))
  #expect(
    messages[6] == Data([98, 0, 0, 0, 7]) + string("subsystem") + Data([1])
      + string("echo@bench.example.test"))
  #expect(messages[8] == Data([94, 0, 0, 0, 7]) + string("packet-\(session)"))
  #expect(messages[9] == Data([94, 0, 0, 0, 0]) + string("packet-\(session)"))
  #expect(messages[13] == Data([97, 0, 0, 0, 0]) && messages[14] == Data([97, 0, 0, 0, 7]))
  #expect(messages.last == Data([1, 0, 0, 0, 11]) + string("complete") + string(""))
}
