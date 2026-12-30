import SwiftPacket

enum Discovery: Equatable, Sendable {
  case clientHello(String)
  case serverHello
  case legacyClient, legacyServer, certificates
  case banner(server: Bool, software: String)
  case kex(server: Bool, cipher: String)

  var isTLS: Bool {
    switch self {
    case .clientHello, .serverHello, .legacyClient, .legacyServer, .certificates: return true
    default: return false
    }
  }

  static func expected(_ service: Scenario.Service, _ flight: Int, _ session: Int) -> Self? {
    switch (service, flight) {
    case (.https12, 0): return .legacyClient
    case (.https12, 1): return .legacyServer
    case (.https12, 2): return .certificates
    case (.tls, 0), (.https13, 0): return .clientHello("session-\(session).example.test")
    case (.tls, 1), (.https13, 1): return .serverHello
    case (.ssh, 0), (.sshSession, 0): return .banner(server: false, software: "BenchClient_1")
    case (.ssh, 1), (.sshSession, 1): return .banner(server: true, software: "BenchServer_1")
    case (.ssh, 2), (.ssh, 3): return .kex(server: flight == 3, cipher: "aes128-ctr")
    case (.sshSession, 2), (.sshSession, 3):
      return .kex(server: flight == 3, cipher: "aes128-gcm@openssh.com")
    default: return nil
    }
  }

  static func read(_ event: StreamEvent) -> Self? {
    let ports = event.stream.transport
    switch event {
    case .tls(let info):
      switch info.discovery {
      case .clientHello:
        guard ports.destination.port == 443, let hello = info.tls.clientHello,
          let name = hello.serverName, hello.alpnProtocols == ["http/1.1"]
        else { return nil }
        if hello.cipherSuites == [0xc02b], hello.legacyVersion == 0x0303,
          hello.supportedGroups == [23], name == "bench.example.test"
        {
          return .legacyClient
        }
        guard hello.supportedVersions == [0x0304], hello.cipherSuites == [0x1301] else {
          return nil
        }
        return .clientHello(name)
      case .serverHello:
        guard ports.source.port == 443, let hello = info.tls.serverHello else { return nil }
        if hello.negotiatedVersion == 0x0303, hello.cipherSuite == 0xc02b,
          hello.alpnProtocol == "http/1.1"
        {
          return .legacyServer
        }
        guard hello.negotiatedVersion == 0x0304, hello.cipherSuite == 0x1301 else { return nil }
        return .serverHello
      case .certificates:
        let chain = info.tls.certificates
        guard ports.source.port == 443, chain.count == 2,
          chain[0].subject.commonName == "bench.example.test",
          chain[0].subjectAlternativeNames == [.dns("bench.example.test")],
          chain[0].issuer == chain[1].subject, chain[1].isCA == true,
          chain[0].sha256Fingerprint
            == "860f563373a31d6dc7ce23b5db84bb0e28ab7d2cbd939e7fc55e5f461abae117",
          chain[1].sha256Fingerprint
            == "ba36a717d238afa5b210cf3616705f09f505345ef7433758be1bb498c65f4f2a"
        else { return nil }
        return .certificates
      }
    case .ssh(let info):
      let server = ports.source.port == 22
      switch info.discovery {
      case .identification(let banner):
        guard banner.protocolVersion == "2.0" else { return nil }
        return .banner(server: server, software: banner.softwareVersion)
      case .kexInit(let kex):
        guard kex.kexAlgorithms == ["curve25519-sha256"],
          kex.serverHostKeyAlgorithms == ["ssh-ed25519"],
          let cipher = kex.encryptionAlgorithmsClientToServer.first,
          kex.encryptionAlgorithmsClientToServer == [cipher],
          kex.encryptionAlgorithmsServerToClient == [cipher],
          kex.macAlgorithmsClientToServer == ["hmac-sha2-256"],
          kex.macAlgorithmsServerToClient == ["hmac-sha2-256"]
        else { return nil }
        return .kex(server: server, cipher: cipher)
      }
    case .http: return nil
    }
  }
}
