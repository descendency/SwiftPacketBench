import Foundation

extension Datagram {
  /// Matching server message for a benchmark request. UDP syslog is one-way.
  public func response(clientPort: UInt16? = nil, dnsAddress: String? = nil) throws -> Data? {
    switch self {
    case .custom(let fixture): return try fixture.response(clientPort: clientPort)
    case .dns(let query):
      var data = try query.bytes()
      data[2] = 0x81
      data[3] = 0x80
      let address: [UInt8]
      switch query.type {
      case 1: address = try octets(dnsAddress ?? "192.0.2.42")
      case 28: address = try IP6.address(dnsAddress ?? "2001:db8::2a")
      default: return data  // NOERROR, no data for this type
      }
      data[7] = 1
      data.append(
        contentsOf: [0xc0, 12] + be(query.type) + [0, 1, 0, 0, 0, 60, 0, UInt8(address.count)])
      data.append(contentsOf: address)
      return data
    case .ntp(let time):
      var data = Data([0x24, 1, 6, 0xec, 0, 0, 0, 0, 0, 0, 0, 1, 71, 80, 83, 0])
      for stamp in [time &- (1 << 32), time, time &+ 0x1000000, time &+ 0x1100000] {
        data.append(contentsOf: be(stamp))
      }
      return data
    case .sipOptions(let id):
      let port = clientPort.map { ":\($0)" } ?? ""
      let lines = [
        "SIP/2.0 200 OK",
        "Via: SIP/2.0/UDP bench.example\(port);branch=z9hG4bK-\(id)",
        "From: <sip:bench@example.test>;tag=\(id)",
        "To: <sip:service@example.test>;tag=server-\(id)",
        "Call-ID: \(id)@bench.example", "CSeq: 1 OPTIONS",
        "Allow: OPTIONS", "Content-Length: 0", "", "",
      ]
      return Data(lines.joined(separator: "\r\n").utf8)
    case .syslog: return nil
    }
  }
}

/// Offline fixtures only. All keys and random fields are deterministic and public.
public enum Handshake: Sendable {
  case tls, ssh, https12, https13, sshSession

  public struct Flight: Sendable {
    public let server: Bool
    public let bytes: Data
    init(_ server: Bool, _ bytes: Data) {
      self.server = server
      self.bytes = bytes
    }
  }

  public var port: UInt16 { self == .ssh || self == .sshSession ? 22 : 443 }

  public func flights(session: UInt32) throws -> [Flight] {
    switch self {
    case .tls: return try TLSFixture.make(session)
    case .https12: return try TLS12Fixture.make(session)
    case .https13: return try TLSFixture.make(session, https: true)
    case .ssh: return try SSHFixture.make(session)
    case .sshSession: return try SSHFixture.make(session, channel: true)
    }
  }
}
