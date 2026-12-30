import Foundation

/// UDP messages with their standard service ports.
public enum Datagram: Sendable {
  case dns(DNSQuery)
  case ntp(transmitTimestamp: UInt64)
  case syslog(priority: UInt8, message: String)
  case sipOptions(id: UInt32)

  public var port: UInt16 {
    switch self {
    case .dns: return 53
    case .ntp: return 123
    case .syslog: return 514
    case .sipOptions: return 5060
    }
  }

  public func bytes(clientPort: UInt16? = nil) throws -> Data {
    switch self {
    case .dns(let query): return try query.bytes()
    case .ntp(let time):
      return Data([0x23, 0, 6, 0xec] + Array(repeating: UInt8(0), count: 36) + be(time))
    case .syslog(let priority, let message):
      guard priority <= 191 else { throw CraftError.invalidPriority }
      return Data("<\(priority)>1 - bench.example packetbench - - - \(message)".utf8)
    case .sipOptions(let id):
      let port = clientPort.map { ":\($0)" } ?? ""
      let lines = [
        "OPTIONS sip:service@example.test SIP/2.0",
        "Via: SIP/2.0/UDP bench.example\(port);branch=z9hG4bK-\(id)",
        "Max-Forwards: 70",
        "From: <sip:bench@example.test>;tag=\(id)",
        "To: <sip:service@example.test>",
        "Call-ID: \(id)@bench.example",
        "CSeq: 1 OPTIONS",
        "Content-Length: 0", "", "",
      ]
      return Data(lines.joined(separator: "\r\n").utf8)
    }
  }
}
