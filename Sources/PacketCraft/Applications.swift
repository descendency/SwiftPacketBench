import Foundation

/// UDP messages with their standard service ports.
public enum Datagram: Sendable {
  case custom(any DatagramFixture)
  case dns(DNSQuery)
  case ntp(transmitTimestamp: UInt64)
  case syslog(priority: UInt8, message: String)
  case sipOptions(id: UInt32)

  public var port: UInt16 {
    switch self {
    case .custom(let fixture): return fixture.port
    case .dns: return 53
    case .ntp: return 123
    case .syslog: return 514
    case .sipOptions: return 5060
    }
  }

  public func bytes(clientPort: UInt16? = nil) throws -> Data {
    switch self {
    case .custom(let fixture): return try fixture.request(clientPort: clientPort)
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

/// Offline application extension point. Supply the complete application bytes.
/// The scenario builder adds transport headers and checksums in both directions.
public protocol DatagramFixture: Sendable {
  var port: UInt16 { get }
  func request(clientPort: UInt16?) throws -> Data
  func response(clientPort: UInt16?) throws -> Data?
}

extension DatagramFixture {
  public func response(clientPort: UInt16?) throws -> Data? { nil }
}

/// One NetFlow v5 UDP export containing a single TCP flow record.
public struct FlowExport: DatagramFixture {
  public let port: UInt16 = 2055
  public var sequence: UInt32
  public var packets: UInt32
  public var octets: UInt32

  public init(sequence: UInt32, packets: UInt32 = 10, octets: UInt32 = 4096) {
    self.sequence = sequence
    self.packets = packets
    self.octets = octets
  }

  public func request(clientPort: UInt16?) throws -> Data {
    var data = Data([0, 5, 0, 1])
    for word: UInt32 in [60_000, 1_700_000_000, 0, sequence, 0] {
      data.append(contentsOf: be(word))
    }
    data.append(contentsOf: [192, 0, 2, 7, 198, 51, 100, 2, 0, 0, 0, 0, 0, 1, 0, 2])
    for word: UInt32 in [packets, octets, 55_000, 59_000] { data.append(contentsOf: be(word)) }
    data.append(contentsOf: [0xc0, 0, 1, 187, 0, 0x1b, 6, 0, 0, 0, 0, 0, 24, 24, 0, 0])
    return data
  }
}

/// sFlow v5 counter sample with one generic interface counter record.
public struct InterfaceSample: DatagramFixture {
  public let port: UInt16 = 6343
  public let sequence: UInt32
  public init(sequence: UInt32) { self.sequence = sequence }

  public func request(clientPort: UInt16?) throws -> Data {
    var data = Data()
    func words(_ values: [UInt32]) {
      for value in values { data.append(contentsOf: be(value)) }
    }
    let n = sequence &+ 1
    words([5, 1, 0xc000_0201, 0, sequence, n &* 1000, 1])
    words([2, 108, sequence, 1, 1, 1, 88])
    words([1, 6, 0, 1_000_000_000, 1, 3])
    data.append(contentsOf: be(UInt64(n) * 4096))
    words([n &* 4, 0, 0, 0, 0, 0])
    data.append(contentsOf: be(UInt64(n) * 2048))
    words([n &* 2, 0, 0, 0, 0, 0])
    return data
  }
}
