import Foundation
import PacketCraft

/// Bytes without a known protocol, sized by the profile.
struct OpaqueModel: ProtocolModel {
  let transport: Conversation.Transport
  let name: String
  let port: UInt16 = 40000
  let behaviours: [Behaviour] = []
  let cases = [ProtocolCase("exchange", 1)]

  init(transport: Conversation.Transport = .tcp) {
    self.transport = transport
    name = transport == .tcp ? "opaque" : "opaque-udp"
  }

  func build(_ index: Int, _ out: inout ConversationBuilder) {
    let sizes = [(false, max(1, out.upSize())), (true, out.downSize())]
    for (fromServer, size) in sizes {
      var left = size
      // One datagram has at most 1,200 bytes, as in QUIC.
      let limit = transport == .tcp ? size : 1200
      while left > 0 {
        let content = Content(fill: fromServer ? 0xa5 : 0x5a, count: min(left, limit))
        if fromServer { out.server(content) } else { out.client(content) }
        left -= content.count
      }
    }
  }
}

/// One fixed exchange from PacketCraft. These protocols have no behaviour list yet.
struct SampleModel: ProtocolModel {
  let name: String
  let port: UInt16
  let transport: Conversation.Transport
  /// The analyzer that reports one transaction for each connection.
  var analyzer: String?
  let messages: @Sendable (UInt32) throws -> [(Bool, Data)]

  let behaviours: [Behaviour] = []
  var cases: [ProtocolCase] { [ProtocolCase("sample", 1, ends: transport == .tcp)] }

  func build(_ index: Int, _ out: inout ConversationBuilder) throws {
    for (fromServer, bytes) in try messages(UInt32(out.number(1..<1 << 31))) {
      if fromServer { out.server(Content(bytes)) } else { out.client(Content(bytes)) }
    }
    if let analyzer { out.expect(ExpectedTransaction(analyzer, .ok)) }
  }

  static let all: [SampleModel] = streams + handshakes + datagrams

  private static let streams = EnterpriseStream.allCases.map { stream in
    SampleModel(
      name: stream.rawValue, port: stream.port, transport: .tcp,
      analyzer: stream == .redis ? "redis" : nil
    ) { session in
      try stream.flights(session: UInt16(session & 0x7fff)).map { ($0.server, $0.bytes) }
    }
  }

  private static let handshakes = [
    ("tls", Handshake.tls), ("https12", .https12), ("https13", .https13), ("ssh", .ssh),
    ("ssh-session", .sshSession),
  ].map { name, handshake in
    SampleModel(
      name: name, port: handshake.port, transport: .tcp, analyzer: handshake.port == 22 ? "ssh" : "tls"
    ) { session in
      try handshake.flights(session: session).map { ($0.server, $0.bytes) }
    }
  }

  private static let datagrams = [
    SampleModel(name: "ntp", port: 123, transport: .udp) { session in
      let time = UInt64(session) << 32
      func bytes(_ value: UInt64) -> [UInt8] { (0..<8).map { UInt8(truncatingIfNeeded: value >> (56 - 8 * $0)) } }
      // A stratum 1 server that answers after 4 ms.
      let reply =
        [0x24, 1, 6, 0xec] + Array(repeating: UInt8(0), count: 8) + Array("GPS\0".utf8) + bytes(time)
        + bytes(time) + bytes(time + 0x0100_0000) + bytes(time + 0x0110_0000)
      return [(false, try Datagram.ntp(transmitTimestamp: time).bytes()), (true, Data(reply))]
    },
    SampleModel(name: "syslog", port: 514, transport: .udp) { session in
      [(false, try Datagram.syslog(priority: 134, message: "event \(session)").bytes())]
    },
    SampleModel(name: "sip", port: 5060, transport: .udp) { session in
      let request = try Datagram.sipOptions(id: session).bytes()
      // The answer repeats the fields that identify the transaction (RFC 3261 section 8.2.6).
      let kept = String(decoding: request, as: UTF8.self).components(separatedBy: "\r\n").filter { line in
        ["Via:", "From:", "Call-ID:", "CSeq:"].contains { line.hasPrefix($0) }
      }
      let reply =
        ["SIP/2.0 200 OK"] + kept
        + ["To: <sip:service@example.test>;tag=server", "Allow: INVITE, ACK, BYE, OPTIONS", "Content-Length: 0", "", ""]
      return [(false, request), (true, Data(reply.joined(separator: "\r\n").utf8))]
    },
  ]
}
