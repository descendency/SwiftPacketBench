import Foundation
import PacketCraft
import SwiftPacket

extension EnterpriseStream {
  /// Verify the intended application unit independently of the encoder.
  func validate(_ flight: Handshake.Flight, session: UInt16) throws {
    let data = flight.bytes
    let reply = flight.server
    let failure = BenchError.transcript
    switch self {
    case .smtp:
      guard let value = SMTPFramer.parse(data) else { throw failure }
      switch value {
      case .command(_, _, let n): guard !reply, n == data.count else { throw failure }
      case .reply(let code, _, _, let n):
        guard reply, code / 100 == 2, n == data.count else { throw failure }
      }
    case .ftp:
      guard let value = FTPFramer.parse(data) else { throw failure }
      switch value {
      case .command(_, _, let n): guard !reply, n == data.count else { throw failure }
      case .reply(let code, _, _, let n):
        guard reply, code / 100 == 2, n == data.count else { throw failure }
      }
    case .imap:
      guard let line = IMAPFramer.parse(data), line.commandOrStatus == (reply ? "OK" : "NOOP"),
        line.bytesConsumed == data.count
      else { throw failure }
    case .pop3:
      guard let value = POP3Framer.parse(data) else { throw failure }
      switch value {
      case .command(let verb, _, let n):
        guard !reply, verb == "QUIT", n == data.count else { throw failure }
      case .response(let ok, _, let n): guard reply, ok, n == data.count else { throw failure }
      }
    case .ldap:
      guard let message = LDAPMessage.parse(data), message.messageID == Int(session % 127 + 1),
        message.operation
          == (reply
            ? .bindResponse(resultCode: 0, matchedDN: "", diagnosticMessage: "")
            : .bindRequest(version: 3, name: "", isSimpleAuth: true))
      else { throw failure }
    case .smb:
      guard let m = SMB2Message.parse(data), m.isResponse == reply, m.command == .echo,
        m.messageID == UInt64(session)
      else { throw failure }
    case .redis:
      guard case .value(let value, let n) = RESPFramer.parse(data), n == data.count,
        reply ? value.stringValue == "PONG" : value.commandArguments == ["PING"]
      else { throw failure }
    case .mysql:
      guard let m = MySQLPacket.parse(data), m.sequenceID == (reply ? 1 : 0),
        m.payload.first == (reply ? 0 : 14), m.bytesConsumed == data.count
      else { throw failure }
    case .postgres:
      guard let message = PostgreSQLFramer.parseMessage(data) else { throw failure }
      switch message {
      case .query(let sql, _): guard !reply, sql.isEmpty else { throw failure }
      case .other(let type, _, _): guard reply, type == 73 || type == 90 else { throw failure }
      default: throw failure
      }
    case .modbus:
      guard let m = ModbusTCPMessage.parse(data), m.transactionID == session, m.unitID == 1,
        m.functionCode == 3, m.data == (reply ? Data([2, 0, 42]) : Data([0, 0, 0, 1]))
      else { throw failure }
    case .bgp:
      guard BGPMessage.parse(data)?.type == .keepalive else { throw failure }
    case .tacacs:
      let (packet, n) = try TACACSPacket.decode(data, secret: Self.tacacsSecret)
      guard n == data.count, packet.kind == (reply ? .authorizationReply : .authorizationRequest),
        packet.session == 0x5b00_0000 + UInt32(session), packet.arguments.count == (reply ? 1 : 4)
      else { throw failure }
    case .ldapSASL:
      let (buffer, n) = try SASLBuffer.decode(data)
      guard n == data.count, case .kerberos(let wrap) = buffer.token, wrap.sequence == UInt64(session),
        let plain = wrap.plaintext, let message = LDAPMessage.parse(plain),
        message.messageID == Int(session % 127 + 1), message.bytesConsumed == plain.count
      else { throw failure }
    case .dfs:
      guard let m = SMB2Message.parse(data), m.isResponse == reply, m.commandRaw == 11,
        m.messageID == UInt64(session)
      else { throw failure }
      if reply {
        let referral = try DFSReferral.decode(Data(data.dropFirst(116)))
        guard referral.entries.map(\.networkAddress) == [1, 2].map({
          "\\files\($0).example.test\\share\(session)"
        }) else { throw failure }
      }
    case .http2:
      let payload = data.starts(with: HTTP2.connectionPreface) ? Data(data.dropFirst(24)) : data
      guard case .frame(let frame, let n) = HTTP2Framer.parseFrame(payload),
        frame.header.type == .settings, frame.header.streamID == 0, n == payload.count
      else { throw failure }
    }
  }
}
