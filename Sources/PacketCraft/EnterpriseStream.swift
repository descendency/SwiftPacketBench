import Foundation

/// Short offline application exchanges. Database and SMB examples represent
/// established application sessions, without login material.
public enum EnterpriseStream: String, CaseIterable, Sendable {
  case smtp, imap, pop3, ftp, ldap, smb, redis, mysql, postgres, http2, modbus, bgp

  public var port: UInt16 {
    switch self {
    case .smtp: 25
    case .imap: 143
    case .pop3: 110
    case .ftp: 21
    case .ldap: 389
    case .smb: 445
    case .redis: 6379
    case .mysql: 3306
    case .postgres: 5432
    case .http2: 8080
    case .modbus: 502
    case .bgp: 179
    }
  }

  public func flights(session: UInt16) -> [Handshake.Flight] {
    typealias Flight = Handshake.Flight
    func line(_ server: Bool, _ text: String) -> Flight {
      Flight(server, Data((text + "\r\n").utf8))
    }
    switch self {
    case .smtp:
      return [
        line(true, "220 mail.example.test ESMTP"), line(false, "EHLO client.example.test"),
        line(true, "250 mail.example.test"), line(false, "QUIT"), line(true, "221 Closing"),
      ]
    case .imap:
      return [
        line(true, "* OK IMAP4 ready"), line(false, "A001 NOOP"), line(true, "A001 OK completed"),
      ]
    case .pop3:
      return [
        line(true, "+OK mail.example.test ready"), line(false, "QUIT"), line(true, "+OK goodbye"),
      ]
    case .ftp:
      return [
        line(true, "220 ftp.example.test ready"), line(false, "NOOP"), line(true, "200 OK"),
        line(false, "QUIT"), line(true, "221 Goodbye"),
      ]
    case .redis:
      return [line(false, "*1\r\n$4\r\nPING"), line(true, "+PONG")]
    case .ldap:
      // Anonymous LDAPv3 bind and successful BindResponse.
      let id = UInt8(session % 127 + 1)
      return [
        Flight(false, Data([48, 12, 2, 1, id, 96, 7, 2, 1, 3, 4, 0, 128, 0])),
        Flight(true, Data([48, 12, 2, 1, id, 97, 7, 10, 1, 0, 4, 0, 4, 0])),
      ]
    case .smb:
      return [false, true].map { reply in
        var frame = Data(repeating: 0, count: 72)
        frame.replaceSubrange(0..<10, with: [0, 0, 0, 68, 254, 83, 77, 66, 64, 0])
        frame[16] = 13
        frame[18] = 1
        frame[20] = reply ? 1 : 0
        frame[28] = UInt8(truncatingIfNeeded: session)
        frame[29] = UInt8(session >> 8)
        frame[68] = 4
        return Flight(reply, frame)
      }
    case .mysql:
      // COM_PING followed by OK.
      return [
        Flight(false, Data([1, 0, 0, 0, 14])),
        Flight(true, Data([7, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0])),
      ]
    case .postgres:
      // Empty simple query, EmptyQueryResponse and ReadyForQuery.
      return [
        Flight(false, Data([81, 0, 0, 0, 5, 0])), Flight(true, Data([73, 0, 0, 0, 4])),
        Flight(true, Data([90, 0, 0, 0, 5, 73])),
      ]
    case .modbus:
      return [
        Flight(false, Data(be(session) + [0, 0, 0, 6, 1, 3, 0, 0, 0, 1])),
        Flight(true, Data(be(session) + [0, 0, 0, 5, 1, 3, 2, 0, 42])),
      ]
    case .bgp:
      let keepalive = Data(repeating: 255, count: 16) + Data([0, 19, 4])
      return [Flight(false, keepalive), Flight(true, keepalive)]
    case .http2:
      let settings = Data([0, 0, 0, 4, 0, 0, 0, 0, 0])
      let ack = Data([0, 0, 0, 4, 1, 0, 0, 0, 0])
      return [
        Flight(false, Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8) + settings),
        Flight(true, settings), Flight(true, ack), Flight(false, ack),
      ]
    }
  }
}
