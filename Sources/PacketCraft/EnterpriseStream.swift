import Foundation

/// Short offline application exchanges. Database and SMB examples represent
/// established application sessions, without login material.
public enum EnterpriseStream: String, CaseIterable, Sendable {
  case smtp, imap, pop3, ftp, ldap, smb, redis, mysql, postgres, http2, modbus, bgp
  case tacacs, ldapSASL, dfs

  /// The shared secret of the generated TACACS+ packets. It protects nothing.
  public static let tacacsSecret = Data("swiftpacketbench".utf8)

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
    case .tacacs: 49
    case .ldapSASL: 389
    case .dfs: 445
    }
  }

  public func flights(session: UInt16) throws -> [Handshake.Flight] {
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
    case .tacacs:
      // A network device asks whether an operator may run a command.
      let id = 0x5b00_0000 + UInt32(session)
      let request = TACACSPacket(
        .authorizationRequest, sequence: 1, session: id,
        values: ["authen_method": 6, "priv_lvl": 1, "authen_type": 1, "authen_service": 1],
        texts: [
          "user": Data("operator\(session % 100)".utf8), "port": Data("tty10".utf8),
          "rem_addr": Data("192.0.2.\(session % 250 + 1)".utf8),
        ],
        arguments: ["service=shell", "cmd=show", "cmd-arg=version", "cmd-arg=<cr>"].map { Data($0.utf8) })
      let reply = TACACSPacket(
        .authorizationReply, sequence: 2, session: id, values: ["status": 1],
        arguments: [Data("priv-lvl=15".utf8)])
      return [
        Flight(false, try request.encode(secret: Self.tacacsSecret)),
        Flight(true, try reply.encode(secret: Self.tacacsSecret)),
      ]
    case .ldapSASL:
      // Integrity-only Kerberos wrap tokens around a root search and its result.
      // The checksums are filler because no session key exists.
      let id = UInt8(session % 127 + 1)
      let filter = Data([0x87, 11]) + Data("objectClass".utf8)
      let search = Data([4, 0, 10, 1, 0, 10, 1, 0, 2, 1, 0, 2, 1, 0, 1, 1, 0]) + filter + Data([48, 0])
      let query = Data([2, 1, id, 0x63, UInt8(search.count)]) + search
      let wrap = { (data: Data, reply: Bool) in
        // Windows rotates the checksum to the front of the body.
        SASLBuffer(
          .kerberos(
            .init(
              plaintext: data, checksum: Data(repeating: id, count: 12), sequence: UInt64(session),
              flags: reply ? 5 : 4, rotation: reply ? 12 : 0)))
      }
      return [
        Flight(false, try wrap(Data([48, UInt8(query.count)]) + query, false).encode()),
        Flight(true, try wrap(Data([48, 12, 2, 1, id, 0x65, 7, 10, 1, 0, 4, 0, 4, 0]), true).encode()),
      ]
    case .dfs:
      return [Flight(false, Self.referralRequest(session)), Flight(true, try Self.referralReply(session))]
    case .http2:
      let settings = Data([0, 0, 0, 4, 0, 0, 0, 0, 0])
      let ack = Data([0, 0, 0, 4, 1, 0, 0, 0, 0])
      return [
        Flight(false, Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8) + settings),
        Flight(true, settings), Flight(true, ack), Flight(false, ack),
      ]
    }
  }

  private static func smbControl(_ session: UInt16, reply: Bool, _ body: Data) -> Data {
    var header = Data(count: 64)
    header.replaceSubrange(0..<6, with: [254, 83, 77, 66, 64, 0])
    header[12] = 11
    header[14] = 1
    header[16] = reply ? 1 : 0
    header.replaceSubrange(24..<26, with: le(session))
    return Data(be(UInt32(64 + body.count))) + header + body
  }

  /// FSCTL_DFS_GET_REFERRALS for a domain namespace, asking for version 4.
  private static func referralRequest(_ session: UInt16) -> Data {
    let path = "\\example.test\\share\(session)".utf16.reduce(into: Data()) { $0 += le($1) }
    let input = le(UInt16(4)) + path + Data(count: 2)
    var body = le(UInt16(57)) + Data(count: 2) + le(DFSReferral.controlCode)
    body += Data(repeating: 255, count: 16) + le(UInt32(120)) + le(UInt32(input.count))
    body += Data(count: 12) + le(UInt32(8192)) + le(UInt32(1)) + Data(count: 4)
    return smbControl(session, reply: false, body + input)
  }

  private static func referralReply(_ session: UInt16) throws -> Data {
    let path = "\\example.test\\share\(session)"
    var referral = DFSReferral(
      ["files1", "files2"].enumerated().map { index, host in
        var entry = DFSReferral.Entry(version: 4)
        entry.flags = index == 0 ? 4 : 0
        entry.timeToLive = 300
        entry.path = path
        entry.networkAddress = "\\\(host).example.test\\share\(session)"
        return entry
      })
    referral.pathConsumed = UInt16(path.utf16.count * 2)
    referral.flags = 2
    let output = try referral.encode()
    var body = le(UInt16(49)) + Data(count: 2) + le(DFSReferral.controlCode)
    body += Data(repeating: 255, count: 16) + le(UInt32(112)) + Data(count: 4)
    body += le(UInt32(112)) + le(UInt32(output.count)) + Data(count: 8)
    return smbControl(session, reply: true, body + output)
  }
}
