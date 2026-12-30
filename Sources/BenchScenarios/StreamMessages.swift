import Foundation
import PacketCraft
import SwiftPacket

/// Explicit framing avoids guessing an application from an ephemeral port.
public enum StreamFormat: String, CaseIterable, Sendable {
  case dns, mqtt, smtp, ftp, pop3, imap, redis, mysql, postgres, modbus, ldap, bgp, smb, http2

  fileprivate func next(_ bytes: Data) throws -> (Int, String) {
    switch self {
    case .dns:
      if case .message(let message, let n) = try DNSTCPFramer.parse(bytes) {
        return (n, "id=\(message.id) response=\(message.isResponse)")
      }
    case .smtp:
      if let line = SMTPFramer.parse(bytes) {
        switch line {
        case .command(_, _, let n): return (n, "command")
        case .reply(let code, _, _, let n): return (n, "reply=\(code)")
        }
      }
    case .ftp:
      if let line = FTPFramer.parse(bytes) {
        switch line {
        case .command(_, _, let n): return (n, "command")
        case .reply(let code, _, _, let n): return (n, "reply=\(code)")
        }
      }
    case .pop3:
      if let line = POP3Framer.parse(bytes) {
        switch line {
        case .command(_, _, let n): return (n, "command")
        case .response(let ok, _, let n): return (n, "success=\(ok)")
        }
      }
    case .imap:
      if let line = IMAPFramer.parse(bytes) {
        return (line.bytesConsumed, line.isUntagged ? "untagged" : "tagged")
      }
    case .redis:
      if case .value(_, let n) = RESPFramer.parse(bytes) { return (n, "RESP") }
    case .mysql:
      if let frame = MySQLPacket.parse(bytes) {
        return (frame.bytesConsumed, "sequence=\(frame.sequenceID)")
      }
    case .postgres:
      if let message = PostgreSQLFramer.parseMessage(bytes), let tag = bytes.first {
        return (message.bytesConsumed, "type=\(tag)")
      }
    case .modbus:
      if let message = ModbusTCPMessage.parse(bytes) {
        return (
          message.bytesConsumed, "id=\(message.transactionID) function=\(message.functionCode)"
        )
      }
    case .ldap:
      if let message = LDAPMessage.parse(bytes) {
        return (message.bytesConsumed, "id=\(message.messageID)")
      }
    case .bgp:
      if let message = BGPMessage.parse(bytes) {
        return (message.bytesConsumed, "type=\(message.type)")
      }
    case .smb:
      if bytes.count >= 4, bytes.first == 0 {
        let length = 4 + bytes.prefix(4).reduce(0) { $0 * 256 + Int($1) }
        if bytes.count >= length, let message = SMB2Message.parse(Data(bytes.prefix(length))) {
          return (length, "id=\(message.messageID) command=\(message.commandRaw)")
        }
      }
    case .http2:
      if bytes.starts(with: HTTP2.connectionPreface) {
        return (HTTP2.connectionPreface.count, "preface")
      }
      if case .frame(let frame, let n) = HTTP2Framer.parseFrame(bytes) {
        return (n, "stream=\(frame.header.streamID) type=\(frame.header.type.rawValue)")
      }
    case .mqtt: break
    }
    throw CraftError.invalidFixture
  }
}

extension PacketList {
  public struct StreamMessage: Encodable, Sendable {
    public let reverse: Bool
    public let offset: Int
    public let length: Int
    public let summary: String
  }

  /// Offsets are relative to the first delivered byte in each half-stream.
  /// A missing byte, malformed frame or repeated half-stream fails the operation.
  public func messages(at index: Int, as format: StreamFormat) throws -> [StreamMessage] {
    guard let chunks = follow(index) else { throw CraftError.invalidFixture }
    var result = [StreamMessage]()
    for direction in [false, true] {
      var stream = Data()
      var ended = false
      for chunk in chunks where chunk.reverse == direction {
        guard !ended, chunk.gap == 0 else { throw CraftError.invalidFixture }
        stream.append(chunk.data)
        ended = chunk.end
      }
      var offset = 0
      func add(_ n: Int, _ summary: String) throws {
        guard n > 0, n <= stream.count - offset else { throw CraftError.invalidFixture }
        result.append(
          StreamMessage(reverse: direction, offset: offset, length: n, summary: summary))
        offset += n
      }
      if format == .mqtt && !stream.isEmpty {
        for frame in try MQTTFrames(wire: stream).frames {
          try add(MQTTFrames([frame]).encoded().count, "type=\(frame.type) flags=\(frame.flags)")
        }
      } else {
        while offset < stream.count {
          let (n, summary) = try format.next(stream.dropFirst(offset))
          try add(n, summary)
        }
      }
    }
    return result
  }
}
