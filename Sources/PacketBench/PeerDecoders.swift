import Foundation
import SwiftPacket

extension DecoderBenchmark {
  /// Decoders for NetBIOS, Ident, Finger, BitTorrent, Gnutella and NCP.
  static let peers: [String: Decoder] = [
    "netbios-ns": datagrams { bytes in
      guard let message = Packet.decode(bytes, startingAt: .dns, using: .standard).layer(DNS.self) else { return false }
      for question in message.questions { keep(NetBIOSName(encoded: question.name)) }
      for record in message.answers + message.additionals {
        keep(NetBIOSName(encoded: record.name))
        keep(NetBIOSRecord(record))
      }
      return true
    },
    "netbios-dgm": datagrams { bytes in
      guard let datagram = NetBIOSDatagram.parse(bytes) else { return false }
      if let message = MailslotMessage.parse(datagram.content) { keep(BrowserMessage(message.data)) }
      return true
    },
    "netbios-ssn": message { bytes, _ in
      guard case .message(let message, let count) = NetBIOSSessionMessage.parse(bytes) else { return nil }
      guard case .message(let length) = message else { return count }
      return bytes.count >= count + length ? count + length : nil
    },
    "ident": message { bytes, fromServer in
      guard let (line, count) = line(bytes) else { return nil }
      if fromServer { keep(IdentReply.parse(line)) } else { keep(IdentRequest.parse(line)) }
      return count
    },
    // An answer is text without a form.
    "finger": message { bytes, fromServer in
      guard !fromServer, let (line, count) = line(bytes) else { return nil }
      keep(FingerRequest(line))
      return count
    },
    "bittorrent": message { bytes, _ in
      if BitTorrentHandshake.looksLikeHandshake(bytes) {
        guard let handshake = BitTorrentHandshake.parse(bytes) else { return nil }
        keep(handshake)
        return BitTorrentHandshake.size
      }
      guard let message = BitTorrentMessage(bytes), bytes.count >= 4 + message.length else { return nil }
      if message.type == 20, message.length > 2 { keep(Bencode.parse(Data(bytes.dropFirst(6).prefix(message.length - 2)))) }
      return 4 + message.length
    },
    "bittorrent-dht": datagrams { bytes in
      guard let message = BitTorrentDHTMessage.parse(bytes) else { return false }
      keep(message)
      return true
    },
    "bittorrent-tracker": message { bytes, fromServer in
      guard let end = bytes.range(of: Data("\r\n\r\n".utf8)) else { return nil }
      if fromServer {
        guard let reply = BitTorrentTrackerReply(Data(bytes[end.upperBound...])) else { return nil }
        keep(reply)
        return bytes.count
      }
      let target = String(decoding: bytes.prefix { $0 != 0x0D }, as: UTF8.self).split(separator: " ").dropFirst().first ?? ""
      keep(BitTorrentAnnounce.parse(String(target)))
      return end.upperBound - bytes.startIndex
    },
    "gnutella": message { bytes, _ in
      if GnutellaHandshake.looksLikeHandshake(bytes) {
        guard case .handshake(let handshake) = GnutellaHandshake.parse(bytes) else { return nil }
        return handshake.bytesConsumed
      }
      // Some connections are compressed from here on.
      if bytes.starts(with: [0x78, 0x01]), let plain = Inflate.expand(bytes, .zlib, maximumLength: 1 << 20) {
        keep(GnutellaMessage.parse(plain))
        return bytes.count
      }
      guard case .message(let message) = GnutellaMessage.parse(bytes) else { return nil }
      return message.bytesConsumed
    },
    "ncp": message { bytes, _ in
      guard case .message(_, let length) = NCPMessage.parse(bytes), bytes.count >= length else { return nil }
      return length
    },
  ]

  private static func datagrams(_ read: @escaping @Sendable (Data) -> Bool) -> Decoder {
    Decoder(input: .datagrams) { _ in
      { tally in
        { bytes, _ in
          if read(bytes) { tally.messages += 1 }
          return .took(bytes.count)
        }
      }
    }
  }

  private static func line(_ bytes: Data) -> (text: String, count: Int)? {
    guard let end = bytes.firstIndex(of: 0x0A) else { return nil }
    return (String(decoding: bytes[..<end], as: UTF8.self).trimmingCharacters(in: .newlines), end - bytes.startIndex + 1)
  }
}
