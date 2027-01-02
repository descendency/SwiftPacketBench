import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for NetBIOS, Ident, Finger, BitTorrent, Gnutella and NCP.
  static let peers: [String: Check] = [
    "netbios-ns": Check(
      scope: [
        "query.positive", "query.negative", "query.several-addresses", "query.group", "registration", "refresh", "release", "status", "node",
      ],
      observe: names),
    "netbios-dgm": Check(scope: ["datagram", "mailslot", "browser"], observe: announcements),
    "netbios-ssn": Check(
      scope: ["session.accepted", "session.redirected", "session.keep-alive", "refused", "content"], observe: sessions),
    "ident": Check(
      scope: ["reply.user", "system", "error"],
      observe: { flow, _ in
        var shown = Set<String>()
        for line in lines(flow.server) {
          switch IdentReply.parse(line)?.answer {
          case .user(_, let system):
            shown.insert("reply.user")
            shown.insert(system.contains(",") ? "system.charset" : "system.\(system)")
          case .error(let error): shown.insert("error.\(error)")
          case nil: break
          }
        }
        return shown
      }),
    "finger": Check(
      scope: ["request"],
      observe: { flow, _ in
        guard let line = lines(flow.client).first else { return [] }
        let request = FingerRequest(line)
        var shown = Set<String>()
        if request.isVerbose { shown.insert("request.verbose") }
        if !request.hosts.isEmpty { shown.insert("request.forwarded") }
        if request.hosts.count > 1 { shown.insert("request.chain") }
        if request.hosts.isEmpty { shown.insert(request.user.isEmpty ? "request.list" : "request.user") }
        return shown
      }),
    "bittorrent": Check(scope: ["message", "extension", "client"], observe: peerMessages),
    "bittorrent-dht": Check(
      scope: ["query.ping", "query.find_node", "query.get_peers", "query.announce_peer", "reply"],
      observe: { flow, _ in
        var shown = Set<String>()
        for datagram in flow.datagrams {
          switch BitTorrentDHTMessage.parse(Data(datagram.layer.layerContents + datagram.layer.layerPayload))?.body {
          case .query(let name, _): shown.insert("query.\(name)")
          case .reply(let nodes, let peers):
            if nodes > 0 { shown.insert("reply.nodes") }
            if peers > 0 { shown.insert("reply.peers") }
          case .error: shown.insert("reply.error")
          case nil: break
          }
        }
        return shown
      }),
    "bittorrent-tracker": Check(
      scope: [
        "event", "request", "reply.peers", "reply.failure", "reply.list", "reply.interval", "reply.compact", "reply.ipv6", "reply.warning",
        "reply.scrape",
      ],
      observe: trackers),
    "gnutella": Check(scope: ["version", "handshake", "role", "message"], observe: gnutella),
    "ncp": Check(scope: ["connection.created", "connection.destroyed", "connection.busy", "function", "result"], observe: fileServer),
  ]

  private static func lines(_ data: Data) -> [String] {
    String(decoding: data, as: UTF8.self).components(separatedBy: "\r\n").dropLast()
  }

  private static func names(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    var asked = ""
    for datagram in flow.datagrams {
      guard let message = datagram.layer as? DNS else { continue }
      guard datagram.fromServer else {
        asked = NetBIOSRecord.operation(message.opcode)
        // The address of the host that asks.
        if let record = message.additionals.first, case .addresses(let addresses)? = NetBIOSRecord(record) {
          shown.formUnion(addresses.map { "node.\($0.nodeType)" })
        }
        continue
      }
      if message.opcode == 7 { shown.insert("registration.delayed") }
      if message.opcode == 7 { continue }
      if asked == "query", message.responseCode == 3 { shown.insert("query.negative") }
      if asked != "query" { shown.insert("\(asked).\([0: "accepted", 5: "refused", 6: "active"][message.responseCode] ?? "other")") }
      for record in message.answers where NetBIOSName(encoded: record.name) != nil {
        switch NetBIOSRecord(record) {
        case .addresses(let addresses)? where asked == "query" && !addresses.isEmpty:
          shown.insert("query.positive")
          if addresses.count > 1 { shown.insert("query.several-addresses") }
          if addresses.contains(where: \.isGroup) { shown.insert("query.group") }
          shown.formUnion(addresses.map { "node.\($0.nodeType)" })
        case .status(let names, let hardware)?:
          if !names.isEmpty { shown.insert("status.names") }
          if names.contains(where: \.isGroup) { shown.insert("status.groups") }
          if hardware != nil { shown.insert("status.hardware") }
        default: break
        }
      }
    }
    return shown
  }

  private static func announcements(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    for (_, layer) in flow.datagrams {
      guard let datagram = NetBIOSDatagram.parse(Data(layer.layerContents + layer.layerPayload)), datagram.source != nil,
        datagram.destination != nil
      else { continue }
      let kinds: [NetBIOSDatagram.Kind: String] = [.directUnique: "unique", .directGroup: "group", .broadcast: "broadcast", .error: "error"]
      if let kind = kinds[datagram.kind] { shown.insert("datagram.\(kind)") }
      guard let message = MailslotMessage.parse(datagram.content) else { continue }
      guard message.name == "\\MAILSLOT\\BROWSE" else {
        shown.insert("mailslot.other")
        continue
      }
      shown.insert("mailslot.browse")
      if let browser = BrowserMessage(message.data) { shown.insert("browser.\(browser.kind)") }
    }
    return shown
  }

  private static func sessions(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    for stream in [flow.client, flow.server] {
      var rest = stream
      while case .message(let message, let count) = NetBIOSSessionMessage.parse(rest) {
        rest = rest.dropFirst(count)
        switch message {
        case .accepted: shown.insert("session.accepted")
        case .redirected: shown.insert("session.redirected")
        case .keepAlive: shown.insert("session.keep-alive")
        case .refused(let code): shown.insert("refused.0x\(String(code, radix: 16))")
        case .message(let length):
          if SMB2Message.looksLikeSMB2(Data([0, 0, 0, 64]) + rest.prefix(64)) { shown.insert("content.smb") }
          rest = rest.dropFirst(length)
        case .request: break
        }
      }
    }
    return shown
  }

  private static func peerMessages(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    for stream in [flow.client, flow.server] {
      guard let handshake = BitTorrentHandshake.parse(stream) else { continue }
      shown.insert(handshake.client == nil ? "client.unknown" : "client.known")
      var rest = stream.dropFirst(BitTorrentHandshake.size)
      while let message = BitTorrentMessage(rest), rest.count >= 4 + message.length {
        shown.insert("message.\(message.name)")
        if message.type == 20, let (value, _) = Bencode.parse(Data(rest.dropFirst(6).prefix(message.length - 2))) {
          if value["v"]?.text != nil { shown.insert("extension.version") }
          if case .dictionary(let names)? = value["m"] { shown.formUnion(names.keys.map { "extension.\($0)" }) }
        }
        rest = rest.dropFirst(4 + message.length)
      }
    }
    return shown
  }

  private static func trackers(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    guard let request = lines(flow.client).first?.split(separator: " ").dropFirst().first,
      let announce = BitTorrentAnnounce.parse(String(request))
    else { return [] }
    var shown: Set<String> = announce.isScrape ? ["request.scrape"] : ["event.\(announce.event ?? "none")"]
    if announce.infoHashes.count > 1 { shown.insert("request.several") }
    guard let end = flow.server.range(of: Data("\r\n\r\n".utf8)) else { return shown }
    let body = Data(flow.server[end.upperBound...])
    guard let reply = BitTorrentTrackerReply(body), let (value, _) = Bencode.parse(body) else { return shown }
    if reply.peerCount > 0 { shown.insert("reply.peers") }
    if reply.failure != nil { shown.insert("reply.failure") }
    if reply.warning != nil { shown.insert("reply.warning") }
    if reply.interval != nil { shown.insert("reply.interval") }
    if reply.torrentCount > 0 { shown.insert("reply.scrape") }
    if value["peers"]?.items != nil { shown.insert("reply.list") }
    if value["peers"]?.data?.isEmpty == false { shown.insert("reply.compact") }
    if value["peers6"]?.data != nil { shown.insert("reply.ipv6") }
    return shown
  }

  private static func gnutella(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    for (isClient, stream) in [(true, flow.client), (false, flow.server)] {
      var (rest, isCompressed) = (stream, false)
      while GnutellaHandshake.looksLikeHandshake(rest), case .handshake(let handshake) = GnutellaHandshake.parse(rest) {
        rest = rest.dropFirst(handshake.bytesConsumed)
        if let status = handshake.status {
          if !isClient { shown.insert(status == 200 ? "handshake.accepted" : "handshake.refused") }
        } else {
          shown.insert("version.\(handshake.version ?? "")")
          if let role = handshake.header("X-Ultrapeer") { shown.insert(role == "True" ? "role.ultrapeer" : "role.leaf") }
        }
        if handshake.header("Content-Encoding") == "deflate" { isCompressed = true }
      }
      if isCompressed {
        if Inflate.expand(rest, .zlib, maximumLength: 1 << 20) != nil { shown.insert("handshake.compressed") }
        // The truth does not name what is inside.
        continue
      }
      while case .message(let message) = GnutellaMessage.parse(rest) {
        shown.insert("message.\(message.kind)")
        rest = rest.dropFirst(message.bytesConsumed)
      }
    }
    return shown
  }

  private static func fileServer(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    var functions: [UInt8: String] = [:]
    for stream in [flow.client, flow.server] {
      var rest = stream
      while case .message(let message, let length) = NCPMessage.parse(rest) {
        rest = rest.dropFirst(length)
        switch message.body {
        case .request(let function, let part): functions[message.sequence] = NCPMessage.name(ofFunction: function, part)
        case .createConnection: shown.insert("connection.created")
        case .destroyConnection: shown.insert("connection.destroyed")
        case .busy: shown.insert("connection.busy")
        case .reply(0, _): if let name = functions[message.sequence] { shown.insert("function.\(name)") }
        case .reply(let code, _): shown.insert("result.\(NCPMessage.meaning(ofCode: code) ?? "other")")
        case .other: break
        }
      }
    }
    return shown
  }
}
