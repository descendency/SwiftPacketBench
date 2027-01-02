import SwiftFlowCore

extension CoverageRules {
  /// NetBIOS, Ident, Finger, BitTorrent, Gnutella and NCP.
  static let peers: [String: Rules] = [
    "netbios-ns": [
      "query.positive": .record { $1.query?.hasPrefix("NB ") == true && $1.status == .ok && $1.details["opcode"].isEmpty },
      "query.several-addresses": .record { $1.dnsAnswers.count > 1 }, "query.group": detail("kind"),
      "query.negative": says(.response, "NXDOMAIN"), "query.repeated": .left(.sequence), "query.unanswered": status(.unanswered),
      "registration.accepted": change("registration", "NOERROR"), "registration.active": change("registration", "YXDOMAIN"),
      "registration.refused": change("registration", "REFUSED"), "registration.delayed": .left(.sequence),
      "refresh.accepted": change("refresh", "NOERROR"), "release.accepted": change("release", "NOERROR"),
      "status.names": request(["names": "NBSTAT"]), "status.hardware": .test { $0.has(detail: "hardware") },
      "status.groups": .record { $1.dnsAnswers.contains { $0.rdata == "WORKGROUP<00>" } }, "node": detail("nodeType"),
    ],
    "netbios-dgm": [
      "datagram": request(["unique": "DATAGRAM", "group": "GROUP_DATAGRAM", "broadcast": "BROADCAST"]),
      "mailslot.browse": says(.detail("mailslot"), "BROWSE"), "mailslot.other": says(.detail("mailslot"), "NETLOGON"),
      "browser": detail("browser"),
    ],
    "netbios-ssn": [
      "session.accepted": says(.response, "accepted"), "session.redirected": says(.response, "redirected"),
      "session.keep-alive": .left(.encoding), "session.unanswered": status(.unanswered),
      "refused.0x80": says(.response, "not listening on"), "refused.0x81": says(.response, "not listening for"),
      "refused.0x82": says(.response, "not present"), "refused.0x83": says(.response, "insufficient"),
      "refused.0x8f": says(.response, "unspecified"), "content.smb": .record { $1.type == "smb" },
    ],
    "ident": [
      "request.single": .test { $0.records.count == 1 }, "request.several": .test { $0.records.count > 1 },
      "request.pipelined": .left(.sequence), "reply.split": .left(.sequence), "reply.user": any(.identUser),
      "reply.none": status(.unanswered), "system": field(.identSystem, ["charset": "US-ASCII"]), "error": response(),
    ],
    "finger": [
      "request.user": any(.fingerUser), "request.list": .test { !$0.has(.fingerUser) && !$0.has(.fingerHost) },
      "request.verbose": detail("option"), "request.forwarded": any(.fingerHost), "request.chain": says(.field(.fingerHost), "@"),
      "reply.user": status(.ok), "reply.list": status(.ok), "reply.nobody": response(["nobody": "no such user"]), "reply.none": status(.unanswered),
      "reply.long": .record { $1.response?.split(separator: " ").first.flatMap { Int($0) } ?? 0 > 100 },
    ],
    "bittorrent": [
      "handshake.accepted": status(.ok), "handshake.unanswered": status(.unanswered), "handshake.other-torrent": says(.response, "other torrent"),
      "message": detail("message"), "extension.version": .test { $0.has(detail: "bittorrent.client") }, "extension": detail("extension"),
      "client.known": any(.bitTorrentClient), "client.unknown": response(["unknown": "accepted"]),
    ],
    "bittorrent-dht": [
      "query": request(), "query.unanswered": status(.unanswered), "query.outstanding": .left(.sequence),
      "reply.nodes": says(.response, "nodes"), "reply.peers": says(.response, "peers"), "reply.error": status(.error),
    ],
    "bittorrent-tracker": [
      "event": detail("event"), "event.none": .record { $1.query?.hasPrefix("ANNOUNCE") == true && $1.details["event"].isEmpty },
      "reply.peers": says(.response, "peers"), "reply.failure": says(.response, "failure: "), "reply.warning": .test { $0.has(detail: "warning") },
      "reply.interval": .test { $0.has(detail: "interval") }, "reply.scrape": says(.response, "torrents"), "reply.unanswered": status(.unanswered),
      "reply.list": .left(.encoding), "reply.compact": .left(.encoding), "reply.ipv6": .left(.encoding), "reply.until-close": .left(.encoding),
      "request.scrape": request(["scrape": "SCRAPE"]), "request.several": .record { $1.details["torrent"].count > 1 },
    ],
    "gnutella": [
      "version": request(), "message": detail("message"), "handshake.accepted": status(.ok), "handshake.refused": says(.response, "503"),
      "handshake.compressed": .test { $0.has(detail: "compression") }, "role": detail("role"),
      "search.found": says(.response, "files"), "search.unanswered": .record { $1.query?.hasPrefix("QUERY") == true && $1.status == .unanswered },
      "search.passed-on": .record { $1.client.port == 6346 }, "search.by-hash": .record { $1.query == "QUERY" },
    ],
    "ncp": [
      "connection.created": request(["created": "CREATE_CONNECTION"]), "connection.destroyed": request(["destroyed": "DESTROY_CONNECTION"]),
      "connection.busy": .left(.sequence), "connection.unanswered": status(.unanswered), "function": request(), "result": response(),
      "result.other": says(.response, "code 0x"),
    ],
  ]

  private static func change(_ operation: String, _ result: String) -> CoverageRule {
    .record { $1.details["opcode"].contains(operation) && $1.response?.hasPrefix(result) == true }
  }
}
