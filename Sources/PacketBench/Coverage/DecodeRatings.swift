/// What SwiftPacket's parsers expose of the behaviours that ``DecodeCoverage`` does not measure
/// yet, judged by reading them. A full name such as `flag.AD` goes before its group `flag`.
/// Update an entry when a parser learns more, or better, add a check to ``DecodeCoverage``.
enum DecodeRatings {
  enum Rating: String { case typed, raw, missing, notDecoding }

  static func rating(_ behaviour: String, of model: String) -> Rating {
    let model = sameParser[model] ?? model
    let group = String(behaviour.prefix { $0 != "." })
    return table[model]?[behaviour] ?? table[model]?[group] ?? .missing
  }

  private static let sameParser = [
    "dns-tcp": "dns", "kerberos-udp": "kerberos", "h2": "http2", "sip-tcp": "sip", "syslog-tcp": "syslog",
  ]

  private static let table: [String: [String: Rating]] = source.mapValues { lines in
    var result: [String: Rating] = [:]
    for (rating, names) in lines { for name in names.split(separator: " ") { result[String(name)] = rating } }
    return result
  }

  private static let source: [String: [(Rating, String)]] = [
    "bgp": [
      (.notDecoding,
        "session"),
    ],
    "coap": [
      (.notDecoding,
        "message"),
    ],
    "dhcp": [
      (.notDecoding,
        "exchange"),
    ],
    "dns": [
      (.notDecoding,
        "query"),
    ],
    "ftp": [
      (.typed,
        "code command login name reply session.starttls transfer type"),
      (.raw,
        "data"),
      (.notDecoding,
        "session"),
    ],
    "http": [
      (.typed,
        "body chunk conditional connection cors expect method negotiation range.single status target "
        + "version"),
      (.raw,
        "auth coding cookies events form range"),
    ],
    "http2": [
      (.notDecoding,
        "connection.dropped"),
    ],
    "imap": [
      (.typed,
        "command result untagged session.starttls"),
      (.raw,
        "auth code extension fetch"),
      (.notDecoding,
        "session"),
    ],
    "kerberos": [
      (.notDecoding,
        "stream datagram"),
    ],
    "ldap": [
      (.notDecoding,
        "session"),
    ],
    "modbus": [
      (.notDecoding,
        "session"),
    ],
    "ntp": [
      (.notDecoding,
        "poll"),
    ],
    "pop3": [
      (.typed,
        "command result session.starttls"),
      (.raw,
        "auth code list uidl"),
      (.notDecoding,
        "mailbox message quit session"),
    ],
    "quic": [
      (.notDecoding,
        "handshake.unanswered loss close.idle"),
    ],
    "redis": [
      (.typed,
        "command error pubsub request type.array type.boolean type.bulk-string type.double type.error "
        + "type.integer type.null type.null-array type.null-bulk-string type.simple-string"),
      (.missing,
        "request.inline"),
      (.notDecoding,
        "session"),
    ],
    "sip": [
      (.raw,
        "auth content event registration"),
      (.notDecoding,
        "call transaction"),
    ],
    "smb": [
      (.notDecoding,
        "session"),
    ],
    "smtp": [
      (.typed,
        "auth.cancelled auth.challenge code command recipient session.starttls"),
      (.raw,
        "auth extension reply sender"),
      (.notDecoding,
        "session"),
    ],
    "syslog": [
      (.notDecoding,
        "message.fragmented"),
    ],
    "tacacs": [
      (.typed,
        "connection.single"),
      (.notDecoding,
        "connection"),
    ],
    "tls": [
      (.notDecoding,
        "close handshake.false-start handshake.unanswered"),
    ],
  ]
}
