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
      (.typed,
        "cookie hpack method status start flag frame.DATA frame.HEADERS frame.CONTINUATION "
        + "frame.PUSH_PROMISE stream"),
      (.raw,
        "frame stream.cancelled stream.refused stream.push-refused"),
      (.notDecoding,
        "connection.dropped flow stream.early-answer"),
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
      (.typed,
        "application group handshake version packet.0-rtt packet.handshake packet.initial "
        + "packet.retry packet.version-negotiation parameter frame.CRYPTO"),
      (.raw,
        "handshake.resumed early-data parameter.grease_quic_bit parameter.max_datagram_frame_size "
        + "parameter.preferred_address parameter.reserved parameter.stateless_reset_token "
        + "parameter.version_information"),
      (.notDecoding,
        "handshake.unanswered loss close.idle stream.early-answer"),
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
    "ssh": [
      (.typed,
        "version kex hostkey cipher"),
      (.raw,
        "transport.debug transport.ignore transport.ext-info"),
      (.missing,
        "kex.rekey kex.guess.right kex.guess.wrong"),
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
      (.typed,
        "alert application exchange group record version certificate cipher.aes-gcm cipher.chacha20 "
        + "extension.alpn extension.ec_point_formats extension.key_share extension.server_name "
        + "extension.signature_algorithms extension.supported_groups extension.supported_versions "
        + "handshake.full handshake.hello-retry"),
      (.raw,
        "exchange.psk exchange.psk-ecdhe early-data certificate.ocsp-stapling "
        + "certificate.transparency cipher extension handshake.resume.psk handshake.resume.session-id "
        + "handshake.resume.ticket handshake.early-data"),
      (.missing,
        "certificate.compressed"),
      (.notDecoding,
        "close handshake.false-start handshake.unanswered"),
    ],
  ]
}
