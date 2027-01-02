/// Behaviours that say nothing about decoding, such as retries, by protocol. A name without a dot
/// stands for its whole group. Any other behaviour that ``DecodeCoverage`` has no check for counts
/// as missing.
enum NotDecoding {
  static func contains(_ behaviour: String, of name: String) -> Bool {
    guard let names = table[sameParser[name] ?? name] else { return false }
    return names.contains(behaviour) || names.contains(String(behaviour.prefix { $0 != "." }))
  }

  private static let sameParser = [
    "dns-tcp": "dns", "kerberos-udp": "kerberos", "h2": "http2", "sip-tcp": "sip", "syslog-tcp": "syslog",
    "radius-accounting": "radius", "snmp-trap": "snmp",
  ]

  private static let table: [String: Set<String>] = [
    "bgp": ["session"],
    "coap": ["message"],
    "dhcp": ["exchange"],
    "dns": ["query"],
    "ftp": ["session"],
    "http2": ["connection.dropped"],
    "imap": ["session"],
    "kerberos": ["stream", "datagram"],
    "ldap": ["session"],
    "modbus": ["session"],
    "ntp": ["poll"],
    "pop3": ["mailbox", "message", "quit", "session"],
    "quic": ["handshake.unanswered", "loss", "close.idle"],
    "radius": ["exchange"],
    "redis": ["session"],
    "sip": ["call", "transaction"],
    "smb": ["session"],
    "smtp": ["session"],
    // A message does not name its algorithms, and its lengths are only another way to write them.
    "snmp": ["exchange", "auth", "privacy", "encoding"],
    "syslog": ["message.fragmented"],
    "tacacs": ["connection"],
    "tls": ["close", "handshake.false-start", "handshake.unanswered"],
  ]
}
