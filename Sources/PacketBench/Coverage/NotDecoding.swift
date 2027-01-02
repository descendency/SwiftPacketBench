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
    "dnp3-udp": "dnp3",
    "xmpp-server": "xmpp",
    "portmapper-tcp": "portmapper", "nfs-udp": "nfs",
  ]

  private static let table: [String: Set<String>] = [
    "bgp": ["session"],
    "bittorrent": ["handshake"],
    "bittorrent-dht": ["query.unanswered", "query.outstanding"],
    "bittorrent-tracker": ["reply.until-close", "reply.unanswered"],
    "coap": ["message"],
    "dhcp": ["exchange"],
    "dnp3": ["session", "message.split"],
    "dns": ["query"],
    "finger": ["reply"],
    "ftp": ["session"],
    "gnutella": ["search"],
    "http2": ["connection.dropped"],
    "ident": ["request", "reply.none", "reply.split"],
    "imap": ["session"],
    "irc": ["session"],
    "kerberos": ["stream", "datagram"],
    "ldap": ["session"],
    "modbus": ["session", "registers"],
    "mqtt": ["session"],
    "mount": ["call"],
    "ncp": ["connection.unanswered"],
    "netbios-ns": ["query.repeated", "query.unanswered"],
    "netbios-ssn": ["session.unanswered"],
    "nfs": ["call", "message.fragments"],
    "ntp": ["poll"],
    "portmapper": ["call", "lookup.followed"],
    "pop3": ["mailbox", "message", "quit", "session"],
    "quic": ["handshake.unanswered", "loss", "close.idle"],
    "radius": ["exchange"],
    "rdp": ["session"],
    "rdpeudp": ["handshake", "data"],
    "redis": ["session"],
    "rfb": ["encoding", "message", "session"],
    "rlogin": ["login", "start", "typing", "window.request"],
    "rsh": ["input", "output", "reply"],
    "sip": ["call", "transaction"],
    "smb": ["session"],
    "smtp": ["session"],
    // A message does not name its algorithms, and its lengths are only another way to write them.
    "snmp": ["exchange", "auth", "privacy", "encoding"],
    "syslog": ["message.fragmented"],
    "tacacs": ["connection"],
    "telnet": ["login", "typing", "session.no-login"],
    "tls": ["close", "handshake.false-start", "handshake.unanswered"],
    "xmpp": ["session", "xml"],
  ]
}
