import SwiftFlowCore

/// Where SwiftFlow's records show each behaviour of SwiftPacketBench's models.
enum CoverageRules {
  typealias Rules = [String: CoverageRule]

  private static let twins = [
    "dns-tcp": "dns", "kerberos-udp": "kerberos", "h2": "http2", "sip-tcp": "sip", "syslog-tcp": "syslog",
  ]

  /// The most exact rule: one for the behaviour itself, or for its group.
  static func rule(for behaviour: String, of name: String) -> CoverageRule? {
    guard let rules = table[twins[name] ?? name] else { return nil }
    if let rule = rules[behaviour] { return rule }
    var group = behaviour[...]
    while let dot = group.lastIndex(of: ".") {
      group = group[..<dot]
      if let rule = rules[String(group)] { return rule }
    }
    return nil
  }

  /// Truth records name these only in the cases that are about them.
  static func isLoose(_ behaviour: String, of name: String) -> Bool {
    let names = loose[twins[name] ?? name] ?? []
    return names.contains(behaviour) || names.contains(String(behaviour.prefix { $0 != "." }))
  }
  private static let loose: [String: Set<String>] = [:]

  private static func field(_ field: TransactionField, _ names: [String: String] = [:]) -> CoverageRule {
    .word([.field(field)], names)
  }
  private static func request(_ names: [String: String] = [:]) -> CoverageRule { .word([.request], names) }
  private static func response(_ names: [String: String] = [:]) -> CoverageRule { .word([.response], names) }
  /// A field with any value.
  private static func any(_ field: TransactionField) -> CoverageRule { .test { $0.has(field) } }
  private static func status(_ status: SwiftFlowCore.Transaction.Status) -> CoverageRule {
    .test { $0.records.contains { $0.status == status } }
  }
  private static func says(_ place: RecordView.Place, _ text: String) -> CoverageRule {
    .test { $0.texts(place).contains { $0.contains(text) } }
  }

  private static let table: [String: Rules] = [
    "http": [
      "method": request(), "status": response(), "connection": .left(.sequence), "chunk": .left(.encoding),
      "body": .left(.encoding),
    ],
    "http2": [
      "method": request(), "status": response(), "hpack": .left(.encoding), "flag": .left(.encoding),
      "cookie": .left(.encoding), "flow": .left(.encoding), "stream.concurrent": .left(.sequence),
      "connection.dropped": status(.unanswered),
    ],
    "dns": [
      "type": request(), "code": response(), "name.compression": .left(.encoding), "query": .left(.sequence),
      "query.unanswered": status(.unanswered), "truncated": .left(.sequence),
    ],
    "tls": [
      "version": field(.tlsVersion, ["ssl3": "SSLv3", "tls1.0": "TLSv10", "tls1.1": "TLSv11", "tls1.2": "TLSv12", "tls1.3": "TLSv13"]),
      "application": field(.tlsAlpn), "record": .left(.encoding), "close": .left(.sequence),
      "handshake.unanswered": status(.unanswered), "handshake.false-start": .left(.sequence),
    ],
    "ssh": [
      "version": .word([.field(.sshClientVersion), .field(.sshServerVersion)]),
      "hostkey": field(.sshHostKeyAlgorithm), "transport": .left(.encoding), "shell": .left(.sequence),
    ],
    "smtp": [
      "command": request(), "code": response(), "session.dropped": status(.unanswered),
      "session.several-messages": .left(.sequence), "recipient": .left(.sequence), "auth": request(),
      "session.starttls": request(["starttls": "STARTTLS"]), "sender.empty": field(.mailFrom, ["empty": "<>"]),
    ],
    "imap": [
      "command": request(), "result": response(), "code": .word([.response]), "literal": .left(.encoding),
      "session.starttls": request(["starttls": "STARTTLS"]), "session.pipelining": .left(.sequence), "auth": request(),
    ],
    "pop3": [
      "command": request(), "result": response(["ok": "+OK", "error": "-ERR"]), "session.dropped": status(.unanswered),
      "session.starttls": request(["starttls": "STLS"]), "auth": request(), "list": .left(.sequence),
      "uidl": .left(.sequence), "quit": .left(.sequence), "mailbox": .left(.sequence), "message": .left(.sequence),
    ],
    "ftp": [
      "command": request(), "code": response(), "session.dropped": status(.unanswered),
      "session.several-transfers": .left(.sequence), "session.starttls": request(["starttls": "AUTH"]),
      "reply": .left(.encoding), "name": .left(.encoding),
    ],
    "smb": [
      "command": field(.smbCommand), "dialect": field(.smbDialect), "status": field(.smbStatus),
      "compound": .left(.encoding), "read": .left(.sequence), "write": .left(.sequence),
      "session.dropped": .left(.sequence), "session.several-users": .left(.sequence),
    ],
    "ldap": [
      "operation": request(), "code": field(.ldapResultCode), "session.dropped": status(.unanswered),
      "session.interleaved": .left(.sequence),
    ],
    "kerberos": [
      "message": .word([.request, .response]), "error": field(.krbErrorCode), "etype": field(.krbCipher),
      "stream.dropped": status(.unanswered), "stream.reuse": .left(.sequence), "datagram": .left(.sequence),
    ],
    "tacacs": [
      "authentication.status": response(), "authorization.status": response(), "accounting.status": response(),
      "accounting": request(), "body": .left(.encoding), "version": .left(.encoding), "connection": .left(.sequence),
      "authentication.abort": status(.unanswered),
    ],
    "redis": [
      "command": request(), "error": response(), "request.inline": .left(.encoding),
      "request.pipelined": .left(.sequence), "session.dropped": status(.unanswered), "session.blocked": .left(.sequence),
    ],
    "mysql": [
      "command": request(), "sql": request(), "error": response(), "session.dropped": status(.unanswered),
      "session.eof": .left(.encoding), "session.no-eof": .left(.encoding),
    ],
    "postgres": [
      "sql": request(), "error": response(), "session.dropped": status(.unanswered), "query.pipelined": .left(.sequence),
      "query.several": .left(.sequence),
    ],
    "quic": [
      "qpack": .left(.encoding), "packet.coalesced": .left(.encoding), "header": .left(.encoding),
      "loss": .left(.sequence), "stream.concurrent": .left(.sequence), "handshake.unanswered": status(.unanswered),
      "frame.PADDING": .left(.encoding),
    ],
    "ntp": [
      "version": request(["1": "v1", "2": "v2", "3": "v3", "4": "v4"]), "mode": .word([.request]),
      "kiss": response(), "source": field(.ntpReference), "poll": .left(.sequence), "poll.unanswered": status(.unanswered),
      "control": request(), "control-error": response(), "control.fragments": .left(.encoding),
      "client.minimal": .left(.encoding),
    ],
    "syslog": [
      "facility": field(.syslogFacility), "severity": field(.syslogSeverity), "message": .left(.encoding),
      "framing": .left(.encoding), "header": .left(.encoding),
    ],
    "sip": [
      "method": request(), "code": response(), "form": .left(.encoding), "keepalive": .left(.encoding),
      "transaction.unanswered": status(.unanswered), "transaction.retransmission": .left(.sequence),
    ],
    "dhcp": [
      "message": .word([.request, .response]), "option.split": .left(.encoding), "option.overload": .left(.encoding),
      "option.host-name": any(.dhcpHostName), "option.vendor-class": any(.dhcpVendorClass),
      "exchange.unanswered": status(.unanswered), "exchange": .left(.sequence),
    ],
    "bgp": [
      "message": .word([.request, .response]), "message.KEEPALIVE": .left(.sequence), "message.extended": .left(.encoding),
      "session": .left(.sequence), "shutdown": any(.bgpReason), "refresh": request(), "refresh.filter": .left(.encoding),
    ],
    "modbus": [
      "function": field(.modbusFunction), "exception": response(), "session": .left(.sequence),
      "session.unanswered": status(.unanswered),
    ],
    "coap": [
      "method": request(), "code": response(), "option.Uri-Host": any(.coapHost), "token": .left(.encoding),
      "message": .left(.sequence), "message.unanswered": status(.unanswered), "message.ping": request(["ping": "PING"]),
      "block": .left(.encoding), "type": .left(.encoding), "response": .left(.sequence),
    ],
  ]
}
