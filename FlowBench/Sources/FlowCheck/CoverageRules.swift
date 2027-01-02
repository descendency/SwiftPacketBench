import FlowCraft
import SwiftFlowCore

/// Where SwiftFlow's records show each behaviour of SwiftPacketBench's models.
enum CoverageRules {
  typealias Rules = [String: CoverageRule]

  private static let twins = [
    "dns-tcp": "dns", "kerberos-udp": "kerberos", "h2": "http2", "sip-tcp": "sip", "syslog-tcp": "syslog",
    "snmp-trap": "snmp",
    "dnp3-udp": "dnp3",
    "xmpp-server": "xmpp",
    "portmapper-tcp": "portmapper", "nfs-udp": "nfs",
  ]

  /// The most exact rule, one for the behaviour itself or for its group, and the name that it
  /// looks for. Without one, a detail with the name of the group must have the value.
  static func rule(for behaviour: String, of name: String) -> (rule: CoverageRule, value: String) {
    let rules = table[twins[name] ?? name] ?? [:]
    let last = { (text: Substring) in String(text.drop { $0 != "." }.dropFirst()) }
    if let rule = rules[behaviour] { return (rule, last(behaviour[...])) }
    var group = behaviour[...]
    while let dot = group.lastIndex(of: ".") {
      group = group[..<dot]
      if let rule = rules[String(group)] { return (rule, String(behaviour.dropFirst(group.count + 1))) }
    }
    return (.word([.detail(String(behaviour.prefix { $0 != "." }))]), last(behaviour[...]))
  }

  /// Truth records name these only in the cases that are about them.
  static func isLoose(_ behaviour: String, of name: String) -> Bool {
    let names = loose[twins[name] ?? name] ?? []
    return names.contains(behaviour) || names.contains(String(behaviour.prefix { $0 != "." }))
  }
  private static let loose: [String: Set<String>] = [
    "bgp": ["path", "family", "capability"], "sip": ["auth", "event", "registration"], "dhcp": ["exchange.unanswered"],
    "modbus": ["diagnostic.restart", "registers"], "mysql": ["sql", "reply.rows", "reply.empty", "login.mysql_native_password"],
    "postgres": ["query.skipped", "session.dropped"], "http": ["conditional.etag", "cookies", "expect.continue", "range.single"],
    "smtp": ["content.text", "content.alternative", "code.220", "code.554", "extension.size"],
    "pop3": ["content.text", "content.alternative"],
    "imap": ["content.text", "content.alternative", "fetch.flags", "session.timeout"],
    "dns": ["type", "signed.answer", "answer.several"], "ftp": ["data.extended-active"], "tls": ["certificate.client"],
    "ssh": ["channel.data", "kex.strict", "version.greeting"],
    "smb": ["create.directory", "create.new", "create.open", "info.disposition"],
    "ldap": ["session.dropped", "filter.equality", "filter.substrings", "bind", "search.attributes"],
    "pe": ["system.old"],
    "quic": ["application.h3", "close.idle", "h3.MAX_PUSH_ID", "setting.unknown", "stream.push"],
  ]

  static func field(_ field: TransactionField, _ names: [String: String] = [:]) -> CoverageRule {
    .word([.field(field)], names)
  }
  static func detail(_ name: String, _ names: [String: String] = [:]) -> CoverageRule {
    .word([.detail(name)], names)
  }
  /// A detail of the records whose request starts with a word.
  private static func detail(_ name: String, of start: String) -> CoverageRule {
    .record { $1.query?.hasPrefix(start) == true && $1.details[name].contains($0) }
  }
  static func request(_ names: [String: String] = [:]) -> CoverageRule { .word([.request], names) }
  static func response(_ names: [String: String] = [:]) -> CoverageRule { .word([.response], names) }
  /// A field with any value.
  static func any(_ field: TransactionField) -> CoverageRule { .test { $0.has(field) } }
  static func status(_ status: SwiftFlowCore.Transaction.Status) -> CoverageRule {
    .test { $0.records.contains { $0.status == status } }
  }
  static func says(_ place: RecordView.Place, _ text: String) -> CoverageRule {
    .test { $0.texts(place).contains { $0.contains(text) } }
  }

  private static func target(_ accepts: @escaping @Sendable (String) -> Bool) -> CoverageRule {
    .test { $0.texts(.request).contains { accepts(String($0.drop { $0 != " " }.dropFirst())) } }
  }
  private static func certificates(_ accept: @escaping @Sendable ([CertificateInfo]) -> Bool) -> CoverageRule {
    .test { $0.records.contains { !$0.certificates.isEmpty && accept($0.certificates) } }
  }
  private static func dnsAnswers(_ accept: @escaping @Sendable ([String], SwiftFlowCore.Transaction) -> Bool) -> CoverageRule {
    .test { $0.records.contains { $0.response != nil && accept($0.dnsAnswers.map(\.typeName), $0) } }
  }
  /// Whether a holding register of Modbus has another value than when it was read before.
  private static func hasNewValues(_ records: [SwiftFlowCore.Transaction]) -> Bool {
    var known = [Int: Substring]()
    for record in records.sorted(by: { $0.start < $1.start }) {
      guard let first = record.fact("register").flatMap({ Int($0) }), let values = record.fact("values") else { continue }
      for (number, value) in zip(first..., values.split(separator: ",")) {
        if let old = known.updateValue(value, forKey: number), old != value { return true }
      }
    }
    return false
  }
  /// The first word of a request.
  private static func command(_ accepts: (@Sendable (String) -> Bool)? = nil) -> CoverageRule {
    .record { value, record in
      guard let query = record.query else { return false }
      let words = query.split(separator: " ", maxSplits: 2).map(String.init)
      let word = words.first ?? ""
      // IMAP has `UID` in front of some commands.
      return accepts?(word) ?? (word == value || word == "UID" && words.dropFirst().first == value)
    }
  }
  /// The first word of a response.
  private static func code() -> CoverageRule { .record { value, record in record.response?.split(separator: " ").first == value[...] } }
  private static func parameter(_ start: String) -> CoverageRule {
    .test { $0.texts(.detail("parameter")).contains { $0.hasPrefix(start) } }
  }

  /// What all protocols of mail have in common.
  private static let mail: Rules = [
    "command": command(), "code": .word([.response, .detail("code")]), "extension.pipelining": .left(.sequence),
    "session.pipelining": .left(.sequence), "auth": .record { value, record in
      record.query?.hasPrefix("AUTH \(value)") == true || record.query?.hasPrefix("AUTHENTICATE \(value)") == true
        || value == "APOP" && record.query?.hasPrefix("APOP ") == true
    },
    "content": detail("content", [
      "text": "text/plain", "attachment": "application/pdf", "alternative": "multipart/alternative", "calendar": "text/calendar",
      "delivery-report": "message/delivery-status", "forwarded": "message/rfc822", "pgp-signed": "application/pgp-signature",
      "read-receipt": "message/disposition-notification", "related": "multipart/related",
      "smime-signed": "application/pkcs7-signature",
    ]),
    "content.dkim": .test { $0.has(detail: "dkim") },
    "content.several-files": .test { view in view.records.contains { $0.files.filter { $0.name != nil }.count == 5 } },
    "content.large": .test { view in
      view.records.contains { $0.files.count > 1 && $0.files[0].totalBytes > 4 << 20 }
    },
    "content.quoted-printable": detail("transferEncoding"), "content.dot-stuffed": .left(.encoding),
  ]

  /// What HTTP/2 and HTTP/3 have in common.
  private static let web: Rules = [
    "method": request(), "status": response(), "status.100": detail("interim"), "status.103": detail("interim"),
    "cookie": .left(.encoding), "stream.concurrent": .left(.sequence), "stream.trailers": .test { $0.has(detail: "trailer") },
    "websocket": .record { $1.type == "websocket" },
  ]

  private static let table: [String: Rules] = remote.merging(peers) { $1 }.merging([
    "ocsp": FileRecords.ocspRules, "pe": FileRecords.programRules,
    "http": [
      "method": request(), "status": response(), "connection": .left(.sequence), "chunk": .left(.encoding),
      "body": .left(.encoding), "status.100": detail("interim"), "status.103": detail("interim"),
      "version.1.0": detail("version", ["1.0": "HTTP/1.0"]), "target.origin": target { $0.hasPrefix("/") },
      "target.absolute": target { $0.contains("://") }, "target.asterisk": target { $0 == "*" },
      "target.authority": .test { $0.texts(.request).contains { $0.hasPrefix("CONNECT ") } },
      "auth.proxy": .test { view in
        view.records.contains { $0.type == "ntlm" } && view.records.contains { $0.response?.hasPrefix("407") == true }
      },
      "cookies": any(.httpCookie), "cors.preflight": .test { $0.has(detail: "cors") },
      "conditional.date": .test { !$0.words(.detail("conditional")).isDisjoint(with: ["if-modified-since", "if-unmodified-since"]) },
      "conditional.etag": .test { !$0.words(.detail("conditional")).isDisjoint(with: ["if-none-match", "if-match"]) },
      "events.stream": detail("responseType", ["stream": "text/event-stream"]),
      "expect.continue": detail("expect", ["continue": "100-continue"]),
      "form.multipart": detail("requestType", ["multipart": "multipart/form-data"]),
      "form.urlencoded": detail("requestType", ["urlencoded": "application/x-www-form-urlencoded"]),
      "negotiation": .test { $0.has(detail: "language") },
      "range.single": .test { $0.texts(.detail("range")).contains { !$0.contains(",") } },
      "range.multiple": .test { $0.texts(.detail("range")).contains { $0.contains(",") } },
      "websocket": .record { $1.type == "websocket" },
    ],
    "http2": web.merging([
      "hpack": .left(.encoding), "flag": .left(.encoding), "flow": .left(.encoding),
      "connection.dropped": .left(.sequence), "start.prior-knowledge": .test { $0.records.allSatisfy { $0.type != "tls" } },
      "start.alpn": .test { $0.texts(.field(.tlsAlpn)).contains("h2") },
      "settings.changed": detail("http2.settings"),
    ]) { $1 },
    "dns": [
      "type": .valueTest { value, view in
        view.words(.request).contains(value[...]) || view.words(.detail("authority")).contains(value[...])
          || view.words(.detail("additional")).contains(value[...])
          || view.records.contains { $0.dnsAnswers.contains { $0.typeName == value } }
      },
      "code": response(), "name.compression": .left(.encoding), "query": .left(.sequence), "stream": .left(.sequence),
      "query.unanswered": status(.unanswered), "truncated": .left(.sequence), "flag": detail("flags"),
      "opcode.QUERY": .record { $1.details["opcode"].isEmpty },
      "answer.several": dnsAnswers { types, _ in Set(types).count < types.count },
      "answer.alias": dnsAnswers { types, record in types.contains("CNAME") && record.query?.hasPrefix("CNAME") == false },
      "signed.answer": dnsAnswers { types, _ in types.contains("RRSIG") },
      "answer.negative": dnsAnswers { types, record in
        types.isEmpty && record.details["authority"].contains("SOA") && record.response?.hasPrefix("NXDOMAIN") == true
      },
      "answer.nodata": dnsAnswers { types, record in
        types.isEmpty && record.details["authority"].contains("SOA") && record.response?.hasPrefix("NOERROR") == true
      },
      "answer.referral": dnsAnswers { types, record in types.isEmpty && record.details["authority"].contains("NS") },
      "name.root": .test { $0.texts(.request).contains("NS .") }, "name.reverse4": says(.request, ".in-addr.arpa"),
      "name.reverse6": says(.request, ".ip6.arpa"), "name.international": says(.request, " xn--"),
      "name.mixedcase": .test { $0.texts(.field(.dnsQuery)).contains { $0.contains(where: \.isUppercase) } },
    ],
    "tls": [
      "version": field(.tlsVersion, ["ssl3": "SSL 3.0", "tls1.0": "TLS 1.0", "tls1.1": "TLS 1.1", "tls1.2": "TLS 1.2", "tls1.3": "TLS 1.3"]),
      "application": field(.tlsAlpn), "record": .left(.encoding), "close": .left(.sequence),
      "handshake.unanswered": .record { $1.type == "tls" && $1.status == .unanswered }, "handshake.false-start": .left(.sequence),
      "extension": .word([.detail("extension"), .detail("serverExtension")]),
      "alert": .valueTest { value, view in
        let isWarning = value.hasSuffix(".warning")
        let name = isWarning ? String(value.dropLast(8)) + " (warning)" : value
        return view.texts(.detail("alert")).contains(name)
      },
      "alert.user_canceled": detail("alert", ["user_canceled": "user_canceled (warning)"]),
      "early-data": detail("earlyData"),
      "cipher": .valueTest { kind, view in
        let marks = ["3des": "3DES", "aes-cbc": "AES", "aes-ccm": "CCM", "aes-gcm": "GCM", "chacha20": "CHACHA20", "rc4": "RC4"]
        return view.texts(.field(.tlsCipher)).contains {
          $0.contains(marks[kind]!) && (kind != "aes-cbc" || $0.contains("CBC"))
        }
      },
      "certificate.client.empty": detail("certificate", ["client.empty": "client-empty"]),
      "certificate.chain": certificates { $0.count > 1 },
      "certificate.self-signed": certificates { $0.count == 1 && $0[0].isSelfIssued },
      "certificate.wildcard": certificates { $0[0].sanDNS.contains { $0.hasPrefix("*") } },
      "certificate.expired": .test {
        $0.records.contains { record in
          record.certificates.first.map { $0.notAfterSeconds < Double(FlowCapture.epochSeconds) } == true
        }
      },
      "certificate.ip-address": .test { $0.has(detail: "address") },
      "certificate.rsa": certificates { $0[0].keyAlgorithm.uppercased().contains("RSA") },
      "certificate.ecdsa-p256": certificates { $0[0].keyBits == 256 && $0[0].keyAlgorithm.uppercased().contains("EC") },
      "certificate.ecdsa-p384": certificates { $0[0].keyBits == 384 },
      "certificate.ed25519": certificates { $0[0].keyAlgorithm.lowercased().contains("ed25519") },
    ],
    "ssh": [
      "version": .record { value, record in
        [TransactionField.sshClientVersion, .sshServerVersion].contains { record.bufferText($0)?.hasPrefix("SSH-\(value)") == true }
      },
      "version.comment": .record { $1.bufferText(.sshServerVersion)?.contains(" ") == true },
      "version.greeting": .test { $0.has(detail: "greeting") }, "version.server-only": .test { $0.has(detail: "ssh.serverVersion") },
      "version.mismatch": .test { $0.texts(.detail("ssh.greeting")).contains("Protocol mismatch.") },
      "hostkey": field(.sshHostKeyAlgorithm), "transport": .left(.encoding), "shell": .left(.sequence),
      "kex": detail("kex"), "kex.strict": detail("kexOption"), "kex.guess": detail("kexGuess"),
      "kex.rekey": .test { $0.has(detail: "ssh.keyExchanges") }, "cipher": detail("cipher"),
      "disconnect": detail("ssh.disconnect", ["no-more-auth-methods": "no-more-auth-methods-available"]),
      "auth": detail("method"), "auth.banner": .test { $0.has(detail: "ssh.banner") },
      "auth.failure": .record { $1.type == "ssh-auth" && $1.response == "failure" },
      "auth.success": .record { $1.type == "ssh-auth" && $1.response == "success" },
      "auth.partial-success": .record { $1.type == "ssh-auth" && $1.response == "partial success" },
      "channel": .record { $1.type == "ssh-channel" && $1.query?.split(separator: " ").first.map(String.init) == $0 },
      "channel.open": .record { $1.type == "ssh-channel" && $1.status != .unanswered },
      "channel.close": .record { $1.type == "ssh-channel" && $1.status != .unanswered },
      "channel.data": .record { $1.type == "ssh-channel" && $1.bytesOut + $1.bytesIn > 0 },
      "channel.open-failure": .record { $1.response?.hasPrefix("open failed") == true },
      "channel.request-failure": .test { $0.has(detail: "refused") }, "channel.extended-data": .test { $0.has(detail: "errorBytes") },
      "channel.eof": .left(.sequence), "channel.window-adjust": .left(.sequence), "channel.multiplexed": .left(.sequence),
      "request": detail("request"),
      "global": detail("ssh.request", ["keepalive": "keepalive@openssh.com", "hostkeys": "hostkeys-00@openssh.com"]),
      "global.success": .record { $1.type == "ssh-forward" && $1.status == .ok }, "global.failure": .left(.sequence),
      "sftp.read": .record { $1.type == "sftp" && !$1.details["read"].isEmpty },
      "sftp.write": .record { $1.type == "sftp" && !$1.details["written"].isEmpty },
      "sftp.list": .record { $1.type == "sftp" && !$1.details["entries"].isEmpty },
      "sftp.manage": .record { $1.type == "sftp" && $1.query?.hasPrefix("RENAME") == true },
      "sftp.error": .record { $1.type == "sftp" && $1.status == .error },
      "sftp.resumed": .test { $0.has(partOf: false) || $0.has(partOf: true) }, "sftp.unordered": .left(.sequence),
      "sftp.rewritten": .left(.sequence),
      "transfer.scp": .record { $1.type == "ssh-channel" && !$1.files.isEmpty },
    ],
    "smtp": mail.merging([
      "session.dropped": status(.unanswered), "session.several-messages": .left(.sequence),
      "recipient": .left(.sequence), "session.starttls": .record { $1.query == "STARTTLS" && $1.status == .ok },
      "sender.empty": .record { $1.bufferText(.mailFrom) == "" }, "reply.enhanced-code": .test { $0.has(detail: "enhancedCode") },
      "auth.challenge": detail("auth"), "auth.cancelled": detail("auth"),
      "extension.size": parameter("SIZE="), "extension.8bitmime": parameter("BODY=8BITMIME"),
      "extension.binarymime": parameter("BODY=BINARYMIME"), "extension.dsn": parameter("RET="),
      "extension.smtputf8": parameter("SMTPUTF8"), "extension.deliverby": parameter("BY="),
      "extension.mt-priority": parameter("MT-PRIORITY="), "extension.futurerelease": parameter("HOLDFOR="),
      "extension.requiretls": parameter("REQUIRETLS"), "extension.chunking": command { $0 == "BDAT" },
      "extension.limits": detail("offer", ["limits": "LIMITS"]),
    ]) { $1 },
    "imap": mail.merging([
      "result": code(), "code": detail("code"), "literal": .left(.encoding), "session.starttls": .record { $1.query == "STARTTLS" && $1.status == .ok },
      "auth.initial-response": detail("auth"), "extension.CONDSTORE": detail("enabled"), "extension.QRESYNC": detail("enabled"),
      "extension.UTF8": detail("enabled", ["UTF8": "UTF8=ACCEPT"]), "extension.SPECIAL-USE": .test { $0.has(detail: "mailboxUse") },
      "session.timeout": detail("imap.untagged", ["timeout": "BYE"]),
      "session.unsolicited": .left(.sequence),
      "command.UID": command { $0 == "UID" },
    ]) { $1 },
    "pop3": mail.merging([
      "result": .record { $1.response?.hasPrefix($0 == "ok" ? "+OK" : "-ERR") == true }, "session.dropped": status(.unanswered),
      "session.starttls": command { $0 == "STLS" }, "list": .left(.sequence), "code": detail("code"),
      "uidl": .left(.sequence), "quit": .left(.sequence), "mailbox": .left(.sequence), "message": .left(.sequence),
      "auth.challenge": .left(.sequence), "auth.list": .test { $0.has(detail: "mechanism") },
      "extension.expire": detail("capability", ["expire": "EXPIRE"]),
      "extension.implementation": detail("capability", ["implementation": "IMPLEMENTATION"]),
    ]) { $1 },
    "ftp": [
      "command": command(), "session.dropped": status(.unanswered), "session.several-transfers": .left(.sequence),
      "code": .valueTest { value, view in
        view.records.contains { $0.response?.hasPrefix(value) == true || $0.details["preliminary"] == [value] }
          || view.texts(.detail("ftp.code")).contains(value)
      },
      "session.starttls": command { $0 == "AUTH" }, "reply": .left(.encoding), "name": .left(.encoding),
      "data.active": command { $0 == "PORT" }, "data.extended-active": command { $0 == "EPRT" },
      "data.passive": command { $0 == "PASV" }, "data.extended-passive": command { $0 == "EPSV" },
      "data.protected": .test { $0.texts(.request).contains("PROT P") },
      "login.anonymous": .record { $1.bufferText(.ftpUser) == "anonymous" }, "transfer.resumed": command { $0 == "REST" },
      "type.ascii": .test { $0.texts(.request).contains { $0.hasPrefix("TYPE A") } },
      "type.image": .test { $0.texts(.request).contains { $0.hasPrefix("TYPE I") } },
    ],
    "smb": [
      "command": field(.smbCommand), "command.CANCEL": detail("smb.command"),
      "dialect": field(.smbDialect, ["2.0.2": "0x0202", "2.1": "0x0210", "3.0": "0x0300", "3.0.2": "0x0302", "3.1.1": "0x0311"]),
      "status": field(.smbStatus), "status.0x00000103": detail("async", ["0x00000103": "pending"]),
      "compound": .left(.encoding), "read": .left(.sequence), "write": .left(.sequence),
      "read.parts": .test { $0.has(partOf: false) }, "pipe.messages": .record { $1.query == "WRITE" && !$1.details["rpc"].isEmpty },
      "negotiate.smb1": detail("smb.negotiate"), "session.dropped": .left(.sequence), "session.several-users": .left(.sequence),
      "session.logoff": command { $0 == "LOGOFF" }, "session.reauthenticated": detail("login", ["reauthenticated": "again"]),
      "login.failed": .record { $1.query?.hasPrefix("SESSION_SETUP") == true && $1.status == .error },
      "oplock.break": detail("smb.oplock"), "ioctl.reparse-point": detail("ioctl", ["reparse-point": "set-reparse-point"]),
    ],
    "ldap": [
      "operation": .valueTest { value, view in
        let name = value.uppercased().replacing("-", with: "_")
        return view.records.contains { $0.bufferText(.ldapOperation) == name || ($0.query == "STARTTLS 1.3.6.1.4.1.1466.20037" && name == "EXTENDED") }
          || view.texts(.detail("ldap.operation")).contains(name) || (name == "INTERMEDIATE" && view.has(detail: "intermediate"))
      },
      "code": .valueTest { value, view in
        view.records.contains { $0.bufferText(.ldapResultCode) == value } || view.texts(.detail("ldap.noticeCode")).contains(value)
      },
      "bind": detail("auth"), "session.dropped": status(.unanswered), "session.interleaved": .left(.sequence),
      "filter": .valueTest { value, view in
        let marks = [
          "and": "(&", "or": "(|", "not": "(!", "present": "=*)", "greater": ">=", "less": "<=", "approximate": "~=",
          "extensible": ":=", "equality": "=", "substrings": "*",
        ]
        return view.texts(.detail("filter")).contains { $0.contains(marks[value] ?? "?") }
      },
      "modify": .word([.detail("change")]), "extended": detail("extended"), "result.reference": .test { $0.has(detail: "reference") },
      "search.attributes": .test { $0.has(detail: "attribute") }, "search.size-limit": .test { $0.has(detail: "sizeLimit") },
      "search.time-limit": .test { $0.has(detail: "timeLimit") }, "search.types-only": detail("search"),
      "session.disconnection-notice": detail("ldap.notice", ["disconnection-notice": "notice-of-disconnection"]),
      "session.sealed": detail("ldap.protection"), "session.signed": detail("ldap.protection"),
      "bind.ntlm": detail("mechanism", ["ntlm": "NTLM"]),
      "cipher": detail(
        "ldap.cipher",
        [
          "aes128": "aes128-cts-hmac-sha1-96", "aes256": "aes256-cts-hmac-sha1-96", "rc4": "rc4-hmac",
          "aes128-sha256": "aes128-cts-hmac-sha256-128", "aes256-sha384": "aes256-cts-hmac-sha384-192",
        ]),
      "session.starttls": .record { $1.query?.hasPrefix("STARTTLS") == true && $1.status == .ok },
    ],
    "kerberos": [
      "message": .word([.request, .response]), "message.KRB-ERROR": .record { $1.response?.hasPrefix("KRB-ERROR") == true },
      "error": field(.krbErrorCode), "etype": detail("etype"), "address": .test { $0.has(detail: "address") },
      "stream.dropped": status(.unanswered), "stream.reuse": .left(.sequence), "datagram": .left(.sequence),
    ],
    "tacacs": [
      "authentication.status": detail("status", of: "authentication"), "authorization.status": detail("status", of: "authorization"),
      "accounting.status": detail("status", of: "accounting"), "authentication": detail("method"), "authorization": detail("method"),
      "accounting": request(), "body": .left(.encoding), "version": .left(.encoding), "connection": .left(.sequence),
      "authentication.abort": status(.unanswered),
    ],
    "radius": [
      "message": .word([.request, .response]), "login": detail("method", ["mac": "PAP"]), "exchange.unanswered": status(.unanswered),
      "login.mac": .record { $1.query?.hasPrefix("Access-Request") == true && $1.details["service"] == ["Call-Check"] },
      "exchange.retransmission": .left(.sequence), "message-authenticator": .record { $1.details["attribute"].contains("Message-Authenticator") },
      "attribute.user": any(.radiusUser), "attribute.station": any(.radiusStation), "attribute.address": any(.radiusAddress),
      "attribute.message": any(.radiusMessage), "attribute.vendor": .test { $0.has(detail: "vendor") },
      "attribute.tunnel": any(.radiusTunnel), "attribute.connect-info": any(.radiusConnectInfo),
      "attribute.vlan": detail("attribute", ["vlan": "Tunnel-Private-Group-ID"]),
      "attribute.ipv6-nas": detail("attribute", ["ipv6-nas": "NAS-IPv6-Address"]),
      "attribute.ipv6-address": detail("attribute", ["ipv6-address": "Framed-IPv6-Address"]),
    ],
    "radius-accounting": [
      "message": .word([.request, .response]), "status": request(), "cause": detail("terminateCause"),
      "exchange.unanswered": status(.unanswered), "exchange.retransmission": .left(.sequence),
      "counter.gigawords": detail("attribute", ["gigawords": "Acct-Input-Gigawords"]),
    ],
    "snmp": [
      "version": field(.snmpVersion), "operation": request(), "request.several-names": .record { $1.query?.hasSuffix(" more") == true },
      "exception": detail("exception"), "error": response(), "value": .left(.encoding), "security": detail("security"),
      "engine.discovery": detail("report", ["discovery": "usmStatsUnknownEngineIDs"]), "report": detail("report"),
      "auth": .left(.key), "privacy": .left(.key), "encoding": .left(.encoding), "trap": detail("trap"),
      "trap.enterprise": .record { $1.details["trap"].contains { $0.hasPrefix("1.3.6.1.4.1.") } },
      "exchange.unanswered": status(.unanswered), "exchange.retransmission": .left(.sequence),
    ],
    "redis": [
      "command": command(), "error": response(), "request.inline": .left(.encoding),
      "request.pipelined": .left(.sequence), "session.dropped": status(.unanswered), "session.blocked": .left(.sequence),
      "type": .word([.detail("type"), .detail("redis.type")]), "push": detail("redis.message"),
      "pubsub": detail("redis.message", ["pattern-message": "pmessage"]),
    ],
    "mysql": [
      "command": .word([.detail("command"), .detail("mysql.command")]), "sql": command(),
      "session.dropped": status(.unanswered), "session.eof": .left(.encoding), "session.no-eof": .left(.encoding),
      "session.tls": .test { $0.records.contains { $0.type == "tls" } }, "session.compressed": detail("mysql.connection"),
      "login.refused": .record { ["LOGIN"].contains($1.query) && $1.status == .error },
      "query.several": .record { $1.query?.contains("; ") == true }, "reply.error": status(.error),
      "reply.ok": .record { $1.response == "OK" }, "reply.local-file": .test { $0.has(detail: "localFile") },
      "reply.rows": .record { $1.response == "RESULTSET" && !$1.details["rows"].isEmpty },
      "reply.empty": .record { $1.response == "RESULTSET" && $1.details["rows"].isEmpty && $1.details["reply"] != ["cursor", "binary-rows"] },
      "reply.null": .left(.encoding), "reply.last-id": .test { $0.has(detail: "lastInsertID") },
      "reply.warnings": .test { $0.has(detail: "warnings") }, "reply.session-state": .test { $0.has(detail: "state") },
      "reply.several": .test { $0.has(detail: "results") }, "binlog": detail("mysql.binlog"),
    ],
    "postgres": [
      "sql": command(), "error": .word([.detail("error"), .detail("pgsql.error")]),
      "session.dropped": status(.unanswered), "query.pipelined": .left(.sequence),
      "query.several": .record { $1.query?.contains("; ") == true }, "query.skipped": status(.unanswered),
      "message": detail("pgsql.message"), "state": detail("pgsql.state"), "replication": detail("pgsql.replication"),
      "session.tls": .test { $0.records.contains { $0.type == "tls" } },
      "session.tls-declined": detail("pgsql.encryption"), "session.gss-declined": detail("pgsql.encryption"),
      "session.cancelled": detail("pgsql.message", ["cancelled": "CancelRequest"]),
      "login.refused": .record { ["LOGIN"].contains($1.query) && $1.status == .error }, "format.null": .left(.encoding),
    ],
    "quic": web.merging([
      "qpack": .left(.encoding), "packet.coalesced": .left(.encoding), "header": .left(.encoding),
      "loss": .left(.sequence), "handshake.unanswered": .left(.sequence), "frame.PADDING": .left(.encoding),
      "frame": detail("quic.frame"), "h3": detail("http3.frame"), "error": detail("quic.error"), "close": detail("quic.close"),
      "close.idle": .test { !$0.has(detail: "quic.close") }, "application": .word([.field(.tlsAlpn)]),
      "parameter": .word([.detail("parameter"), .detail("serverParameter")]), "version.2": detail("version", ["2": "v2"]),
      "keys": .valueTest { kind, view in
        let marks = ["aes-128-gcm": "AES_128_GCM", "aes-256-gcm": "AES_256_GCM", "chacha20": "CHACHA20"]
        return view.texts(.field(.tlsCipher)).contains { $0.contains(marks[kind]!) }
      },
      "early-data": detail("earlyData"), "handshake.resumed": detail("handshake", ["resumed": "resume.psk"]),
      "key-update": detail("keys"), "stream.control": detail("http3.stream"), "stream.unknown": detail("http3.stream"),
      "stream.qpack-encoder": detail("http3.stream"), "stream.qpack-decoder": detail("http3.stream"),
    ]) { $1 },
    "ntp": [
      "version": request(["1": "v1", "2": "v2", "3": "v3", "4": "v4"]), "mode": .word([.request]),
      "kiss": response(), "source": field(.ntpReference), "poll": .left(.sequence), "poll.unanswered": status(.unanswered),
      "control": request(), "control-error": response(), "control.fragments": .left(.encoding),
      "client.minimal": .left(.encoding), "stratum": detail("stratum"), "mode.server": detail("mode"),
      "mode.symmetric-passive": detail("mode"), "nts.encrypted-cookies": .left(.encoding),
      "extension.unknown": .test { $0.has(detail: "extension") },
      "auth.md5": .left(.key), "auth.sha1": .left(.key), "auth.aes-cmac": .left(.key),
      "private.error": .record { $1.query?.hasPrefix("private") == true && $1.status == .error },
      "control.authenticated": .record { $1.query?.hasPrefix("control") == true && !$1.details["auth"].isEmpty },
      "private": .record { $1.details["private"].contains($0) && $1.status == .ok },
    ],
    "syslog": [
      "facility": field(.syslogFacility), "severity": field(.syslogSeverity), "message": .left(.encoding),
      "framing": .left(.encoding), "header": .left(.encoding),
      "data.private": .test { $0.texts(.detail("data")).contains { $0.contains("@") } },
      "data.none": .test { $0.words(.detail("format")).contains("ietf") && !$0.has(detail: "data") },
      "data.several": .record { $1.details["data"].count > 1 }, "data.escaped": .left(.encoding),
    ],
    "sip": [
      "method": request(), "method.ACK": .left(.sequence), "code": .word([.response, .detail("code")]),
      "form": .left(.encoding), "keepalive": .left(.encoding), "call": .left(.sequence),
      "registration.refresh": .left(.sequence), "path.several-hops": .test { $0.has(detail: "hops") },
      "content": detail("content", [
        "sdp": "application/sdp", "multipart": "multipart/mixed", "isup": "application/isup",
        "pidf": "application/pidf+xml", "dtmf-relay": "application/dtmf-relay", "sipfrag": "message/sipfrag",
        "text": "text/plain",
      ]),
      "sdp.offer": .word([.detail("sdp")], ["offer": "request"]), "sdp.answer": .word([.detail("sdp")], ["answer": "response"]),
      "sdp.video": .word([.detail("media")]),
      "auth.wrong-password": .record { !$1.details["auth"].isEmpty && $1.status == .error },
      "transaction.unanswered": status(.unanswered), "transaction.retransmission": .left(.sequence),
    ],
    "dhcp": [
      "message": .word([.request, .response]), "option.split": .left(.encoding), "option.overload": .left(.encoding),
      "option.host-name": any(.dhcpHostName), "option.vendor-class": any(.dhcpVendorClass),
      "exchange.unanswered": status(.unanswered), "exchange": .left(.sequence),
      "path.unicast": .word([.detail("path")], ["unicast": "direct"]), "relay.several-hops": .test { $0.has(detail: "hops") },
    ],
    "bgp": [
      "message": .word([.request, .response]), "message.KEEPALIVE": .left(.sequence), "message.extended": .left(.encoding),
      "session": .left(.sequence), "shutdown": any(.bgpReason), "refresh": request(), "refresh.filter": .left(.encoding),
      "attribute.unknown": .test { $0.texts(.detail("attribute")).contains { $0.hasPrefix("type ") } },
      "capability.none": .test { $0.records.contains { $0.query?.hasPrefix("OPEN") == true && $0.details["capability"].isEmpty } },
      "community.private": .test { $0.texts(.detail("community")).contains { $0.contains(":") } },
      "peer": .left(.sequence), "update.replace": .left(.sequence),
      "message.UPDATE": .record { $1.query?.hasPrefix("UPDATE") == true || $1.query?.hasPrefix("End-of-RIB") == true },
      "update.several-prefixes": .record { $1.query?.hasPrefix("UPDATE +") == true && !"01".contains($1.query!.dropFirst(8).prefix { $0 != " " }) },
      "update.withdraw": .record { $1.query?.hasPrefix("UPDATE +") == true && $1.query?.hasSuffix(" -0") == false },
      "capability": detail("capability", [
        "multiprotocol": "Multiprotocol Extensions", "route-refresh": "Route Refresh",
        "outbound-filter": "Outbound Route Filtering", "extended-next-hop": "Extended Next Hop Encoding",
        "extended-message": "Extended Message", "role": "BGP Role", "graceful-restart": "Graceful Restart",
        "four-octet-as": "Four-Octet AS", "add-path": "ADD-PATH", "enhanced-refresh": "Enhanced Route Refresh",
        "long-lived-restart": "Long-Lived Graceful Restart", "fqdn": "FQDN",
      ]),
      "family": detail("family", [
        "ipv4-flowspec": "ipv4-flow-specification", "ipv4-labeled": "ipv4-labeled-unicast",
        "ipv6-labeled": "ipv6-labeled-unicast", "link-state": "bgp-ls-link-state", "route-target": "ipv4-route-target",
      ]),
      "error.4": .word([.detail("error")], ["4": "4.0"]), "restart.end-of-rib": .test {
        $0.texts(.request).contains { $0.hasPrefix("End-of-RIB") }
      },
    ],
    "mqtt": messaging["mqtt"]!, "rfb": messaging["rfb"]!, "irc": messaging["irc"]!, "xmpp": messaging["xmpp"]!,
    "modbus": [
      "function": field(.modbusFunction),
      "function.user-defined": .test { $0.texts(.field(.modbusFunction)).contains { $0.hasPrefix("FUNCTION_") } },
      "file.several-groups": .record { $1.details["file"].count > 1 },
      "identification": detail("identification", [
        "basic": "level 1", "regular": "level 2", "extended": "level 3", "single": "level 4", "more-follows": "more follows",
      ]),
      "diagnostic": detail("diagnostic", [
        "echo": "Return Query Data", "restart": "Restart Communications", "restart-clear-log": "clear log",
        "register": "Return Diagnostic Register", "delimiter": "Change ASCII Input Delimiter",
        "listen-only": "Force Listen Only Mode", "clear": "Clear Counters", "bus-messages": "Return Bus Message Count",
        "bus-errors": "Return Bus Communication Error Count", "bus-exceptions": "Return Bus Exception Error Count",
        "server-messages": "Return Server Message Count", "server-silences": "Return Server No Response Count",
        "server-naks": "Return Server NAK Count", "server-busy": "Return Server Busy Count",
        "bus-overruns": "Return Bus Character Overrun Count", "clear-overrun": "Clear Overrun Counter",
      ]), "exception": response(), "session": .left(.sequence),
      "session.unanswered": status(.unanswered), "interface.canopen": detail("interface", ["canopen": "CANopen"]),
      "registers.changed": .test { hasNewValues($0.records) }, "registers.written": .left(.sequence),
    ],
    // Its objects, indications and commands are details with the same names.
    "dnp3": [
      "function": .record { value, record in record.facts.contains { $0["function"] == value } },
      "function.unknown": .test { $0.texts(.field(.dnp3Function)).contains { $0.hasPrefix("FUNCTION_") } },
      "function.CONFIRM": .left(.sequence), "status": response(), "qualifier": .left(.encoding), "link": .left(.sequence),
      "message": .left(.encoding), "session": .left(.sequence), "session.unanswered": status(.unanswered),
      "session.broadcast": .test { $0.texts(.field(.dnp3Outstation)).contains { Int($0)! >= 0xfffd } },
      "session.several-stations": .test { Set($0.texts(.field(.dnp3Outstation)).filter { Int($0)! < 0xfffd }).count > 1 },
    ],
    "rdp": [
      "request.cookie": any(.rdpCookie), "request.old-client": .record { $1.type == "rdp" && $1.query != nil && $1.details["offer"].isEmpty },
      "security": field(.rdpSecurity),
      "failure": response(), "result": response(), "credssp": response(), "session.unanswered": status(.unanswered),
      "client.minimal": .record { $1.buffers[.rdpClientName] != nil && $1.details["color-depth"].isEmpty },
      "client.monitors": .test { $0.has(detail: "monitors") }, "client.redirected-session": .test { $0.has(detail: "session") },
      "client.product-id": .test { $0.has(detail: "product-id") }, "method": field(.rdpEncryption), "level": field(.rdpEncryption),
      "login.shell": .test { $0.has(detail: "shell") }, "session.tls": .test { $0.records.contains { $0.type == "tls" } },
      "session.credssp": .test { $0.has(detail: "auth") }, "session": .left(.sequence),
    ],
    "rdpeudp": [
      "handshake.repeated": .left(.sequence), "handshake.unanswered": status(.unanswered), "data": .left(.encoding),
      "handshake.cookie-hash": .left(.encoding), "handshake.smaller-datagrams": .left(.encoding),
      "handshake.downgrade": .record { $1.status == .ok && $1.details["client-version"] != $1.details["server-version"] },
    ],
    "coap": [
      "method": request(), "code": response(), "option.Uri-Host": any(.coapHost), "token": .left(.encoding),
      "message": .left(.sequence), "message.unanswered": status(.unanswered), "message.ping": request(["ping": "PING"]),
      "block": .left(.encoding), "type": .left(.encoding), "response": .left(.sequence),
      "observe.notify": .test { $0.texts(.request).contains { $0.hasPrefix("NOTIFY ") } }, "observe.reset": .left(.sequence),
      "format": detail("format", [
        "text": "text/plain; charset=utf-8", "link-format": "application/link-format", "xml": "application/xml",
        "octet-stream": "application/octet-stream", "exi": "application/exi", "json": "application/json",
        "json-patch": "application/json-patch+json", "merge-patch": "application/merge-patch+json",
        "cbor": "application/cbor", "senml+json": "application/senml+json", "senml+cbor": "application/senml+cbor",
      ]),
    ],
  ]) { $1 }
}
