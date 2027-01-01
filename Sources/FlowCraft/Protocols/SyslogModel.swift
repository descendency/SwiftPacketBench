import Foundation

/// Log messages from devices and servers, over UDP or TCP. Nothing answers them.
struct SyslogModel: ProtocolModel {
  let transport: Conversation.Transport
  let name: String
  let port: UInt16 = 514
  let cases: [ProtocolCase]
  let behaviours: [Behaviour]

  init(transport: Conversation.Transport = .udp) {
    self.transport = transport
    name = transport == .tcp ? "syslog-tcp" : "syslog"
    cases = Self.recipes.map(\.info)
    behaviours =
      Self.known
      + (transport == .tcp
        ? behaviourList([
          "RFC 6587 section 3.4": "framing.octet-counting framing.newline framing.several",
          "RFC 5425": "session.tls",
        ]) : behaviourList(["RFC 5426 section 3.2": "message.fragmented"]))
  }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  private static let facilities = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp",
    "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
  ]
  private static let severities = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]

  private static let known = behaviourList([
    "RFC 5424 section 6.2.1":
      facilities.map { "facility.\($0)" }.joined(separator: " ") + " "
      + severities.map { "severity.\($0)" }.joined(separator: " "),
    "RFC 3164 section 4": "format.bsd format.no-header tag.pid tag.plain",
    "RFC 5424 section 6": "format.ietf header.nil time.utc time.offset time.fraction text.utf-8 text.none",
    "RFC 5424 section 7": "data.timeQuality data.origin data.meta data.private data.several data.escaped data.none",
    "RFC 5424 section 6.1": "message.long",
    "RFC 5848": "data.ssign",
    "RFC 5674": "data.alarm",
    "Common practice": "content.cef content.leef content.json content.key-value content.cisco time.year",
  ])

  private enum Form { case bsd, ietf }

  private static func send(
    _ message: [UInt8], priority: Int, source: [String] = [], text: String?, _ out: inout ConversationBuilder
  ) {
    let (facility, severity) = (facilities[priority / 8], severities[priority % 8])
    out.cover("facility.\(facility)", "severity.\(severity)")
    if message.count > 1024 { out.cover("message.long") }
    if out.model.transport == .tcp {
      // One sender uses one kind of framing.
      if out.turn == 0 ? out.number(0..<2) == 0 : out.conversation.behaviours.contains("framing.octet-counting") {
        out.cover("framing.octet-counting")
        out.client(Content("\(message.count) ") + Content(message))
      } else {
        out.cover("framing.newline")
        out.client(Content(message + [10]))
      }
      if out.turn > 0 { out.cover("framing.several") }
    } else {
      if message.count > (out.client.contains(":") ? 1452 : 1472) { out.cover("message.fragmented") }
      out.client(Content(message))
    }
    out.expect(ExpectedTransaction("syslog", request: "\(facility).\(severity) \(source.isEmpty ? "-" : source.joined(separator: " "))", .ok,
        fields: details([
          "facility": facility, "severity": severity, "host": source.first, "program": source.last,
          "message": text,
        ])))
  }

  private static func clock(_ out: inout ConversationBuilder) -> String {
    String(format: "22:%02d:%02d", Int(out.number(14..<60)), Int(out.number(0..<60)))
  }
  private static func bsd(
    _ priority: Int, _ tag: String, _ text: String, pid: Bool = true, year: Bool = false,
    host: String = "web1", _ out: inout ConversationBuilder
  ) {
    let mark = pid ? "\(tag)[\(out.number(300..<32000))]" : tag
    let time = "Nov 14 " + (year ? "2023 " : "") + clock(&out)
    let line = ["CEF", "LEEF"].contains(tag) ? "\(mark):\(text)" : "\(mark): \(text)"
    send(Array("<\(priority)>\(time) \(host) \(line)".utf8), priority: priority, source: [host, tag], text: text, &out)
    out.cover("format.bsd", pid ? "tag.pid" : "tag.plain")
    if year { out.cover("time.year") }
  }

  private static func ietf(
    _ priority: Int, _ app: String, data: [String] = [], _ text: String?, id: String = "-", mark: Bool = false,
    zone: String = "Z", fraction: Bool = true, _ out: inout ConversationBuilder
  ) {
    let time = "2023-11-14T\(clock(&out))" + (fraction ? ".\(out.number(100..<1000))" : "") + zone
    let head = "<\(priority)>1 \(time) web1.example.test \(app) \(out.number(300..<32000)) \(id) "
    var bytes = Array((head + (data.isEmpty ? "-" : data.joined())).utf8)
    if let text { bytes += [32] + (mark ? [0xef, 0xbb, 0xbf] : []) + Array(text.utf8) } else { out.cover("text.none") }
    send(bytes, priority: priority, source: ["web1.example.test", app], text: text, &out)
    out.cover("format.ietf", zone == "Z" ? "time.utc" : "time.offset")
    if data.isEmpty { out.cover("data.none") }
    if fraction { out.cover("time.fraction") }
    if mark { out.cover("text.utf-8") }
    if data.count > 1 { out.cover("data.several") }
    for item in data {
      let name = item.dropFirst().prefix { $0 != " " && $0 != "]" }
      out.cover("data.\(name.contains("@") ? "private" : String(name))")
      if item.contains("\\") { out.cover("data.escaped") }
    }
    if id == "-" { out.cover("header.nil") }
  }

  /// Facility, severity, program, text and weight.
  private static let events: [(Int, Int, String, String, UInt64)] = [
    (0, 4, "kernel", "eth0: link is down", 40),
    (0, 6, "kernel", "[UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.7 DST=192.0.2.10 PROTO=TCP SPT=44122 DPT=23", 120),
    (0, 0, "kernel", "Kernel panic - not syncing: Fatal exception", 1),
    (1, 5, "alice", "backup finished", 10),
    (2, 6, "postfix/smtpd", "connect from mail.example.net[203.0.113.4]", 60),
    (3, 6, "systemd", "Started Daily apt download activities.", 80),
    (3, 2, "smartd", "Device: /dev/sda, SMART Failure: DATA CHANNEL IMPENDING FAILURE", 2),
    (4, 6, "sshd", "Accepted publickey for alice from 10.1.0.9 port 52144 ssh2", 80),
    (4, 4, "sshd", "Failed password for invalid user admin from 203.0.113.9 port 40022 ssh2", 90),
    (5, 6, "syslogd", "restart", 5),
    (6, 3, "cupsd", "Printer office-1 stopped: unable to connect", 5),
    (7, 6, "innd", "rejected 435 duplicate", 1),
    (8, 6, "uucico", "call complete (12 seconds)", 1),
    (9, 6, "CRON", "(root) CMD (/usr/lib/sa/sa1 1 1)", 50),
    (10, 5, "sudo", "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls", 30),
    (11, 6, "vsftpd", "OK LOGIN: Client \"10.1.0.5\"", 5),
    (12, 6, "ntpd", "kernel reports TIME_ERROR: 0x41: Clock Unsynchronized", 5),
    (13, 1, "auditd", "Audit daemon is low on disk space for logging", 2),
    (14, 1, "raid", "Array degraded", 2),
    (15, 7, "clockd", "tick adjusted by 3 us", 2),
    (16, 6, "haproxy", "10.1.0.8:51234 [14/Nov/2023:22:13:20] front back/web1 0/0/1/7/8 200 512", 60),
    (17, 7, "app", "cache miss for key user:42", 20),
    (18, 3, "app", "database timeout after 5000 ms", 8),
    (19, 5, "slapd", "conn=1001 op=2 SRCH base=\"dc=example,dc=test\" scope=2", 20),
    (20, 6, "vpnd", "tunnel to 203.0.113.20 established", 20),
    (21, 4, "wlc", "client 02:00:5e:10:00:01 roamed too often", 10),
    (22, 5, "router", "OSPF neighbor 10.0.0.2 went from Loading to Full", 10),
    (23, 6, "dhcpd", "DHCPACK on 10.1.0.44 to 02:00:5e:10:00:44 via eth0", 60),
  ]

  private static let recipes: [Recipe] =
    events.map { facility, severity, tag, text, weight in
      Recipe("\(facilities[facility]).\(severities[severity])", weight, ends: false) {
        bsd(facility * 8 + severity, tag, text, pid: facility != 0, &$0)
      }
    } + [
      Recipe("no-header", 3, ends: false) { out in
        // A relay must accept text without time and host.
        send(Array("<13>Use the BFG!".utf8), priority: 13, text: "Use the BFG!", &out)
        out.cover("format.no-header")
      },
      Recipe("ietf.plain", 60, ends: false) {
        ietf(165, "evntslog", "An application event log entry", id: "ID47", &$0)
      },
      Recipe("ietf.offset", 20, ends: false) {
        ietf(134, "app", "request served", zone: $0.pick(["-07:00", "+02:00", "+05:30"]), fraction: false, &$0)
      },
      Recipe("ietf.text", 15, ends: false) {
        ietf(34, "su", "'su root' failed for J\u{f6}rg on /dev/pts/8 \u{2013} \u{2713}", id: "ID47", mark: true, &$0)
      },
      Recipe("ietf.private", 20, ends: false) {
        ietf(
          165, "evntslog", data: ["[exampleSDID@32473 iut=\"3\" eventSource=\"Application\" eventID=\"1011\"]"],
          "An event", id: "ID47", mark: true, &$0)
      },
      Recipe("ietf.several", 10, ends: false) {
        ietf(
          165, "evntslog",
          data: ["[exampleSDID@32473 iut=\"3\" eventID=\"1011\"]", "[examplePriority@32473 class=\"high\"]"], nil,
          id: "ID47", &$0)
      },
      Recipe("ietf.quality", 10, ends: false) {
        ietf(
          46, "rsyslogd", data: ["[timeQuality tzKnown=\"1\" isSynced=\"1\" syncAccuracy=\"60000\"]"], "started", &$0)
      },
      Recipe("ietf.origin", 6, ends: false) {
        ietf(
          46, "rsyslogd",
          data: [
            "[origin ip=\"192.0.2.10\" ip=\"2001:db8::10\" enterpriseId=\"32473\" software=\"bench\" swVersion=\"1.0\"]",
            "[meta sequenceId=\"\($0.turn + 1)\" sysUpTime=\"37\" language=\"en\"]",
          ], "statistics", &$0)
      },
      Recipe("ietf.escaped", 4, ends: false) {
        ietf(131, "app", data: ["[query@32473 text=\"say \\\"hi\\\" \\\\ [a\\]\"]"], "bad query", &$0)
      },
      Recipe("ietf.alarm", 3, ends: false) {
        ietf(
          161, "snmpd",
          data: ["[alarm resource=\"linkDown\" probableCause=\"61\" perceivedSeverity=\"major\" eventType=\"2\"]"],
          "link down", &$0)
      },
      Recipe("cisco", 60, ends: false) { out in
        bsd(
          166, "%ASA-6-302013",
          "Built outbound TCP connection 1001 for outside:198.51.100.7/443 to inside:10.1.0.9/50122", pid: false,
          year: true, host: "fw1", &out)
        out.cover("content.cisco")
      },
      Recipe("cef", 30, ends: false) { out in
        bsd(
          132, "CEF",
          "0|Example|Firewall|1.0|100|Blocked connection|5|src=10.1.0.9 dst=198.51.100.7 dpt=445 act=blocked",
          pid: false, host: "fw1", &out)
        out.cover("content.cef")
      },
      Recipe("leef", 8, ends: false) { out in
        bsd(
          132, "LEEF", "1.0|Example|IDS|2.1|4001|src=10.1.0.9\tdst=198.51.100.7\tsev=7", pid: false, host: "ids1", &out)
        out.cover("content.leef")
      },
      Recipe("json", 40, ends: false) { out in
        ietf(
          134, "api", #"{"level":"info","method":"GET","path":"/v1/items","status":200,"ms":12}"#, fraction: true, &out)
        out.cover("content.json")
      },
      Recipe("key-value", 40, ends: false) { out in
        bsd(
          189, "fortigate",
          "devname=\"fw2\" type=\"traffic\" subtype=\"forward\" srcip=10.1.0.9 dstip=198.51.100.7 action=\"accept\"",
          pid: false, host: "fw2", &out)
        out.cover("content.key-value")
      },
      Recipe("long", 6, ends: false) { out in
        // The engine splits datagrams for IPv4 only.
        let lines = out.client.contains(":") ? 30 : Int(out.number(30..<90))
        let trace = String(repeating: " at com.example.Pool.take(Pool.java:117)", count: lines)
        bsd(139, "java", "java.lang.IllegalStateException: pool exhausted" + trace, &out)
      },
    ]
}
