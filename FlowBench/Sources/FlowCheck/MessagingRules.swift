import Foundation
import SwiftFlowCore

/// Where records show the behaviours of MQTT, RFB, IRC and XMPP.
extension CoverageRules {
  private typealias Record = SwiftFlowCore.Transaction

  private static func isFromServer(_ record: Record) -> Bool { record.details["from"] == ["server"] }
  private static func starts(_ record: Record, _ start: String) -> Bool { record.query?.hasPrefix(start) == true }
  private static func slug(_ text: some StringProtocol) -> String {
    String(text.lowercased().map { $0 == " " ? "-" : $0 })
  }
  private static func flag(_ name: String) -> CoverageRule { .record { $1.details["flag"].contains(name) } }
  private static func words(_ place: RecordView.Place, _ names: [String: String] = [:]) -> CoverageRule {
    .word([place], names)
  }
  private static let unanswered = CoverageRule.test { $0.records.contains { $0.status == .unanswered } }

  static let messaging: [String: Rules] = [
    "mqtt": [
      "packet": .record { starts($1, $0) && $1.query?.dropFirst($0.count).first.map { $0 == " " } != false },
      // A client that leaves as it should is not in the records.
      "packet.DISCONNECT": .left(.sequence),
      "version": words(.field(.mqttVersion)), "connect.clean": flag("clean"),
      "connect.resumed": words(.detail("session"), ["resumed": "present"]),
      "connect.no-id": .record { $1.query == "CONNECT" }, "login.user": flag("user"), "login.password": flag("password"),
      "login.enhanced": .record { starts($1, "CONNECT") && !$1.details["auth"].isEmpty },
      "login.again": .record { $1.query == "AUTH" }, "will.message": .test { $0.has(detail: "will") },
      "will.retain": flag("will-retain"), "qos": .record { starts($1, "PUBLISH") && $1.details["qos"] == [$0] },
      "message.retain": flag("retain"), "message.duplicate": flag("duplicate"),
      "message.empty": .record { $1.details["size"] == ["0"] },
      "message.large": .record { ($1.details["size"].first.flatMap { Int($0) } ?? 0) > 65_536 },
      "message.from-server": .record { starts($1, "PUBLISH") && isFromServer($1) },
      "topic.several": .record { starts($1, "SUBSCRIBE") && $1.query!.contains(", ") },
      "topic.wildcard": .record { starts($1, "SUBSCRIBE") && $1.query!.contains { $0 == "+" || $0 == "#" } },
      "topic.shared": .record { starts($1, "SUBSCRIBE") && $1.query!.contains("$share/") },
      "topic.alias": .left(.encoding),
      "reason": .record { value, record in
        let texts = record.response?.components(separatedBy: ", ") ?? [String((record.query ?? "").dropFirst("DISCONNECT ".count))]
        return texts.contains { slug($0) == value }
      },
      "property": .valueTest { value, view in view.texts(.detail("property")).contains { slug($0) == value } },
      "session.split": .left(.encoding), "session.combined": .left(.encoding), "session.unanswered": unanswered,
    ],
    "rfb": [
      "version": .word(
        [.field(.rfbClientVersion), .field(.rfbServerVersion)],
        ["3.3": "003.003", "3.7": "003.007", "3.8": "003.008", "3.889": "003.889"]),
      "security": words(
        .field(.rfbSecurity), [
          "invalid": "Invalid", "none": "None", "vnc": "VNC Authentication", "tight": "Tight", "vencrypt": "VeNCrypt",
          "apple": "Apple Remote Desktop",
        ]),
      "offer.several": .record { $1.details["offer"].count > 1 },
      "result.failed": .record { $1.response?.hasPrefix("authentication failed") == true },
      "result.too-many": .record { $1.response?.hasPrefix("too many attempts") == true },
      "result.refused": .record { $1.response?.hasPrefix("refused") == true },
      "result.reason": .record { $1.status == .error && $1.response!.contains(": ") },
      "desktop.named": .test { $0.has(.rfbDesktop) },
      "desktop.unnamed": .record { $1.response?.contains("x") == true && $1.buffers[.rfbDesktop] == nil && $1.status == .ok },
      "message": .left(.content), "encoding": .left(.content), "session.dropped": unanswered,
    ],
    "irc": [
      "command": .record { !isFromServer($1) && $1.query!.split(separator: " ")[0] == $0 },
      "command.PONG": .left(.sequence),
      "code": .record { starts($1, $0 + " ") || $1.response?.hasPrefix($0 + " ") == true },
      "channel.key": .record { starts($1, "JOIN ") && $1.query!.hasSuffix(" ***") },
      "message.incoming": .record { isFromServer($1) && (starts($1, "PRIVMSG") || starts($1, "NOTICE")) },
      "message.private": .record {
        !isFromServer($1) && (starts($1, "PRIVMSG") || starts($1, "NOTICE")) && $1.bufferText(.ircTarget)?.hasPrefix("#") == false
      },
      "capability.refused": .record { $1.response == "CAP NAK" },
      "auth": .record { $1.query == "AUTHENTICATE \($0)" }, "auth.cancelled": words(.detail("auth")),
      "session.ended-by-server": .record { $1.status == .error && $1.response?.hasPrefix("ERROR") == true },
      "session.starttls": .record { $1.response?.hasPrefix("670 ") == true }, "session.split": .left(.encoding),
      "session.dropped": unanswered, "line": .left(.encoding),
      "file.incoming": .record { $1.details["dcc"] == ["SEND"] && isFromServer($1) },
      "file.outgoing": .record { $1.details["dcc"] == ["SEND"] && !isFromServer($1) },
      "file.reverse": .record { $1.bufferText(.ircDataEndpoint)?.hasSuffix(":0") == true },
      "file.quoted-name": .record { $1.bufferText(.ircFilename)?.contains(" ") == true },
    ],
    "xmpp": [
      "stream": .record { starts($1, "STREAM ") && $1.details["namespace"] == ["jabber:\($0)"] },
      "stream.answered": .record { $1.response == "stream" }, "session.dropped": unanswered,
      "session.starttls": .record { $1.response == "proceed" }, "starttls.refused": .record { $1.response == "failure" },
      "auth": .record { $1.query == "AUTH \($0)" }, "auth.challenge": words(.detail("auth")),
      "iq": .record { starts($1, "IQ \($0) ") },
      "condition": .record { $1.response == $0 || $1.query == "STREAM-ERROR \($0)" || $1.details["error"] == [$0] },
      "message": .record { starts($1, "MESSAGE") && $1.details["type"] == [$0] },
      "presence": .record { $1.query == "PRESENCE \($0)" }, "dialback": .record { starts($1, "DIALBACK \($0) ") },
      "dialback.valid": words(.response), "dialback.invalid": words(.response), "xml": .left(.encoding),
    ],
  ]
}
