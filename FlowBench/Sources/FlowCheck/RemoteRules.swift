import SwiftFlowCore

extension CoverageRules {
  /// Remote shells, and the services of ONC RPC.
  static let remote: [String: Rules] = [
    "telnet": [
      "command": .left(.encoding), "typing": .left(.encoding), "option.refused": .left(.sequence),
      "option": .word([.detail("clientOption"), .detail("serverOption")], [
        "echo": "echo", "suppress-go-ahead": "suppress go ahead", "terminal-type": "terminal type", "window-size": "window size",
        "terminal-speed": "terminal speed", "display": "X display", "environment": "environment",
        "authentication": "authentication", "encryption": "encryption",
      ]),
      "values.terminal-type": any(.loginTerminal), "values.window-size": detail("window", ["window-size": ""]),
      "values.terminal-speed": detail("speed", ["terminal-speed": ""]), "values.display": detail("display", ["display": ""]),
      "values.environment": detail("variable", ["environment": ""]), "values.user": detail("variable", ["user": "USER"]),
      "authentication": .valueTest { value, view in
        view.records.contains {
          !$0.details["authentication"].isEmpty && $0.response == (value == "accepted" ? "accepted" : "refused")
        }
      },
      "session.encrypted": .test { $0.has(detail: "authentication") && $0.records.allSatisfy { $0.status == .ok } },
      "session.no-login": request(["no-login": "SESSION"]),
      "login.accepted": response(), "login.refused": response(), "login.unanswered": status(.unanswered),
      "login.repeated": .test { $0.records.count > 1 },
      "login.no-name": .record { $1.query == "LOGIN" }, "login.no-password": .left(.sequence),
      "login.timed-out": .test { $0.texts(.detail("message")).contains { $0.contains("timed out") } },
    ],
    "rlogin": [
      "start": .left(.sequence), "typing": .left(.encoding), "window.request": .left(.encoding),
      "window.size": detail("window", ["size": ""]), "login.accepted": response(), "login.refused": response(),
      "login.unanswered": status(.unanswered), "login.repeated": .test { $0.records.count > 1 },
    ],
    "rsh": [
      "errors": .left(.sequence), "output": .left(.sequence), "input": .left(.sequence), "reply.ok": status(.ok),
      "reply.error": status(.error), "reply.none": status(.unanswered),
    ],
    "portmapper": calls.merging([
      "v2": procedure("2"), "v3": procedure("3"), "v4": procedure("4"), "lookup.missing": says(.response, "not registered"),
      "lookup.followed": .left(.sequence), "registration.refused": response(),
    ]) { $1 },
    "mount": calls.merging([
      "v1": procedure("1"), "v1.refused": says(.response, "EACCES"), "v3": procedure("3"), "flavor": detail("flavor"),
      "status": .record { $1.response == "MNT3ERR_\($0)" },
    ]) { $1 },
    "nfs": calls.merging([
      "v2": procedure("2"), "v2.refused": .record { $1.response?.hasPrefix("NFSERR_") == true }, "v3": procedure("3"),
      "v4.NULL": procedure("4"), "v4.refused": .record { $1.response?.hasPrefix("NFS4ERR_") == true },
      "status": .record { $1.response == "NFS3ERR_\($0)" }, "creation": detail("creation"), "stability": detail("stability"),
      "minor": detail("minorVersion"), "operation": detail("operation"), "message.fragments": .left(.encoding),
      "gss.init": request(["init": "RPCSEC_GSS_INIT"]), "gss.destroy": request(["destroy": "RPCSEC_GSS_DESTROY"]),
      "gss": detail("protection"),
    ]) { $1 },
  ]

  /// What all programs have in common.
  private static let calls: Rules = [
    "credential": detail("credential", ["none": "AUTH_NONE", "sys": "AUTH_SYS", "gss": "RPCSEC_GSS"]), "reply": response(),
    "record": .left(.encoding), "call.outstanding": .left(.sequence), "call.repeated": .left(.sequence),
    "call.unanswered": status(.unanswered),
  ]

  /// An answered call of a procedure in one version of its program.
  private static func procedure(_ version: String) -> CoverageRule {
    .record { name, record in
      record.status == .ok && record.bufferText(.rpcVersion) == version && record.query?.split(separator: " ").first == name[...]
    }
  }
}
