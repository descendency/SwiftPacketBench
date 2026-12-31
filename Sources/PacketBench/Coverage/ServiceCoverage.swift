import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for addresses and time.
  static let services: [String: Check] = [
    "dhcp": Check(
      scope: ["message", "state", "path", "flag", "query", "option", "relay", "boot"], loose: ["state"],
      observe: { flow, _ in dhcp(flow.datagrams.compactMap { $0.layer as? DHCPv4 }) }),
    "ntp": Check(
      scope: [
        "version", "mode", "leap", "stratum", "source", "kiss", "client", "auth", "extension", "nts", "control",
        "control-error", "private",
      ],
      observe: ntp),
  ]

  private static func dhcp(_ messages: [DHCPv4]) -> Set<String> {
    var shown = Set<String>()
    for message in messages {
      shown.insert("message.\(message.messageTypeName)")
      if message.broadcast { shown.insert("flag.broadcast") }
      shown.insert(message.gatewayAddress == .any && message.op == 1 && message.messageType != 10 ? "path.unicast" : "path.relayed")
      if message.op == 1, message.hops > 1 { shown.insert("relay.several-hops") }
      for option in message.options {
        if case .other = option.content, message.options.filter({ $0.code == option.code }).count == 1 {
          shown.insert("option.unread \(option.code)")
        } else if message.options.filter({ $0.code == option.code }).count > 1 {
          shown.insert("option.split")
          if case .other? = message.optionValue(option.code) { shown.insert("option.unread \(option.code)") }
        }
        shown.insert("option.\(option.name ?? String(option.code))")
      }
      if case .relayAgent(let list)? = message.optionValue(82) {
        for item in list { shown.insert("relay.\(item.name ?? String(item.code))") }
      }
      if let vendor = message.vendorClassIdentifier {
        if vendor.hasPrefix("PXEClient") { shown.insert("boot.pxe") }
        if vendor.hasPrefix("HTTPClient") { shown.insert("boot.http") }
      }
      if message.messageType == 3 {
        // RFC 2131 section 4.3.2 tells the states apart by what a request holds.
        if message.serverIdentifier != nil {
          shown.insert("state.selecting")
        } else if message.requestedAddress != nil {
          shown.insert("state.init-reboot")
        } else {
          shown.insert(message.gatewayAddress == .any ? "state.renewing" : "state.rebinding")
        }
      }
      if message.messageType == 10 {
        if message.clientAddress != .any {
          shown.insert("query.address")
        } else if case .identifier? = message.optionValue(61) {
          shown.insert("query.client-identifier")
        } else if message.clientHardwareAddress.contains(where: { $0 != 0 }) {
          shown.insert("query.hardware")
        }
      }
    }
    // Answers repeat the address of the relay agent.
    if messages.first?.gatewayAddress == .any {
      shown.remove("path.relayed")
      shown.insert("path.unicast")
    } else {
      shown.remove("path.unicast")
      shown.insert("path.relayed")
    }
    return shown
  }

  private static func ntp(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var keys: [UInt32: Data] = [:]
    /// The keys of the server, by the identifiers of the requests.
    var secrets: [Data: Data] = [:]
    for line in record.keyLog ?? [] {
      let parts = line.split(separator: " ")
      if parts[0] == "NTP_KEY", let number = UInt32(parts[1]) { keys[number] = bytes(hex: parts[3]) }
      if parts[0] == "NTS_KEYS" { secrets[bytes(hex: parts[1])] = bytes(hex: parts[3]) }
    }
    var shown = Set<String>()
    for (fromServer, layer) in flow.datagrams {
      guard let message = layer as? NTP else { continue }
      shown.insert("mode.\(message.modeName)")
      if let control = message.control {
        shown.insert("control.\(control.operationName ?? "unread")")
        if control.operationName == nil { shown.remove("control.unread") }
        if control.hasMore { shown.insert("control.fragments") }
        if let failure = control.failure { shown.insert("control-error.\(failure)") }
        if case .code(let id, _)? = message.authenticator, let key = keys[id],
          message.isAuthentic(key: key, algorithm: .sha1) {
          shown.insert("control.authenticated")
        }
        if control.operationName == "READVAR", control.isResponse, control.failure == nil, control.variables.isEmpty {
          shown.insert("control.unread")
        }
        continue
      }
      if let message = message.privateMessage {
        if message.errorCode != 0 {
          shown.insert("private.error")
        } else if message.isResponse, message.hosts.count == Int(message.itemCount) {
          shown.insert("private.\(message.requestName ?? "unread")")
        }
        continue
      }
      shown.insert("version.\(message.version)")
      for field in message.extensions {
        switch field.type {
        case 0x0104: shown.insert("nts.unique-identifier")
        case 0x0204: shown.insert("nts.cookie")
        case 0x0304: shown.insert("nts.placeholder")
        case 0x0404:
          shown.insert("nts.authenticator")
          if fromServer, let id = message.extensions.first(where: { $0.type == 0x0104 })?.value,
            let inner = message.encryptedExtensions(key: secrets[Data(id)] ?? Data()),
            inner.contains(where: { $0.type == 0x0204 }) {
            shown.insert("nts.encrypted-cookies")
          }
        default: shown.insert("extension.unknown")
        }
      }
      switch message.authenticator {
      case .cryptoNAK?: shown.insert("auth.crypto-nak")
      case .code(let id, _)?:
        let algorithm = NTP.AuthenticationAlgorithm.allCases.first {
          message.isAuthentic(key: keys[id] ?? Data(), algorithm: $0)
        }
        shown.insert("auth.\(algorithm?.rawValue ?? "unread")")
      case nil: break
      }
      if !fromServer {
        if message.mode == 3, message.precision == 0, message.poll == 0 { shown.insert("client.minimal") }
        continue
      }
      shown.insert("leap.\(["none", "insert", "delete", "unsynchronized"][Int(message.leapIndicator)])")
      if let code = message.kissCode {
        shown.insert("kiss.\(code)")
      } else if let clock = message.referenceClock {
        shown.formUnion(["source.\(clock)", "stratum.primary"])
      } else {
        shown.insert(message.referenceAddress == nil ? "stratum.unsynchronized" : "stratum.secondary")
      }
    }
    return shown
  }
}
