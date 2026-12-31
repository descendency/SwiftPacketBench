import FlowCraft
import Foundation
import SwiftFlowCore

struct Failure: Error, CustomStringConvertible {
  let description: String
  init(_ reason: String) { description = reason }
}

/// Compares SwiftFlow's records with the expected ones while both are still being produced.
/// Either side can arrive first. Matched flows are forgotten, so memory stays bounded.
final class Verifier: @unchecked Sendable {
  typealias Observed = SwiftFlowCore.Flow

  private struct Key: Hashable {
    let transport, client, server: String
  }
  private struct Match {
    let expected: ExpectedFlow
    let uid: String
  }

  private let lock = NSLock()
  private var expected = [Key: [ExpectedFlow]]()
  private var observed = [Key: [Observed]]()
  private var transactions = [String: [SwiftFlowCore.Transaction]]()
  /// Matched flows that may still receive transactions.
  private var settling = [Match]()
  private var clock: UInt64 = 0

  private(set) var matched = 0
  /// What SwiftFlow made of each connection with packet edits, by flow name.
  private(set) var edited = [String: String]()
  private(set) var editedFlows = 0
  private(set) var states = [String: Int]()
  private(set) var outcomes = [String: Int]()
  /// Known shortcomings of SwiftFlow, which do not fail the check.
  private(set) var gaps = [String: Int]()
  private(set) var problems = [String]()
  private(set) var problemCount = 0

  private func report(_ problem: String) {
    problemCount += 1
    if problems.count < 20 { problems.append(problem) }
  }

  func expect(_ flow: ExpectedFlow) {
    lock.withLock {
      func endpoint(_ address: String, _ port: UInt16) -> String {
        "\(FlowEndpoint(address: IPAddress(address)!, port: port))"
      }
      let key = Key(
        transport: flow.transport.rawValue, client: endpoint(flow.client, flow.clientPort),
        server: endpoint(flow.server, flow.serverPort))
      clock = max(clock, flow.lastMicrosecond)
      if let found = Self.take(key, from: &observed) {
        compare(flow, found)
      } else {
        expected[key, default: []].append(flow)
      }
      if settling.count >= 4096 { settle(final: false) }
    }
  }

  func receive(_ event: FlowEvent) {
    lock.withLock {
      switch event {
      case .flow(let flow):
        let key = Key(
          transport: flow.transport.name, client: "\(flow.originator)", server: "\(flow.responder)")
        if let wanted = Self.take(key, from: &expected) {
          compare(wanted, flow)
        } else {
          observed[key, default: []].append(flow)
        }
      case .transaction(let transaction, _):
        transactions[transaction.uid ?? "", default: []].append(transaction)
      default: break
      }
    }
  }

  private static func take<T>(_ key: Key, from table: inout [Key: [T]]) -> T? {
    guard var list = table[key] else { return nil }
    let first = list.removeFirst()
    table[key] = list.isEmpty ? nil : list
    return first
  }

  private func compare(_ expected: ExpectedFlow, _ found: Observed) {
    // SwiftFlow finishes a flow at its close. Packets after that belong to no record.
    func matches(
      _ totals: ExpectedFlow.Totals, _ late: ExpectedFlow.Totals, _ packets: Int, _ datagrams: Int?,
      _ payload: Int
    ) -> Bool {
      // Later fragments were joined to the first. Each had an IPv4 header, and every packet has
      // an Ethernet header, which is not a part of the datagram.
      let joined = (totals.laterFragments ?? 0) - (late.laterFragments ?? 0)
      let sent = totals.packets - late.packets
      return sent - joined == packets
        && totals.frameBytes - late.frameBytes - 14 * sent - 20 * joined == datagrams
        && totals.payloadBytes - late.payloadBytes == payload
    }
    let state: ConnState =
      switch expected.transport {
      case .udp: expected.fromServer.packets > 0 ? .finished : .attempted
      case .tcp:
        switch expected.ending {
        case .closed, .closedByServer: .finished
        case .reset: .resetByOriginator
        case .resetByServer: .resetByResponder
        case .refused: .rejected
        case .unanswered: .attempted
        case .abandoned: .established
        }
      }
    let start = found.start.timeIntervalSince1970 * 1e6 - Double(FlowCapture.epochSeconds) * 1e6
    let end = Double(expected.closeMicrosecond ?? expected.lastMicrosecond)
    let sameTotals =
      matches(
        expected.fromClient, expected.clientAfterClose, found.originatorPackets,
        found.originatorDatagramBytes, found.originatorBytes)
      && matches(
        expected.fromServer, expected.serverAfterClose, found.responderPackets,
        found.responderDatagramBytes, found.responderBytes)
    var faults = [String]()
    if !sameTotals { faults.append("totals") }
    if found.state != state { faults.append("state \(found.state.rawValue)") }
    if abs(start - Double(expected.firstMicrosecond)) >= 1.5 { faults.append("start \(start)") }
    if abs(start + found.duration * 1e6 - end) >= 1.5 { faults.append("end") }
    // Edits may change what a monitor should report. Show the result without a verdict.
    if expected.edited {
      editedFlows += 1
      if edited.count < 100 {
        edited[expected.name] =
          faults.isEmpty ? "as sent" : "differs in \(faults.joined(separator: ", "))"
      }
      faults = []
    }
    if faults.isEmpty {
      matched += 1
      states[found.state.rawValue, default: 0] += 1
    } else {
      report("\(expected.name): wrong \(faults.joined(separator: ", ")). Expected \(expected) found \(found)")
    }
    settling.append(Match(expected: expected, uid: found.uid))
  }

  private func settle(final: Bool) {
    settling.removeAll { match in
      let found = transactions[match.uid] ?? []
      let wanted = match.expected.transactions
      // SwiftFlow reports an unanswered DNS query after ten seconds.
      guard
        final || (found.count >= wanted.count && match.expected.lastMicrosecond + 60_000_000 < clock)
      else { return false }
      transactions[match.uid] = nil
      guard !match.expected.edited else { return true }
      var left = found
      for item in wanted {
        guard let place = left.firstIndex(where: { Self.agree(item, $0) }) else {
          if let gap = Self.unseen(item, match.expected) {
            gaps[gap, default: 0] += 1
            continue
          }
          let list = left.map { "\($0.type) \($0.query ?? "") -> \($0.response ?? "") \($0.status.rawValue)" }
          report("\(match.expected.name) flow \(match.expected.id): no transaction \(item) in \(list)")
          return true
        }
        let twin = left.remove(at: place)
        if twin.status.rawValue != item.outcome.rawValue {
          let gap =
            switch item.kind {
            case "quic": "quic: a refused handshake is reported as ok"
            case "tls": "tls: a certificate that the client rejects is reported as ok"
            case "pgsql": "pgsql: an error in a later statement of a pipeline is reported as unanswered"
            default: "ftp: a transfer that fails after its first reply is reported as ok"
            }
          gaps[gap, default: 0] += 1
        }
        // It takes a HelloRetryRequest for the answer, and then finds no suite in it.
        let isRetried = item.kind == "quic" && item.outcome == .ok && twin.response != item.response
        if isRetried { gaps["quic: cipher and ja3s are missing after a HelloRetryRequest", default: 0] += 1 }
        for (name, value) in (item.fields ?? [:]).sorted(by: { $0.key < $1.key })
        where name != "preliminary" && !(isRetried && ["cipher", "ja3s"].contains(name)) {
          let seen = Self.field(name, of: twin)
          if seen == nil, name.hasPrefix("host_key") {
            gaps["\(item.kind): \(name) is missing", default: 0] += 1
          } else if name == "data_channel", seen != value,
            seen == nil || value.contains(match.expected.client)
          {
            // SwiftFlow does not read EPRT, and names the endpoint only for some commands.
            gaps["ftp: data_channel is missing or from an earlier transfer", default: 0] += 1
          } else if seen != value, seen == nil || Self.numbers[value] != seen {
            report(
              "\(match.expected.name) flow \(match.expected.id): \(item.kind) \(name) is "
                + "\(seen ?? "missing"), expected \(value)")
          }
        }
        outcomes["\(item.kind) \(item.outcome.rawValue)", default: 0] += 1
      }
      left.removeAll { extra in
        // Messages to subscribers and reports of MONITOR answer no command.
        if extra.type == "redis", extra.status == .unmatched {
          gaps["redis: a message that the server sends by itself is reported as an unmatched reply", default: 0] += 1
          return true
        }
        guard extra.type == "smb", extra.status == .unmatched, extra.query?.contains("OPLOCK_BREAK") != false
        else { return false }
        gaps["smb: a break from the server is reported as an unmatched reply", default: 0] += 1
        return true
      }
      if let extra = left.first {
        report(
          "\(match.expected.name) flow \(match.expected.id): unexpected \(extra.type) transaction "
            + "\(extra.query ?? "") -> \(extra.response ?? "") \(extra.status.rawValue)")
      }
      return true
    }
  }

  /// SwiftFlow's value for a field in the truth file, whose names follow Zeek.
  private static func field(_ name: String, of found: SwiftFlowCore.Transaction) -> String? {
    switch name {
    case "server_name": found.bufferText(.tlsSni)
    case "version": found.bufferText(.tlsVersion)
    case "cipher": found.bufferText(found.type == "krb5" ? .krbCipher : .tlsCipher)
    case "next_protocol": found.bufferText(.tlsAlpn)
    case "ja3": found.bufferText(.tlsJa3)
    case "ja3s": found.bufferText(.tlsJa3s)
    case "subject": found.certificates.first?.subject
    case "issuer": found.certificates.first?.issuer
    case "certificate": found.certificates.first?.sha256
    case "client": found.bufferText(.sshClientVersion)
    case "server": found.bufferText(.sshServerVersion)
    case "hassh": found.bufferText(.sshHassh)
    case "hasshServer": found.bufferText(.sshHasshServer)
    case "host_key_alg": found.bufferText(.sshHostKeyAlgorithm)
    case "host_key": found.bufferText(.sshHostKeyFingerprint)
    case "helo": found.bufferText(.mailHelo)
    case "mailfrom": found.bufferText(.mailFrom)
    case "rcptto": found.bufferText(.mailTo)
    case "user":
      found.bufferText(
        ["ldap": .ldapBindDN, "smb": .ntlmUser, "mysql": .dbUser, "pgsql": .dbUser][found.type] ?? .ftpUser)
    case "database": found.bufferText(.dbName)
    case "server_version": found.bufferText(.dbServerVersion)
    case "domain": found.bufferText(.ntlmDomain)
    case "host": found.bufferText(found.type == "smb" ? .ntlmWorkstation : .httpHost)
    case "user_agent": found.bufferText(.httpUserAgent)
    case "target": found.bufferText(.ntlmTargetName)
    case "command": found.bufferText(.smbCommand)
    case "status": found.bufferText(.smbStatus)
    case "dialect": found.bufferText(.smbDialect)
    case "share": found.bufferText(.smbShare)
    case "filename": found.bufferText(.smbFilename)
    case "service": found.bufferText(.krbService)
    case "error_code": found.bufferText(.krbErrorCode)
    case "operation": found.bufferText(.ldapOperation)
    case "result": found.bufferText(.ldapResultCode)
    case "arg": found.bufferText(.ftpFilename)
    case "data_channel":
      found.bufferText(.ftpDataEndpoint).map { text in
        // SwiftFlow writes IPv6 addresses without brackets after EPSV.
        guard !text.hasPrefix("["), text.filter({ $0 == ":" }).count > 1,
          let colon = text.lastIndex(of: ":")
        else { return text }
        return "[\(text[..<colon])]\(text[colon...])"
      }
    default: nil
    }
  }

  /// What SwiftFlow writes for names that SwiftPacket does not know.
  private static let numbers = [
    "TLS_PSK_WITH_AES_128_GCM_SHA256": "0x00A8", "TLS_RSA_WITH_3DES_EDE_CBC_SHA": "0x000A",
    "TLS_RSA_WITH_RC4_128_SHA": "0x0005", "inappropriate_fallback": "alert-86",
    "unknown_psk_identity": "alert-115",
  ]

  /// Transactions that SwiftFlow is known to leave out.
  private static func unseen(_ wanted: ExpectedTransaction, _ flow: ExpectedFlow) -> String? {
    if wanted.kind == "mysql", flow.behaviours.contains("session.compressed") {
      return "mysql: nothing is reported from a compressed session"
    }
    if ["tacacs", "ntp", "syslog", "sip", "dhcp", "bgp", "modbus", "coap"].contains(wanted.kind) {
      return "\(wanted.kind): SwiftFlow has no analyzer"
    }
    // SwiftFlow reads the length before each TCP message as a part of it. It has a tracker for
    // datagrams, but its engine does not use it.
    if wanted.kind == "krb5" { return "krb5: nothing is reported over \(flow.transport.rawValue.uppercased())" }
    // Its commands consist of letters only.
    return wanted.kind == "pop3" && wanted.request == "UTF8" ? "pop3: UTF8 is not reported" : nil
  }

  private static func agree(_ wanted: ExpectedTransaction, _ found: SwiftFlowCore.Transaction) -> Bool {
    // SwiftFlow reports a TLS handshake before the client can reject the certificate.
    let early = wanted.kind == "tls" && wanted.outcome == .error && found.status == .ok
    // SwiftFlow reports a file transfer at its first reply, and not at its last.
    if wanted.kind == "ftp", let first = wanted.fields?["preliminary"], found.type == "ftp",
      found.query == wanted.request, found.response == first
    {
      return true
    }
    // It reports what the client offered, and not that the server refused it.
    if wanted.kind == "quic", found.type == "quic", found.status == .ok, found.query == wanted.request,
      wanted.outcome == .error || wanted.fields?["cipher"].map({ "\(found.response ?? ""), \($0)" }) == wanted.response
    {
      return true
    }
    // After an Execute it takes the error of the next Parse for one of the same statement.
    if wanted.kind == "pgsql", wanted.outcome == .error, found.type == "pgsql", found.status == .unanswered,
      found.query == wanted.request
    {
      return true
    }
    guard found.type == wanted.kind, found.status.rawValue == wanted.outcome.rawValue || early else {
      return false
    }
    func same(_ text: String?, _ other: String?, _ split: Character, _ number: (String) -> String?) -> Bool {
      guard let text else { return true }
      if text == other { return true }
      if wanted.kind == "tls" {
        return text.components(separatedBy: ", ").map { numbers[$0] ?? $0 }.joined(separator: ", ") == other
      }
      guard wanted.kind == "dns" else { return false }
      let name = text.prefix { $0 != split }
      return number(String(name)).map { $0 + text.dropFirst(name.count) } == other
    }
    return same(wanted.request, found.query, " ") { DNSRegistry.typeNumber($0).map { "TYPE\($0)" } }
      && same(wanted.response, found.response, ",") { DNSRegistry.codeNumber($0).map { "RCODE-\($0)" } }
  }

  /// Checks what remains after the engine has flushed.
  func finish() {
    lock.withLock {
      settle(final: true)
      for flow in expected.values.joined() { report("\(flow.name) flow \(flow.id) is missing") }
      for flow in observed.values.joined() { report("Unexpected flow \(flow)") }
      for list in transactions.values {
        report("Transaction without a flow: \(list[0].type) \(list[0].query ?? "")")
      }
    }
  }
}
