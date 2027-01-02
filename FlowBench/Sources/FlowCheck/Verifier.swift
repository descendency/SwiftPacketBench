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
    let details: ProtocolDetails
  }

  private let lock = NSLock()
  private var expected = [Key: [ExpectedFlow]]()
  private var observed = [Key: [Observed]]()
  private var transactions = [String: [SwiftFlowCore.Transaction]]()
  /// Matched flows that may still receive transactions.
  private var settling = [Match]()
  private var clock: UInt64 = 0

  private struct Move {
    let flow: ExpectedFlow.Moved
    /// Whether anything ties it to the first flow. Without the secrets, a client that takes another
    /// connection ID with its port is a stranger.
    let isLinked: Bool
  }
  private var moves = [Key: [Move]]()
  /// Second flows of connections whose client took another port.
  private(set) var movedFlows = 0
  private(set) var matched = 0
  /// What SwiftFlow made of each connection with packet edits, by flow name.
  private(set) var edited = [String: String]()
  private(set) var editedFlows = 0
  /// Flows with missing bytes, whose transactions are not compared.
  private(set) var partialFlows = 0
  private(set) var states = [String: Int]()
  private(set) var outcomes = [String: Int]()
  private(set) var problems = [String]()
  private(set) var problemCount = 0
  /// Nil unless asked for.
  private(set) var coverage: RecordCoverage?

  private let hasSecrets: Bool

  /// How far times may be off, in microseconds. A real link delays packets.
  private let tolerance: Double

  init(measuresCoverage: Bool = false, hasSecrets: Bool = false, tolerance: Double = 1.5) {
    self.tolerance = tolerance
    coverage = measuresCoverage ? RecordCoverage() : nil
    self.hasSecrets = hasSecrets
  }

  /// What SwiftFlow should report for a flow.
  private func wanted(_ flow: ExpectedFlow) -> [ExpectedTransaction] {
    hasSecrets ? flow.decrypted ?? flow.transactions : flow.transactions
  }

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
      clock = max(clock, flow.endMicrosecond)
      if let moved = flow.moved {
        // The same connection, as a second flow that says where it began.
        let port = Key(
          transport: key.transport, client: endpoint(flow.client, moved.clientPort), server: key.server)
        moves[port, default: []].append(
          Move(flow: moved, isLinked: hasSecrets || !flow.behaviours.contains("path.migration")))
        if let found = Self.take(port, from: &observed) { compareMove(port, found) }
      }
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
        if let move = moves[key]?.first, abs(Self.start(flow) - Double(move.flow.firstMicrosecond)) < tolerance {
          compareMove(key, flow)
        } else if let wanted = Self.take(key, from: &expected) {
          compare(wanted, flow)
        } else {
          observed[key, default: []].append(flow)
        }
      case .transaction(let transaction, _) where partial.contains(transaction.uid ?? ""):
        // A lost packet can hold up the end of a connection for long after its flow.
        break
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

  private static func start(_ flow: Observed) -> Double {
    flow.start.timeIntervalSince1970 * 1e6 - Double(FlowCapture.epochSeconds) * 1e6
  }

  private func compareMove(_ key: Key, _ found: Observed) {
    guard let move = Self.take(key, from: &moves) else { return }
    let moved = move.flow
    func same(_ totals: ExpectedFlow.Totals, _ packets: Int, _ payload: Int) -> Bool {
      totals.packets == packets && totals.payloadBytes == payload
    }
    let start = Self.start(found)
    guard same(moved.fromClient, found.originatorPackets, found.originatorBytes),
      same(moved.fromServer, found.responderPackets, found.responderBytes), !move.isLinked || found.service == "quic",
      (found.details?["quic.connection"].count ?? 0) == (move.isLinked ? 1 : 0), abs(start - Double(moved.firstMicrosecond)) < tolerance,
      abs(start + found.duration * 1e6 - Double(moved.lastMicrosecond)) < tolerance
    else { return report("The flow of a moved connection is \(found), expected \(moved)") }
    movedFlows += 1
  }

  private func compare(_ expected: ExpectedFlow, _ found: Observed) {
    // SwiftFlow finishes a flow at a RST, or once both FINs are acknowledged. Packets after that
    // belong to no record.
    let isClosed = expected.transport == .tcp && [.closed, .closedByServer].contains(expected.ending)
    let trailing = expected.clientAfterClose.packets + expected.serverAfterClose.packets
    func matches(
      _ totals: ExpectedFlow.Totals, _ late: ExpectedFlow.Totals, _ packets: Int, _ datagrams: Int?,
      _ payload: Int
    ) -> Bool {
      // Later fragments were joined to the first. Each had an IPv4 header, and every packet has
      // an Ethernet header, which is not a part of the datagram.
      var late = late
      if isClosed {
        let left = totals.packets - (totals.laterFragments ?? 0) - packets
        if trailing == 1 || left == 0 {
          (late.packets, late.frameBytes, late.payloadBytes, late.laterFragments) = (0, 0, 0, nil)
        } else if 0 < left, left < late.packets {
          // Which of the last packets are missing does not show, so their size is only known roughly.
          let bytes = totals.frameBytes - 14 * (totals.packets - left) - 20 * (totals.laterFragments ?? 0)
          return (40 * left...late.frameBytes).contains(bytes - (datagrams ?? 0))
            && (0...late.payloadBytes).contains(totals.payloadBytes - payload)
        }
      }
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
    if expected.transport == .tcp {
      // Bytes by sequence number, which leave out repeated ones.
      func stream(_ stream: ExpectedStream?, _ totals: ExpectedFlow.Totals, _ late: ExpectedFlow.Totals) -> Int {
        stream.map { Int($0.streamBytes + $0.missingBytes) } ?? totals.payloadBytes - late.payloadBytes
      }
      let path = expected.path
      if found.originatorStreamBytes
        != stream(path?.fromClient, expected.fromClient, expected.clientAfterClose)
        || found.responderStreamBytes
          != stream(path?.fromServer, expected.fromServer, expected.serverAfterClose)
      {
        faults.append("stream bytes")
      }
      let missing = path.map { Int($0.fromClient.missingBytes + $0.fromServer.missingBytes) } ?? 0
      if found.missedBytes != missing { faults.append("missed bytes \(found.missedBytes ?? -1)") }
    }
    if !sameTotals { faults.append("totals") }
    if found.state != state { faults.append("state \(found.state.rawValue)") }
    if abs(start - Double(expected.firstMicrosecond)) >= tolerance { faults.append("start \(start)") }
    if abs(start + found.duration * 1e6 - end) >= tolerance { faults.append("end") }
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
    settling.append(Match(expected: expected, uid: found.uid, details: found.details ?? ProtocolDetails()))
  }

  /// Settled flows that lack bytes.
  private var partial: Set<String> = []

  private func settle(final: Bool) {
    settling.removeAll { match in
      let found = transactions[match.uid] ?? []
      let wanted = wanted(match.expected)
      // SwiftFlow reports an unanswered DNS query after ten seconds.
      guard
        final || (found.count >= wanted.count && match.expected.endMicrosecond + 60_000_000 < clock)
      else { return false }
      transactions[match.uid] = nil
      guard !match.expected.edited else { return true }
      // Bytes that the capture lacks may hide or cut any message.
      if let path = match.expected.path,
        path.fromClient.missingBytes + path.fromServer.missingBytes > 0
      {
        partialFlows += 1
        if !final { partial.insert(match.uid) }
        return true
      }
      coverage?.note(match.expected, found, match.details)
      var left = found
      for item in wanted {
        guard let place = left.firstIndex(where: { Self.agree(item, $0) }) else {
          let list = left.map { "\($0.type) \($0.query ?? "") -> \($0.response ?? "") \($0.status.rawValue)" }
          report("\(match.expected.name) flow \(match.expected.id): no transaction \(item) in \(list)")
          return true
        }
        let twin = left.remove(at: place)
        for (name, value) in (item.fields ?? [:]).sorted(by: { $0.key < $1.key })
        where name != "preliminary" {
          let seen = Self.field(name, of: twin)
          if seen != value {
            report(
              "\(match.expected.name) flow \(match.expected.id): \(item.kind) \(name) is "
                + "\(seen ?? "missing"), expected \(value)")
          }
        }
        // These truth records say everything, so any other value is wrong.
        for (name, field) in Self.details[item.kind] ?? [:] where item.fields?[name] == nil {
          if let seen = twin.bufferText(field) {
            report("\(match.expected.name) flow \(match.expected.id): \(item.kind) \(name) is \(seen), expected none")
          }
        }
        for (name, fromClient) in [("sent_file", true), ("received_file", false)]
        where Self.namesFiles.contains(item.kind) && item.fields?[name] == nil {
          if let file = twin.files.first(where: { $0.fromClient == fromClient }) {
            report("\(match.expected.name) flow \(match.expected.id): \(item.kind) has the file \(file), expected none")
          }
        }
        for name in ["ocsp", "executable"] where item.fields?[name] == nil {
          if let seen = Self.field(name, of: twin) {
            report("\(match.expected.name) flow \(match.expected.id): \(item.kind) \(name) is \(seen), expected none")
          }
        }
        if ["smtp", "imap", "pop3"].contains(item.kind) {
          let count = (item.fields?["message_file"] == nil ? 0 : 1) + (item.fields?["attachments"].map { $0.components(separatedBy: ", ").count } ?? 0)
          if twin.files.count != count {
            report("\(match.expected.name) flow \(match.expected.id): \(item.kind) has \(twin.files.count) files, expected \(count)")
          }
        }
        outcomes["\(item.kind) \(item.outcome.rawValue)", default: 0] += 1
      }
      if let extra = left.first {
        report(
          "\(match.expected.name) flow \(match.expected.id): unexpected \(extra.type) transaction "
            + "\(extra.query ?? "") -> \(extra.response ?? "") \(extra.status.rawValue)")
      }
      return true
    }
  }

  /// The detail fields by transaction type, for types whose truth records name every one.
  private static let details: [String: [String: TransactionField]] = [
    "http": ["host": .httpHost, "user_agent": .httpUserAgent],
    "sip": [
      "call_id": .sipCallID, "from": .sipFrom, "to": .sipTo, "user": .sipUser, "user_agent": .sipUserAgent,
      "server": .sipServer,
    ],
    "dhcp": [
      "mac": .dhcpClientHardware, "host_name": .dhcpHostName, "vendor_class": .dhcpVendorClass,
      "assigned_addr": .dhcpAddress, "server": .dhcpServer, "lease_time": .dhcpLeaseSeconds,
    ],
    "ntp": ["stratum": .ntpStratum, "ref_id": .ntpReference],
    "syslog": [
      "facility": .syslogFacility, "severity": .syslogSeverity, "host": .syslogHost, "program": .syslogProgram,
      "message": .syslogMessage,
    ],
    "coap": ["host": .coapHost, "content_format": .coapContentFormat],
    "mqtt": ["client_id": .mqttClientID, "user": .mqttUser, "version": .mqttVersion, "topic": .mqttTopic],
    "rfb": [
      "client_version": .rfbClientVersion, "server_version": .rfbServerVersion, "security": .rfbSecurity,
      "desktop": .rfbDesktop,
    ],
    "irc": [
      "command": .ircCommand, "nick": .ircNick, "user": .ircUser, "target": .ircTarget, "arg": .ircFilename,
      "data_channel": .ircDataEndpoint,
    ],
    "irc-dcc-data": ["arg": .ircFilename],
    "xmpp": ["from": .xmppFrom, "to": .xmppTo],
    "modbus": ["function": .modbusFunction, "unit": .modbusUnit],
    "dnp3": ["function": .dnp3Function, "master": .dnp3Master, "outstation": .dnp3Outstation],
    "rdp": [
      "cookie": .rdpCookie, "security": .rdpSecurity, "client_name": .rdpClientName, "client_build": .rdpClientBuild,
      "encryption": .rdpEncryption, "user": .rdpUser,
    ],
    "bgp": ["as": .bgpAS, "peer_as": .bgpPeerAS, "reason": .bgpReason],
    "radius": [
      "user": .radiusUser, "station": .radiusStation, "framed_addr": .radiusAddress, "tunnel_client": .radiusTunnel,
      "connect_info": .radiusConnectInfo, "reply_msg": .radiusMessage, "nas": .radiusNAS, "session": .radiusSession,
    ],
    "snmp": [
      "version": .snmpVersion, "community": .snmpCommunity, "user": .snmpUser, "operation": .snmpOperation,
      "object": .snmpObject, "display_string": .snmpDescription,
    ],
    "ntlm": [
      "user": .ntlmUser, "domain": .ntlmDomain, "host": .ntlmWorkstation, "target": .ntlmTargetName, "server": .ntlmServer,
    ],
    "tacacs": [
      "user": .tacacsUser, "port": .tacacsPort, "remote_addr": .tacacsRemoteAddress, "command": .tacacsCommand,
      "message": .tacacsMessage,
    ],
    "telnet": ["user": .loginUser, "terminal": .loginTerminal],
    "rlogin": ["user": .loginUser, "client_user": .loginClientUser, "terminal": .loginTerminal],
    "rsh": ["user": .loginUser, "client_user": .loginClientUser, "command": .loginCommand],
    "portmapper": ["version": .rpcVersion, "program": .rpcProgram, "user": .rpcUser, "host": .rpcHost],
    "rpc": ["version": .rpcVersion, "program": .rpcProgram, "user": .rpcUser, "host": .rpcHost],
    "mount": ["version": .rpcVersion, "path": .rpcPath, "user": .rpcUser, "host": .rpcHost],
    "nfs": ["version": .rpcVersion, "path": .rpcPath, "user": .rpcUser, "host": .rpcHost],
    "netbios": ["source": .netbiosSource, "destination": .netbiosDestination],
    "ident": ["user": .identUser, "system": .identSystem],
    "finger": ["user": .fingerUser, "host": .fingerHost],
    "bittorrent": ["info_hash": .bitTorrentHash, "peer": .bitTorrentPeer, "client": .bitTorrentClient],
    "bittorrent-tracker": ["info_hash": .bitTorrentHash, "peer": .bitTorrentPeer, "client": .bitTorrentClient],
    "gnutella": ["user_agent": .gnutellaAgent, "search": .gnutellaQuery],
    "ncp": ["function": .ncpFunction, "user": .ncpUser],
  ]

  /// The types whose truth records name every file.
  private static let namesFiles: Set<String> = ["smb", "ssh-channel", "sftp", "ftp-data", "irc-dcc-data"]
  private static func file(_ fromClient: Bool, of found: SwiftFlowCore.Transaction) -> String? {
    found.files.first { $0.fromClient == fromClient }.map { file in
      let seen = file.missingBytes.map { "\(file.totalBytes - $0)/" } ?? ""
      return ([file.sha256.isEmpty ? "-" : file.sha256, "\(seen)\(file.totalBytes)"] + [file.name].compactMap { $0 }).joined(separator: " ")
    }
  }

  /// SwiftFlow's value for a field in the truth file, whose names follow Zeek.
  private static func field(_ name: String, of found: SwiftFlowCore.Transaction) -> String? {
    if let field = details[found.type]?[name] { return found.bufferText(field) }
    return switch name {
    case "message_file": found.files.first { $0.mimeType == "message/rfc822" && $0.name == nil }.map { "\($0.sha256) \($0.totalBytes)" }
    case "attachments":
      found.files.filter { $0.name != nil }.map { "\($0.sha256) \($0.totalBytes) \($0.name ?? "")" }
        .joined(separator: ", ")
    case "ocsp": FileRecords.ocsp(found)
    case "executable": FileRecords.program(found)
    case "sent_file": file(true, of: found)
    case "received_file": file(false, of: found)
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
    case "user" where found.type == "ssh-auth": found.details["user"].first
    case "key": found.details["key"].first
    case "orig_bytes": "\(found.bytesOut)"
    case "resp_bytes": "\(found.bytesIn)"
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

  private static func agree(_ wanted: ExpectedTransaction, _ found: SwiftFlowCore.Transaction) -> Bool {
    guard found.type == wanted.kind, found.status.rawValue == wanted.outcome.rawValue else { return false }
    func same(_ text: String?, _ other: String?, _ split: Character, _ number: (String) -> String?) -> Bool {
      guard let text else { return true }
      if text == other { return true }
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
      for move in moves.values.joined() { report("The second flow of a connection is missing: \(move)") }
      for flow in observed.values.joined() { report("Unexpected flow \(flow)") }
      for list in transactions.values {
        report("Transaction without a flow: \(list[0].type) \(list[0].query ?? "")")
      }
    }
  }
}
