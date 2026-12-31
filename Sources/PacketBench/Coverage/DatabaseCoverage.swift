import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for databases.
  static let databases: [String: Check] = [
    "mysql": Check(
      scope: [
        "login", "session", "command", "reply", "query", "type", "sql", "error", "binlog",
      ],
      loose: ["login", "session", "sql", "reply.several", "reply.warnings", "reply.last-id"], observe: mysql),
    "postgres": Check(
      scope: [
        "message", "login", "session", "state", "query", "format", "type", "sql", "error", "replication",
      ],
      loose: ["login", "sql"], observe: postgres),
  ]

  /// The first word of each statement in a text.
  private static func verbs(_ sql: String) -> [String] {
    sql.components(separatedBy: "; ").compactMap { part in
      part.split { !$0.isLetter }.first.map { $0.uppercased() }
    }
  }

  private static func mysql(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    var session = MySQLSession()
    var (plugin, isSwitched, answered) = ("", false, true)
    var replies = 0
    var inner = [false: Data(), true: Data()]

    func note(_ message: MySQLMessage) {
      switch message {
      case .handshakeResponse(let response):
        plugin = response.authPluginName ?? ""
        if !response.attributes.isEmpty { shown.insert("login.attributes") }
        shown.insert(response.capabilities & 1 << 24 == 0 ? "session.eof" : "session.no-eof")
        replies = -1
      case .tlsRequest: shown.insert("session.tls")
      case .authSwitch(let name, _):
        (plugin, isSwitched) = (name, true)
        shown.insert("login.switch")
      case .authMoreData(let data):
        if data == Data([4]) { plugin = "caching_sha2_password-full" }
      case .authResponse(let data):
        // Without TLS the client asks for the public key.
        if data == Data([2]) { plugin = "caching_sha2_password-rsa" }
      case .command(let command):
        shown.insert("command.\(name(command))")
        (answered, replies, isBinary) = (false, 0, false)
        switch command {
        case .execute, .fetch: isBinary = true
        case .query(let sql, let attributes):
          let list = verbs(sql)
          for verb in list { shown.insert("sql.\(verb)") }
          if list.count > 1 { shown.insert("query.several") }
          if !attributes.isEmpty { shown.insert("query.attributes") }
        case .quit, .close, .sendLongData, .binlogDump: answered = true
        default: break
        }
      case .ok(let ok):
        if replies < 0, !plugin.isEmpty { shown.insert("login.\(plugin)") }
        shown.insert("reply.ok")
        end(ok.status)
        if ok.warnings > 0 { shown.insert("reply.warnings") }
        if ok.lastInsertID > 0 { shown.insert("reply.last-id") }
        if ok.status.contains(.inTransaction) { shown.insert("reply.in-transaction") }
        if !ok.stateChanges.isEmpty { shown.insert("reply.session-state") }
      case .error(let error):
        if replies < 0 || plugin.isEmpty { shown.insert("login.refused") }
        shown.formUnion(["reply.error", "error.\(error.code)"])
        answered = true
      case .column(let column): shown.insert("type.\(column.type)")
      case .row(let values):
        rows = true
        if values.contains(nil) { shown.insert("reply.null") }
      case .binaryRow(let values):
        shown.insert("reply.binary-rows")
        if values.contains(nil) { shown.insert("reply.null") }
      case .columnCount: (rows, counted) = (false, true)
      case .endOfColumns(let status): if status.contains(.cursorExists) { answered = true }
      case .endOfRows(let status, _):
        if counted, !isBinary { shown.insert(rows ? "reply.rows" : "reply.empty") }
        counted = false
        if status.contains(.cursorExists) || status.contains(.lastRowSent) { shown.insert("reply.cursor") }
        end(status)
      case .prepared, .statistics: answered = true
      case .fileRequest: shown.insert("reply.local-file")
      case .binlogEvent(let event):
        switch event.body {
        case .query: shown.insert("binlog.query")
        case .rotate: shown.insert("binlog.rotate")
        case .commit: shown.insert("binlog.xid")
        case .heartbeat: shown.insert("binlog.heartbeat")
        case .format: shown.insert("binlog.format")
        case .other: break
        }
      case .unknown(let data): shown.insert("reply.unread \(data.prefix(8).map { String($0, radix: 16) })")
      default: break
      }
    }
    var (rows, counted, isBinary) = (false, false, false)
    func end(_ status: MySQLStatus) {
      replies = max(replies, 0) + 1
      if replies > 1 { shown.insert("reply.several") }
      if !status.contains(.moreResults) { answered = true }
    }

    converse(flow, record) { bytes, fromServer in
      var count = 0
      if session.isCompressed {
        guard let outer = MySQLCompressedPacket.parse(bytes), let contents = outer.contents else { return .incomplete }
        shown.insert("session.compressed")
        inner[fromServer]! += contents
        while let packet = MySQLPacket.parse(inner[fromServer]!) {
          inner[fromServer] = inner[fromServer]!.dropFirst(packet.bytesConsumed)
          note(session.receive(packet, fromServer: fromServer))
        }
        count = outer.bytesConsumed
      } else {
        guard let packet = MySQLPacket.parse(bytes) else { return .incomplete }
        let message = session.receive(packet, fromServer: fromServer)
        note(message)
        if case .tlsRequest = message { return .secures(packet.bytesConsumed) }
        count = packet.bytesConsumed
      }
      return .took(count)
    }
    if !answered { shown.insert("session.dropped") }
    return shown
  }

  private static func name(_ command: MySQLCommand) -> String {
    switch command {
    case .quit: "QUIT"
    case .initDatabase: "INIT_DB"
    case .query: "QUERY"
    case .fieldList: "FIELD_LIST"
    case .refresh: "REFRESH"
    case .statistics: "STATISTICS"
    case .processKill: "PROCESS_KILL"
    case .debug: "DEBUG"
    case .ping: "PING"
    case .changeUser: "CHANGE_USER"
    case .binlogDump(_, _, _, let isGTID): isGTID ? "BINLOG_DUMP_GTID" : "BINLOG_DUMP"
    case .registerReplica: "REGISTER_SLAVE"
    case .prepare: "STMT_PREPARE"
    case .execute: "STMT_EXECUTE"
    case .sendLongData: "STMT_SEND_LONG_DATA"
    case .close: "STMT_CLOSE"
    case .resetStatement: "STMT_RESET"
    case .fetch: "STMT_FETCH"
    case .setOption: "SET_OPTION"
    case .resetConnection: "RESET_CONNECTION"
    case .clone: "CLONE"
    case .other(let code, _): "code-\(code)"
    }
  }

  private static func postgres(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    var session = PostgreSQLSession()
    var method = "trust"
    var (isReady, isStarted) = (false, false)
    /// Statements of the client that no reply has finished.
    var (open, bound) = (0, 0)

    func note(_ message: PostgreSQLSession.Message) {
      let name: String
      switch message {
      case .startup:
        name = "StartupMessage"
        isStarted = true
      case .tlsRequest: name = "SSLRequest"
      case .gssEncryptionRequest: name = "GSSENCRequest"
      case .cancelRequest:
        name = "CancelRequest"
        shown.insert("session.cancelled")
      case .encryptionReply(let accepted):
        let kind = shown.contains("message.SSLRequest") ? "tls" : "gss"
        shown.insert("session.\(kind)\(accepted ? "" : "-declined")")
        return
      case .password: name = "Password"
      case .saslInitialResponse(let mechanism, _):
        name = "SASLInitialResponse"
        method = mechanism.lowercased()
      case .saslResponse: name = "SASLResponse"
      case .gssResponse: name = "GSSResponse"
      case .query(let sql):
        name = "Query"
        let list = verbs(sql)
        for verb in list.prefix(1) { shown.insert("sql.\(verb)") }
        if list.count > 1 { shown.insert("query.several") }
        open = 1
      case .parse(_, let sql, _):
        name = "Parse"
        for verb in verbs(sql) { shown.insert("sql.\(verb)") }
      case .bind(_, _, let values, let formats):
        name = "Bind"
        if values.contains(where: { $0.format == .binary }) || formats.contains(.binary) { shown.insert("format.binary") }
      case .describe: name = "Describe"
      case .execute:
        name = "Execute"
        bound += 1
        if bound > 1 { shown.insert("query.pipelined") }
      case .sync: name = "Sync"
      case .flush: name = "Flush"
      case .close: name = "Close"
      case .copyFail: name = "CopyFail"
      case .functionCall: name = "FunctionCall"
      case .terminate: name = "Terminate"
      case .authentication(let request):
        name = "Authentication"
        switch request {
        case .cleartextPassword: method = "password"
        case .md5Password:
          method = "md5"
          shown.insert("login.md5")
        case .gss: method = "gss"
        case .sspi: method = "sspi"
        case .ok: shown.insert("login.\(method)")
        default: break
        }
      case .parameterStatus: name = "ParameterStatus"
      case .backendKey: name = "BackendKeyData"
      case .ready(let state):
        name = "ReadyForQuery"
        shown.insert(state == .idle ? "state.idle" : state == .failed ? "state.failed" : "state.transaction")
        isReady = true
        // The server skips what follows an error up to the next Sync.
        if bound > 0 { shown.insert("query.skipped") }
        (open, bound) = (0, 0)
      case .rowDescription(let columns):
        name = "RowDescription"
        for column in columns {
          shown.insert("type.\(column.type)")
          if column.format == .binary { shown.insert("format.binary") }
        }
      case .row(let values):
        name = "DataRow"
        if values.contains(nil) { shown.insert("format.null") }
      case .commandComplete:
        name = "CommandComplete"
        bound = max(0, bound - 1)
      case .emptyQuery: name = "EmptyQueryResponse"
      case .error(let error):
        name = "ErrorResponse"
        shown.insert("error.\(error.code ?? "")")
        if !isReady { shown.insert("login.refused") }
        bound = max(0, bound - 1)
        if error.severity == "FATAL" { open = 0 }
      case .notice: name = "NoticeResponse"
      case .notification: name = "NotificationResponse"
      case .parseComplete: name = "ParseComplete"
      case .bindComplete: name = "BindComplete"
      case .closeComplete: name = "CloseComplete"
      case .parameterDescription: name = "ParameterDescription"
      case .noData: name = "NoData"
      case .portalSuspended:
        name = "PortalSuspended"
        bound = max(0, bound - 1)
      case .copyIn: name = "CopyInResponse"
      case .copyOut: name = "CopyOutResponse"
      case .copyBoth:
        name = "CopyBothResponse"
        shown.insert("replication.start")
      case .functionResult: name = "FunctionCallResponse"
      case .negotiateProtocolVersion: name = "NegotiateProtocolVersion"
      case .copyData: name = "CopyData"
      case .replication(let message):
        name = "CopyData"
        switch message {
        case .walData: shown.insert("replication.data")
        case .keepalive: shown.insert("replication.keepalive")
        case .standbyStatus: shown.insert("replication.status")
        case .hotStandbyFeedback: shown.insert("replication.feedback")
        }
      case .copyDone: name = "CopyDone"
      case .unknown(let type, _): name = "unread \(type)"
      }
      shown.insert("message.\(name)")
    }

    converse(flow, record) { bytes, fromServer in
      guard let (message, count) = session.receive(bytes, fromServer: fromServer) else { return .incomplete }
      note(message)
      if case .encryptionReply(true) = message { return .secures(count) }
      return .took(count)
    }
    if open > 0 { shown.insert("session.dropped") }
    return shown
  }
}
