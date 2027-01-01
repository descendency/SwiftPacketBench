import Foundation
import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// The client protocol of MySQL 8. Each case is one connection.
struct MySQLModel: ProtocolModel {
  let name = "mysql"
  let port: UInt16 = 3306
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "MySQL internals, connection phase":
      "login.mysql_native_password login.caching_sha2_password login.caching_sha2_password-full "
      + "login.caching_sha2_password-rsa login.sha256_password login.mysql_clear_password login.switch login.refused "
      + "login.multi-factor login.attributes session.tls session.compressed session.zstd session.eof session.no-eof",
    "MySQL internals, commands":
      "command.QUIT command.INIT_DB command.QUERY command.FIELD_LIST command.STATISTICS command.PROCESS_KILL "
      + "command.DEBUG command.PING command.CHANGE_USER command.BINLOG_DUMP command.BINLOG_DUMP_GTID "
      + "command.REGISTER_SLAVE command.STMT_PREPARE command.STMT_EXECUTE command.STMT_SEND_LONG_DATA "
      + "command.STMT_CLOSE command.STMT_RESET command.STMT_FETCH command.SET_OPTION command.RESET_CONNECTION command.CLONE",
    "MySQL internals, replies":
      "reply.ok reply.error reply.rows reply.empty reply.binary-rows reply.null reply.local-file reply.several "
      + "reply.warnings reply.last-id reply.in-transaction reply.session-state reply.cursor query.attributes "
      + "query.several session.dropped packet.split",
    "MySQL internals, column types": types.map { "type.\($0.name)" }.joined(separator: " "),
    "MySQL reference, statements":
      "sql.SELECT sql.INSERT sql.UPDATE sql.DELETE sql.REPLACE sql.BEGIN sql.COMMIT sql.ROLLBACK sql.SET sql.SHOW "
      + "sql.CREATE sql.ALTER sql.DROP sql.TRUNCATE sql.CALL sql.EXPLAIN sql.LOAD sql.LOCK sql.UNLOCK sql.GRANT",
    "MySQL error reference": "error.1040 error.1044 error.1045 error.1049 error.1129 error.1130 " + errors.map { "error.\($0.key)" }.sorted().joined(separator: " "),
    "MySQL replication": "binlog.rotate binlog.format binlog.query binlog.xid binlog.rows binlog.heartbeat",
  ])

  private static let types: [(code: UInt8, name: String, value: String)] = [
    (1, "tiny", "7"), (2, "short", "300"), (3, "long", "70000"), (4, "float", "1.5"), (5, "double", "2.25"),
    (7, "timestamp", "2023-11-14 22:13:20"), (8, "longlong", "5000000000"), (9, "int24", "70000"), (10, "date", "2023-11-14"),
    (11, "time", "22:13:20"), (12, "datetime", "2023-11-14 22:13:20"), (13, "year", "2023"), (16, "bit", "\u{1}"),
    (245, "json", "{\"a\": 1}"), (246, "newdecimal", "12.34"), (252, "blob", "bytes"), (253, "var_string", "text"),
    (254, "string", "fixed"), (255, "geometry", "\0\0\0\0\u{1}\u{1}\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"),
  ]
  private static let errors: [Int: (state: String, text: String)] = [
    1064: ("42000", "You have an error in your SQL syntax; check the manual near 'FORM orders' at line 1"),
    1062: ("23000", "Duplicate entry '7' for key 'orders.PRIMARY'"), 1146: ("42S02", "Table 'shop.order' doesn't exist"),
    1054: ("42S22", "Unknown column 'colour' in 'field list'"), 1048: ("23000", "Column 'item' cannot be null"),
    1142: ("42000", "SELECT command denied to user 'app'@'10.0.0.1' for table 'salaries'"),
    1205: ("HY000", "Lock wait timeout exceeded; try restarting transaction"),
    1213: ("40001", "Deadlock found when trying to get lock; try restarting transaction"),
    1264: ("22003", "Out of range value for column 'amount' at row 1"), 1317: ("70100", "Query execution was interrupted"),
    1451: ("23000", "Cannot delete or update a parent row: a foreign key constraint fails"),
    1366: ("HY000", "Incorrect integer value: 'x' for column 'amount' at row 1"),
    1290: ("HY000", "The MySQL server is running with the --read-only option so it cannot execute this statement"),
    3024: ("HY000", "Query execution was interrupted, maximum statement execution time exceeded"),
  ]

  // MARK: Session

  private struct Session {
    var out: ConversationBuilder
    var user = "app"
    var database: String? = "shop"
    var capabilities: UInt32 = 0x018f_a287
    var transaction = false
    var isCompressed = false
    private var sequence: UInt8 = 0
    private var frames = [UInt8]()
    private var isServer = false
    private var outer: [UInt8] = [0, 0]
    private var statements: UInt32 = 0
    static let version = "8.0.36"
    static let password = Array("secret".utf8)

    init(_ out: ConversationBuilder) { self.out = out }

    var hasEOF: Bool { capabilities & 0x0100_0000 == 0 }

    /// Adds one packet to what its side is about to send.
    mutating func put(_ server: Bool, _ body: [UInt8]) {
      if server != isServer { flush() }
      isServer = server
      frames += le(UInt32(body.count)).prefix(3) + [sequence] + body
      sequence &+= 1
    }
    mutating func flush(pause: UInt64 = 0) {
      guard !frames.isEmpty else { return }
      var bytes = frames
      if isCompressed {
        // Short packets travel as they are, with zero for the original length.
        bytes = le(UInt32(frames.count)).prefix(3) + [outer[0], 0, 0, 0] + frames
        outer[0] += 1
      }
      if isServer { out.server(Content(bytes), pause: pause) } else { out.client(Content(bytes), pause: pause) }
      frames = []
    }
    mutating func command(_ code: UInt8, _ body: [UInt8] = [], _ name: String, pause: UInt64 = 0) {
      flush()
      sequence = 0
      outer[0] = 0
      put(false, [code] + body)
      flush(pause: pause)
      out.cover("command.\(name)")
    }

    static func number(_ value: Int) -> [UInt8] {
      switch value {
      case ..<251: [UInt8(value)]
      case ..<65536: [0xfc] + le(UInt16(value))
      case ..<(1 << 24): [0xfd] + le(UInt32(value)).prefix(3)
      default: [0xfe] + le(UInt64(value))
      }
    }
    static func text(_ text: String) -> [UInt8] { number(text.utf8.count) + Array(text.utf8) }
    static func zero(_ text: String) -> [UInt8] { Array(text.utf8) + [0] }

    // MARK: Login

    static func native(_ nonce: [UInt8]) -> [UInt8] {
      func hash(_ bytes: [UInt8]) -> [UInt8] { Array(Insecure.SHA1.hash(data: bytes)) }
      let first = hash(password)
      return zip(first, hash(nonce + hash(first))).map { $0 ^ $1 }
    }
    static func caching(_ nonce: [UInt8]) -> [UInt8] {
      let hash = HashKind.sha256
      let first = hash.digest(password)
      return zip(first, hash.digest(hash.digest(first) + nonce)).map { $0 ^ $1 }
    }
    static func proof(_ plugin: String, _ nonce: [UInt8]) -> [UInt8] {
      switch plugin {
      case "mysql_native_password": native(nonce)
      case "caching_sha2_password": caching(nonce)
      case "sha256_password": [1]
      default: password + [0]
      }
    }
    /// Random bytes without zero, which would end the text.
    mutating func nonce() -> [UInt8] { out.rng.bytes(20).map { $0 % 94 + 33 } }

    /// The server speaks first. Returns the nonce.
    mutating func greet(_ plugin: String) -> [UInt8] {
      let nonce = nonce()
      sequence = 0
      let offered: UInt32 = 0xffff_ffff & ~(1 << 26)
      put(true,
        [10] + Self.zero(Self.version) + le(UInt32(out.number(8..<100_000))) + nonce.prefix(8) + [0]
          + le(UInt16(truncatingIfNeeded: offered)) + [255] + le(UInt16(2)) + le(UInt16(offered >> 16)) + [21]
          + Array(repeating: 0, count: 10) + nonce.dropFirst(8) + [0] + Self.zero(plugin))
      flush()
      return nonce
    }

    mutating func answer(_ plugin: String, _ nonce: [UInt8]) {
      if database != nil { capabilities |= 8 }
      var body = le(capabilities) + le(UInt32(1 << 24)) + [255] + Array(repeating: 0, count: 23) + Self.zero(user)
      let proof = Self.proof(plugin, nonce)
      body += [UInt8(proof.count)] + proof
      if let database { body += Self.zero(database) }
      body += Self.zero(plugin)
      if capabilities & 0x10_0000 != 0 {
        let list = [("_client_name", "libmysql"), ("_os", "Linux"), ("program_name", "bench")]
          .flatMap { Self.text($0.0) + Self.text($0.1) }
        body += Self.number(list.count) + list
        out.cover("login.attributes")
      }
      put(false, body)
      flush()
    }

    mutating func login(_ plugin: String = "caching_sha2_password") {
      let nonce = greet(plugin)
      answer(plugin, nonce)
      if plugin == "caching_sha2_password" { put(true, [1, 3]) }
      ok()
      out.cover("login.\(plugin)")
      flush()
      noteCommand()
      out.cover(hasEOF ? "session.eof" : "session.no-eof")
    }

    // MARK: Replies

    private var status: UInt16 { transaction ? 3 : 2 }

    mutating func ok(affected: Int = 0, id: Int = 0, warnings: Int = 0, more: Bool = false, state: [UInt8]? = nil) {
      if transaction { out.cover("reply.in-transaction") }
      if id > 0 { out.cover("reply.last-id") }
      if warnings > 0 { out.cover("reply.warnings") }
      var body = [0] + Self.number(affected) + Self.number(id)
      body += le(status | (more ? 8 : 0) | (state == nil ? 0 : 0x4000)) + le(UInt16(warnings))
      if let state {
        body += [0] + Self.number(state.count) + state
        out.cover("reply.session-state")
      }
      put(true, body)
      out.cover("reply.ok")
    }
    mutating func fail(_ code: Int, _ state: String?, _ text: String) {
      put(true, [255] + le(UInt16(code)) + Array(((state.map { "#\($0)" } ?? "") + text).utf8))
      out.cover("reply.error", "error.\(code)")
    }
    mutating func end(_ extra: UInt16 = 0) { put(true, hasEOF ? [254, 0, 0] + le(status | extra) : [254, 0, 0] + le(status | extra) + [0, 0]) }

    mutating func columns(_ list: [(String, UInt8)], closed: Bool = true) {
      for (name, type) in list {
        let table = ["def", "shop", "orders", "orders", name, name].flatMap(Self.text)
        put(true, table + [12] + le(UInt16([1, 2, 3, 8, 9].contains(type) ? 63 : 255)) + le(UInt32(1020)) + [type] + le(UInt16(0)) + [0, 0, 0])
        out.cover("type.\(MySQLModel.types.first { $0.code == type }!.name)")
      }
      if hasEOF && closed { put(true, [254, 0, 0] + le(status)) }
    }

    /// Rows in text form. Nil is NULL.
    mutating func rows(_ list: [(String, UInt8)], _ rows: [[String?]], more: Bool = false) {
      put(true, Self.number(list.count))
      columns(list)
      for row in rows {
        put(true, row.flatMap { $0.map(Self.text) ?? [251] })
        if row.contains(where: { $0 == nil }) { out.cover("reply.null") }
      }
      put(true, hasEOF ? [254, 0, 0] + le(status | (more ? 8 : 0)) : [254, 0, 0] + le(status | (more ? 8 : 0)) + [0, 0])
      out.cover(rows.isEmpty ? "reply.empty" : "reply.rows")
    }

    // MARK: Queries

    var fields: [String: String] {
      var fields = ["user": user, "server_version": Self.version]
      fields["database"] = database
      return fields
    }

    mutating func note(_ sql: String, _ response: String?, _ outcome: ExpectedTransaction.Outcome) {
      out.expect(ExpectedTransaction("mysql", request: sql, response: response, outcome, fields: fields))
      out.cover("sql.\(sql.split(separator: " ")[0])")
    }
    /// Notes the outcome of a login, or of a command without SQL.
    mutating func noteCommand(_ request: String = "LOGIN", _ response: String? = "OK", _ outcome: ExpectedTransaction.Outcome = .ok) {
      out.expect(ExpectedTransaction("mysql", request: request, response: response, outcome, fields: fields))
    }
    mutating func ask(_ sql: String, attributes: [UInt8]? = nil, pause: UInt64 = 0) {
      command(3, (attributes ?? []) + Array(sql.utf8), "QUERY", pause: pause)
    }
    /// A statement that returns no rows.
    mutating func run(_ sql: String, affected: Int = 0, id: Int = 0, warnings: Int = 0, pause: UInt64 = 0, state: [UInt8]? = nil) {
      ask(sql, pause: pause)
      if ["BEGIN", "COMMIT", "ROLLBACK"].contains(sql) { transaction = sql == "BEGIN" }
      ok(affected: affected, id: id, warnings: warnings, state: state)
      flush()
      note(sql, "OK", .ok)
    }
    mutating func select(_ sql: String, _ columns: [(String, UInt8)], _ values: [[String?]], pause: UInt64 = 0) {
      ask(sql, pause: pause)
      rows(columns, values)
      flush()
      note(sql, "RESULTSET", .ok)
    }
    mutating func refuse(_ sql: String, _ code: Int) {
      let (state, text) = MySQLModel.errors[code]!
      ask(sql)
      if code == 1213 { transaction = false }
      fail(code, state, text)
      flush()
      note(sql, "ERR(\(code)): \(text)", .error)
    }

    mutating func prepare(columns list: [(String, UInt8)], parameters: Int) -> UInt32 {
      statements += 1
      command(22, Array(Self.prepared.utf8), "STMT_PREPARE")
      put(true, [0] + le(statements) + le(UInt16(list.count)) + le(UInt16(parameters)) + [0, 0, 0])
      if parameters > 0 { columns(Array(repeating: ("?", 253), count: parameters)) }
      if !list.isEmpty { columns(list) }
      flush()
      noteCommand(Self.prepared)
      return statements
    }
    static let prepared = "SELECT id, item FROM orders WHERE id > ? AND item <> ?"
    static func execute(_ statement: UInt32, cursor: Bool = false) -> [UInt8] {
      le(statement) + [cursor ? 1 : 0] + le(UInt32(1)) + [0, 1, 8, 0, 253, 0] + le(UInt64(100)) + text("lamp")
    }
    mutating func binary(_ count: Int) {
      for number in 0..<count {
        // The second bit of the map stands for the first column.
        let isNull = number == 1
        put(true, [0, isNull ? 8 : 0] + le(UInt64(101 + number)) + (isNull ? [] : Self.text("item \(number)")))
        if isNull { out.cover("reply.null") }
      }
      out.cover("reply.binary-rows")
    }

    mutating func quit() { command(1, "QUIT") }
    private mutating func command(_ code: UInt8, _ name: String) { command(code, [], name) }
  }

  // MARK: Cases

  private static func recipe(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Session) throws -> Void
  ) -> Recipe {
    Recipe(name, weight) { out in
      var session = Session(out)
      try body(&session)
      session.flush()
      out = session.out
    }
  }
  private static func typical(
    _ name: String, _ weight: UInt64, _ body: @escaping @Sendable (inout Session) throws -> Void
  ) -> Recipe {
    recipe(name, weight) { session in
      session.login(session.out.pick(["caching_sha2_password", "mysql_native_password"]))
      try body(&session)
      session.quit()
    }
  }
  private static let orders: [(String, UInt8)] = [("id", 8), ("item", 253), ("amount", 3)]

  private static func browse(_ session: inout Session) {
    let size = min(session.out.downSize(), 1 << 22)
    let rows = max(1, min(size / 60, 2000))
    let width = max(5, min(size / rows, 60_000))
    let values: [[String?]] = (0..<rows).map {
      [String(1000 + $0), $0 % 9 == 8 ? nil : String(repeating: "x", count: width), String($0 % 7)]
    }
    for number in 0..<min(session.out.exchanges(), 200) {
      let pause = number == 0 ? 0 : session.out.pause()
      session.select("SELECT id, item, amount FROM orders WHERE customer = \(session.out.number(1..<9999))", orders, values, pause: pause)
    }
  }

  private static func refused(_ name: String, _ code: Int, _ state: String, _ text: String) -> Recipe {
    recipe("refused.\(name)", 5) { session in
      let nonce = session.greet("caching_sha2_password")
      session.answer("caching_sha2_password", nonce)
      session.fail(code, state, text)
      session.noteCommand("LOGIN", "ERR(\(code)): \(text)", .error)
      session.out.cover("login.refused")
      session.out.conversation.ending = .closedByServer
    }
  }
  private static func turnedAway(_ name: String, _ code: Int, _ text: String) -> Recipe {
    recipe("refused.\(name)", 2) { session in
      session.fail(code, nil, text)
      session.out.expect(ExpectedTransaction("mysql", request: "LOGIN", response: "ERR(\(code)): \(text)", .error))
      session.out.cover("login.refused")
      session.out.conversation.ending = .closedByServer
    }
  }

  private static let recipes: [Recipe] = [
    typical("browse", 500) { browse(&$0) },
    typical("update", 200) { session in
      session.run("SET NAMES utf8mb4")
      session.run("BEGIN")
      let size = min(session.out.upSize(), 1 << 20)
      session.run("INSERT INTO orders (item, note) VALUES ('lamp', '\(String(repeating: "n", count: size))')", affected: 1, id: 1042)
      session.run("UPDATE stock SET amount = amount - 1 WHERE item = 'lamp'", affected: 1)
      session.run("COMMIT")
      session.run("BEGIN")
      session.run("DELETE FROM orders WHERE id = 1042", affected: 1)
      session.run("ROLLBACK")
      session.run("REPLACE INTO stock VALUES ('lamp', 9)", affected: 2, warnings: 1)
    },
    typical("prepared", 200) { session in
      let columns: [(String, UInt8)] = [("id", 8), ("item", 253)]
      let statement = session.prepare(columns: columns, parameters: 2)
      for _ in 0..<2 {
        session.command(23, Session.execute(statement), "STMT_EXECUTE")
        session.put(true, [2])
        session.columns(columns)
        session.binary(3)
        session.end()
        session.flush()
        session.noteCommand(Session.prepared, "RESULTSET")
      }
      session.command(24, le(statement) + le(UInt16(1)) + session.out.rng.bytes(500), "STMT_SEND_LONG_DATA")
      session.command(26, le(statement), "STMT_RESET")
      session.ok()
      session.noteCommand("STMT_RESET \(statement)")
      session.command(25, le(statement), "STMT_CLOSE")
    },
    recipe("cursor", 10) { session in
      session.capabilities &= ~0x0100_0000
      session.login("mysql_native_password")
      let columns: [(String, UInt8)] = [("id", 8), ("item", 253)]
      let statement = session.prepare(columns: columns, parameters: 2)
      session.command(23, Session.execute(statement, cursor: true), "STMT_EXECUTE")
      session.put(true, [2])
      session.columns(columns, closed: false)
      session.end(0x40)
      session.noteCommand(Session.prepared, "RESULTSET")
      for last in [false, true] {
        session.command(28, le(statement) + le(UInt32(2)), "STMT_FETCH")
        session.binary(2)
        session.end(last ? 0x80 : 0x40)
        session.noteCommand("STMT_FETCH \(statement)", "RESULTSET")
      }
      session.out.cover("reply.cursor")
      session.command(25, le(statement), "STMT_CLOSE")
      session.quit()
    },
    recipe("older", 60) { session in
      // A client that expects the end marker after the columns.
      session.capabilities = 0x000f_a287
      session.login("mysql_native_password")
      session.select("SELECT @@version_comment LIMIT 1", [("@@version_comment", 253)], [["Bench Server"]])
      session.command(4, Session.zero("orders"), "FIELD_LIST")
      session.columns(orders, closed: false)
      session.end()
      session.noteCommand("FIELD_LIST orders", "RESULTSET")
      browse(&session)
      session.quit()
    },
    typical("schema", 20) { session in
      session.run("CREATE TABLE orders (id BIGINT PRIMARY KEY, item TEXT, amount INT)")
      session.run("ALTER TABLE orders ADD INDEX (amount)")
      session.select("SHOW TABLES", [("Tables_in_shop", 253)], [["orders"], ["stock"]])
      session.select("EXPLAIN SELECT * FROM orders", [("id", 8), ("select_type", 253), ("rows", 8)], [["1", "SIMPLE", "42"]])
      session.run("LOCK TABLES orders WRITE")
      session.run("UNLOCK TABLES")
      session.run("TRUNCATE TABLE orders")
      session.run("DROP TABLE orders")
      session.run("GRANT SELECT ON shop.* TO 'report'@'%'")
    },
    typical("types", 10) { session in
      let columns = types.map { ("c_\($0.name)", $0.code) }
      session.select("SELECT * FROM samples", columns, [types.map(\.value), types.map { _ in nil }])
      session.select("SELECT * FROM samples WHERE false", columns, [])
    },
    typical("several", 10) { session in
      let sql = "SELECT 1; UPDATE stock SET amount = 0; SELECT 2"
      session.ask(sql)
      session.rows([("1", 8)], [["1"]], more: true)
      session.ok(affected: 3, more: true)
      session.rows([("2", 8)], [["2"]])
      session.flush()
      session.note(sql, "RESULTSET", .ok)
      session.out.cover("query.several", "reply.several")
      session.ask("CALL report()")
      session.rows([("total", 246)], [["12.50"]], more: true)
      session.ok()
      session.flush()
      session.note("CALL report()", "RESULTSET", .ok)
    },
    recipe("attributes", 20) { session in
      session.capabilities |= 0x0810_0000
      session.login()
      let sql = "SELECT 1"
      // One attribute, for example the trace that this query belongs to.
      let attributes: [UInt8] = [1, 1, 0, 1, 253, 0] + Session.text("traceparent") + Session.text("00-4bf9-01")
      session.ask(sql, attributes: attributes)
      session.rows([("1", 8)], [["1"]])
      session.flush()
      session.note(sql, "RESULTSET", .ok)
      session.out.cover("query.attributes")
      session.quit()
    },
    typical("upload", 10) { session in
      let sql = "LOAD DATA LOCAL INFILE 'orders.csv' INTO TABLE orders"
      session.ask(sql)
      session.put(true, [251] + Array("orders.csv".utf8))
      let count = max(1, min(session.out.upSize() / 20, 50_000))
      session.put(false, Array(repeatElement(Array("1001,lamp,3,open....\n".utf8), count: count).joined()))
      session.put(false, [])
      session.ok(affected: count)
      session.flush()
      session.note(sql, "OK", .ok)
      session.out.cover("reply.local-file")
    },
    recipe("administration", 20) { session in
      session.user = "root"
      session.capabilities |= 0x0080_0000
      session.login()
      session.command(14, [], "PING")
      session.ok()
      session.noteCommand("PING")
      session.command(2, Array("stock".utf8), "INIT_DB")
      session.ok()
      session.database = "stock"
      session.noteCommand("INIT_DB stock")
      session.command(9, [], "STATISTICS")
      let statistics = "Uptime: 8042  Threads: 2  Questions: 911  Slow queries: 0"
      session.put(true, Array(statistics.utf8))
      session.noteCommand("STATISTICS", statistics)
      session.command(12, le(UInt32(77)), "PROCESS_KILL")
      session.ok()
      session.noteCommand("PROCESS_KILL 77")
      session.command(13, [], "DEBUG")
      session.end()
      session.noteCommand("DEBUG")
      session.command(27, le(UInt16(0)), "SET_OPTION")
      session.end()
      session.noteCommand("SET_OPTION 0")
      session.run("SET autocommit = 1", state: [0] + Session.number(14) + Session.text("autocommit") + Session.text("ON"))
      session.command(31, [], "RESET_CONNECTION")
      session.ok()
      session.noteCommand("RESET_CONNECTION")
      session.quit()
    },
    typical("change-user", 5) { session in
      let nonce = session.nonce()
      session.command(
        17, Session.zero("app") + [0] + Session.zero("shop") + le(UInt16(255)) + Session.zero("mysql_native_password"), "CHANGE_USER")
      session.put(true, [254] + Session.zero("mysql_native_password") + nonce + [0])
      session.put(false, Session.native(nonce))
      session.ok()
      session.noteCommand("CHANGE_USER app")
      session.out.cover("login.switch")
    },
    recipe("login.switch", 20) { session in
      _ = session.greet("caching_sha2_password")
      session.answer("caching_sha2_password", session.nonce())
      let nonce = session.nonce()
      session.put(true, [254] + Session.zero("mysql_native_password") + nonce + [0])
      session.put(false, Session.native(nonce))
      session.ok()
      session.noteCommand()
      session.out.cover("login.switch", "login.mysql_native_password")
      session.select("SELECT 1", [("1", 8)], [["1"]])
      session.quit()
    },
    recipe("login.rsa", 20) { session in
      // Without TLS the password travels under the public key of the server.
      let nonce = session.greet("caching_sha2_password")
      session.answer("caching_sha2_password", nonce)
      session.put(true, [1, 4])
      session.put(false, [2])
      let modulus = DER.sequence(DER.integer(PublicKey.integer(bits: 2048, &session.out.rng)), DER.integer(65537))
      let key = DER.sequence(DER.sequence(DER.object([1, 2, 840, 113549, 1, 1, 1]), [5, 0]), DER.tlv(3, [0] + modulus))
      let text = Data(key).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
      session.put(true, [1] + Array("-----BEGIN PUBLIC KEY-----\n\(text)\n-----END PUBLIC KEY-----\n".utf8))
      session.put(false, [UInt8(session.out.number(1..<128))] + session.out.rng.bytes(255))
      session.ok()
      session.noteCommand()
      session.out.cover("login.caching_sha2_password-rsa")
      session.select("SELECT 1", [("1", 8)], [["1"]])
      session.quit()
    },
    recipe("login.clear", 3) { session in
      _ = session.greet("mysql_clear_password")
      session.answer("mysql_clear_password", [])
      session.ok()
      session.noteCommand()
      session.out.cover("login.mysql_clear_password")
      session.quit()
    },
    recipe("tls", 150) { session in
      _ = session.greet("caching_sha2_password")
      session.capabilities |= 0x800
      session.put(false, le(session.capabilities) + le(UInt32(1 << 24)) + [255] + Array(repeating: 0, count: 23))
      session.flush()
      var inner = session
      try session.out.secure(ConversationBuilder.upgrade(modern: session.out.number(0..<4) > 0)) { out in
        inner.out = out
        inner.answer("caching_sha2_password", inner.nonce())
        inner.put(true, [1, 4])
        inner.put(false, Session.password + [0])
        inner.ok()
        inner.noteCommand()
        browse(&inner)
        inner.quit()
        inner.flush()
        out = inner.out
      }
      session.out.cover("session.tls", "login.caching_sha2_password-full")
    },
    recipe("compressed", 10) { session in
      session.capabilities |= 0x20
      session.login("mysql_native_password")
      session.isCompressed = true
      session.select("SELECT id FROM orders", [("id", 8)], (0..<20).map { [String($0)] })
      session.quit()
      session.out.cover("session.compressed")
    },
    recipe("replica", 10) { session in
      (session.user, session.database) = ("replica", nil)
      session.login("mysql_native_password")
      session.run("SET @master_binlog_checksum = 'NONE'")
      session.command(21, le(UInt32(2)) + [0, 0, 0] + le(UInt16(3306)) + le(UInt32(0)) + le(UInt32(0)), "REGISTER_SLAVE")
      session.ok()
      session.noteCommand("REGISTER_SLAVE 2")
      session.command(18, le(UInt32(4)) + le(UInt16(0)) + le(UInt32(2)) + Array("binlog.000007".utf8), "BINLOG_DUMP")
      func event(_ type: UInt8, _ name: String, _ body: [UInt8], at position: Int, pause: UInt64 = 0) {
        let time: UInt32 = type == 4 || type == 27 ? 0 : 1_700_000_000
        session.put(true, [0] + le(time) + [type] + le(UInt32(1)) + le(UInt32(19 + body.count)) + le(UInt32(position)) + [0, 0] + body)
        session.flush(pause: pause)
        session.out.cover("binlog.\(name)")
      }
      session.noteCommand("BINLOG_DUMP binlog.000007", "BINLOG")
      event(4, "rotate", le(UInt64(4)) + Array("binlog.000007".utf8), at: 0)
      let begin = le(UInt32(5)) + le(UInt32(0)) + [4, 0, 0, 0, 0] + Session.zero("shop") + Array("BEGIN".utf8)
      event(2, "query", begin, at: 200, pause: 300_000)
      event(16, "xid", le(UInt64(77)), at: 227)
      event(27, "heartbeat", Array("binlog.000007".utf8), at: 227, pause: 2_000_000)
    },
    typical("errors", 40) { session in
      let list = [
        (1064, "SELECT * FORM orders"), (1062, "INSERT INTO orders VALUES (7, 'lamp', 1)"), (1146, "SELECT * FROM order"),
        (1054, "SELECT colour FROM orders"), (1048, "INSERT INTO orders VALUES (8, NULL, 1)"), (1142, "SELECT * FROM salaries"),
        (1205, "UPDATE stock SET amount = 1"), (1264, "UPDATE orders SET amount = 99999999999"), (1451, "DELETE FROM customers"),
        (1366, "UPDATE orders SET amount = 'x'"), (1317, "SELECT SLEEP(60)"), (3024, "SELECT COUNT(*) FROM orders o, orders p"),
        (1290, "DROP TABLE stock"),
      ]
      for (code, sql) in list { session.refuse(sql, code) }
      session.run("BEGIN")
      session.refuse("UPDATE stock SET amount = 2", 1213)
    },
    refused("password", 1045, "28000", "Access denied for user 'app'@'10.0.0.1' (using password: YES)"),
    refused("database", 1049, "42000", "Unknown database 'shop'"),
    refused("rights", 1044, "42000", "Access denied for user 'app'@'%' to database 'shop'"),
    turnedAway("full", 1040, "Too many connections"),
    turnedAway("host", 1130, "Host '10.0.0.1' is not allowed to connect to this MySQL server"),
    turnedAway("blocked", 1129, "Host '10.0.0.1' is blocked because of many connection errors; unblock with 'mysqladmin flush-hosts'"),
    recipe("dropped", 5) { session in
      session.login()
      session.ask("SELECT COUNT(*) FROM orders")
      session.note("SELECT COUNT(*) FROM orders", nil, .unanswered)
      session.out.cover("session.dropped")
      session.out.conversation.ending = .resetByServer
    },
  ]
}
