import Foundation
import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// Version 3 of the PostgreSQL protocol. Each case is one connection.
struct PostgresModel: ProtocolModel {
  let name = "postgres"
  let port: UInt16 = 5432
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "PostgreSQL 16 section 55.7, client":
      "message.StartupMessage message.SSLRequest message.GSSENCRequest message.CancelRequest message.Password "
      + "message.SASLInitialResponse message.SASLResponse message.Query message.Parse message.Bind message.Describe "
      + "message.Execute message.Sync message.Flush message.Close message.CopyFail message.FunctionCall message.Terminate",
    "PostgreSQL 16 section 55.7, server":
      "message.Authentication message.ParameterStatus message.BackendKeyData message.ReadyForQuery message.RowDescription message.DataRow "
      + "message.CommandComplete message.EmptyQueryResponse message.ErrorResponse message.NoticeResponse "
      + "message.NotificationResponse message.ParseComplete message.BindComplete message.CloseComplete "
      + "message.ParameterDescription message.NoData message.PortalSuspended message.CopyInResponse "
      + "message.CopyOutResponse message.CopyBothResponse message.CopyData message.CopyDone "
      + "message.FunctionCallResponse message.NegotiateProtocolVersion",
    "PostgreSQL 16 section 55.2":
      "login.trust login.password login.md5 login.scram-sha-256 login.scram-sha-256-plus login.gss login.sspi "
      + "login.refused session.tls session.tls-declined session.gss session.gss-declined session.cancelled "
      + "session.dropped state.idle state.transaction state.failed query.several query.pipelined "
      + "query.skipped format.binary format.null",
    "PostgreSQL 16 section 55.4": "replication.start replication.data replication.keepalive replication.status",
    "PostgreSQL 16 pg_type.dat": types.map { "type.\($0.name)" }.joined(separator: " "),
    "PostgreSQL 16 part VI":
      "sql.SELECT sql.INSERT sql.UPDATE sql.DELETE sql.MERGE sql.BEGIN sql.COMMIT sql.ROLLBACK sql.SAVEPOINT sql.SET sql.SHOW "
      + "sql.CREATE sql.ALTER sql.DROP sql.TRUNCATE sql.COPY sql.LISTEN sql.NOTIFY sql.VACUUM sql.EXPLAIN sql.DECLARE "
      + "sql.FETCH sql.CLOSE sql.GRANT",
    "PostgreSQL 16 appendix A":
      "error.28P01 error.28000 error.3D000 error.53300 error.57P03 error.57P01 "
      + errors.keys.sorted().map { "error.\($0)" }.joined(separator: " "),
  ])

  private static let types: [(id: Int, name: String, size: Int, value: String)] = [
    (16, "bool", 1, "t"), (17, "bytea", -1, "\\x0102"), (20, "int8", 8, "5000000000"), (21, "int2", 2, "7"), (23, "int4", 4, "70000"),
    (25, "text", -1, "lamp"), (114, "json", -1, "{\"a\": 1}"), (142, "xml", -1, "<a/>"), (600, "point", 16, "(1,2)"),
    (700, "float4", 4, "1.5"), (701, "float8", 8, "2.25"), (829, "macaddr", 6, "02:00:00:00:00:01"), (869, "inet", -1, "192.0.2.1"),
    (1007, "int4[]", -1, "{1,2}"), (1009, "text[]", -1, "{a,b}"), (1042, "bpchar", -1, "x "), (1043, "varchar", -1, "short"),
    (1082, "date", 4, "2023-11-14"), (1083, "time", 8, "22:13:20"), (1114, "timestamp", 8, "2023-11-14 22:13:20"),
    (1184, "timestamptz", 8, "2023-11-14 22:13:20+00"), (1186, "interval", 16, "1 day"), (1560, "bit", -1, "101"),
    (1700, "numeric", -1, "12.34"), (2950, "uuid", 16, "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"), (3802, "jsonb", -1, "{\"a\": 1}"),
    (3904, "int4range", -1, "[1,5)"),
  ]
  private static let errors: [String: String] = [
    "42601": "syntax error at or near \"FORM\"", "42P01": "relation \"order\" does not exist", "42703": "column \"colour\" does not exist",
    "42P07": "relation \"orders\" already exists", "42883": "function reprot() does not exist", "42501": "permission denied for table salaries",
    "23505": "duplicate key value violates unique constraint \"orders_pkey\"", "23503": "update or delete on table \"customers\" violates foreign key constraint",
    "23502": "null value in column \"item\" violates not-null constraint", "23514": "new row violates check constraint \"positive\"",
    "22P02": "invalid input syntax for type integer: \"x\"", "22003": "integer out of range", "22012": "division by zero",
    "25P02": "current transaction is aborted, commands ignored until end of transaction block",
    "40001": "could not serialize access due to concurrent update", "40P01": "deadlock detected",
    "55P03": "could not obtain lock on row in relation \"orders\"", "57014": "canceling statement due to statement timeout",
    "26000": "prepared statement \"s9\" does not exist", "0A000": "cross-database references are not implemented",
    "22P04": "COPY from stdin failed: no more data",
  ]

  // MARK: Session

  private struct Session {
    var out: ConversationBuilder
    var user = "app"
    var database = "shop"
    private var pending = [UInt8]()
    private var isServer = false
    private var state = "I"

    init(_ out: ConversationBuilder) { self.out = out }

    mutating func flush(pause: UInt64 = 0) {
      guard !pending.isEmpty else { return }
      if isServer { out.server(Content(pending), pause: pause) } else { out.client(Content(pending), pause: pause) }
      pending = []
    }
    mutating func raw(_ server: Bool, _ bytes: [UInt8]) {
      if server != isServer { flush() }
      isServer = server
      pending += bytes
    }
    mutating func put(_ server: Bool, _ type: Character, _ body: [UInt8], _ name: String) {
      raw(server, [type.asciiValue!] + be(UInt32(body.count + 4)) + body)
      out.cover("message.\(name)")
    }
    static func zero(_ text: String) -> [UInt8] { Array(text.utf8) + [0] }

    // MARK: Login

    mutating func startup(minor: UInt32 = 0, _ extra: [(String, String)] = []) {
      let list = [("user", user), ("database", database), ("application_name", "bench")] + extra
      let body = be(UInt32(3 << 16) + minor) + list.flatMap { Self.zero($0.0) + Self.zero($0.1) } + [0]
      raw(false, be(UInt32(body.count + 4)) + body)
      out.cover("message.StartupMessage")
    }
    /// Asks for encryption, which the server declines.
    mutating func decline(_ code: UInt32, _ message: String, _ behaviour: String) {
      raw(false, be(UInt32(8)) + be(code))
      raw(true, Array("N".utf8))
      out.cover("message.\(message)", behaviour)
    }
    mutating func ready() {
      put(true, "Z", Array(state.utf8), "ReadyForQuery")
      out.cover(["I": "state.idle", "T": "state.transaction", "E": "state.failed"][state]!)
      flush()
    }
    mutating func welcome() {
      put(true, "R", be(UInt32(0)), "Authentication")
      for (name, value) in [("server_version", "16.2"), ("client_encoding", "UTF8"), ("DateStyle", "ISO, MDY"), ("integer_datetimes", "on")] {
        put(true, "S", Self.zero(name) + Self.zero(value), "ParameterStatus")
      }
      put(true, "K", be(UInt32(out.number(1000..<99_999))) + out.rng.bytes(4), "BackendKeyData")
      ready()
      record("LOGIN", "OK")
    }

    static let salted: (salt: [UInt8], password: [UInt8]) = {
      let salt = Array("bench salt 16 by".utf8)
      let hash = HashKind.sha256
      var last = hash.hmac(Array("secret".utf8), salt + [0, 0, 0, 1])
      var sum = last
      for _ in 1..<4096 {
        last = hash.hmac(Array("secret".utf8), last)
        sum = zip(sum, last).map { $0 ^ $1 }
      }
      return (salt, sum)
    }()

    mutating func scram() {
      let hash = HashKind.sha256
      func text(_ bytes: [UInt8]) -> String { Data(bytes).base64EncodedString() }
      put(true, "R", be(UInt32(10)) + Self.zero("SCRAM-SHA-256") + [0], "Authentication")
      let nonce = text(out.rng.bytes(18))
      let first = "n=,r=\(nonce)"
      let start = Array("n,,\(first)".utf8)
      put(false, "p", Self.zero("SCRAM-SHA-256") + be(UInt32(start.count)) + start, "SASLInitialResponse")
      let challenge = "r=\(nonce)server,s=\(text(Self.salted.salt)),i=4096"
      put(true, "R", be(UInt32(11)) + Array(challenge.utf8), "Authentication")
      let last = "c=biws,r=\(nonce)server"
      let message = Array("\(first),\(challenge),\(last)".utf8)
      let key = hash.hmac(Self.salted.password, Array("Client Key".utf8))
      let proof = zip(key, hash.hmac(hash.digest(key), message)).map { $0 ^ $1 }
      put(false, "p", Array("\(last),p=\(text(proof))".utf8), "SASLResponse")
      let answer = hash.hmac(hash.hmac(Self.salted.password, Array("Server Key".utf8)), message)
      put(true, "R", be(UInt32(12)) + Array("v=\(text(answer))".utf8), "Authentication")
      out.cover("login.scram-sha-256")
    }
    mutating func md5() {
      func hash(_ bytes: [UInt8]) -> String { hex(Array(Insecure.MD5.hash(data: bytes))) }
      let salt = out.rng.bytes(4)
      put(true, "R", be(UInt32(5)) + salt, "Authentication")
      put(false, "p", Self.zero("md5" + hash(Array(hash(Array("secret\(user)".utf8)).utf8) + salt)), "Password")
      out.cover("login.md5")
    }
    mutating func login() {
      startup()
      if out.number(0..<4) == 0 { md5() } else { scram() }
      welcome()
    }

    // MARK: Replies

    mutating func describe(_ columns: [(String, Int)], binary: Bool = false) {
      var body = [UInt8]()
      for (name, id) in columns {
        let type = PostgresModel.types.first { $0.id == id }!
        out.cover("type.\(type.name)")
        body += Self.zero(name) + be(UInt32(16_400)) + be(UInt16(1)) + be(UInt32(id))
        body += be(UInt16(truncatingIfNeeded: type.size)) + be(UInt32.max) + be(UInt16(binary ? 1 : 0))
      }
      put(true, "T", be(UInt16(columns.count)) + body, "RowDescription")
      if binary { out.cover("format.binary") }
    }
    mutating func row(_ values: [[UInt8]?]) {
      if values.contains(where: { $0 == nil }) { out.cover("format.null") }
      put(true, "D", be(UInt16(values.count)) + values.flatMap(Self.value), "DataRow")
    }
    private static func value(_ bytes: [UInt8]?) -> [UInt8] {
      guard let bytes else { return be(UInt32.max) }
      return be(UInt32(bytes.count)) + bytes
    }
    mutating func complete(_ tag: String) { put(true, "C", Self.zero(tag), "CommandComplete") }
    mutating func report(_ type: Character, _ severity: String, _ code: String, _ text: String) {
      let body = [("S", severity), ("V", severity), ("C", code), ("M", text), ("F", "bench.c"), ("L", "42"), ("R", "bench")]
        .flatMap { (mark, value) -> [UInt8] in Self.zero(mark + value) } + [0]
      put(true, type, body, type == "E" ? "ErrorResponse" : "NoticeResponse")
      if type == "E" { out.cover("error.\(code)") }
    }
    mutating func fail(_ code: String) -> String {
      let text = PostgresModel.errors[code]!
      report("E", "ERROR", code, text)
      if state == "T" { state = "E" }
      return "ERROR: \(text)"
    }

    // MARK: Queries

    mutating func note(_ sql: String, _ response: String?, _ outcome: ExpectedTransaction.Outcome) {
      record(sql, response, outcome)
      out.cover("sql.\(sql.split(separator: " ")[0])")
    }
    /// Notes a login, or a further use of a statement.
    mutating func record(_ request: String, _ response: String?, _ outcome: ExpectedTransaction.Outcome = .ok) {
      out.expect(ExpectedTransaction("pgsql", request: request, response: response, outcome, fields: ["user": user, "database": database]))
    }
    mutating func ask(_ sql: String, pause: UInt64 = 0) {
      put(false, "Q", Self.zero(sql), "Query")
      flush(pause: pause)
    }
    /// A statement without rows.
    mutating func run(_ sql: String, _ tag: String, pause: UInt64 = 0) {
      ask(sql, pause: pause)
      if tag == "BEGIN" { state = "T" }
      if ["COMMIT", "ROLLBACK"].contains(tag), !sql.contains(" TO ") { state = "I" }
      if sql.contains(" TO "), tag == "ROLLBACK" { state = "T" }
      complete(tag)
      ready()
      note(sql, tag, .ok)
    }
    mutating func select(_ sql: String, _ columns: [(String, Int)], _ rows: [[String?]], tag: String? = nil, pause: UInt64 = 0) {
      ask(sql, pause: pause)
      describe(columns)
      for one in rows { row(one.map { $0.map { Array($0.utf8) } }) }
      let tag = tag ?? "SELECT \(rows.count)"
      complete(tag)
      ready()
      note(sql, tag, .ok)
    }
    mutating func refuse(_ sql: String, _ code: String) {
      ask(sql)
      let text = fail(code)
      ready()
      note(sql, text, .error)
    }

    mutating func parse(_ name: String, _ sql: String, _ types: [Int] = []) {
      put(false, "P", Self.zero(name) + Self.zero(sql) + be(UInt16(types.count)) + types.flatMap { be(UInt32($0)) }, "Parse")
    }
    mutating func bind(_ name: String, _ values: [[UInt8]], binary: Bool, portal: String = "") {
      let format: [UInt8] = [0, 1, 0, binary ? 1 : 0]
      put(
        false, "B", Self.zero(portal) + Self.zero(name) + format + be(UInt16(values.count))
          + values.flatMap { be(UInt32($0.count)) + $0 } + format, "Bind")
      if binary { out.cover("format.binary") }
    }
    mutating func execute(_ limit: Int = 0, portal: String = "") { put(false, "E", Self.zero(portal) + be(UInt32(limit)), "Execute") }
    mutating func describe(statement: String) { put(false, "D", Array("S".utf8) + Self.zero(statement), "Describe") }
    mutating func describePortal() { put(false, "D", Array("P".utf8) + [0], "Describe") }
    mutating func sync() { put(false, "S", [], "Sync") }

    mutating func terminate() {
      put(false, "X", [], "Terminate")
      flush()
    }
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
      session.login()
      try body(&session)
      session.terminate()
    }
  }
  private static func refused(_ name: String, _ code: String, _ text: String, login: Bool = true) -> Recipe {
    recipe("refused.\(name)", 5) { session in
      session.startup()
      if login { session.md5() }
      session.report("E", "FATAL", code, text)
      session.record("LOGIN", "FATAL: \(text)", .error)
      session.out.cover("login.refused")
      session.out.conversation.ending = .closedByServer
    }
  }

  private static func browse(_ session: inout Session) {
    let size = min(session.out.downSize(), 1 << 22)
    let rows = max(1, min(size / 60, 2000))
    let text = String(repeating: "x", count: max(4, size / rows))
    let values: [[String?]] = (0..<rows).map { [String(1000 + $0), $0 % 9 == 8 ? nil : text, String($0 % 7)] }
    for number in 0..<min(session.out.exchanges(), 200) {
      let pause = number == 0 ? 0 : session.out.pause()
      session.select(
        "SELECT id, item, amount FROM orders WHERE customer = \(session.out.number(1..<9999))",
        [("id", 20), ("item", 25), ("amount", 23)], values, pause: pause)
    }
  }

  private static let recipes: [Recipe] = [
    typical("browse", 400) { browse(&$0) },
    typical("update", 200) { session in
      session.run("SET search_path TO shop", "SET")
      session.run("BEGIN", "BEGIN")
      let note = String(repeating: "n", count: min(session.out.upSize(), 1 << 20))
      session.run("INSERT INTO orders (item, note) VALUES ('lamp', '\(note)')", "INSERT 0 1")
      session.run("UPDATE stock SET amount = amount - 1 WHERE item = 'lamp'", "UPDATE 1")
      session.run("COMMIT", "COMMIT")
      session.run("BEGIN", "BEGIN")
      session.run("SAVEPOINT before", "SAVEPOINT")
      session.refuse("UPDATE orders SET amount = 1 / 0", "22012")
      session.refuse("SELECT 1", "25P02")
      session.run("ROLLBACK TO before", "ROLLBACK")
      session.run("DELETE FROM orders WHERE id = 7", "DELETE 1")
      session.run("ROLLBACK", "ROLLBACK")
      session.run("MERGE INTO stock USING delivery ON stock.item = delivery.item WHEN MATCHED THEN UPDATE SET amount = 9", "MERGE 3")
    },
    typical("prepared", 300) { session in
      let sql = "SELECT id, item FROM orders WHERE id = $1"
      let columns = [("id", 20), ("item", 25)]
      session.parse("s1", sql, [20])
      session.describe(statement: "s1")
      session.sync()
      session.put(true, "1", [], "ParseComplete")
      session.put(true, "t", be(UInt16(1)) + be(UInt32(20)), "ParameterDescription")
      session.describe(columns)
      session.ready()
      session.note(sql, "ParseComplete", .ok)
      for number in 0..<min(session.out.exchanges(), 100) {
        session.bind("s1", [be(UInt64(number))], binary: true)
        session.execute()
        session.sync()
        session.put(true, "2", [], "BindComplete")
        session.row([be(UInt64(number)), Array("lamp".utf8)])
        session.complete("SELECT 1")
        session.ready()
        session.record(sql, "SELECT 1")
      }
      session.put(false, "C", Array("S".utf8) + Session.zero("s1"), "Close")
      session.sync()
      session.put(true, "3", [], "CloseComplete")
      session.ready()
    },
    typical("extended", 100) { session in
      let sql = "SELECT id FROM orders WHERE amount > $1"
      session.parse("", sql)
      session.bind("", [Array("3".utf8)], binary: false)
      session.describePortal()
      session.execute(2)
      session.put(false, "H", [], "Flush")
      session.put(true, "1", [], "ParseComplete")
      session.put(true, "2", [], "BindComplete")
      session.describe([("id", 20)])
      for id in 1...2 { session.row([Array(String(id).utf8)]) }
      session.put(true, "s", [], "PortalSuspended")
      session.execute(2)
      session.sync()
      session.row([Array("3".utf8)])
      session.complete("SELECT 1")
      session.ready()
      session.note(sql, "ParseComplete", .ok)
      session.record(sql, "PortalSuspended")
      session.record(sql, "SELECT 1")
      session.parse("", "SET work_mem = '64MB'")
      session.bind("", [], binary: false)
      session.describePortal()
      session.execute()
      session.sync()
      session.put(true, "1", [], "ParseComplete")
      session.put(true, "2", [], "BindComplete")
      session.put(true, "n", [], "NoData")
      session.complete("SET")
      session.ready()
      session.note("SET work_mem = '64MB'", "ParseComplete", .ok)
      session.record("SET work_mem = '64MB'", "SET")
    },
    typical("binary", 20) { session in
      session.parse("b", "SELECT id, amount FROM orders")
      session.bind("b", [], binary: true)
      session.describePortal()
      session.execute()
      session.sync()
      session.put(true, "1", [], "ParseComplete")
      session.put(true, "2", [], "BindComplete")
      session.describe([("id", 20), ("amount", 23)], binary: true)
      session.row([be(UInt64(1)), be(UInt32(3))])
      session.complete("SELECT 1")
      session.ready()
      session.note("SELECT id, amount FROM orders", "ParseComplete", .ok)
      session.record("SELECT id, amount FROM orders", "SELECT 1")
    },
    typical("pipelined", 20) { session in
      // The second statement fails, so the server skips the third.
      let statements = ["INSERT INTO orders VALUES (1)", "SELECT * FROM order", "DELETE FROM stock"]
      for sql in statements {
        session.parse("", sql)
        session.bind("", [], binary: false)
        session.execute()
      }
      session.sync()
      session.put(true, "1", [], "ParseComplete")
      session.put(true, "2", [], "BindComplete")
      session.complete("INSERT 0 1")
      let text = session.fail("42P01")
      session.ready()
      session.note(statements[0], "ParseComplete", .ok)
      session.record(statements[0], "INSERT 0 1")
      session.note(statements[1], text, .error)
      session.note(statements[2], nil, .unanswered)
      session.out.cover("query.pipelined", "query.skipped")
    },
    typical("schema", 20) { session in
      session.run("CREATE TABLE orders (id BIGINT PRIMARY KEY, item TEXT)", "CREATE TABLE")
      session.ask("DROP TABLE IF EXISTS older")
      session.report("N", "NOTICE", "00000", "table \"older\" does not exist, skipping")
      session.complete("DROP TABLE")
      session.ready()
      session.note("DROP TABLE IF EXISTS older", "DROP TABLE", .ok)
      session.run("ALTER TABLE orders ADD COLUMN amount INT", "ALTER TABLE")
      session.run("TRUNCATE orders", "TRUNCATE TABLE")
      session.run("VACUUM orders", "VACUUM")
      session.run("GRANT SELECT ON orders TO report", "GRANT")
      session.select("SHOW server_version", [("server_version", 25)], [["16.2"]], tag: "SHOW")
      session.select("EXPLAIN SELECT * FROM orders", [("QUERY PLAN", 25)], [["Seq Scan on orders  (cost=0.00..1.01 rows=1 width=40)"]], tag: "EXPLAIN")
    },
    typical("types", 10) { session in
      session.select("SELECT * FROM samples", types.map { ("c_\($0.id)", $0.id) }, [types.map(\.value), types.map { _ in nil }])
    },
    typical("cursor", 10) { session in
      session.run("BEGIN", "BEGIN")
      session.run("DECLARE c CURSOR FOR SELECT id FROM orders", "DECLARE CURSOR")
      for _ in 0..<2 { session.select("FETCH 2 FROM c", [("id", 20)], [["1"], ["2"]], tag: "FETCH 2") }
      session.run("CLOSE c", "CLOSE CURSOR")
      session.run("COMMIT", "COMMIT")
    },
    typical("several", 10) { session in
      session.ask("SELECT 1; DELETE FROM old; SELECT 2")
      session.describe([("?column?", 23)])
      session.row([Array("1".utf8)])
      session.complete("SELECT 1")
      session.complete("DELETE 4")
      session.describe([("?column?", 23)])
      session.row([Array("2".utf8)])
      session.complete("SELECT 1")
      session.ready()
      session.note("SELECT 1; DELETE FROM old; SELECT 2", "SELECT 1", .ok)
      session.out.cover("query.several")
      // Drivers send an empty query to see whether the connection works.
      session.ask("")
      session.put(true, "I", [], "EmptyQueryResponse")
      session.ready()
    },
    typical("copy-in", 20) { session in
      let sql = "COPY orders FROM STDIN"
      session.ask(sql)
      session.put(true, "G", [0] + be(UInt16(3)) + [0, 0, 0, 0, 0, 0], "CopyInResponse")
      let count = max(1, min(session.out.upSize() / 20, 50_000))
      var left = count
      while left > 0 {
        let part = min(left, 400)
        session.put(false, "d", Array(repeatElement(Array("1001\tlamp\t3\n".utf8), count: part).joined()), "CopyData")
        left -= part
      }
      session.put(false, "c", [], "CopyDone")
      session.complete("COPY \(count)")
      session.ready()
      session.note(sql, "COPY \(count)", .ok)
      session.ask(sql)
      session.put(true, "G", [0] + be(UInt16(3)) + [0, 0, 0, 0, 0, 0], "CopyInResponse")
      session.put(false, "f", Session.zero("no more data"), "CopyFail")
      let text = session.fail("22P04")
      session.ready()
      session.note(sql, text, .error)
    },
    typical("copy-out", 20) { session in
      let sql = "COPY orders TO STDOUT"
      session.ask(sql)
      session.put(true, "H", [0] + be(UInt16(3)) + [0, 0, 0, 0, 0, 0], "CopyOutResponse")
      let count = max(1, min(session.out.downSize() / 17, 20_000))
      for _ in 0..<count { session.put(true, "d", Array("1001\tlamp\t3\n".utf8), "CopyData") }
      session.put(true, "c", [], "CopyDone")
      session.complete("COPY \(count)")
      session.ready()
      session.note(sql, "COPY \(count)", .ok)
    },
    typical("listen", 20) { session in
      session.run("LISTEN orders", "LISTEN")
      for number in 0..<2 {
        session.put(true, "A", be(UInt32(4711)) + Session.zero("orders") + Session.zero("order \(number)"), "NotificationResponse")
        session.flush(pause: session.out.number(200_000..<900_000))
      }
      session.run("NOTIFY orders, 'done'", "NOTIFY")
    },
    typical("function", 3) { session in
      session.put(false, "F", be(UInt32(1598)) + be(UInt16(1)) + be(UInt16(1)) + be(UInt16(1)) + be(UInt32(4)) + be(UInt32(9)) + be(UInt16(1)), "FunctionCall")
      session.put(true, "V", be(UInt32(8)) + be(UInt64(3)), "FunctionCallResponse")
      session.ready()
      session.record("FUNCTION 1598", "FunctionCallResponse")
    },
    recipe("tls", 200) { session in
      session.raw(false, be(UInt32(8)) + be(UInt32(80_877_103)))
      session.raw(true, Array("S".utf8))
      session.flush()
      var inner = session
      try session.out.secure(ConversationBuilder.upgrade(modern: session.out.number(0..<4) > 0)) { out in
        inner.out = out
        inner.login()
        browse(&inner)
        inner.terminate()
        out = inner.out
      }
      session.out.cover("message.SSLRequest", "session.tls")
    },
    recipe("declined", 60) { session in
      // The common client library tries both kinds of encryption first.
      session.decline(80_877_104, "GSSENCRequest", "session.gss-declined")
      session.decline(80_877_103, "SSLRequest", "session.tls-declined")
      session.login()
      session.select("SELECT 1", [("?column?", 23)], [["1"]])
      session.terminate()
    },
    recipe("trust", 20) { session in
      session.startup()
      session.welcome()
      session.out.cover("login.trust")
      session.select("SELECT 1", [("?column?", 23)], [["1"]])
      session.terminate()
    },
    recipe("password", 10) { session in
      session.startup()
      session.put(true, "R", be(UInt32(3)), "Authentication")
      session.put(false, "p", Session.zero("secret"), "Password")
      session.welcome()
      session.out.cover("login.password")
      session.terminate()
    },
    recipe("newer-version", 5) { session in
      session.startup(minor: 2, [("_pq_.bench", "on")])
      session.put(true, "v", be(UInt32(0)) + be(UInt32(1)) + Session.zero("_pq_.bench"), "NegotiateProtocolVersion")
      session.scram()
      session.welcome()
      session.select("SELECT 1", [("?column?", 23)], [["1"]])
      session.terminate()
    },
    recipe("cancel", 10) { session in
      session.raw(false, be(UInt32(16)) + be(UInt32(80_877_102)) + be(UInt32(4711)) + session.out.rng.bytes(4))
      session.out.cover("message.CancelRequest", "session.cancelled")
      session.out.conversation.ending = .closedByServer
    },
    recipe("replica", 10) { session in
      session.user = "replica"
      session.startup([("replication", "true")])
      session.scram()
      session.welcome()
      let sql = "START_REPLICATION SLOT \"r1\" 0/3000000"
      session.ask(sql)
      session.put(true, "W", [0, 0, 0], "CopyBothResponse")
      let time = be(UInt64(753_315_200_000_000))
      session.put(true, "d", Array("w".utf8) + be(UInt64(0x300_0000)) + be(UInt64(0x300_0100)) + time + session.out.rng.bytes(256), "CopyData")
      session.flush()
      session.put(true, "d", Array("k".utf8) + be(UInt64(0x300_0100)) + time + [1], "CopyData")
      session.flush(pause: 1_000_000)
      session.put(false, "d", Array("r".utf8) + be(UInt64(0x300_0100)) + be(UInt64(0x300_0100)) + be(UInt64(0x300_0100)) + time + [0], "CopyData")
      session.put(false, "c", [], "CopyDone")
      session.put(true, "c", [], "CopyDone")
      session.complete("COPY 0")
      session.ready()
      session.out.cover("replication.start", "replication.data", "replication.keepalive", "replication.status")
      session.record(sql, "COPY 0")
      session.terminate()
    },
    typical("errors", 30) { session in
      let list = [
        ("42601", "SELECT * FORM orders"), ("42P01", "SELECT * FROM order"), ("42703", "SELECT colour FROM orders"),
        ("42P07", "CREATE TABLE orders ()"), ("42883", "SELECT reprot()"), ("42501", "SELECT * FROM salaries"),
        ("23505", "INSERT INTO orders VALUES (7)"), ("23503", "DELETE FROM customers"), ("23502", "INSERT INTO orders (item) VALUES (NULL)"),
        ("23514", "UPDATE orders SET amount = -1"), ("22P02", "SELECT 'x'::int"), ("22003", "SELECT 99999999999::int"),
        ("55P03", "SELECT * FROM orders FOR UPDATE NOWAIT"), ("57014", "SELECT pg_sleep(60)"), ("0A000", "SELECT * FROM other.shop.orders"),
      ]
      for (code, sql) in list { session.refuse(sql, code) }
      for code in ["40001", "40P01"] {
        session.run("BEGIN", "BEGIN")
        session.refuse("UPDATE stock SET amount = 1", code)
        session.run("ROLLBACK", "ROLLBACK")
      }
      session.bind("s9", [], binary: false)
      session.sync()
      let text = session.fail("26000")
      session.ready()
      session.record("BIND s9", text, .error)
    },
    refused("password", "28P01", "password authentication failed for user \"app\""),
    refused("host", "28000", "no pg_hba.conf entry for host \"10.0.0.1\", user \"app\", database \"shop\", no encryption", login: false),
    refused("database", "3D000", "database \"shop\" does not exist"),
    refused("full", "53300", "sorry, too many clients already", login: false),
    refused("starting", "57P03", "the database system is starting up", login: false),
    recipe("terminated", 5) { session in
      session.login()
      session.select("SELECT 1", [("?column?", 23)], [["1"]])
      session.report("E", "FATAL", "57P01", "terminating connection due to administrator command")
      session.flush(pause: 500_000)
      session.out.conversation.ending = .closedByServer
    },
    recipe("dropped", 5) { session in
      session.login()
      session.ask("SELECT COUNT(*) FROM orders")
      session.note("SELECT COUNT(*) FROM orders", nil, .unanswered)
      session.out.cover("session.dropped")
      session.out.conversation.ending = .resetByServer
    },
  ]
}
