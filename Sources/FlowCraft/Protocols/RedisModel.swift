import Foundation
import PacketCraft

#if canImport(CryptoKit)
  import CryptoKit
#else
  import Crypto
#endif

/// A value of the Redis protocol, in version 2 or 3.
indirect enum RESP: Sendable {
  case simple(String), error(String), integer(Int), bulk(String), null, nullArray, array([RESP])
  // Version 3 only.
  case nothing, boolean(Bool), double(String), big(String), bulkError(String), verbatim(String), map([(RESP, RESP)])
  case set([RESP]), push([RESP]), attribute([(RESP, RESP)], RESP)

  static func list(_ items: String...) -> RESP { .array(items.map { .bulk($0) }) }

  var bytes: [UInt8] {
    func line(_ mark: String, _ text: String) -> [UInt8] { Array("\(mark)\(text)\r\n".utf8) }
    func text(_ mark: String, _ text: String) -> [UInt8] { line(mark, String(text.utf8.count)) + Array(text.utf8) + [13, 10] }
    func pairs(_ mark: String, _ items: [(RESP, RESP)]) -> [UInt8] {
      line(mark, String(items.count)) + items.flatMap { $0.0.bytes + $0.1.bytes }
    }
    func items(_ mark: String, _ items: [RESP]) -> [UInt8] { line(mark, String(items.count)) + items.flatMap(\.bytes) }
    switch self {
    case .simple(let value): return line("+", value)
    case .error(let value): return line("-", value)
    case .integer(let value): return line(":", String(value))
    case .bulk(let value): return text("$", value)
    case .null: return line("$", "-1")
    case .nullArray: return line("*", "-1")
    case .array(let list): return items("*", list)
    case .nothing: return line("_", "")
    case .boolean(let value): return line("#", value ? "t" : "f")
    case .double(let value): return line(",", value)
    case .big(let value): return line("(", value)
    case .bulkError(let value): return text("!", value)
    case .verbatim(let value): return text("=", "txt:\(value)")
    case .map(let list): return pairs("%", list)
    case .set(let list): return items("~", list)
    case .push(let list): return items(">", list)
    case .attribute(let list, let value): return pairs("|", list) + value.bytes
    }
  }

  /// How a monitor shows the value.
  var summary: String {
    switch self {
    case .simple(let value), .error(let value), .big(let value), .double(let value): value
    case .bulk(let value), .bulkError(let value): RedisModel.short(value, 128)
    case .verbatim(let value): RedisModel.short("txt:\(value)", 128)
    case .integer(let value): String(value)
    case .boolean(let value): String(value)
    case .null, .nullArray, .nothing: "(nil)"
    case .array(let list), .set(let list), .push(let list): "[\(list.count) items]"
    case .map(let list): "[\(list.count) entries]"
    case .attribute(_, let value): value.summary
    }
  }

  var behaviours: [String] {
    switch self {
    case .simple: ["type.simple-string"]
    case .error(let value): ["type.error", "error.\(value.split(separator: " ")[0])"]
    case .integer: ["type.integer"]
    case .bulk: ["type.bulk-string"]
    case .null: ["type.null-bulk-string"]
    case .nullArray: ["type.null-array"]
    case .array(let list): ["type.array"] + list.flatMap(\.behaviours)
    case .nothing: ["type.null"]
    case .boolean: ["type.boolean"]
    case .double: ["type.double"]
    case .big: ["type.big-number"]
    case .bulkError(let value): ["type.bulk-error", "error.\(value.split(separator: " ")[0])"]
    case .verbatim: ["type.verbatim-string"]
    case .map(let list): ["type.map"] + list.flatMap { $0.0.behaviours + $0.1.behaviours }
    case .set(let list): ["type.set"] + list.flatMap(\.behaviours)
    case .push(let list): ["type.push"] + list.flatMap(\.behaviours)
    case .attribute(let list, let value):
      ["type.attribute"] + list.flatMap { $0.0.behaviours + $0.1.behaviours } + value.behaviours
    }
  }
}

/// Redis with the commands of version 7. Each case is one connection.
struct RedisModel: ProtocolModel {
  let name = "redis"
  let port: UInt16 = 6379
  let transport = Conversation.Transport.tcp
  var cases: [ProtocolCase] { Self.recipes.map(\.info) }
  func build(_ index: Int, _ out: inout ConversationBuilder) throws { try Self.recipes[index].build(&out) }

  let behaviours = behaviourList([
    "RESP2":
      "type.simple-string type.error type.integer type.bulk-string type.null-bulk-string type.array "
      + "type.null-array request.inline request.pipelined",
    "RESP3":
      "type.null type.boolean type.double type.big-number type.bulk-error type.verbatim-string type.map "
      + "type.set type.push type.attribute type.streamed push.invalidate",
    "Redis commands, connection": named("AUTH CLIENT ECHO HELLO PING QUIT RESET SELECT"),
    "Redis commands, generic":
      named("COPY DEL DUMP EXISTS EXPIRE KEYS OBJECT PERSIST PEXPIRE RANDOMKEY RENAME RESTORE SCAN SORT TOUCH TTL TYPE UNLINK WAIT"),
    "Redis commands, string":
      named(
        "APPEND DECR DECRBY GET GETDEL GETEX GETRANGE GETSET INCR INCRBY INCRBYFLOAT LCS MGET MSET MSETNX "
          + "PSETEX SET SETEX SETNX SETRANGE STRLEN"),
    "Redis commands, bitmap": named("BITCOUNT BITFIELD BITOP BITPOS GETBIT SETBIT"),
    "Redis commands, hash":
      named("HDEL HEXISTS HGET HGETALL HINCRBY HKEYS HLEN HMGET HRANDFIELD HSCAN HSET HSETNX HVALS"),
    "Redis commands, list":
      named("BLMOVE BLPOP BRPOP LINDEX LINSERT LLEN LMOVE LPOP LPOS LPUSH LRANGE LREM LSET LTRIM RPOP RPUSH"),
    "Redis commands, set":
      named("SADD SCARD SDIFF SINTER SINTERSTORE SISMEMBER SMEMBERS SMISMEMBER SMOVE SPOP SRANDMEMBER SREM SSCAN SUNION"),
    "Redis commands, sorted set":
      named(
        "BZPOPMIN ZADD ZCARD ZCOUNT ZINCRBY ZPOPMIN ZRANGE ZRANGEBYSCORE ZRANK ZREM ZREMRANGEBYSCORE ZREVRANGE "
          + "ZSCAN ZSCORE ZUNIONSTORE"),
    "Redis commands, stream":
      named("XACK XADD XAUTOCLAIM XDEL XGROUP XINFO XLEN XPENDING XRANGE XREAD XREADGROUP XTRIM"),
    "Redis commands, geo": named("GEOADD GEODIST GEOPOS GEOSEARCH"),
    "Redis commands, HyperLogLog": named("PFADD PFCOUNT PFMERGE"),
    "Redis commands, pub/sub":
      named("PSUBSCRIBE PUBLISH PUBSUB PUNSUBSCRIBE SPUBLISH SSUBSCRIBE SUBSCRIBE UNSUBSCRIBE") + " pubsub.message pubsub.pattern-message",
    "Redis commands, transaction": named("DISCARD EXEC MULTI UNWATCH WATCH"),
    "Redis commands, script": named("EVAL EVALSHA FCALL FUNCTION SCRIPT"),
    "Redis commands, server":
      named(
        "ACL BGREWRITEAOF BGSAVE COMMAND CONFIG DBSIZE FLUSHALL FLUSHDB INFO LASTSAVE LATENCY MEMORY MONITOR "
          + "ROLE SAVE SLOWLOG SWAPDB TIME"),
    "Redis commands, cluster": named("ASKING CLUSTER MIGRATE READONLY"),
    "Redis replication": named("PSYNC REPLCONF"),
    "Redis modules": "module.json module.search module.timeseries",
    "Redis source, server.c":
      "error.ERR error.WRONGTYPE error.NOAUTH error.WRONGPASS error.NOPERM error.NOPROTO error.NOSCRIPT "
      + "error.LOADING error.BUSY error.BUSYKEY error.BUSYGROUP error.NOGROUP error.MISCONF error.READONLY error.OOM "
      + "error.EXECABORT error.MOVED error.ASK error.CROSSSLOT error.TRYAGAIN error.CLUSTERDOWN "
      + "error.MASTERDOWN error.NOREPLICAS error.NOTBUSY error.UNKILLABLE",
    "Redis security": "session.tls",
    "RFC 9293": "session.dropped session.blocked",
  ])

  private static func named(_ commands: String) -> String {
    commands.split(separator: " ").map { "command.\($0)" }.joined(separator: " ")
  }

  static func short(_ text: String, _ limit: Int) -> String {
    text.utf8.count <= limit ? text : String(decoding: text.utf8.prefix(limit), as: UTF8.self) + "..."
  }

  // MARK: Commands

  struct Command: Sendable {
    var words: [String]
    var reply: RESP?
    /// The command without its passwords.
    var shown: String?

    /// `line` splits at spaces. Words in `rest` stay whole.
    init(_ line: String, _ rest: [String], _ reply: RESP?, shown: String? = nil) {
      words = line.split(separator: " ").map(String.init) + rest
      self.reply = reply
      self.shown = shown
    }
    init(_ line: String, _ reply: RESP?, shown: String? = nil) { self.init(line, [], reply, shown: shown) }
    /// A monitor keeps the start of a long argument and marks that something is missing.
    var request: String {
      if let shown { return shown }
      let text = words.map { RedisModel.short($0, 8192) }.joined(separator: " ")
      return words.contains { $0.utf8.count > 8192 } && !text.hasSuffix("...") ? text + " ..." : text
    }
  }

  private static func note(_ command: Command, _ out: inout ConversationBuilder) {
    let outcome: ExpectedTransaction.Outcome =
      switch command.reply {
      case nil: .unanswered
      case .error, .bulkError: .error
      default: .ok
      }
    out.expect(ExpectedTransaction("redis", request: command.request, response: command.reply?.summary, outcome))
    if command.words[0] != "GTE" { out.cover("command.\(command.words[0])") }
    if let reply = command.reply { out.cover(reply.behaviours) } else { out.cover("session.dropped") }
  }

  /// Commands that wait for the answer of the one before.
  private static func ask(_ out: inout ConversationBuilder, _ commands: [Command], pause: UInt64 = 0, wait: UInt64 = 0) {
    for (index, command) in commands.enumerated() {
      out.client(Content(RESP.array(command.words.map { .bulk($0) }).bytes), pause: index == 0 ? pause : 0)
      if let reply = command.reply { out.server(Content(reply.bytes), pause: wait) }
      note(command, &out)
    }
  }

  /// All commands at once, and then all answers.
  private static func pipeline(_ out: inout ConversationBuilder, _ commands: [Command]) {
    out.client(Content(commands.flatMap { RESP.array($0.words.map { .bulk($0) }).bytes }))
    out.server(Content(commands.flatMap { $0.reply!.bytes }))
    for command in commands { note(command, &out) }
    out.cover("request.pipelined")
  }

  private static func family(_ name: String, _ weight: UInt64, _ commands: [Command]) -> Recipe {
    Recipe(name, weight) { ask(&$0, commands) }
  }
  private static let ok = RESP.simple("OK")

  static func sha1(_ text: String) -> String { hex(Array(Insecure.SHA1.hash(data: Data(text.utf8)))) }

  /// The hash slot of a key in a cluster.
  static func slot(_ key: String) -> Int {
    var sum: UInt16 = 0
    for byte in key.utf8 {
      sum ^= UInt16(byte) << 8
      for _ in 0..<8 { sum = sum & 0x8000 != 0 ? sum << 1 ^ 0x1021 : sum << 1 }
    }
    return Int(sum % 16384)
  }

  private static let script = "return redis.call('INCR', KEYS[1])"
  private static let hello: [(RESP, RESP)] = [
    (.bulk("server"), .bulk("redis")), (.bulk("version"), .bulk("7.2.4")), (.bulk("proto"), .integer(3)),
    (.bulk("id"), .integer(21)), (.bulk("mode"), .bulk("standalone")), (.bulk("role"), .bulk("master")),
    (.bulk("modules"), .array([])),
  ]
  private static let information = """
    # Server\r
    redis_version:7.2.4\r
    redis_mode:standalone\r
    os:Linux 6.1.0 x86_64\r
    # Clients\r
    connected_clients:12\r
    # Memory\r
    used_memory:1048576\r

    """

  // MARK: Cases

  private static let recipes: [Recipe] = [
    Recipe("cache", 600) { out in
      let name = "user:\(out.number(1..<100_000))"
      for number in 0..<out.exchanges() {
        let key = "\(name):\(number)"
        let value = String(repeating: "v", count: min(out.downSize(), 1 << 22))
        let pause = number == 0 ? 0 : out.pause()
        if out.number(0..<4) == 0 {
          let new = String(repeating: "n", count: min(out.upSize(), 1 << 22))
          ask(&out, [Command("GET \(key)", .null), Command("SET \(key)", [new, "EX", "3600"], ok)], pause: pause)
        } else {
          ask(&out, [Command("GET \(key)", .bulk(value))], pause: pause)
        }
      }
    },
    Recipe("session", 200) { out in
      // The start of a common client library.
      ask(
        &out,
        [
          Command("AUTH secret", ok, shown: "AUTH ***"), Command("CLIENT SETNAME web-1", ok), Command("SELECT 2", ok),
          Command("PING", .simple("PONG")), Command("SETEX session:7 1800", ["{\"user\": 7}"], ok),
          Command("EXPIRE session:7 1800", .integer(1)), Command("QUIT", ok),
        ])
    },
    Recipe("pipelined", 150) { out in
      pipeline(&out, (0..<20).map { Command("INCR page:\($0)", .integer($0 + 100)) })
      pipeline(&out, [Command("MGET a b c", .array([.bulk("1"), .null, .bulk("3")])), Command("DBSIZE", .integer(20))])
    },
    Recipe("inline", 10) { out in
      // Health checks often type commands as plain text.
      for command in [Command("PING", .simple("PONG")), Command("EXISTS ready", .integer(1))] {
        out.client(Content("\(command.request)\r\n"))
        out.server(Content(command.reply!.bytes))
        note(command, &out)
      }
      out.cover("request.inline")
    },
    family(
      "strings", 60,
      [
        Command("MSET a 1 b 2", ok), Command("MSETNX a 1 c 3", .integer(0)), Command("SETNX lock worker-1", .integer(1)),
        Command("GETSET a 5", .bulk("1")), Command("INCR a", .integer(6)), Command("INCRBY a 10", .integer(16)),
        Command("DECR a", .integer(15)), Command("DECRBY a 5", .integer(10)), Command("INCRBYFLOAT a 0.5", .bulk("10.5")),
        Command("APPEND log line", .integer(4)), Command("STRLEN log", .integer(4)), Command("GETRANGE log 0 1", .bulk("li")),
        Command("SETRANGE log 0 L", .integer(4)), Command("GETEX a EX 60", .bulk("10.5")), Command("GETDEL a", .bulk("10.5")),
        Command("PSETEX tick 500 1", ok), Command("LCS log log LEN", .integer(4)),
      ]),
    family(
      "bitmaps", 10,
      [
        Command("SETBIT seen 7 1", .integer(0)), Command("GETBIT seen 7", .integer(1)), Command("BITCOUNT seen", .integer(1)),
        Command("BITPOS seen 1", .integer(7)), Command("BITOP AND both seen seen", .integer(1)),
        Command("BITFIELD seen INCRBY u8 0 1", .array([.integer(2)])),
      ]),
    family(
      "keys", 40,
      [
        Command("TYPE user:1", .simple("hash")), Command("TTL user:1", .integer(-1)), Command("PEXPIRE user:1 60000", .integer(1)),
        Command("PERSIST user:1", .integer(1)), Command("OBJECT ENCODING user:1", .bulk("listpack")),
        Command("KEYS user:*", .list("user:1", "user:2")), Command("RANDOMKEY", .bulk("user:2")),
        Command("SCAN 0 MATCH user:* COUNT 100", .array([.bulk("17"), .list("user:1")])),
        Command("SCAN 17 MATCH user:* COUNT 100", .array([.bulk("0"), .list("user:2")])),
        Command("RENAME user:2 user:3", ok), Command("COPY user:3 user:4", .integer(1)), Command("TOUCH user:3 user:4", .integer(2)),
        Command("SORT scores DESC", .list("9", "4", "1")), Command("DUMP count", .bulk("serialized-form")),
        Command("RESTORE copy 0 serialized-form", ok), Command("RESTORE copy 0 serialized-form", .error("BUSYKEY Target key name already exists.")),
        Command("DEL user:3", .integer(1)), Command("UNLINK user:4 copy", .integer(2)), Command("WAIT 1 100", .integer(1)),
      ]),
    family(
      "hashes", 100,
      [
        Command("HSET user:1 name alice mail alice@example.test", .integer(2)), Command("HSETNX user:1 name bob", .integer(0)),
        Command("HGET user:1 name", .bulk("alice")), Command("HMGET user:1 name phone", .array([.bulk("alice"), .null])),
        Command("HGETALL user:1", .list("name", "alice", "mail", "alice@example.test")), Command("HKEYS user:1", .list("name", "mail")),
        Command("HVALS user:1", .list("alice", "alice@example.test")), Command("HLEN user:1", .integer(2)),
        Command("HEXISTS user:1 phone", .integer(0)), Command("HINCRBY user:1 visits 1", .integer(1)),
        Command("HRANDFIELD user:1", .bulk("mail")), Command("HSCAN user:1 0", .array([.bulk("0"), .list("name", "alice")])),
        Command("HDEL user:1 mail", .integer(1)),
      ]),
    family(
      "lists", 80,
      [
        Command("LPUSH jobs job-1 job-2", .integer(2)), Command("RPUSH jobs job-0", .integer(3)), Command("LLEN jobs", .integer(3)),
        Command("LRANGE jobs 0 -1", .list("job-2", "job-1", "job-0")), Command("LINDEX jobs 0", .bulk("job-2")),
        Command("LPOS jobs job-1", .integer(1)), Command("LINSERT jobs BEFORE job-1 job-3", .integer(4)),
        Command("LSET jobs 0 job-4", ok), Command("LREM jobs 1 job-3", .integer(1)), Command("LTRIM jobs 0 9", ok),
        Command("LMOVE jobs active LEFT RIGHT", .bulk("job-4")), Command("LPOP jobs", .bulk("job-1")),
        Command("RPOP jobs", .bulk("job-0")), Command("RPOP jobs", .null),
      ]),
    Recipe("workers", 100) { out in
      // A worker waits for its next job.
      ask(&out, [Command("BRPOP jobs 5", .list("jobs", "job-9"))], wait: 1_200_000)
      ask(&out, [Command("BLPOP jobs 2", .nullArray)], wait: 2_000_000)
      ask(&out, [Command("BLMOVE jobs active LEFT RIGHT 5", .bulk("job-10"))], wait: 700_000)
      ask(&out, [Command("BZPOPMIN timers 5", .list("timers", "job-11", "1"))], wait: 900_000)
      out.cover("session.blocked")
    },
    family(
      "sets", 40,
      [
        Command("SADD tags red green blue", .integer(3)), Command("SCARD tags", .integer(3)), Command("SISMEMBER tags red", .integer(1)),
        Command("SMISMEMBER tags red black", .array([.integer(1), .integer(0)])), Command("SMEMBERS tags", .list("red", "green", "blue")),
        Command("SRANDMEMBER tags", .bulk("green")), Command("SINTER tags other", .array([])), Command("SUNION tags other", .list("red", "green", "blue")),
        Command("SDIFF tags other", .list("red", "green", "blue")), Command("SINTERSTORE both tags other", .integer(0)),
        Command("SMOVE tags other red", .integer(1)), Command("SSCAN tags 0", .array([.bulk("0"), .list("green", "blue")])),
        Command("SPOP tags", .bulk("blue")), Command("SREM tags green", .integer(1)),
      ]),
    family(
      "rankings", 50,
      [
        Command("ZADD board 10 alice 20 bob", .integer(2)), Command("ZINCRBY board 5 alice", .bulk("15")), Command("ZCARD board", .integer(2)),
        Command("ZCOUNT board 0 100", .integer(2)), Command("ZSCORE board bob", .bulk("20")), Command("ZRANK board bob", .integer(1)),
        Command("ZRANGE board 0 -1 WITHSCORES", .list("alice", "15", "bob", "20")), Command("ZREVRANGE board 0 0", .list("bob")),
        Command("ZRANGEBYSCORE board 0 15", .list("alice")), Command("ZSCAN board 0", .array([.bulk("0"), .list("alice", "15", "bob", "20")])),
        Command("ZUNIONSTORE all 1 board", .integer(2)), Command("ZPOPMIN all", .list("alice", "15")),
        Command("ZREMRANGEBYSCORE board 0 15", .integer(1)), Command("ZREM board bob", .integer(1)),
      ]),
    family(
      "streams", 60,
      [
        Command("XGROUP CREATE events workers $ MKSTREAM", ok), Command("XGROUP CREATE events workers $", .error("BUSYGROUP Consumer Group name already exists")),
        Command("XADD events * kind click", .bulk("1700000000000-0")), Command("XLEN events", .integer(1)),
        Command("XRANGE events - +", .array([.array([.bulk("1700000000000-0"), .list("kind", "click")])])),
        Command("XREAD COUNT 10 STREAMS events 0", .array([.array([.bulk("events"), .array([.array([.bulk("1700000000000-0"), .list("kind", "click")])])])])),
        Command("XREADGROUP GROUP workers w1 STREAMS events >", .array([.array([.bulk("events"), .array([.array([.bulk("1700000000000-0"), .list("kind", "click")])])])])),
        Command("XPENDING events workers", .array([.integer(1), .bulk("1700000000000-0"), .bulk("1700000000000-0"), .array([.list("w1", "1")])])),
        Command("XAUTOCLAIM events workers w2 60000 0", .array([.bulk("0-0"), .array([]), .array([])])),
        Command("XACK events workers 1700000000000-0", .integer(1)), Command("XINFO GROUPS events", .array([.list("name", "workers", "lag", "0")])),
        Command("XTRIM events MAXLEN 1000", .integer(0)), Command("XDEL events 1700000000000-0", .integer(1)),
        Command("XREADGROUP GROUP nobody w1 STREAMS events >", .error("NOGROUP No such key 'events' or consumer group 'nobody' in XREADGROUP with GROUP option")),
      ]),
    family(
      "places", 10,
      [
        Command("GEOADD shops 13.361389 38.115556 Palermo", .integer(1)), Command("GEODIST shops Palermo Palermo km", .bulk("0.0000")),
        Command("GEOPOS shops Palermo", .array([.list("13.36138933897018433", "38.11555639549629859")])),
        Command("GEOSEARCH shops FROMLONLAT 15 37 BYRADIUS 200 km ASC", .list("Palermo")),
        Command("PFADD visitors a b c", .integer(1)), Command("PFCOUNT visitors", .integer(3)), Command("PFMERGE total visitors", ok),
      ]),
    Recipe("subscriber", 60) { out in
      ask(
        &out,
        [
          Command("SUBSCRIBE news", .array([.bulk("subscribe"), .bulk("news"), .integer(1)])),
          Command("PSUBSCRIBE alert.*", .array([.bulk("psubscribe"), .bulk("alert.*"), .integer(2)])),
        ])
      for number in 0..<3 {
        out.server(Content(RESP.list("message", "news", "item \(number)").bytes), pause: out.number(100_000..<900_000))
      }
      out.server(Content(RESP.list("pmessage", "alert.*", "alert.disk", "full").bytes), pause: 50_000)
      ask(
        &out,
        [
          Command("UNSUBSCRIBE news", .array([.bulk("unsubscribe"), .bulk("news"), .integer(1)])),
          Command("PUNSUBSCRIBE alert.*", .array([.bulk("punsubscribe"), .bulk("alert.*"), .integer(0)])),
        ])
      out.cover("pubsub.message", "pubsub.pattern-message")
    },
    family(
      "publisher", 60,
      [
        Command("PUBLISH news", ["breaking story"], .integer(3)), Command("PUBSUB NUMSUB news", .array([.bulk("news"), .integer(3)])),
        Command("SPUBLISH orders", ["order 7"], .integer(1)),
      ]),
    Recipe("subscriber.sharded", 5) { out in
      ask(&out, [Command("SSUBSCRIBE orders", .array([.bulk("ssubscribe"), .bulk("orders"), .integer(1)]))])
    },
    family(
      "transaction", 40,
      [
        Command("WATCH stock", ok), Command("GET stock", .bulk("5")), Command("MULTI", ok), Command("DECR stock", .simple("QUEUED")),
        Command("RPUSH orders order-7", .simple("QUEUED")), Command("EXEC", .array([.integer(4), .integer(1)])),
        Command("WATCH stock", ok), Command("MULTI", ok), Command("DECR stock", .simple("QUEUED")), Command("EXEC", .nullArray),
        Command("MULTI", ok), Command("DECR stock", .simple("QUEUED")), Command("DISCARD", ok), Command("UNWATCH", ok),
        Command("MULTI", ok), Command("INCR", .error("ERR wrong number of arguments for 'incr' command")),
        Command("EXEC", .error("EXECABORT Transaction discarded because of previous errors.")),
      ]),
    family(
      "scripts", 40,
      [
        Command("EVALSHA \(sha1(script)) 1 visits", .error("NOSCRIPT No matching script. Please use EVAL.")),
        Command("EVAL", [script, "1", "visits"], .integer(1)), Command("SCRIPT LOAD", [script], .bulk(sha1(script))),
        Command("EVALSHA \(sha1(script)) 1 visits", .integer(2)),
        Command("FUNCTION LOAD", ["#!lua name=bench\nredis.register_function('up', function(k) return redis.call('INCR', k[1]) end)"], .bulk("bench")),
        Command("FCALL up 1 visits", .integer(3)), Command("SCRIPT KILL", .error("NOTBUSY No scripts in execution right now.")),
      ]),
    family(
      "administration", 30,
      [
        Command("INFO", .bulk(information)), Command("CONFIG GET maxmemory", .list("maxmemory", "0")),
        Command("CONFIG SET requirepass secret", ok, shown: "CONFIG SET requirepass ***"),
        Command("CLIENT LIST", .bulk("id=3 addr=10.0.0.1:50000 name=web-1 db=2 cmd=client|list\n")), Command("DBSIZE", .integer(1042)),
        Command("MEMORY USAGE user:1", .integer(120)), Command("SLOWLOG GET 1", .array([.array([.integer(14), .integer(1_700_000_000), .integer(12000), .list("KEYS", "*"), .bulk("10.0.0.1:50000"), .bulk("")])])),
        Command("LATENCY LATEST", .array([])), Command("LASTSAVE", .integer(1_700_000_000)), Command("TIME", .list("1700000000", "123456")),
        Command("ROLE", .array([.bulk("master"), .integer(3129), .array([])])), Command("COMMAND COUNT", .integer(241)),
        Command("BGSAVE", .simple("Background saving started")), Command("BGREWRITEAOF", .simple("Background append only file rewriting scheduled")),
        Command("SAVE", ok), Command("SWAPDB 0 1", ok), Command("FLUSHDB ASYNC", ok), Command("FLUSHALL", ok), Command("ECHO done", .bulk("done")),
      ]),
    Recipe("monitor", 5) { out in
      ask(&out, [Command("MONITOR", ok)])
      for number in 0..<3 {
        out.server(Content("+1700000000.\(100_000 + number) [0 10.0.0.9:41000] \"GET\" \"user:\(number)\"\r\n"), pause: 200_000)
      }
    },
    family(
      "accounts", 10,
      [
        Command("AUTH alice secret", ok, shown: "AUTH alice ***"), Command("ACL WHOAMI", .bulk("alice")),
        Command("ACL SETUSER bob on >secret ~app:* +@read", ok, shown: "ACL SETUSER bob on >*** ~app:* +@read"),
        Command("AUTH bob secret", ok, shown: "AUTH bob ***"),
        Command("SET app:1 x", .error("NOPERM User bob has no permissions to run the 'set' command")), Command("RESET", .simple("RESET")),
      ]),
    family(
      "login.failed", 20,
      [
        Command("GET user:1", .error("NOAUTH Authentication required.")),
        Command("AUTH guess", .error("WRONGPASS invalid username-password pair or user is disabled."), shown: "AUTH ***"),
      ]),
    family(
      "version-3", 60,
      [
        Command("HELLO 4", .error("NOPROTO unsupported protocol version")),
        Command("HELLO 3 AUTH alice secret", .map(hello), shown: "HELLO 3 AUTH alice ***"), Command("GET missing", .nothing),
        Command("HGETALL user:1", .map([(.bulk("name"), .bulk("alice")), (.bulk("visits"), .bulk("3"))])),
        Command("SMEMBERS tags", .set([.bulk("red"), .bulk("green")])), Command("ZSCORE board bob", .double("20.5")),
        Command("INFO", .verbatim(information)),
        Command("EVAL", ["redis.setresp(3); return {true, false}", "0"], .array([.boolean(true), .boolean(false)])),
        Command("EVAL", ["return true", "0"], .boolean(true)),
        Command("EVAL", ["return {big_number='3492890328409238509324850943850943825024385'}", "0"], .big("3492890328409238509324850943850943825024385")),
        Command("EVAL", ["return redis.error_reply('ERR two\\nlines')", "0"], .bulkError("ERR two\nlines")),
        Command("GET user:popular", .attribute([(.simple("key-popularity"), .double("0.19"))], .bulk("value"))),
      ]),
    Recipe("tracking", 20) { out in
      // The server tells the client when a value in its own cache is old.
      ask(&out, [Command("HELLO 3", .map(hello)), Command("CLIENT TRACKING ON", ok), Command("GET rate", .bulk("4"))])
      let old = RESP.push([.bulk("invalidate"), .array([.bulk("rate")])])
      out.server(Content(old.bytes), pause: 800_000)
      ask(&out, [Command("GET rate", .bulk("5"))])
      out.cover(old.behaviours)
      out.cover("push.invalidate")
    },
    family(
      "cluster", 40,
      [
        Command("CLUSTER SLOTS", .array([.array([.integer(0), .integer(16383), .array([.bulk("10.0.0.5"), .integer(6379), .bulk("node-1")])])])),
        Command("GET user:1", .error("MOVED \(slot("user:1")) 10.0.0.6:6379")), Command("GET user:2", .error("ASK \(slot("user:2")) 10.0.0.7:6379")),
        Command("ASKING", ok), Command("GET user:2", .bulk("bob")), Command("READONLY", ok),
        Command("MGET user:1 user:2", .error("CROSSSLOT Keys in request don't hash to the same slot")),
        Command("MGET {a}1 {a}2", .error("TRYAGAIN Multiple keys request during rehashing of slot")),
        Command("GET user:3", .error("CLUSTERDOWN The cluster is down")),
        Command("MIGRATE 10.0.0.6 6379 user:1 0 5000 AUTH secret", ok, shown: "MIGRATE 10.0.0.6 6379 user:1 0 5000 AUTH ***"),
      ]),
    family(
      "errors", 30,
      [
        Command("LPUSH user:1 x", .error("WRONGTYPE Operation against a key holding the wrong kind of value")),
        Command("GTE user:1", .error("ERR unknown command 'GTE', with args beginning with: 'user:1' ")),
        Command("SET a b", .error("MISCONF Redis is configured to save RDB snapshots, but it's currently unable to persist to disk.")),
        Command("SET a b", .error("OOM command not allowed when used memory > 'maxmemory'.")),
        Command("SET a b", .error("NOREPLICAS Not enough good replicas to write.")),
      ]),
    family(
      "errors.busy", 5,
      [
        Command("GET a", .error("BUSY Redis is busy running a script. You can only call SCRIPT KILL or SHUTDOWN NOSAVE.")),
        Command("SCRIPT KILL", .error("UNKILLABLE Sorry the script already executed write commands against the dataset.")),
      ]),
    family(
      "errors.replica", 5,
      [
        Command("GET a", .error("LOADING Redis is loading the dataset in memory")), Command("SET a b", .error("READONLY You can't write against a read only replica.")),
        Command("GET a", .error("MASTERDOWN Link with MASTER is down and replica-serve-stale-data is set to 'no'.")),
      ]),
    Recipe("dropped", 5) { out in
      ask(&out, [Command("PING", .simple("PONG")), Command("KEYS *", nil)])
      out.conversation.ending = .resetByServer
    },
  ]
}
