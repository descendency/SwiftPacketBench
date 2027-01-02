import FlowCraft
import Foundation
import SwiftPacket

extension DecodeCoverage {
  /// Checks for HTTP/1.1, file transfer and Redis.
  static let text: [String: Check] = [
    "http": Check(
      scope: [
        "auth", "body", "chunk", "coding", "conditional", "connection", "cookies", "cors", "events", "expect", "form",
        "method", "negotiation", "range", "status", "target", "version", "websocket",
      ],
      // A request that the server refuses early has a length but no body.
      loose: ["body.request.length"], observe: http),
    "ftp": Check(
      scope: ["code", "command", "data", "login", "name", "reply", "session.starttls", "transfer", "type"],
      loose: ["command.XYZZ"], observe: ftp),
    "redis": Check(
      scope: ["command", "error", "pubsub", "push", "request", "type"], loose: ["command.GTE"], observe: redis),
  ]

  private static func http(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    struct Exchange {
      var request: HTTPMessage?
      var requestBody = Data()
      var response: HTTPMessage?
      var responseBody = Data()
    }
    var connection = HTTPConnection()
    var exchanges: [Int: Exchange] = [:]
    var shown = Set<String>()
    var greetings = 0
    for turn in flow.turns {
      for event in connection.receive(turn.bytes, fromServer: turn.fromServer) {
        let id = event.exchange
        switch event.content {
        case .head(let message, let framing):
          let side = event.fromServer ? "response" : "request"
          switch framing {
          case .length(let size): if size > 0 { shown.insert("body.\(side).length") }
          case .chunked: shown.insert("body.\(side).chunked")
          case .untilClose: shown.insert("body.\(side).close")
          case .none: break
          }
          switch message.kind {
          case .request(let method, let target, let version):
            if id > 0 {
              shown.insert("connection.reuse")
              if exchanges[id - 1]?.response == nil { shown.insert("connection.pipelining") }
            }
            exchanges[id] = Exchange(request: message)
            shown.insert("method.\(method)")
            if version == "HTTP/1.0" { shown.insert("version.1.0") }
            if method == "CONNECT" {
              shown.insert("target.authority")
            } else {
              shown.insert(target == "*" ? "target.asterisk" : target.hasPrefix("/") ? "target.origin" : "target.absolute")
            }
          case .response(_, let status, _):
            shown.insert("status.\(status)")
            if status == 100, exchanges[id]?.request?.header("Expect") == "100-continue" { shown.insert("expect.continue") }
            if status >= 200 || status == 101 { exchanges[id, default: Exchange()].response = message }
            if message.header("Connection") == "close" { shown.insert("connection.close") }
          }
        case .data(let bytes):
          if event.fromServer {
            exchanges[id, default: Exchange()].responseBody += bytes
          } else {
            exchanges[id, default: Exchange()].requestBody += bytes
          }
        case .chunkExtension(let text): shown.insert(text == "note=\"first\"" ? "chunk.extension" : "chunk.unread")
        case .end(let trailers): if !trailers.isEmpty { shown.insert("chunk.trailer") }
        case .webSocket(let frame):
          if frame.isMasked == !event.fromServer, frame.text == "hello" { greetings += 1 }
          let request = exchanges[id]?.request ?? exchanges[0]?.request
          let isAccepted =
            request?.header("Sec-WebSocket-Key").map(WebSocketFrame.acceptValue)
            == exchanges[0]?.response?.header("Sec-WebSocket-Accept")
          if frame.closeCode == 1000, greetings == 2, isAccepted { shown.insert("websocket") }
        case .tunnel: break
        case .unreadable: shown.insert("body.unread")
        }
      }
    }
    for exchange in exchanges.values {
      guard let request = exchange.request, let response = exchange.response, case .response(_, let status, _) = response.kind
      else { continue }
      let isGood = status < 300
      if !response.contentCodings.isEmpty {
        let body = response.decodedBody(exchange.responseBody)
        shown.insert("coding.\(body?.isEmpty == false ? response.contentCodings[0] : "unread")")
      }
      if isGood || status == 304 {
        let tags = request.entityTags("If-Match") + request.entityTags("If-None-Match")
        if !tags.isEmpty, response.header("ETag") != nil { shown.insert("conditional.etag") }
        if request.header("If-Modified-Since") != nil, response.header("Last-Modified") != nil {
          shown.insert("conditional.date")
        }
      }
      let languages = request.preferences("Accept-Language")
      if languages.map(\.weight) == [1000, 500], response.header("Content-Language") == languages[0].value {
        shown.insert("negotiation")
      }
      if request.cookies.contains(where: { $0 == ("theme", "dark") }), response.setCookies.first?.isHTTPOnly == true,
        response.setCookies.last?.maximumAge == 3600
      {
        shown.insert("cookies")
      }
      for credentials in request.credentials {
        if let (name, password) = credentials.basicCredentials, name == "user", password == "example" { shown.insert("auth.basic") }
        if credentials.bearerToken != nil { shown.insert("auth.bearer") }
        if let token = credentials.token.flatMap({ Data(base64Encoded: $0) }),
          case .authenticate(_, .some, _, _, _, _)? = NTLMMessage.parse(SPNEGOToken.parse(token)?.token ?? token)
        {
          shown.insert(request.header("Proxy-Authorization") != nil ? "auth.proxy" : "auth.\(credentials.scheme.lowercased())")
        }
      }
      if let form = request.form(body: exchange.requestBody) {
        if form["comment"] != nil, form["name"]?.text == "example" { shown.insert("form.urlencoded") }
        if form["file"]?.fileName == "notes.txt", form["note"]?.text == "hello" { shown.insert("form.multipart") }
      }
      if request.header("Origin") != nil, request.header("Access-Control-Request-Method") != nil,
        response.header("Access-Control-Allow-Methods") != nil
      {
        shown.insert("cors.preflight")
      }
      if status == 206, let ranges = request.ranges {
        if case .range(let range)? = ranges.first, ranges.count == 1, response.contentRange?.range == range,
          exchange.responseBody.count == range.count
        {
          shown.insert("range.single")
        }
        let parts = response.entity(body: exchange.responseBody).parts
        let found = parts.compactMap { part in part.header("Content-Range").flatMap(HTTPContentRange.init)?.range }
        if ranges.count == 2, ranges == found.map(HTTPByteRange.range), parts.allSatisfy({ $0.body.count == 100 }) {
          shown.insert("range.multiple")
        }
      }
      if response.contentType?.value == "text/event-stream" {
        let events = ServerSentEvent.parse(exchange.responseBody).events
        if events.map(\.id) == ["1", "2", "3", "4"], events.last?.data == "tick 4" { shown.insert("events.stream") }
      }
    }
    return shown
  }

  private static func ftp(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var connection = FTPConnection()
    var shown = Set<String>()
    follow(flow, record) { bytes, fromServer in
      var startsTLS = false
      for event in connection.receive(bytes, fromServer: fromServer) {
        switch event {
        case .command(let command):
          shown.insert("command.\(command.verb)")
          if !command.argument.allSatisfy(\.isASCII) { shown.insert("name.utf8") }
        case .reply(let reply, let command):
          shown.insert("code.\(reply.code)")
          if reply.lines.count > 1 { shown.insert("reply.multiline") }
          guard let command, !reply.isError else { continue }
          switch (command.verb, command.argument) {
          case ("PASS", _): if connection.username == "anonymous" { shown.insert("login.anonymous") }
          case ("TYPE", "I"): shown.insert("type.image")
          case ("TYPE", "A"): shown.insert("type.ascii")
          case ("FEAT", _): if reply.features["REST"] != "STREAM" { shown.insert("command.FEAT unread") }
          case ("MLST", _):
            if FTPListEntry.parseFacts(reply.lines.joined(separator: "\n")).first?.size != 1200 {
              shown.insert("command.MLST unread")
            }
          default: break
          }
        case .dataConnection(let data):
          shown.insert("data.\(data.isExtended ? "extended-" : "")\(data.isPassive ? "passive" : "active")")
          if data.isProtected { shown.insert("data.protected") }
          if data.restartOffset == 1000 { shown.insert("transfer.resumed") }
        case .startTLS:
          shown.insert("session.starttls")
          startsTLS = true
        case .unreadable: shown.insert("command.unread")
        }
      }
      return startsTLS
    }
    return shown
  }

  private static func redis(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var rest = [false: Data(), true: Data()]
    var shown = Set<String>()
    var open = 0
    func note(_ value: RESPValue) {
      switch value {
      case .simpleString: shown.insert("type.simple-string")
      case .error: shown.insert("type.error")
      case .integer: shown.insert("type.integer")
      case .bulkString: shown.insert("type.bulk-string")
      case .null(.null): shown.insert("type.null")
      case .null(.bulkString): shown.insert("type.null-bulk-string")
      case .null(.array): shown.insert("type.null-array")
      case .boolean: shown.insert("type.boolean")
      case .double: shown.insert("type.double")
      case .bigNumber: shown.insert("type.big-number")
      case .bulkError: shown.insert("type.bulk-error")
      case .verbatimString: shown.insert("type.verbatim-string")
      case .array(let items):
        shown.insert("type.array")
        items.forEach(note)
      case .set(let items):
        shown.insert("type.set")
        items.forEach(note)
      case .push(let items):
        shown.insert("type.push")
        items.forEach(note)
      case .map(let pairs):
        shown.insert("type.map")
        for pair in pairs { [pair.key, pair.value].forEach(note) }
      case .attribute(let pairs, let inner):
        shown.insert("type.attribute")
        for pair in pairs { [pair.key, pair.value].forEach(note) }
        note(inner)
      }
      if let code = value.errorCode { shown.insert("error.\(code)") }
    }
    for turn in flow.turns {
      let side = turn.fromServer
      rest[side]! += turn.bytes
      if !side {
        while true {
          let (result, isInline) = RESPFramer.parseCommand(rest[false]!)
          guard case .value(let value, let count) = result, let name = value.commandArguments?.first else {
            if result == .malformed { shown.insert("command.unread") }
            break
          }
          rest[false] = rest[false]!.dropFirst(count)
          shown.insert("command.\(name)")
          if isInline { shown.insert("request.inline") }
          if open > 0 { shown.insert("request.pipelined") }
          open += 1
        }
      } else {
        while case .value(let value, let count) = RESPFramer.parse(rest[true]!) {
          rest[true] = rest[true]!.dropFirst(count)
          note(value)
          if value.invalidatedKeys == ["rate"] { shown.insert("push.invalidate") }
          if let message = value.publication {
            shown.insert(message.pattern == nil ? "pubsub.message" : "pubsub.pattern-message")
          } else if case .push = value {} else { open = max(0, open - 1) }
        }
      }
    }
    return shown
  }
}
