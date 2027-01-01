import Foundation

/// A case that sends its messages with a closure.
struct Recipe: Sendable {
  let info: ProtocolCase
  let build: @Sendable (inout ConversationBuilder) throws -> Void

  init(
    _ name: String, _ weight: UInt64, ends: Bool = true,
    _ build: @escaping @Sendable (inout ConversationBuilder) throws -> Void
  ) {
    info = ProtocolCase(name, weight, ends: ends)
    self.build = build
  }
}

/// Lists behaviours by the document that defines them.
func behaviourList(_ groups: KeyValuePairs<String, String>) -> [Behaviour] {
  groups.flatMap { source, names in
    names.split(separator: " ").map { Behaviour(name: String($0), source: source) }
  }
}

/// The fields that have a value.
func details(_ values: [String: String?]) -> [String: String]? {
  let known = values.compactMapValues { $0?.isEmpty == false ? $0 : nil }
  return known.isEmpty ? nil : known
}

extension String {
  var base64: String { Data(utf8).base64EncodedString() }
}

extension ConversationBuilder {
  /// One line from the client.
  mutating func say(_ line: String, pause: UInt64 = 0) { client(Content(line + "\r\n"), pause: pause) }
  /// One or more lines from the server.
  mutating func answer(_ lines: String..., pause: UInt64 = 0) {
    server(Content(lines.map { $0 + "\r\n" }.joined()), pause: pause)
  }

  /// A transaction whose reply starts with a three-digit code, where 400 and above are errors.
  /// The reply is the last line of a longer one.
  mutating func expect(
    _ kind: String, coded reply: String?, to request: String, fields: [String: String]? = nil
  ) {
    let last = reply?.components(separatedBy: "\r\n").last
    let failed = last.flatMap { Int($0.prefix(3)) }.map { $0 >= 400 } ?? false
    expect(
      ExpectedTransaction(
        kind, request: request, response: last, last == nil ? .unanswered : failed ? .error : .ok,
        fields: fields))
  }

  /// Settings for a session that began in clear text.
  static func upgrade(modern: Bool = true) -> TLSOptions {
    var options = TLSOptions()
    options.browser = false
    options.alpn = nil
    if !modern {
      options.version = 0x0303
      options.suite = .rsa256
      options.key = .rsa(2048)
    }
    return options
  }
}
