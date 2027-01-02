import FlowCraft
import Foundation
import SwiftPacket

/// The files of an HTTP connection: questions about certificates with their answers, and Windows programs.
struct FileExchanges {
  struct Exchange {
    var method = "", target = ""
    var status = 0
    /// What the client and the server sent.
    var bodies = [Data(), Data()]
    var request: OCSPRequest?
    var response: OCSPResponse?
    var programs: [PortableExecutable] = []
  }
  private var connection = HTTPConnection()
  var exchanges: [Int: Exchange] = [:]

  /// Calls `read` with each exchange that the bytes complete, and returns the sum of the results.
  mutating func receive(
    _ bytes: Data, fromServer: Bool, _ read: (inout FileExchanges, Int) -> Int
  ) -> Int {
    var count = 0
    for event in connection.receive(bytes, fromServer: fromServer) {
      let id = event.exchange
      switch event.content {
      case .head(let message, _):
        switch message.kind {
        case .request(let method, let target, _): exchanges[id] = Exchange(method: method, target: target)
        case .response(_, let status, _): exchanges[id]?.status = status
        }
      case .data(let data): exchanges[id]?.bodies[event.fromServer ? 1 : 0] += data
      case .end: if event.fromServer { count += read(&self, id) }
      default: break
      }
    }
    return count
  }

  mutating func ocsp(at id: Int) -> Int {
    guard let exchange = exchanges[id] else { return 0 }
    let request = exchange.method == "GET" ? OCSPRequest(path: exchange.target) : OCSPRequest(der: exchange.bodies[0])
    let response = OCSPResponse(der: exchange.bodies[1])
    (exchanges[id]!.request, exchanges[id]!.response) = (request, response)
    return (request == nil ? 0 : 1) + (response == nil ? 0 : 1)
  }

  mutating func programs(at id: Int) -> Int {
    guard let exchange = exchanges[id] else { return 0 }
    let programs = exchange.bodies.compactMap { PortableExecutable(Data($0.prefix(32_768))) }
    exchanges[id]!.programs = programs
    return programs.count
  }
}

extension DecodeCoverage {
  static let contents = [
    "ocsp": Check(
      scope: [
        "answer", "certificate", "id", "method", "nonce", "path", "reason", "request", "responder", "server", "status",
      ], observe: ocsp),
    "pe": Check(
      scope: [
        "format", "kind", "machine", "malformed", "protection", "sections", "subsystem", "system", "table", "transfer",
      ], observe: programs),
  ]

  private static func exchanges(_ flow: Flow, _ read: (inout FileExchanges, Int) -> Int) -> [(Int, FileExchanges.Exchange)] {
    var files = FileExchanges()
    for turn in flow.turns { _ = files.receive(turn.bytes, fromServer: turn.fromServer, read) }
    return files.exchanges.sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
  }

  private static func ocsp(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    for (_, exchange) in exchanges(flow, { $0.ocsp(at: $1) }) {
      guard let request = exchange.request else {
        shown.insert("request.unread")
        continue
      }
      shown.insert("method.\(exchange.method)")
      if exchange.method == "GET" { shown.insert(exchange.target.contains("%") ? "path.escaped" : "path.plain") }
      if request.requestor == "CN=bench-client" { shown.insert("request.named") }
      if request.isSigned { shown.insert("request.signed") }
      if request.certificates.count > 1 { shown.insert("request.several") }
      for id in request.certificates { shown.insert("id.\(id.hashAlgorithm)") }
      if exchange.status == 503 { shown.insert("server.unavailable") }
      if let nonce = request.nonce, exchange.response?.nonce == nonce { shown.insert("nonce") }
      guard let response = exchange.response else { continue }
      shown.insert("status.\(response.statusName)")
      for answer in response.answers {
        switch answer.status {
        case .good: shown.insert("certificate.good")
        case .unknown: shown.insert("certificate.unknown")
        case .revoked(_, let reason):
          shown.insert("certificate.revoked")
          if let reason { shown.insert("reason.\(OCSPResponse.reasonName(reason))") }
        }
        if answer.nextUpdate == nil { shown.insert("answer.no-next-update") }
      }
      switch response.responder {
      case .name: shown.insert("responder.name")
      case .keyHash: shown.insert("responder.key")
      case nil: break
      }
      if response.certificates.first.flatMap({ try? X509Certificate(der: $0) }) != nil { shown.insert("answer.certificate") }
      if response.answers.count > 1 { shown.insert("answer.several") }
      if !response.answers.isEmpty, response.answers.count < request.certificates.count { shown.insert("answer.partial") }
    }
    return shown
  }

  private static func programs(_ flow: Flow, _ record: ExpectedFlow) -> Set<String> {
    var shown = Set<String>()
    for (id, exchange) in exchanges(flow, { $0.programs(at: $1) }) {
      shown.insert(exchange.method == "PUT" ? "transfer.upload" : "transfer.download")
      if id > 0 { shown.insert("transfer.several") }
      if exchange.programs.isEmpty {
        shown.insert(exchange.bodies.contains { $0.starts(with: Data("MZ".utf8)) } ? "malformed.dos" : "malformed.unread")
      }
      for program in exchange.programs { shown.formUnion(behaviours(program)) }
    }
    return shown
  }

  private static func behaviours(_ program: PortableExecutable) -> Set<String> {
    let isDriver = program.characteristics.contains(.system)
    var shown: Set<String> = [
      "machine.\(program.machineName?.lowercased() ?? "unknown")",
      isDriver ? "kind.driver" : program.isLibrary ? "kind.library" : "kind.program",
    ]
    if program.sections.first?.name == "UPX0" { shown.insert("sections.packed") }
    if program.sectionCount > PortableExecutable.maximumSectionCount { shown.insert("malformed.sections") }
    guard let header = program.optionalHeader else {
      shown.insert(program.optionalHeaderSize == 0 ? "malformed.no-optional-header" : "malformed.optional-header")
      return shown
    }
    if program.sections.isEmpty, program.sectionCount <= PortableExecutable.maximumSectionCount { shown.insert("malformed.cut") }
    let subsystems = [
      "WINDOWS_GUI": "gui", "WINDOWS_CUI": "console", "NATIVE": "native", "EFI_APPLICATION": "efi",
    ]
    shown.insert("subsystem.\(program.subsystemName.map { subsystems[$0] ?? $0 } ?? "unknown")")
    shown.insert(header.is64Bit ? "format.pe32+" : "format.pe32")
    if header.system.major < 5 { shown.insert("system.old") }
    let protections: [(PortableExecutable.Protections, String)] = [
      (.dynamicBase, "aslr"), (.noExecute, "dep"), (.codeIntegrity, "integrity"), (.noExceptionHandlers, "no-seh"),
    ]
    let found = protections.filter { header.protections.contains($0.0) }.map { "protection.\($0.1)" }
    shown.formUnion(found.isEmpty ? ["protection.none"] : found)
    let tables: [(PortableExecutable.Table, String)] = [
      (.exports, "exports"), (.imports, "imports"), (.certificates, "certificates"), (.debug, "debug"),
      (.commonLanguageRuntime, "dotnet"),
    ]
    for (table, name) in tables where header.has(table) { shown.insert("table.\(name)") }
    return shown
  }
}
