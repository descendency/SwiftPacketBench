import FlowCraft
import Foundation

/// The `flows` subcommand.
struct FlowCommand {
  private var profile: URL?
  private var script: URL?
  private var truth: URL?
  private var output: URL?
  private var count = 0
  private var seed: UInt64 = 1
  private var json = false
  private var mode = Mode.generate
  private enum Mode { case generate, packets, protocols }

  init(_ values: [String]) throws {
    var arguments = values.makeIterator()
    var seen = Set<String>()
    func text(_ option: String) throws -> String {
      guard let value = arguments.next(), !value.isEmpty else {
        throw UsageError("\(option) requires a value")
      }
      return value
    }
    while let argument = arguments.next() {
      guard argument.hasPrefix("--") else {
        guard output == nil else { throw UsageError("Give one new capture path") }
        output = URL(fileURLWithPath: argument)
        continue
      }
      guard seen.insert(argument).inserted else { throw UsageError("Duplicate option \(argument)") }
      switch argument {
      case "--profile": profile = URL(fileURLWithPath: try text(argument))
      case "--script": script = URL(fileURLWithPath: try text(argument))
      case "--truth": truth = URL(fileURLWithPath: try text(argument))
      case "--count":
        guard let value = Int(try text(argument)), (1...1_000_000_000).contains(value) else {
          throw UsageError("--count requires 1 to 1,000,000,000 flows")
        }
        count = value
      case "--seed":
        guard let value = UInt64(try text(argument)) else {
          throw UsageError("--seed requires an unsigned 64-bit integer")
        }
        seed = value
      case "--json": json = true
      case "--packets": mode = .packets
      case "--protocols": mode = .protocols
      default: throw UsageError("Unknown flows option \(argument)")
      }
    }
    if mode == .packets, script == nil { throw UsageError("--packets requires --script") }
    if mode == .generate {
      guard profile != nil || script != nil else { throw UsageError("flows needs --profile or --script") }
      guard (profile != nil) == (count > 0) else { throw UsageError("Use --profile and --count together") }
      if let output, output == truth { throw UsageError("The capture and truth paths must differ") }
    }
  }

  private static func read<T: Decodable>(_ type: T.Type, _ url: URL?) throws -> T? {
    try url.map {
      do { return try JSONDecoder().decode(type, from: Data(contentsOf: $0)) } catch let error as FlowError {
        throw FlowError("\($0.path): \(error)")
      }
    }
  }

  func run() throws -> String {
    switch mode {
    case .packets: return try Self.read(FlowScript.self, script)!.packetList()
    case .protocols: return Self.protocols()
    case .generate: break
    }
    let stream = try FlowStream(
      profile: Self.read(FlowProfile.self, profile), flows: count,
      script: Self.read(FlowScript.self, script), seed: seed)
    let summary = try FlowCapture.write(stream, to: output, truth: truth)
    if json { return try jsonString(summary) }
    var lines = [
      "\(summary.flows) flows, \(summary.packets) packets, \(summary.frameBytes) frame bytes, "
        + "at most \(summary.peakOpenFlows) open together"
    ]
    if !summary.coverage.isEmpty { lines.append("Behaviour coverage:") }
    for row in summary.coverage {
      let name = row.protocol.padding(toLength: 12, withPad: " ", startingAt: 0)
      guard let percent = row.percent else {
        lines.append("  \(name) \(row.flows) flows, sample exchange only")
        continue
      }
      lines.append("  \(name) \(row.flows) flows, \(row.covered) of \(row.known) (\(percent)%)")
      if !row.missing.isEmpty {
        lines.append("    not seen: \(row.missing.joined(separator: ", "))")
      }
    }
    return lines.joined(separator: "\n")
  }

  private static func protocols() -> String {
    ProtocolCatalog.models.map { model in
      let depth = model.behaviours.isEmpty ? "sample exchange only" : "\(model.behaviours.count) known behaviours"
      return "\(model.name) (\(model.transport.rawValue) port \(model.port), \(depth))\n  cases: "
        + model.cases.map(\.name).joined(separator: ", ")
    }.joined(separator: "\n")
  }
}
