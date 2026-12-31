import FlowCraft
import Foundation

/// The `calibrate` subcommand.
struct CalibrateCommand {
  private var input: URL
  private var output: URL
  private var options = Calibration.Options()
  private var json = false

  init(_ values: [String]) throws {
    var arguments = values.makeIterator()
    var paths = [URL]()
    while let argument = arguments.next() {
      switch argument {
      case "--client":
        guard let value = arguments.next() else { throw UsageError("--client requires an address or network") }
        options.clients.append(value)
      case "--least-percent":
        guard let value = arguments.next().flatMap(Double.init), (0...100).contains(value) else {
          throw UsageError("--least-percent requires 0 to 100")
        }
        options.leastShare = value / 100
      case "--json": json = true
      default:
        guard !argument.hasPrefix("--") else { throw UsageError("Unknown calibrate option \(argument)") }
        paths.append(URL(fileURLWithPath: argument))
      }
    }
    guard paths.count == 2 else { throw UsageError("calibrate needs a conn.log and a new profile path") }
    (input, output) = (paths[0], paths[1])
  }

  func run() throws -> String {
    let (profile, report) = try Calibration.profile(from: Data(contentsOf: input, options: .mappedIfSafe), options)
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    do { try encoder.encode(profile).write(to: output, options: .withoutOverwriting) } catch {
      throw UsageError("Cannot create \(output.path). Choose a new file in an existing folder")
    }
    if json { return try jsonString(report) }
    var lines = ["\(report.flows) of \(report.lines) flows from \(report.clients) clients in \(report.hours) hours"]
    for (reason, count) in report.skipped.sorted(by: { ($1.value, $0.key) < ($0.value, $1.key) }) {
      lines.append("  \(count) left out: \(reason)")
    }
    for service in report.services {
      let name = service.name.padding(toLength: max(18, service.name.count), withPad: " ", startingAt: 0)
      lines.append(
        "  \(name) \(service.flows) flows, \(service.visits) visits, \(service.lookupPercent)% after a lookup")
    }
    return lines.joined(separator: "\n")
  }
}
