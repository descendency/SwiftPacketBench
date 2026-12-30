import Foundation

struct StageArguments {
  struct Invalid: Error, CustomStringConvertible {
    let description: String
    init(_ text: String) { description = text }
  }

  static let help = """
    Usage: stage-bench [filter | profile] [--quick] [--rounds N] [--json FILE]
    Profiles: --decode --dispatch --streams --tls --io --selection --scale --parallel
    Add --large to --scale or --parallel. Add --native to --parallel for libpcap.
    Long runs: --parallel --sustain or --parallel --soak [options]
    Soak: --seconds N --brief --frames N --workers N --batch N --depth N --static
          --analysis-only --serial-only --workers-only --continuous
    Continuous: --destination DIR (repeatable) --segment-passes N --write-ahead N
                --prepare-next --preallocate --coalesce N --sliding --nocache
                --queue-profile FILE
    """

  var selection: String?
  var rounds = 15
  var quick = false
  var json: URL?
  var flags = Set<String>()
  var numbers = [String: Int]()
  var directories = [URL]()
  var queueProfile: URL?

  init(_ input: [String]) throws {
    let profiles: Set<String> = [
      "--parallel", "--scale", "--decode", "--dispatch", "--streams", "--tls", "--io",
      "--selection",
    ]
    let limits: [String: ClosedRange<Int>] = [
      "--rounds": 1...Int.max, "--workers": 1...64, "--batch": 1...65536,
      "--depth": 1...64, "--seconds": 1...86400, "--frames": 1...1_000_000,
      "--segment-passes": 1...Int.max, "--write-ahead": 0...256, "--coalesce": 1...16,
    ]
    let continuous: Set<String> = [
      "--destination", "--queue-profile", "--segment-passes", "--write-ahead",
      "--prepare-next", "--preallocate", "--coalesce", "--sliding", "--nocache",
    ]
    let soak: Set<String> = [
      "--workers", "--batch", "--depth", "--seconds", "--brief", "--frames",
      "--analysis-only", "--workers-only", "--serial-only", "--static", "--continuous",
    ]
    let values: Set<String> = ["--destination", "--queue-profile", "--json"]
    var args = input.makeIterator()
    while let arg = args.next() {
      if profiles.contains(arg) || !arg.hasPrefix("-") {
        guard selection == nil else { throw Invalid("Choose a single profile or filter") }
        selection = arg
        continue
      }
      guard flags.insert(arg).inserted || arg == "--destination" else {
        throw Invalid("Duplicate option \(arg)")
      }
      if let range = limits[arg] {
        guard let text = args.next(), let n = Int(text), range.contains(n) else {
          throw Invalid("\(arg) expects a value in \(range)")
        }
        numbers[arg] = n
      } else if values.contains(arg) {
        guard let path = args.next(), !path.isEmpty, !path.hasPrefix("--") else {
          throw Invalid("Expected a path after \(arg)")
        }
        let url = URL(fileURLWithPath: path)
        if arg == "--destination" {
          directories.append(url)
        } else if arg == "--json" {
          json = url
        } else {
          queueProfile = url
        }
      }
    }
    quick = flags.contains("--quick")
    rounds = numbers["--rounds"] ?? (quick ? 1 : 15)
    var allowed: Set<String> = ["--quick", "--rounds", "--json"]
    if selection == "--scale" { allowed.insert("--large") }
    if selection == "--parallel" {
      if flags.contains("--soak") {
        allowed.insert("--soak")
        allowed.formUnion(soak)
        if flags.contains("--continuous") {
          allowed.formUnion(continuous)
          guard flags.isDisjoint(with: ["--serial-only", "--analysis-only"]),
            directories.count <= 16,
            (numbers["--coalesce"] ?? 1) <= (numbers["--write-ahead"] ?? 0) + 1
          else { throw Invalid("Invalid continuous archive configuration") }
        }
        if flags.contains("--serial-only") && flags.contains("--workers-only") {
          throw Invalid("Serial-only and workers-only are mutually exclusive")
        }
      } else if flags.contains("--sustain") {
        allowed.insert("--sustain")
      } else {
        allowed.formUnion(["--large", "--native"])
      }
    }
    if let unexpected = flags.subtracting(allowed).sorted().first {
      throw Invalid("Unknown or incompatible option \(unexpected)")
    }
    if let json, json.standardizedFileURL == queueProfile?.standardizedFileURL {
      throw Invalid("Use distinct report paths")
    }
  }
}
