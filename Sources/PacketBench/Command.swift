import BenchScenarios
import Foundation
import SwiftPacket

package func runCommand(_ arguments: [String]) async -> Int32 {
  if arguments == ["--help"] || arguments == ["-h"] {
    print(Arguments.usage)
    return 0
  }

  do {
    if arguments == ["interfaces"] {
      for device in try Devices.all() {
        print(
          "\(device.name)  \(device.isUp ? "up" : "down")\(device.isLoopback ? "  loopback" : "")")
      }
      return 0
    }
    if arguments.first == "merge" {
      guard arguments.count >= 4, let path = arguments.last else {
        throw UsageError("Expected at least two input captures and a new output path")
      }
      var inputs = [PacketList]()
      for input in arguments.dropFirst().dropLast() {
        inputs.append(try await PacketList(data: Data(contentsOf: URL(fileURLWithPath: input))))
      }
      let result = try PacketList.merged(inputs)
      try result.write(to: URL(fileURLWithPath: path))
      print("Merged \(result.entries.count) packets from \(inputs.count) captures")
      return 0
    }
    if arguments.first == "record" {
      let recording = try Recording(Array(arguments.dropFirst()))
      let count = try await recording.run()
      print("Recorded \(count) packets")
      return 0
    }
    if arguments.first == "flows" {
      print(try FlowCommand(Array(arguments.dropFirst())).run())
      return 0
    }
    if arguments.first == "coverage" {
      print(try DecodeCoverage(Array(arguments.dropFirst())).run())
      return 0
    }
    if arguments.first == "decoders" {
      print(try DecoderBenchmark(Array(arguments.dropFirst())).run())
      return 0
    }
    if arguments.first == "calibrate" {
      print(try CalibrateCommand(Array(arguments.dropFirst())).run())
      return 0
    }
    if arguments.first == "replay" {
      let report = try await Replay.run(Array(arguments.dropFirst()))
      print(try jsonString(report))
      return 0
    }
    if arguments.first == "inspect" {
      try await Inspector.run(Array(arguments.dropFirst()))
      return 0
    }
    if arguments.first == "compare" {
      let options = try CompareArguments(Array(arguments.dropFirst()))
      let comparison = try Comparison(
        Results.read(options.before), Results.read(options.after), limit: options.limit)
      print(try comparison.render(json: options.json))
      return comparison.failed ? 3 : 0
    }
    let options = try Arguments(arguments)
    let results = try await Results.run(options)
    print(try results.render(json: options.json))
  } catch let error as UsageError {
    FileHandle.standardError.write(Data("\(error)\n\n\(Arguments.usage)\n".utf8))
    return 2
  } catch {
    FileHandle.standardError.write(Data("Benchmark failed: \(error)\n".utf8))
    return 1
  }

  return 0
}
