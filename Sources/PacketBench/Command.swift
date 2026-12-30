import Foundation

package func runCommand(_ arguments: [String]) async -> Int32 {
  if arguments == ["--help"] || arguments == ["-h"] {
    print(Arguments.usage)
    return 0
  }

  do {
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
