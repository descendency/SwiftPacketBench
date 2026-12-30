import Foundation

/// A unique directory for one input or archive. The owning scope defers removal.
package struct TemporaryCapture {
  private let directory: URL
  package var url: URL { directory.appendingPathComponent("workload.pcap") }

  package init() throws {
    directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(
      at: directory, withIntermediateDirectories: false,
      attributes: [.posixPermissions: 0o700])
  }

  package func remove() {
    try? FileManager.default.removeItem(at: directory)
  }
}
