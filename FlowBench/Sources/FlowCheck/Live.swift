import FlowCraft
import Foundation
import SwiftFlowCore
import SwiftPacketCapture
import SwiftPacketCore

struct LiveReport: Encodable {
  let workers: Int
  /// `pcap` or `afpacket`.
  let capture: String
  let sent, received: Int
  /// Packets that the kernel dropped because the engine was too slow.
  let dropped: UInt64
  let seconds, packetsPerSecond, megabitsPerSecond: Double
  /// How late a packet left at most. Later than 50 ms, and the times of a flow look wrong.
  let latestMilliseconds: Double
  /// The flows whose records were compared. Zero without a check.
  let checkedFlows: Int
}

/// Where the packets go and how fast.
struct LivePlan {
  var send, receive: String
  /// Times the speed of the profile. Zero sends as fast as possible.
  var speed: Double
  var usesPcap: Bool

  init(_ options: [String: String]) throws {
    let names = (options["--live"] ?? "").split(separator: ",").map(String.init)
    guard names.count == 2 else { throw Failure("--live needs two interfaces that are connected, such as veth0,veth1") }
    (send, receive) = (names[0], names[1])
    guard let speed = Double(options["--speed"] ?? "1"), speed >= 0, speed.isFinite else {
      throw Failure("--speed must be 0 or more")
    }
    self.speed = speed
    let capture = options["--capture"] ?? "pcap"
    guard capture == "pcap" || capture == "afpacket" else { throw Failure("--capture must be pcap or afpacket") }
    usesPcap = capture == "pcap"
  }
}

/// Counts what arrives, and tells when nothing more will.
private final class Arrivals: @unchecked Sendable {
  private let lock = NSLock()
  private var count = 0
  private var offset: Int64?
  private var last = Date()

  /// Returns the packet with its time moved to that of the profile. Later packets keep their distance to the first.
  func note(_ packet: CapturedPacket, first: Int64) -> CapturedPacket? {
    // The hosts of the generator have addresses that start with 02. Everything else comes from this computer.
    guard packet.data.count > 12, packet.data[packet.data.startIndex + 6] == 2 else { return nil }
    return lock.withLock {
      count += 1
      last = Date()
      let time = packet.info.timestampNanoseconds
      if offset == nil { offset = first - time }
      return CapturedPacket(
        data: packet.data,
        info: CaptureInfo(
          timestampNanoseconds: time + offset!, captureLength: packet.info.captureLength,
          originalLength: packet.info.originalLength),
        linkType: packet.linkType)
    }
  }
  var state: (count: Int, quiet: TimeInterval) { lock.withLock { (count, Date().timeIntervalSince(last)) } }
}

/// The live packets as the engine's input.
private struct LivePackets<Base: AsyncSequence & Sendable>: AsyncSequence, Sendable where Base.Element == CapturedPacket {
  typealias Element = CapturedPacket
  let base: Base
  let arrivals: Arrivals
  let first: Int64

  struct Iterator: AsyncIteratorProtocol {
    var base: Base.AsyncIterator
    let arrivals: Arrivals
    let first: Int64
    mutating func next() async throws -> CapturedPacket? {
      while let packet = try await base.next() {
        if let packet = arrivals.note(packet, first: first) { return packet }
      }
      return nil
    }
  }
  func makeAsyncIterator() -> Iterator { Iterator(base: base.makeAsyncIterator(), arrivals: arrivals, first: first) }
}

/// Sends generated packets over a real link, captures them on the other side, and checks the records.
func checkLive(
  _ plan: LivePlan, stream: FlowStream, engine: FlowEngine, workers: Int, verifier: Verifier
) async throws -> LiveReport {
  // Everything is made before the first packet leaves, so that the generator never slows the sender.
  var stream = stream
  var packets = [(time: UInt64, data: Data)]()
  var bytes = 0
  let isChecked = plan.speed == 1
  while let packet = try stream.next() {
    packets.append((packet.microsecond, Data(packet.bytes)))
    bytes += packet.bytes.count
    if isChecked { for flow in stream.finished { verifier.expect(flow) } }
    stream.finished.removeAll()
  }
  if isChecked { for flow in stream.finished { verifier.expect(flow) } }
  guard let start = packets.first?.time else { throw Failure("The profile has no packets") }

  let config = CaptureConfig(promiscuous: true, immediate: false, timeoutMilliseconds: 20, bufferSize: 64 << 20)
  let sender = try LiveCapture(interface: plan.send)
  defer { sender.close() }
  let arrivals = Arrivals()
  let first = Int64(FlowCapture.epochSeconds) * 1_000_000_000 + Int64(start) * 1000
  let source: any ClosablePacketSource & StatisticsReportingPacketSource
  #if os(Linux)
    source = plan.usesPcap
      ? try LiveCapture(interface: plan.receive, config: config)
      : try AFPacketCapture(interface: plan.receive, config: config)
  #else
    guard plan.usesPcap else { throw Failure("AF_PACKET exists only on Linux") }
    source = try LiveCapture(interface: plan.receive, config: config)
  #endif
  var bus = FlowEventBus()
  if isChecked { bus.subscribe { verifier.receive($0) } }
  let input = LivePackets(base: source.packets(), arrivals: arrivals, first: first)

  let began = Date()
  let sending = Task.detached { [packets] () -> (seconds: TimeInterval, latest: Duration) in
    defer { sender.close() }
    let clock = ContinuousClock()
    let origin = clock.now
    var latest = Duration.zero
    for (time, data) in packets {
      if plan.speed > 0 {
        let due = origin + .microseconds(Int64(Double(time - start) / plan.speed))
        // Sleeping is not exact to the microsecond, and need not be. Without a tolerance of zero, macOS adds
        // more than 100 ms to a long sleep.
        if due - clock.now > .microseconds(200) {
          try await Task.sleep(until: due, tolerance: .zero, clock: clock)
        }
        latest = max(latest, clock.now - due)
      }
      guard try sender.send(data) == data.count else { throw Failure("A packet left only in part") }
    }
    return (Date().timeIntervalSince(began), latest)
  }
  // The capture never ends by itself.
  let closing = Task.detached { () -> UInt64 in
    defer { source.close() }
    _ = try? await sending.value
    while true {
      let state = arrivals.state
      if state.count >= packets.count || state.quiet > 2 { break }
      try? await Task.sleep(for: .milliseconds(50))
    }
    return ((try? source.statistics().dropped) ?? 0)
  }
  if workers == 0 {
    _ = try await engine.run(input.defragmented(), bus: bus)
  } else {
    _ = try await engine.runParallel(input.defragmented(), bus: bus, workers: workers)
  }
  let (seconds, latest) = try await sending.value
  let dropped = await closing.value
  let received = arrivals.state.count
  if isChecked {
    guard received == packets.count else {
      throw Failure("\(packets.count) packets sent, \(received) received and \(dropped) dropped by the kernel")
    }
    verifier.finish()
  }
  return LiveReport(
    workers: workers, capture: plan.usesPcap ? "pcap" : "afpacket", sent: packets.count, received: received,
    dropped: dropped, seconds: seconds, packetsPerSecond: Double(packets.count) / seconds,
    megabitsPerSecond: Double(bytes) * 8 / seconds / 1e6, latestMilliseconds: latest / .milliseconds(1),
    checkedFlows: isChecked ? verifier.matched : 0)
}
