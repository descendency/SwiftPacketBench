import Foundation
import SwiftPacket

#if canImport(Darwin)
  import Darwin
#else
  import Glibc
#endif

/// Payload transport confined to two connected sockets on the local host.
private final class LocalPair {
  private let sender: Int32
  private let receiver: Int32
  private var buffer = [UInt8](repeating: 0, count: 65536)

  init(ipv6: Bool, tcp: Bool = false) throws {
    var hints = addrinfo()
    hints.ai_family = ipv6 ? AF_INET6 : AF_INET
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV
    #if canImport(Darwin)
      hints.ai_socktype = tcp ? SOCK_STREAM : SOCK_DGRAM
    #else
      hints.ai_socktype = Int32((tcp ? SOCK_STREAM : SOCK_DGRAM).rawValue)
    #endif
    var address: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(ipv6 ? "::1" : "127.0.0.1", "0", &hints, &address) == 0,
      let address
    else { throw POSIXError(.EADDRNOTAVAIL) }
    defer { freeaddrinfo(address) }
    let local = address.pointee
    func endpoint() throws -> Int32 {
      let fd = socket(local.ai_family, local.ai_socktype, 0)
      guard fd >= 0 else { throw socketError() }
      var timeout = timeval(tv_sec: 2, tv_usec: 0)
      let size = socklen_t(MemoryLayout<timeval>.size)
      guard bind(fd, local.ai_addr, local.ai_addrlen) == 0,
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, size) == 0,
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, size) == 0
      else {
        let error = socketError()
        close(fd)
        throw error
      }
      return fd
    }
    func pair(_ a: Int32, _ b: Int32) throws {
      var size = local.ai_addrlen
      guard getsockname(b, local.ai_addr, &size) == 0,
        connect(a, local.ai_addr, size) == 0
      else { throw socketError() }
    }
    let a = try endpoint()
    do {
      let b = try endpoint()
      do {
        if tcp {
          guard listen(b, 1) == 0 else { throw socketError() }
          try pair(a, b)
          let inbound = accept(b, nil, nil)
          guard inbound >= 0 else { throw socketError() }
          do {
            // The accepted socket must be the peer of our own client.
            var source = sockaddr_storage()
            var peer = sockaddr_storage()
            var sourceSize = socklen_t(MemoryLayout<sockaddr_storage>.size)
            var peerSize = sourceSize
            let client = withUnsafeMutablePointer(to: &source) {
              $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(a, $0, &sourceSize)
              }
            }
            let remote = withUnsafeMutablePointer(to: &peer) {
              $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getpeername(inbound, $0, &peerSize)
              }
            }
            guard client == 0, remote == 0, sourceSize == peerSize,
              memcmp(&source, &peer, Int(peerSize)) == 0
            else { throw POSIXError(.ECONNABORTED) }
            for fd in [a, inbound] {
              var timeout = timeval(tv_sec: 2, tv_usec: 0)
              let size = socklen_t(MemoryLayout<timeval>.size)
              guard setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, size) == 0,
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, size) == 0
              else { throw socketError() }
              #if canImport(Darwin)
                var enabled: Int32 = 1
                guard
                  setsockopt(
                    fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
                    == 0
                else { throw socketError() }
              #endif
            }
          } catch {
            close(inbound)
            throw error
          }
          close(b)
          receiver = inbound
        } else {
          try pair(a, b)
          try pair(b, a)
          receiver = b
        }
      } catch {
        close(b)
        throw error
      }
      sender = a
    } catch {
      close(a)
      throw error
    }
  }

  func transferStream(_ data: Data, reverse: Bool) throws {
    let (source, destination) = reverse ? (receiver, sender) : (sender, receiver)
    #if canImport(Darwin)
      let flags: Int32 = 0
    #else
      let flags = Int32(MSG_NOSIGNAL)
    #endif
    try data.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
      guard let base = bytes.baseAddress else { return }
      var offset = 0
      while offset < bytes.count {
        let count = send(source, base.advanced(by: offset), min(16384, bytes.count - offset), flags)
        if count < 0 && errno == EINTR { continue }
        guard count > 0 else { throw socketError() }
        var consumed = 0
        while consumed < count {
          let n = buffer.withUnsafeMutableBytes {
            recv(destination, $0.baseAddress, count - consumed, 0)
          }
          if n < 0 && errno == EINTR { continue }
          guard n > 0 else { throw n == 0 ? POSIXError(.ECONNRESET) : socketError() }
          let start = offset + consumed
          guard buffer.prefix(n).elementsEqual(bytes[start..<(start + n)]) else {
            throw POSIXError(.EIO)
          }
          consumed += n
        }
        offset += count
      }
    }
  }
  deinit {
    close(sender)
    close(receiver)
  }

  func transfer(_ data: Data) throws {
    let sent = data.withUnsafeBytes { send(sender, $0.baseAddress, $0.count, 0) }
    guard sent == data.count else { throw socketError() }
    let n = buffer.withUnsafeMutableBytes { recv(receiver, $0.baseAddress, $0.count, 0) }
    guard n >= 0 else { throw socketError() }
    guard n == sent, data.elementsEqual(buffer.prefix(n)) else { throw POSIXError(.EIO) }
  }
}

private func socketError() -> POSIXError { POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }

extension PacketList {
  public struct LocalReport: Encodable, Sendable {
    public fileprivate(set) var ipv4 = 0
    public fileprivate(set) var ipv6 = 0
    public fileprivate(set) var payloadBytes = 0
  }

  /// Verify selected UDP payloads over loopback. Never use capture destinations.
  public func verifyLoopback() throws -> LocalReport {
    var pairs = [Bool: LocalPair]()
    var report = LocalReport()
    for entry in entries {
      let packet = entry.packet
      guard let udp = packet.lastLayer(UDP.self) else { continue }
      guard udp.length == udp.payload.count + 8,
        entry.record.info.captureLength == entry.record.info.originalLength,
        let network = packet.networkFlow
      else { throw POSIXError(.EINVAL) }
      let v6 = network.source.kind == .ipv6
      let pair = try pairs[v6] ?? LocalPair(ipv6: v6)
      pairs[v6] = pair
      try pair.transfer(udp.payload)
      if v6 { report.ipv6 += 1 } else { report.ipv4 += 1 }
      report.payloadBytes += udp.payload.count
    }
    return report
  }
}

extension PacketList {
  public struct LocalStreams: Encodable, Sendable {
    public fileprivate(set) var ipv4 = 0
    public fileprivate(set) var ipv6 = 0
    public fileprivate(set) var forwardBytes = 0
    public fileprivate(set) var reverseBytes = 0
  }

  /// Verify the captured application bytes, with one connected pair per family.
  /// Reuse avoids ephemeral port exhaustion on large synthetic workloads.
  public func verifyTCPOnLoopback() throws -> LocalStreams {
    var pairs = [Bool: LocalPair]()
    var report = LocalStreams()
    for session in containing(.tcp).sessions {
      try Task.checkCancellation()
      let list = session.packets
      guard let first = list.entries.first, let tcp = first.packet.layer(TCP.self),
        tcp.syn, !tcp.ack, let chunks = list.follow(first.index),
        list.entries.allSatisfy({ $0.record.info.originalLength == $0.record.info.captureLength })
      else { throw POSIXError(.EINVAL) }
      var ended = Set<Bool>()
      for chunk in chunks {
        guard chunk.gap == 0, !ended.contains(chunk.reverse) else { throw POSIXError(.EINVAL) }
        if chunk.end { ended.insert(chunk.reverse) }
      }
      guard ended.count == 2 else { throw POSIXError(.EINVAL) }
      let v6 = session.key.network.source.kind == .ipv6
      let pair = try pairs[v6] ?? LocalPair(ipv6: v6, tcp: true)
      pairs[v6] = pair
      for chunk in chunks where !chunk.data.isEmpty {
        try pair.transferStream(chunk.data, reverse: chunk.reverse)
        if chunk.reverse {
          report.reverseBytes += chunk.data.count
        } else {
          report.forwardBytes += chunk.data.count
        }
      }
      if v6 { report.ipv6 += 1 } else { report.ipv4 += 1 }
    }
    return report
  }
}
