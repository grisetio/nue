import Foundation

struct Deadline: Sendable {
  private let end: DispatchTime

  init(seconds: Double) {
    end = .now() + seconds
  }

  var remainingMilliseconds: Int32 {
    let now = DispatchTime.now().uptimeNanoseconds
    if now >= end.uptimeNanoseconds {
      return 0
    }
    return Int32(clamping: (end.uptimeNanoseconds - now) / 1_000_000 + 1)
  }
}

struct LineChannel {
  enum Incoming: Equatable {
    case line(Data)
    case closed
    case unterminated
    case oversized
  }

  private static let chunkBytes = 4096

  let descriptor: OwnedDescriptor

  init(_ descriptor: OwnedDescriptor) throws {
    self.descriptor = descriptor
    try UnixSocket.makeNonBlocking(descriptor)
  }

  func readLine(maximumBytes: Int, deadline: Deadline) throws -> Incoming {
    var line = Data()
    while true {
      let chunk = try receive(deadline: deadline)
      if chunk.isEmpty {
        return line.isEmpty ? .closed : .unterminated
      }
      let end = chunk.firstIndex(of: UInt8(ascii: "\n"))
      line.append(contentsOf: chunk[..<(end ?? chunk.endIndex)])
      if line.count > maximumBytes {
        return .oversized
      }
      if end != nil {
        return .line(line)
      }
    }
  }

  func write(_ data: Data, deadline: Deadline) throws {
    var pending = data[...]
    while !pending.isEmpty {
      let sent = pending.withUnsafeBytes { buffer in
        send(descriptor.raw, buffer.baseAddress, buffer.count, Int32(MSG_NOSIGNAL))
      }
      if sent >= 0 {
        pending = pending.dropFirst(sent)
      } else if errno == EAGAIN {
        try waitUntilReady(POLLOUT, deadline: deadline)
      } else if errno != EINTR {
        throw Failure.posix("cannot write to the control client")
      }
    }
  }

  func discardInput(deadline: Deadline) throws {
    if shutdown(descriptor.raw, Int32(SHUT_WR)) != 0 {
      throw Failure.posix("cannot finish the control response")
    }
    while try !receive(deadline: deadline).isEmpty {}
  }

  private func receive(deadline: Deadline) throws -> [UInt8] {
    var chunk = [UInt8](repeating: 0, count: Self.chunkBytes)
    while true {
      try waitUntilReady(POLLIN, deadline: deadline)
      let received = recv(descriptor.raw, &chunk, chunk.count, 0)
      if received >= 0 {
        return Array(chunk[..<received])
      }
      if errno != EAGAIN && errno != EINTR {
        throw Failure.posix("cannot read from the control client")
      }
    }
  }

  private func waitUntilReady(_ events: Int32, deadline: Deadline) throws {
    while true {
      let remaining = deadline.remainingMilliseconds
      try require(remaining > 0, "control client timed out")
      var request = pollfd(fd: descriptor.raw, events: Int16(events), revents: 0)
      let ready = poll(&request, 1, remaining)
      if ready > 0 {
        return
      }
      if ready < 0 && errno != EINTR {
        throw Failure.posix("cannot wait for the control client")
      }
    }
  }
}
