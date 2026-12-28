import Foundation

public final class ControlListener: Sendable {
  private static let backlog: Int32 = 16

  let descriptor: OwnedDescriptor
  private let socketFile: SocketFile

  public init(path: String) throws {
    if let existing = try SocketFile(path: path) {
      try require(try !existing.isServed(), "control socket \(path) is already in use")
      try existing.remove()
    }
    descriptor = try UnixSocket.open(.stream)
    try UnixSocket.bind(descriptor, to: path)
    socketFile = try requireValue(
      try SocketFile(path: path), "control socket \(path) disappeared after it was bound")
    do {
      if chmod(path, S_IRUSR | S_IWUSR) != 0 {
        throw Failure.posix("cannot restrict control socket \(path)")
      }
      try UnixSocket.makeNonBlocking(descriptor)
      if listen(descriptor.raw, Self.backlog) != 0 {
        throw Failure.posix("cannot listen on control socket \(path)")
      }
    } catch {
      try? socketFile.remove()
      throw error
    }
  }

  func accept() -> OwnedDescriptor? {
    let raw = Foundation.accept(descriptor.raw, nil, nil)
    return raw < 0 ? nil : OwnedDescriptor(raw)
  }

  public func close() throws {
    try socketFile.remove()
  }
}

public final class ControlServer: @unchecked Sendable {
  private static let maximumConnections = 32

  private let dispatcher: ControlDispatcher
  private let listener: ControlListener
  private let clientTimeout: TimeInterval
  private let source: any DispatchSourceRead
  private let acceptQueue = DispatchQueue(label: "io.griset.nue.control.accept")
  private let clientQueue = DispatchQueue(
    label: "io.griset.nue.control.client", attributes: .concurrent)
  private let clients = DispatchGroup()
  private let slots = DispatchSemaphore(value: maximumConnections)

  public init(
    listener: ControlListener,
    dispatcher: ControlDispatcher,
    clientTimeout: TimeInterval = 5
  ) {
    self.listener = listener
    self.dispatcher = dispatcher
    self.clientTimeout = clientTimeout
    source = DispatchSource.makeReadSource(
      fileDescriptor: listener.descriptor.raw, queue: acceptQueue)
    source.setEventHandler { [weak self] in self?.acceptPending() }
    source.setCancelHandler { withExtendedLifetime(listener) {} }
    source.activate()
  }

  deinit {
    source.cancel()
  }

  public func shutdown() throws {
    source.cancel()
    try listener.close()
    acceptQueue.sync {}
    _ = clients.wait(timeout: .now() + 2 * clientTimeout)
  }

  private func acceptPending() {
    while !source.isCancelled, let client = listener.accept() {
      if slots.wait(timeout: .now()) == .timedOut {
        continue
      }
      clientQueue.async(group: clients) { [self] in
        defer { slots.signal() }
        serve(client)
      }
    }
  }

  private func serve(_ client: OwnedDescriptor) {
    do {
      let channel = try LineChannel(client)
      let incoming = try channel.readLine(
        maximumBytes: ControlRequest.maximumLineBytes, deadline: Deadline(seconds: clientTimeout))
      if let response = respond(to: incoming) {
        let deadline = Deadline(seconds: clientTimeout)
        try channel.write(try JSONLine.encode(response), deadline: deadline)
        if incoming == .oversized {
          try channel.discardInput(deadline: deadline)
        }
      }
    } catch {
      Diagnostics.note("control client dropped: \(error)")
    }
  }

  private func respond(to incoming: LineChannel.Incoming) -> ControlResponse? {
    switch incoming {
    case .closed:
      nil
    case .unterminated:
      dispatcher.reject("invalid request: missing newline terminator")
    case .oversized:
      dispatcher.reject(
        "invalid request: line is longer than \(ControlRequest.maximumLineBytes) bytes")
    case .line(let line):
      dispatcher.respond(to: line)
    }
  }
}
