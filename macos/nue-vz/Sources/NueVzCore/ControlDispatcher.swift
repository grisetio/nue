import Foundation

public protocol VirtualMachineController: AnyObject, Sendable {
  var lifecycle: MachineLifecycle { get }
  func pause() throws
  func resume() throws
  func pressPowerButton() throws
  func stop() throws
}

public final class ControlDispatcher: Sendable {
  private static let stopTimeout: TimeInterval = 60

  private let controller: any VirtualMachineController
  private let guestKind: GuestKind
  private let memoryMiB: Int
  private let vcpus: Int
  private let pid: Int32

  public init(
    controller: any VirtualMachineController,
    config: LaunchConfig,
    pid: Int32 = ProcessInfo.processInfo.processIdentifier
  ) {
    self.controller = controller
    self.guestKind = config.guest.kind
    self.memoryMiB = config.memoryMiB
    self.vcpus = config.vcpus
    self.pid = pid
  }

  func respond(to line: Data) -> ControlResponse {
    switch ControlRequest.parse(line) {
    case .success(let request): respond(to: request)
    case .failure(let rejection): reject(rejection.reason, id: rejection.id)
    }
  }

  func reject(_ reason: String, id: UInt64 = ControlRequest.unidentified) -> ControlResponse {
    response(id: id, error: reason)
  }

  private func respond(to request: ControlRequest) -> ControlResponse {
    do {
      try perform(request.command)
      return response(id: request.id, error: nil)
    } catch {
      return response(id: request.id, error: String(describing: error))
    }
  }

  private func response(id: UInt64, error: String?) -> ControlResponse {
    ControlResponse(
      id: id,
      ok: error == nil,
      state: controller.lifecycle.state,
      pid: pid,
      guestKind: guestKind,
      memoryMiB: memoryMiB,
      vcpus: vcpus,
      error: error
    )
  }

  private func perform(_ command: ControlCommand) throws {
    let state = controller.lifecycle.state
    switch (command, state) {
    case (.status, _),
      (.health, .running), (.health, .paused),
      (.pause, .paused),
      (.resume, .running),
      (.powerButton, .stopping), (.powerButton, .stopped),
      (.stop, .stopped):
      return
    case (_, .error):
      throw Failure(failureReason)
    case (.health, _):
      throw Failure("virtual machine is \(state.rawValue)")
    case (.pause, .running):
      try controller.pause()
    case (.resume, .paused):
      try controller.resume()
    case (.powerButton, .running):
      try controller.pressPowerButton()
    case (.stop, .running), (.stop, .paused):
      try stop()
    case (.stop, .stopping):
      try controller.lifecycle.waitUntilStopped(timeout: Self.stopTimeout)
    case (.pause, _), (.resume, _), (.powerButton, _), (.stop, _):
      throw Failure("cannot \(command.rawValue) a virtual machine that is \(state.rawValue)")
    }
  }

  private func stop() throws {
    do {
      try controller.stop()
    } catch {
      if controller.lifecycle.outcome != .stopped {
        throw error
      }
    }
  }

  private var failureReason: String {
    if case .failed(let reason) = controller.lifecycle.outcome {
      return "virtual machine failed: \(reason)"
    }
    return "virtual machine failed"
  }
}
