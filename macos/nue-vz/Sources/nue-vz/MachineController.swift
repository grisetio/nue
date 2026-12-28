#if os(macOS)
  import Foundation
  import NueVzCore
  import Virtualization

  final class MachineController: NSObject, VirtualMachineController, @unchecked Sendable {
    private static let startTimeout: TimeInterval = 120
    private static let transitionTimeout: TimeInterval = 30
    private static let stopTimeout: TimeInterval = 60

    let lifecycle = MachineLifecycle()
    private let queue = DispatchQueue(label: "io.griset.nue.vz")
    private let machine: VZVirtualMachine

    init(configuration: VZVirtualMachineConfiguration) {
      machine = VZVirtualMachine(configuration: configuration, queue: queue)
      super.init()
      queue.sync { machine.delegate = self }
    }

    func start() throws {
      try perform("start", timeout: Self.startTimeout) { machine, done in
        machine.start { done($0) }
      }
    }

    func pause() throws {
      try perform("pause", timeout: Self.transitionTimeout) { machine, done in
        machine.pause { done($0) }
      }
    }

    func resume() throws {
      try perform("resume", timeout: Self.transitionTimeout) { machine, done in
        machine.resume { done($0) }
      }
    }

    func pressPowerButton() throws {
      try queue.sync {
        do {
          try machine.requestStop()
        } catch {
          throw Failure(explain(error))
        }
      }
    }

    func stop() throws {
      try perform("stop", timeout: Self.stopTimeout) { [lifecycle] machine, done in
        machine.stop { error in
          if let error {
            done(.failure(error))
          } else {
            lifecycle.finish(.stopped)
            done(.success(()))
          }
        }
      }
    }

    private typealias Finish = (Result<Void, any Error>) -> Void

    private func perform(
      _ operation: String,
      timeout: TimeInterval,
      _ body: @escaping @Sendable (VZVirtualMachine, @escaping Finish) -> Void
    ) throws {
      let completion = Completion()
      queue.async { [self] in
        body(machine) { [self] result in
          observeState()
          completion.resolve(result.mapError { Failure(explain($0)) })
        }
        observeState()
      }
      try completion.wait(for: operation, timeout: timeout)
    }

    private func observeState() {
      lifecycle.observe(MachineState(machine.state))
    }
  }

  extension MachineController: VZVirtualMachineDelegate {
    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
      lifecycle.finish(.stopped)
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: any Error) {
      lifecycle.finish(.failed(explain(error)))
    }

    func virtualMachine(
      _ virtualMachine: VZVirtualMachine,
      networkDevice: VZNetworkDevice,
      attachmentWasDisconnectedWithError error: any Error
    ) {
      Diagnostics.note("network attachment disconnected: \(explain(error))")
    }
  }

  extension MachineState {
    init(_ state: VZVirtualMachine.State) {
      switch state {
      case .starting, .restoring: self = .starting
      case .running, .pausing: self = .running
      case .paused, .resuming, .saving: self = .paused
      case .stopping: self = .stopping
      case .stopped: self = .stopped
      case .error: self = .error
      @unknown default: self = .error
      }
    }
  }
#endif
