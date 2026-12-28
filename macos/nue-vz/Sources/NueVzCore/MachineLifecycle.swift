import Foundation

public enum MachineState: String, Codable, Sendable {
  case starting
  case running
  case paused
  case stopping
  case stopped
  case error
}

public enum MachineOutcome: Equatable, Sendable {
  case stopped
  case failed(String)
}

public final class MachineLifecycle: @unchecked Sendable {
  private let condition = NSCondition()
  private var liveState = MachineState.starting
  private var finalOutcome: MachineOutcome?

  public init() {}

  public var state: MachineState {
    condition.withLock {
      switch finalOutcome {
      case .stopped: .stopped
      case .failed: .error
      case nil: liveState
      }
    }
  }

  public var outcome: MachineOutcome? {
    condition.withLock { finalOutcome }
  }

  public func observe(_ state: MachineState) {
    condition.withLock { liveState = state }
  }

  public func finish(_ outcome: MachineOutcome) {
    condition.withLock {
      if finalOutcome == nil {
        finalOutcome = outcome
        condition.broadcast()
      }
    }
  }

  public func waitForOutcome() -> MachineOutcome {
    condition.withLock {
      while true {
        if let finalOutcome {
          return finalOutcome
        }
        condition.wait()
      }
    }
  }

  public func waitUntilStopped(timeout: TimeInterval) throws {
    let deadline = Date(timeIntervalSinceNow: timeout)
    let outcome = condition.withLock {
      while finalOutcome == nil && condition.wait(until: deadline) {}
      return finalOutcome
    }
    switch outcome {
    case .stopped:
      return
    case .failed(let reason):
      throw Failure("virtual machine failed: \(reason)")
    case nil:
      throw Failure("virtual machine did not stop within \(Int(timeout)) seconds")
    }
  }
}

public final class Completion: @unchecked Sendable {
  private let condition = NSCondition()
  private var result: Result<Void, any Error>?

  public init() {}

  public func resolve(_ value: Result<Void, any Error>) {
    condition.withLock {
      if result == nil {
        result = value
        condition.broadcast()
      }
    }
  }

  public func wait(for operation: String, timeout: TimeInterval) throws {
    let deadline = Date(timeIntervalSinceNow: timeout)
    try condition.withLock {
      while result == nil {
        try require(
          condition.wait(until: deadline) || result != nil,
          "\(operation) did not finish within \(Int(timeout)) seconds"
        )
      }
      try result?.get()
    }
  }
}
