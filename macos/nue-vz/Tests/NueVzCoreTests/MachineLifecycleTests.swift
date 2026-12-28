import Foundation
import XCTest

@testable import NueVzCore

final class MachineLifecycleTests: XCTestCase {
  func testFirstOutcomeIsFinal() {
    let lifecycle = MachineLifecycle()
    XCTAssertEqual(lifecycle.state, .starting)
    lifecycle.observe(.running)
    XCTAssertEqual(lifecycle.state, .running)
    XCTAssertNil(lifecycle.outcome)
    lifecycle.finish(.failed("first"))
    lifecycle.finish(.stopped)
    lifecycle.observe(.running)
    XCTAssertEqual(lifecycle.state, .error)
    XCTAssertEqual(lifecycle.waitForOutcome(), .failed("first"))
    assertFailure(containing: "virtual machine failed: first") {
      try lifecycle.waitUntilStopped(timeout: 1)
    }
  }

  func testWaitersAreReleasedByTheOutcome() {
    let lifecycle = MachineLifecycle()
    DispatchQueue.global().asyncAfter(deadline: .now() + 0.05) { lifecycle.finish(.stopped) }
    XCTAssertEqual(lifecycle.waitForOutcome(), .stopped)
    XCTAssertNoThrow(try lifecycle.waitUntilStopped(timeout: 1))
  }

  func testWaitingForAStopIsBounded() {
    assertFailure(containing: "did not stop within 0 seconds") {
      try MachineLifecycle().waitUntilStopped(timeout: 0.05)
    }
  }

  func testCompletionReturnsTheFirstResult() throws {
    let success = Completion()
    success.resolve(.success(()))
    success.resolve(.failure(Failure("late")))
    XCTAssertNoThrow(try success.wait(for: "pause", timeout: 1))

    let failure = Completion()
    DispatchQueue.global().async { failure.resolve(.failure(Failure("refused"))) }
    assertFailure(containing: "refused") { try failure.wait(for: "pause", timeout: 5) }

    assertFailure(containing: "pause did not finish within 0 seconds") {
      try Completion().wait(for: "pause", timeout: 0.05)
    }
  }
}
