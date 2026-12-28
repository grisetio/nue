import Foundation
import XCTest

@testable import NueVzCore

final class ControlDispatcherTests: XCTestCase {
  func testResponseMatchesTheWireContract() throws {
    let dispatcher = try ControlDispatcher.fixture(FakeController(state: .running))
    let line = try JSONLine.encode(dispatcher.send(#"{"id": 1, "command": "status"}"#))
    XCTAssertEqual(
      String(decoding: line, as: UTF8.self),
      #"{"error":null,"guest_kind":"linux","id":1,"memory_mib":8192,"ok":true,"#
        + #""pid":12345,"state":"running","vcpus":4}"# + "\n")
  }

  func testCommandsFollowTheMachineState() throws {
    let cases: [(ControlCommand, MachineState, Bool, MachineState, [String])] = [
      (.status, .starting, true, .starting, []),
      (.status, .running, true, .running, []),
      (.health, .starting, false, .starting, []),
      (.health, .running, true, .running, []),
      (.health, .paused, true, .paused, []),
      (.health, .stopping, false, .stopping, []),
      (.pause, .starting, false, .starting, []),
      (.pause, .running, true, .paused, ["pause"]),
      (.pause, .paused, true, .paused, []),
      (.pause, .stopping, false, .stopping, []),
      (.resume, .starting, false, .starting, []),
      (.resume, .paused, true, .running, ["resume"]),
      (.resume, .running, true, .running, []),
      (.powerButton, .running, true, .running, ["power-button"]),
      (.powerButton, .paused, false, .paused, []),
      (.powerButton, .stopping, true, .stopping, []),
      (.stop, .starting, false, .starting, []),
      (.stop, .running, true, .stopped, ["stop"]),
      (.stop, .paused, true, .stopped, ["stop"]),
    ]
    for (command, before, ok, after, calls) in cases {
      let controller = FakeController(state: before)
      let response = try ControlDispatcher.fixture(controller).send(command)
      let label = "\(command.rawValue) while \(before.rawValue)"
      XCTAssertEqual(response.id, 7, label)
      XCTAssertEqual(response.ok, ok, label)
      XCTAssertEqual(response.error == nil, ok, label)
      XCTAssertEqual(response.state, after, label)
      XCTAssertEqual(controller.calls, calls, label)
    }
  }

  func testStoppedMachineAcceptsOnlyFinishedGoals() throws {
    let controller = FakeController(state: .running)
    controller.lifecycle.finish(.stopped)
    let dispatcher = try ControlDispatcher.fixture(controller)
    for command in ControlCommand.allCases {
      let response = dispatcher.send(command)
      XCTAssertEqual(response.state, .stopped)
      XCTAssertEqual(
        response.ok, [.status, .powerButton, .stop].contains(command), command.rawValue)
    }
    XCTAssertEqual(controller.calls, [])
  }

  func testFailedMachineReportsItsReason() throws {
    let controller = FakeController(state: .running)
    controller.lifecycle.finish(.failed("disk vanished"))
    let dispatcher = try ControlDispatcher.fixture(controller)
    for command in ControlCommand.allCases {
      let response = dispatcher.send(command)
      XCTAssertEqual(response.state, .error)
      if command == .status {
        XCTAssertTrue(response.ok)
      } else {
        XCTAssertEqual(response.error, "virtual machine failed: disk vanished")
      }
    }
  }

  func testControllerErrorsAreReturned() throws {
    let controller = FakeController(state: .running, failure: Failure("hypervisor refused"))
    let response = try ControlDispatcher.fixture(controller).send(.pause)
    XCTAssertFalse(response.ok)
    XCTAssertEqual(response.error, "hypervisor refused")
    XCTAssertEqual(response.state, .running)
  }

  func testInvalidRequestsKeepTheirIdentifierWhenItIsReadable() throws {
    let dispatcher = try ControlDispatcher.fixture(FakeController(state: .running))
    let cases: [(String, UInt64, String)] = [
      ("", 0, "malformed JSON"),
      ("{", 0, "malformed JSON"),
      ("[]", 0, "invalid request"),
      (#"{"command": "status"}"#, 0, "missing required field 'id'"),
      (#"{"id": -1, "command": "status"}"#, 0, "invalid request"),
      (#"{"id": 9}"#, 9, "missing required field 'command'"),
      (#"{"id": 9, "command": 3}"#, 9, "field 'command'"),
      (#"{"id": 9, "command": "reboot"}"#, 9, "unknown command 'reboot'"),
      (#"{"id": 9, "command": "stop", "force": true}"#, 9, "unknown field 'force'"),
    ]
    for (line, id, message) in cases {
      let response = dispatcher.send(line)
      XCTAssertFalse(response.ok, line)
      XCTAssertEqual(response.id, id, line)
      XCTAssertEqual(response.state, .running, line)
      XCTAssertTrue(response.error?.contains(message) ?? false, "\(line): \(response)")
    }
  }

  func testStopSucceedsWhenTheGuestShutsDownFirst() throws {
    let gate = DispatchSemaphore(value: 0)
    let controller = FakeController(
      state: .running, failure: Failure("invalid state"), stopGate: gate)
    let dispatcher = try ControlDispatcher.fixture(controller)
    let reply = expectation(description: "stop finishes")
    DispatchQueue.global().async {
      let response = dispatcher.send(.stop)
      XCTAssertTrue(response.ok)
      XCTAssertEqual(response.state, .stopped)
      reply.fulfill()
    }
    while controller.lifecycle.state != .stopping {
      usleep(1000)
    }
    controller.lifecycle.finish(.stopped)
    gate.signal()
    wait(for: [reply], timeout: 10)
  }

  func testSecondStopWaitsForTheFirst() throws {
    let gate = DispatchSemaphore(value: 0)
    let controller = FakeController(state: .running, stopGate: gate)
    let dispatcher = try ControlDispatcher.fixture(controller)
    let replies = expectation(description: "both stop requests finish")
    replies.expectedFulfillmentCount = 2
    DispatchQueue.global().async {
      XCTAssertTrue(dispatcher.send(.stop).ok)
      replies.fulfill()
    }
    while controller.lifecycle.state != .stopping {
      usleep(1000)
    }
    DispatchQueue.global().async {
      let response = dispatcher.send(.stop)
      XCTAssertTrue(response.ok)
      XCTAssertEqual(response.state, .stopped)
      replies.fulfill()
    }
    XCTAssertEqual(dispatcher.send(.status).state, .stopping)
    gate.signal()
    wait(for: [replies], timeout: 10)
    XCTAssertEqual(controller.calls, ["stop"])
  }
}
