import Foundation
import XCTest

@testable import NueVzCore

private final class Client {
  private let descriptor: OwnedDescriptor
  private let channel: LineChannel

  init(path: String) throws {
    descriptor = try UnixSocket.open(.stream)
    try UnixSocket.connect(descriptor, to: path)
    channel = try LineChannel(descriptor)
  }

  func write(_ text: String) throws {
    try channel.write(Data(text.utf8), deadline: Deadline(seconds: 10))
  }

  func hangUpWriting() {
    XCTAssertEqual(shutdown(descriptor.raw, Int32(SHUT_WR)), 0)
  }

  func readResponse() throws -> ControlResponse {
    let incoming = try channel.readLine(
      maximumBytes: ControlRequest.maximumLineBytes, deadline: Deadline(seconds: 10))
    if case .line(let line) = incoming {
      return try JSONDecoder().decode(ControlResponse.self, from: line)
    }
    throw Failure("expected a response line, got \(incoming)")
  }

  func expectEnd(file: StaticString = #filePath, line: UInt = #line) throws {
    let incoming = try channel.readLine(maximumBytes: 1, deadline: Deadline(seconds: 10))
    XCTAssertEqual(incoming, .closed, file: file, line: line)
  }
}

final class ControlServerTests: XCTestCase {
  private var workspace: Workspace!
  private var socketPath: String { workspace.path("control.sock") }

  override func setUpWithError() throws {
    workspace = try Workspace()
  }

  override func tearDown() {
    workspace = nil
  }

  private func serve(
    _ controller: FakeController,
    clientTimeout: TimeInterval = 5
  ) throws -> ControlServer {
    ControlServer(
      listener: try ControlListener(path: socketPath),
      dispatcher: try ControlDispatcher.fixture(controller),
      clientTimeout: clientTimeout)
  }

  private func request(_ text: String) throws -> ControlResponse {
    let client = try Client(path: socketPath)
    try client.write(text)
    let response = try client.readResponse()
    try client.expectEnd()
    return response
  }

  func testFullLifecycleOverTheSocket() throws {
    let controller = FakeController(state: .running)
    let server = try serve(controller)
    XCTAssertEqual(try workspace.mode("control.sock"), 0o600)

    let steps: [(String, MachineState)] = [
      ("status", .running), ("health", .running), ("pause", .paused), ("resume", .running),
      ("power-button", .running), ("stop", .stopped),
    ]
    for (index, step) in steps.enumerated() {
      let response = try request("{\"id\": \(index + 1), \"command\": \"\(step.0)\"}\n")
      XCTAssertEqual(response.id, UInt64(index + 1))
      XCTAssertTrue(response.ok, step.0)
      XCTAssertEqual(response.state, step.1, step.0)
    }
    XCTAssertEqual(controller.calls, ["pause", "resume", "power-button", "stop"])

    try server.shutdown()
    XCTAssertFalse(workspace.exists("control.sock"))
  }

  func testMalformedLinesGetAnErrorAndTheServerSurvives() throws {
    let server = try serve(FakeController(state: .running))
    XCTAssertTrue(try request("not json\n").error?.contains("malformed JSON") ?? false)
    XCTAssertTrue(try request("\n").error?.contains("malformed JSON") ?? false)

    let client = try Client(path: socketPath)
    try client.write(#"{"id": 1, "command": "stop"}"#)
    client.hangUpWriting()
    XCTAssertEqual(
      try client.readResponse().error, "invalid request: missing newline terminator")

    XCTAssertTrue(try request("{\"id\": 2, \"command\": \"status\"}\n").ok)
    try server.shutdown()
  }

  func testLineLengthLimitIsExact() throws {
    let server = try serve(FakeController(state: .running))
    let body = #"{"id": 3, "command": "status"}"#
    let padding = String(repeating: " ", count: ControlRequest.maximumLineBytes - body.utf8.count)
    XCTAssertTrue(try request(body + padding + "\n").ok)

    let oversized = try request(body + padding + " \n")
    XCTAssertFalse(oversized.ok)
    XCTAssertEqual(oversized.error, "invalid request: line is longer than 65536 bytes")

    let flood = try request(String(repeating: "x", count: 4 * 1024 * 1024) + "\n")
    XCTAssertEqual(flood.error, "invalid request: line is longer than 65536 bytes")
    try server.shutdown()
  }

  func testSilentClientCannotBlockOthersAndIsDropped() throws {
    let server = try serve(FakeController(state: .running), clientTimeout: 1)
    let silent = try Client(path: socketPath)
    XCTAssertTrue(try request("{\"id\": 1, \"command\": \"status\"}\n").ok)
    try silent.expectEnd()
    try server.shutdown()
  }

  func testStatusAnswersWhileAStopIsInProgress() throws {
    let gate = DispatchSemaphore(value: 0)
    let controller = FakeController(state: .running, stopGate: gate)
    let server = try serve(controller)
    let stopper = try Client(path: socketPath)
    try stopper.write("{\"id\": 1, \"command\": \"stop\"}\n")
    while controller.lifecycle.state != .stopping {
      usleep(1000)
    }
    XCTAssertEqual(try request("{\"id\": 2, \"command\": \"status\"}\n").state, .stopping)
    gate.signal()
    XCTAssertEqual(controller.lifecycle.waitForOutcome(), .stopped)
    try server.shutdown()
    XCTAssertEqual(try stopper.readResponse().state, .stopped)
  }

  func testShutdownWaitsForAReplyInProgress() throws {
    let gate = DispatchSemaphore(value: 0)
    let controller = FakeController(state: .running, stopGate: gate)
    let server = try serve(controller)
    let stopper = try Client(path: socketPath)
    try stopper.write("{\"id\": 1, \"command\": \"stop\"}\n")
    while controller.lifecycle.state != .stopping {
      usleep(1000)
    }
    DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { gate.signal() }
    try server.shutdown()
    XCTAssertEqual(controller.lifecycle.outcome, .stopped)
    XCTAssertEqual(try stopper.readResponse().state, .stopped)
  }

  func testCommandFromAClientThatHangsUpStillRuns() throws {
    let controller = FakeController(state: .running)
    let server = try serve(controller)
    try Client(path: socketPath).write("{\"id\": 1, \"command\": \"stop\"}\n")
    XCTAssertEqual(controller.lifecycle.waitForOutcome(), .stopped)
    try server.shutdown()
  }

  func testManyClientsAreServed() throws {
    let server = try serve(FakeController(state: .running))
    for id in 1...200 {
      XCTAssertEqual(try request("{\"id\": \(id), \"command\": \"status\"}\n").id, UInt64(id))
    }
    try server.shutdown()
  }

  func testStaleSocketIsReplaced() throws {
    let abandoned = try UnixSocket.open(.stream)
    try UnixSocket.bind(abandoned, to: socketPath)
    let server = try serve(FakeController(state: .running))
    XCTAssertTrue(try request("{\"id\": 1, \"command\": \"status\"}\n").ok)
    try server.shutdown()
  }

  func testLiveSocketIsNotStolen() throws {
    let server = try serve(FakeController(state: .running))
    assertFailure(containing: "is already in use") { try ControlListener(path: socketPath) }
    XCTAssertTrue(try request("{\"id\": 1, \"command\": \"status\"}\n").ok)
    try server.shutdown()
  }

  func testOtherFilesAreNotReplaced() throws {
    try workspace.write("control.sock", [1])
    assertFailure(containing: "exists and is not a socket") {
      try ControlListener(path: socketPath)
    }
    XCTAssertTrue(workspace.exists("control.sock"))
  }

  func testShutdownLeavesASuccessorSocketAlone() throws {
    let server = try serve(FakeController(state: .running))
    XCTAssertEqual(unlink(socketPath), 0)
    let successor = try ControlListener(path: socketPath)
    try server.shutdown()
    XCTAssertTrue(workspace.exists("control.sock"))
    try successor.close()
    XCTAssertFalse(workspace.exists("control.sock"))
  }

  func testOverlongSocketPathIsRejected() {
    assertFailure(containing: "is longer than") {
      try ControlListener(path: "/tmp/" + String(repeating: "a", count: 200))
    }
  }

  func testDatagramLinkCarriesFramesBothWays() throws {
    let peer = try UnixSocket.open(.datagram)
    try UnixSocket.bind(peer, to: workspace.path("net.sock"))
    let stale = try UnixSocket.open(.datagram)
    try UnixSocket.bind(stale, to: workspace.path("vm.sock"))

    let link = try DatagramLink(
      remotePath: workspace.path("net.sock"), localPath: workspace.path("vm.sock"))
    XCTAssertEqual(try workspace.mode("vm.sock"), 0o600)
    let handle = try link.makeFileHandle()
    let frame = [UInt8](repeating: 0xab, count: 1514)
    XCTAssertEqual(send(handle.fileDescriptor, frame, frame.count, 0), frame.count)

    var buffer = [UInt8](repeating: 0, count: 2048)
    XCTAssertEqual(recv(peer.raw, &buffer, buffer.count, 0), frame.count)
    try UnixSocket.connect(peer, to: workspace.path("vm.sock"))
    XCTAssertEqual(send(peer.raw, frame, 60, 0), 60)
    XCTAssertEqual(recv(handle.fileDescriptor, &buffer, buffer.count, 0), 60)

    try link.close()
    XCTAssertFalse(workspace.exists("vm.sock"))
  }

  func testDatagramLinkNeedsAPeer() throws {
    assertFailure(containing: "cannot connect to socket") {
      try DatagramLink(
        remotePath: workspace.path("absent.sock"), localPath: workspace.path("vm.sock"))
    }
    XCTAssertFalse(workspace.exists("vm.sock"))
  }
}
