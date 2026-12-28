import XCTest

@testable import NueVzCore

final class InvocationTests: XCTestCase {
  func testCommandsAreParsed() throws {
    XCTAssertEqual(try Invocation(arguments: ["--version"]), .version)
    XCTAssertEqual(try Invocation(arguments: ["--help"]), .help)
    XCTAssertEqual(try Invocation(arguments: ["run", "--help"]), .help)
    XCTAssertEqual(
      try Invocation(arguments: ["validate", "--config", "/vm.json"]),
      .validate(config: "/vm.json"))
    XCTAssertEqual(
      try Invocation(arguments: ["run", "--control-socket", "/vm.sock", "--config", "/vm.json"]),
      .run(config: "/vm.json", controlSocket: "/vm.sock"))
    XCTAssertEqual(Invocation.versionLine, "nue-vz 0.1.0\n")
  }

  func testInvalidCommandLinesAreRejected() {
    let cases: [([String], String)] = [
      ([], "a command is required"),
      (["start"], "unexpected argument 'start'"),
      (["validate"], "--config is required"),
      (["validate", "--config"], "--config needs a value"),
      (["validate", "--config", ""], "--config needs a value"),
      (["validate", "--config", "/a", "--config", "/b"], "--config was given twice"),
      (["validate", "--config", "/a", "--control-socket", "/b"], "unexpected argument"),
      (["run", "--config", "/a"], "--control-socket is required"),
      (["run", "--config", "/a", "extra"], "unexpected argument 'extra'"),
    ]
    for (arguments, message) in cases {
      assertFailure(containing: message) { try Invocation(arguments: arguments) }
    }
  }
}
