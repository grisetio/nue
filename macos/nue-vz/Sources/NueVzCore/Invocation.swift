import Foundation

public enum Invocation: Equatable, Sendable {
  case version
  case help
  case validate(config: String)
  case run(config: String, controlSocket: String)

  public static let versionLine = "nue-vz 0.1.0\n"

  public static let usage = """
    Run one virtual machine with Apple Virtualization.framework

    Usage:
      nue-vz validate --config <path>
      nue-vz run --config <path> --control-socket <path>
      nue-vz --help
      nue-vz --version

    Commands:
      validate  Check a launch config, its kernel and its disk without starting anything
      run       Start the virtual machine and serve its control socket until it stops

    Options:
      --config <path>          JSON launch config
      --control-socket <path>  Unix socket to create for control requests

    """

  public init(arguments: [String]) throws {
    switch arguments.first {
    case "--version" where arguments.count == 1:
      self = .version
    case "--help" where arguments.count == 1:
      self = .help
    case "validate", "run":
      if arguments.dropFirst() == ["--help"] {
        self = .help
        return
      }
      let needsSocket = arguments.first == "run"
      let options = try Self.parseOptions(
        arguments.dropFirst(),
        allowed: needsSocket ? ["--config", "--control-socket"] : ["--config"])
      let config = try requireValue(options["--config"], "--config is required")
      self =
        needsSocket
        ? .run(
          config: config,
          controlSocket: try requireValue(
            options["--control-socket"], "--control-socket is required"))
        : .validate(config: config)
    case let unknown?:
      throw Failure("unexpected argument '\(unknown)'; see nue-vz --help")
    case nil:
      throw Failure("a command is required; see nue-vz --help")
    }
  }

  private static func parseOptions(
    _ arguments: ArraySlice<String>,
    allowed: Set<String>
  ) throws -> [String: String] {
    var options: [String: String] = [:]
    var rest = arguments
    while let name = rest.popFirst() {
      try require(allowed.contains(name), "unexpected argument '\(name)'; see nue-vz --help")
      let value = try requireValue(rest.popFirst(), "\(name) needs a value")
      try require(!value.isEmpty, "\(name) needs a value")
      try require(options.updateValue(value, forKey: name) == nil, "\(name) was given twice")
    }
    return options
  }
}
