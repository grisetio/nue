import Foundation
import NueVzCore

enum CommandLineTool {
  private static let failureExitCode: Int32 = 1
  private static let usageExitCode: Int32 = 2

  private struct ValidationReport: Encodable {
    let ok = true
    let guestKind: GuestKind
    let vcpus: Int
    let memoryMiB: Int

    enum CodingKeys: String, CodingKey {
      case ok
      case guestKind = "guest_kind"
      case vcpus
      case memoryMiB = "memory_mib"
    }
  }

  static func main(arguments: [String]) -> Never {
    let invocation: Invocation
    do {
      invocation = try Invocation(arguments: arguments)
    } catch {
      Diagnostics.fail(String(describing: error))
      exit(usageExitCode)
    }
    switch invocation {
    case .version:
      finish { try write(Data(Invocation.versionLine.utf8)) }
    case .help:
      finish { try write(Data(Invocation.usage.utf8)) }
    case .validate(let config):
      finish { try validate(config) }
    case .run(let config, let controlSocket):
      signal(SIGPIPE, SIG_IGN)
      Thread.detachNewThread {
        finish { try run(config, controlSocket) }
      }
      dispatchMain()
    }
  }

  private static func finish(_ body: () throws -> Void) -> Never {
    do {
      try body()
    } catch {
      Diagnostics.fail(describe(error))
      exit(failureExitCode)
    }
    exit(EXIT_SUCCESS)
  }

  private static func write(_ data: Data) throws {
    try FileHandle.standardOutput.write(contentsOf: data)
  }

  private static func validate(_ path: String) throws {
    let config = try LaunchConfig.load(path: path)
    try write(
      try JSONLine.encode(
        ValidationReport(
          guestKind: config.guest.kind, vcpus: config.vcpus, memoryMiB: config.memoryMiB)))
  }

  private static func run(_ path: String, _ controlSocket: String) throws {
    let config = try LaunchConfig.load(path: path)
    #if os(macOS)
      try MachineRunner(config: config, controlSocket: controlSocket).run()
    #else
      throw Failure("\(config.guest.kind.rawValue) guests need macOS Virtualization.framework")
    #endif
  }

  private static func describe(_ error: any Error) -> String {
    #if os(macOS)
      explain(error)
    #else
      String(describing: error)
    #endif
  }
}
