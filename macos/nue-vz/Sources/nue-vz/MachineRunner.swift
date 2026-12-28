#if os(macOS)
  import Foundation
  import NueVzCore

  struct MachineRunner {
    let config: LaunchConfig
    let controlSocket: String

    func run() throws {
      let listener = try ControlListener(path: controlSocket)
      defer { cleanUp("control socket") { try listener.close() } }

      let link = try networkLink()
      defer { cleanUp("network socket") { try link?.close() } }

      let controller = MachineController(
        configuration: try MachineConfiguration.make(config, networkLink: link))
      let server = ControlServer(
        listener: listener,
        dispatcher: ControlDispatcher(controller: controller, config: config))
      defer { cleanUp("control server") { try server.shutdown() } }

      let signals = TerminationSignals(controller: controller)
      defer { signals.cancel() }

      do {
        try controller.start()
      } catch {
        controller.lifecycle.finish(.failed("start failed: \(explain(error))"))
      }
      if case .failed(let reason) = controller.lifecycle.waitForOutcome() {
        throw Failure("virtual machine failed: \(reason)")
      }
    }

    private func networkLink() throws -> DatagramLink? {
      if case .fileHandle(let socket, _) = config.network {
        return try DatagramLink(remotePath: socket.value, localPath: controlSocket + ".net")
      }
      return nil
    }

    private func cleanUp(_ name: String, _ body: () throws -> Void) {
      do {
        try body()
      } catch {
        Diagnostics.note("cannot clean up the \(name): \(explain(error))")
      }
    }
  }
#endif
