#if os(macOS)
  import Foundation
  import NueVzCore

  struct TerminationSignals {
    private static let gracePeriod: TimeInterval = 15

    private let sources: [any DispatchSourceSignal]

    init(controller: MachineController) {
      let queue = DispatchQueue(label: "io.griset.nue.signals")
      sources = [SIGTERM, SIGINT, SIGHUP].map { number in
        signal(number, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: number, queue: queue)
        source.setEventHandler { Self.terminate(controller, on: queue) }
        source.activate()
        return source
      }
    }

    func cancel() {
      for source in sources {
        source.cancel()
      }
    }

    private static func terminate(_ controller: MachineController, on queue: DispatchQueue) {
      do {
        try controller.pressPowerButton()
        queue.asyncAfter(deadline: .now() + gracePeriod) { forceStop(controller) }
      } catch {
        forceStop(controller)
      }
    }

    private static func forceStop(_ controller: MachineController) {
      do {
        try controller.stop()
      } catch {
        controller.lifecycle.finish(.failed("terminated by a signal: \(explain(error))"))
      }
    }
  }
#endif
