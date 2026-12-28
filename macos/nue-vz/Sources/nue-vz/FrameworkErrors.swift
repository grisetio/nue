#if os(macOS)
  import Foundation
  import NueVzCore

  func explain(_ error: any Error) -> String {
    if let failure = error as? Failure {
      return failure.description
    }
    let details = error as NSError
    let parts = [
      details.localizedDescription,
      details.localizedFailureReason,
      (details.userInfo[NSUnderlyingErrorKey] as? NSError)?.localizedDescription,
    ]
    return parts.compactMap { $0 }.reduce(into: [String]()) { unique, part in
      if !unique.contains(where: { $0.contains(part) }) {
        unique.append(part)
      }
    }.joined(separator: " ")
  }
#endif
