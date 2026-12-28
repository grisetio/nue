import Foundation

public struct Failure: Error, Equatable, Sendable, CustomStringConvertible, LocalizedError {
  public let description: String

  public init(_ description: String) {
    self.description = description
  }

  public var errorDescription: String? { description }

  static func posix(_ action: String, code: Int32 = errno) -> Failure {
    Failure("\(action): \(String(cString: strerror(code)))")
  }
}

public func require(_ condition: Bool, _ message: @autoclosure () -> String) throws {
  if !condition {
    throw Failure(message())
  }
}

public func requireValue<Value>(
  _ value: Value?,
  _ message: @autoclosure () -> String
) throws -> Value {
  if let value {
    return value
  }
  throw Failure(message())
}

extension Failure {
  init(decoding error: DecodingError) {
    switch error {
    case .keyNotFound(let key, let context):
      self.init("missing required field '\(Self.fieldPath(context.codingPath + [key]))'")
    case .valueNotFound(_, let context):
      self.init("field '\(Self.fieldPath(context.codingPath))' must not be null")
    case .typeMismatch(let type, let context):
      self.init("field '\(Self.fieldPath(context.codingPath))' must be of type \(type)")
    case .dataCorrupted(let context) where context.codingPath.isEmpty:
      self.init("malformed JSON: \(context.debugDescription)")
    case .dataCorrupted(let context):
      self.init(
        "field '\(Self.fieldPath(context.codingPath))' is invalid: \(context.debugDescription)")
    @unknown default:
      self.init("malformed JSON")
    }
  }

  private static func fieldPath(_ path: [any CodingKey]) -> String {
    path.map(\.stringValue).joined(separator: ".")
  }
}
