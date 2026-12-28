import Foundation

public struct AbsolutePath: Hashable, Sendable, CustomStringConvertible {
  public let value: String
  public let fileExtension: String

  public init(_ raw: String, field: String) throws {
    try require(raw.utf8.first == UInt8(ascii: "/"), "\(field) must be an absolute path")
    try require(
      !raw.utf8.contains { $0 == 0 || $0 == UInt8(ascii: "\n") || $0 == UInt8(ascii: "\r") },
      "\(field) must not contain NUL or newline characters"
    )
    let components = raw.utf8.dropFirst()
      .split(separator: UInt8(ascii: "/"), omittingEmptySubsequences: false)
      .map { String(decoding: $0, as: UTF8.self) }
    try require(
      components.allSatisfy { !["", ".", ".."].contains($0) },
      "\(field) must be normalized, without empty, '.' or '..' components"
    )
    value = raw
    let nameParts = (components.last ?? "").split(separator: ".", omittingEmptySubsequences: false)
    fileExtension = nameParts.count > 1 ? nameParts[nameParts.count - 1].lowercased() : ""
  }

  public var description: String { value }

  public var url: URL { URL(fileURLWithPath: value, isDirectory: false) }
}
