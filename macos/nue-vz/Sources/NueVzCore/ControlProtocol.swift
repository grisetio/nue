import Foundation

public enum ControlCommand: String, CaseIterable, Sendable {
  case status
  case health
  case pause
  case resume
  case powerButton = "power-button"
  case stop
}

struct ControlRequest: Equatable, Sendable {
  static let maximumLineBytes = 65536
  static let unidentified: UInt64 = 0

  let id: UInt64
  let command: ControlCommand

  struct Rejection: Error, Equatable {
    let id: UInt64
    let reason: String
  }

  private struct Identity: Decodable {
    let id: UInt64
  }

  private struct Body: ClosedSchema {
    let id: UInt64
    let command: String

    enum CodingKeys: String, CodingKey, CaseIterable {
      case id
      case command
    }
  }

  static func parse(_ line: Data) -> Result<ControlRequest, Rejection> {
    let identity = try? JSONDecoder().decode(Identity.self, from: line)
    let id = identity?.id ?? unidentified
    do {
      let body = try StrictJSON.decode(Strict<Body>.self, from: line).value
      let known = ControlCommand.allCases.map(\.rawValue).joined(separator: ", ")
      let command = try requireValue(
        ControlCommand(rawValue: body.command),
        "unknown command '\(body.command)'; expected one of \(known)")
      return .success(ControlRequest(id: body.id, command: command))
    } catch {
      return .failure(Rejection(id: id, reason: "invalid request: \(error)"))
    }
  }
}

public struct ControlResponse: Codable, Equatable, Sendable {
  public let id: UInt64
  public let ok: Bool
  public let state: MachineState
  public let pid: Int32
  public let guestKind: GuestKind
  public let memoryMiB: Int
  public let vcpus: Int
  public let error: String?

  enum CodingKeys: String, CodingKey {
    case id
    case ok
    case state
    case pid
    case guestKind = "guest_kind"
    case memoryMiB = "memory_mib"
    case vcpus
    case error
  }

  public func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode(id, forKey: .id)
    try container.encode(ok, forKey: .ok)
    try container.encode(state, forKey: .state)
    try container.encode(pid, forKey: .pid)
    try container.encode(guestKind, forKey: .guestKind)
    try container.encode(memoryMiB, forKey: .memoryMiB)
    try container.encode(vcpus, forKey: .vcpus)
    try container.encode(error, forKey: .error)
  }
}
