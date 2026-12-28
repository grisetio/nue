import Foundation

public struct MACAddress: Hashable, Sendable, CustomStringConvertible {
  public let description: String

  public init(_ raw: String) throws {
    let octets = raw.split(separator: ":", omittingEmptySubsequences: false).map { octet in
      octet.utf8.count == 2 && octet.allSatisfy(\.isHexDigit) ? UInt8(octet, radix: 16) : nil
    }
    let values = octets.compactMap { $0 }
    try require(
      octets.count == 6 && values.count == 6,
      "network.mac_address must have the form xx:xx:xx:xx:xx:xx"
    )
    try require(
      values[0] & 1 == 0 && values.contains { $0 != 0 },
      "network.mac_address must be a unicast address"
    )
    description = raw.lowercased()
  }
}
