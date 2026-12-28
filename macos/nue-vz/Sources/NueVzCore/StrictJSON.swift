import Foundation

protocol ClosedSchema: Decodable {
  associatedtype CodingKeys: CodingKey & CaseIterable
}

struct Strict<Value: ClosedSchema>: Decodable {
  let value: Value

  private struct AnyKey: CodingKey {
    let stringValue: String
    let intValue: Int?

    init(stringValue: String) {
      self.stringValue = stringValue
      self.intValue = nil
    }

    init(intValue: Int) {
      self.stringValue = String(intValue)
      self.intValue = intValue
    }
  }

  init(from decoder: any Decoder) throws {
    let known = Set(Value.CodingKeys.allCases.map(\.stringValue))
    let present = try decoder.container(keyedBy: AnyKey.self).allKeys.map(\.stringValue)
    let unknown = present.filter { !known.contains($0) }.sorted()
    let scope = decoder.codingPath.map { $0.stringValue + "." }.joined()
    try require(
      unknown.isEmpty,
      "unknown field '\(unknown.map { scope + $0 }.joined(separator: "', '"))'"
    )
    value = try Value(from: decoder)
  }
}

enum StrictJSON {
  static func decode<Value: Decodable>(_ type: Value.Type, from data: Data) throws -> Value {
    do {
      return try JSONDecoder().decode(type, from: data)
    } catch let error as DecodingError {
      throw Failure(decoding: error)
    }
  }
}

public enum JSONLine {
  public static func encode(_ value: some Encodable) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    var line = try encoder.encode(value)
    line.append(UInt8(ascii: "\n"))
    return line
  }
}
