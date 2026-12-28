import Foundation

public enum Diagnostics {
  private struct Report: Encodable {
    let ok = false
    let error: String
  }

  public static func fail(_ message: String) {
    write((try? JSONLine.encode(Report(error: message))) ?? Data("\(message)\n".utf8))
  }

  public static func note(_ message: String) {
    write(Data("nue-vz: \(message)\n".utf8))
  }

  private static func write(_ line: Data) {
    try? FileHandle.standardError.write(contentsOf: line)
  }
}
