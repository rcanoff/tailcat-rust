import Darwin
import Foundation
import Tailcat

@main
struct AppleProbe {
  private struct Request: Decodable, Sendable {
    let invitation: String
    let mapURL: URL

    func open(privateKey: Data) async throws -> TailcatTunnel {
      guard mapURL.scheme == "http", mapURL.host == "127.0.0.1", mapURL.port != nil else {
        throw ProbeError.invalidInput
      }
      try TailcatClient.validate(invitation)
      let client = try await TailcatClient.connect(
        invitation: invitation, privateKey: privateKey, relayMapURL: mapURL)
      return try client.forward(port: 1234)
    }
  }

  private enum ProbeError: Error {
    case invalidInput
  }

  private static func expose(_ tunnels: [TailcatTunnel], until command: String) throws {
    try withExtendedLifetime(tunnels) {
      var ports = try JSONEncoder().encode(tunnels.map(\.port))
      ports.append(0x0A)
      try FileHandle.standardOutput.write(contentsOf: ports)
      guard readLine() == command else { throw ProbeError.invalidInput }
    }
  }

  static func main() async {
    do {
      guard let line = readLine() else { throw ProbeError.invalidInput }
      let requests = try JSONDecoder().decode([Request].self, from: Data(line.utf8))
      switch requests.count {
      case 1:
        let key = try TailcatClient.makeIdentity().privateKey
        while true {
          let command = readLine()
          if command == "done" { break }
          guard command == "open" else { throw ProbeError.invalidInput }
          let tunnel = try await requests[0].open(privateKey: key)
          try expose([tunnel], until: "drop")
        }
      case 2:
        async let first = requests[0].open(privateKey: TailcatClient.makeIdentity().privateKey)
        async let second = requests[1].open(privateKey: TailcatClient.makeIdentity().privateKey)
        try await expose([first, second], until: "done")
      default:
        throw ProbeError.invalidInput
      }
      try FileHandle.standardOutput.write(contentsOf: Data("{\"ok\":true}\n".utf8))
    } catch {
      // Decoder and transport errors may include private input.
      exit(EXIT_FAILURE)
    }
  }
}
