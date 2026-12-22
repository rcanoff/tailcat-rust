import Darwin
import Foundation
import Tailcat

@main
struct AppleProbe {
  private struct Request: Decodable, Sendable {
    let invitation: String
    let mapURL: URL

    func open() async throws -> TailcatTunnel {
      guard mapURL.scheme == "http", mapURL.host == "127.0.0.1", mapURL.port != nil else {
        throw ProbeError.invalidInput
      }
      try TailcatClient.validate(invitation)
      let identity = try TailcatClient.makeIdentity()
      let client = try await TailcatClient.connect(
        invitation: invitation, privateKey: identity.privateKey, relayMapURL: mapURL)
      return try client.forward(port: 1234)
    }
  }

  private enum ProbeError: Error {
    case invalidInput
  }

  static func main() async {
    do {
      guard let line = readLine() else { throw ProbeError.invalidInput }
      let requests = try JSONDecoder().decode([Request].self, from: Data(line.utf8))
      guard requests.count == 2 else { throw ProbeError.invalidInput }
      async let first = requests[0].open()
      async let second = requests[1].open()
      let tunnels = try await [first, second]
      try withExtendedLifetime(tunnels) {
        var ports = try JSONEncoder().encode(tunnels.map(\.port))
        ports.append(0x0A)
        try FileHandle.standardOutput.write(contentsOf: ports)
        guard readLine() == "done" else { throw ProbeError.invalidInput }
      }
      try FileHandle.standardOutput.write(contentsOf: Data("{\"ok\":true}\n".utf8))
    } catch {
      // Decoder and transport errors may include private input.
      exit(EXIT_FAILURE)
    }
  }
}
