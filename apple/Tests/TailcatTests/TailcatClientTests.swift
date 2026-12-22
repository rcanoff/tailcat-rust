import CryptoKit
import Foundation
import Tailcat
import Testing

struct TailcatClientTests {
  @Test func identityMatchesCryptoKit() throws {
    let identity = try TailcatClient.makeIdentity()
    let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: identity.privateKey)
    #expect(key.publicKey.rawRepresentation == identity.publicKey)
  }

  @Test(arguments: ["", "not an invitation", "\0", "\u{fffd}"])
  func rejectsMalformedInvitations(_ invitation: String) {
    #expect(throws: TailcatError.invalidAddress) {
      try TailcatClient.validate(invitation)
    }
  }

  @Test(arguments: [0, 31, 33])
  func rejectsWrongKeySizeBeforeParsingInvitation(_ count: Int) async {
    await #expect(throws: TailcatError.invalidKey) {
      _ = try await TailcatClient.connect(invitation: "", privateKey: Data(count: count))
    }
  }

  @Test func malformedInvitationFailsDuringConnect() async throws {
    let identity = try TailcatClient.makeIdentity()
    await #expect(throws: TailcatError.invalidAddress) {
      _ = try await TailcatClient.connect(invitation: "", privateKey: identity.privateKey)
    }
  }

  @Test func cancellationTakesPrecedenceOverInputErrors() async {
    let attempt = Task {
      withUnsafeCurrentTask { $0?.cancel() }
      return try await TailcatClient.connect(invitation: "", privateKey: Data())
    }
    await #expect(throws: CancellationError.self) {
      _ = try await attempt.value
    }
  }
}
