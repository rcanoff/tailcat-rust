private import CTailcat
private import Darwin
import Foundation

// The native session supports concurrent forwards. Only deinit releases its handle.
/// A session with the peer named in a Tailcat invitation.
///
/// Treat invitations and private keys as secrets. The caller owns key storage.
public final class TailcatClient: @unchecked Sendable {
  private let handle: OpaquePointer

  private init(handle: OpaquePointer) {
    self.handle = handle
  }

  deinit {
    tailcat_client_free(handle)
  }

  /// Generates a new identity. Each key contains 32 raw bytes.
  /// Share only the public key with the peer.
  public static func makeIdentity() throws -> (privateKey: Data, publicKey: Data) {
    try withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 64) { storage in
      guard let start = storage.baseAddress else { throw TailcatError.internalFailure }
      defer { _ = memset_s(start, storage.count, 0, storage.count) }
      let status = tailcat_identity(CTailcatBuffer(ptr: start, len: storage.count))
      guard status == 0 else { throw TailcatError.failure(status) }
      return (Data(bytes: start, count: 32), Data(bytes: start + 32, count: 32))
    }
  }

  /// Checks invitation syntax offline. This does not verify the peer's identity or reachability.
  public static func validate(_ invitation: String) throws {
    let status = invitation.withTailcatBytes { tailcat_validate($0) }
    guard status == 0 else { throw TailcatError.failure(status) }
  }

  /// Connects to a peer using a raw private key from ``makeIdentity()``.
  ///
  /// Pass a relay map URL only from trusted app configuration, never from the invitation.
  /// Omitting the URL selects the public relay map. Cancel the calling task to stop setup.
  /// - Throws: `CancellationError` on cancellation, or ``TailcatError`` on failure.
  public static func connect(
    invitation: String,
    privateKey: Data,
    relayMapURL: URL? = nil
  ) async throws -> TailcatClient {
    try Task.checkCancellation()
    let cancellation = try ConnectionCancellation()
    let result: Result<TailcatClient, any Error> = await withTaskCancellationHandler {
      await withCheckedContinuation { continuation in
        // The native call blocks. Keep it off the Swift cooperative executor.
        DispatchQueue.global().async {
          continuation.resume(
            returning: Result {
              try cancellation.connect(
                invitation: invitation, privateKey: privateKey, relayMapURL: relayMapURL)
            })
        }
      }
    } onCancel: {
      cancellation.cancel()
    }
    // A successful handle racing cancellation is released with the discarded result.
    try Task.checkCancellation()
    return try result.get()
  }

  /// Starts a TCP listener on `127.0.0.1` that dials the remote port for each local connection.
  ///
  /// Retain the returned tunnel while using its local port. Creating the listener does not
  /// check whether the remote service accepts connections. Other local processes can reach
  /// the listener. Protect the service with end-to-end authentication, such as mutual TLS.
  public func forward(port: UInt16) throws -> TailcatTunnel {
    var status: Int32 = 0
    guard let tunnel = tailcat_forward(handle, port, &status) else {
      throw TailcatError.failure(status)
    }
    return TailcatTunnel(handle: tunnel, client: self)
  }

  /// Schedules a network update for all active sessions. Call this when the app detects a path change.
  public static func networkChanged() {
    tailcat_network_changed()
  }

  // The worker and cancellation handler each retain this token. The native cancel operation
  // is thread-safe and can run before, during, or after the blocking call.
  private final class ConnectionCancellation: @unchecked Sendable {
    private let handle: OpaquePointer

    init() throws {
      guard let handle = tailcat_cancellation_new() else { throw TailcatError.internalFailure }
      self.handle = handle
    }

    deinit {
      tailcat_cancellation_free(handle)
    }

    func cancel() {
      withExtendedLifetime(self) { tailcat_cancel(handle) }
    }

    func connect(invitation: String, privateKey: Data, relayMapURL: URL?) throws -> TailcatClient {
      let map = relayMapURL?.absoluteString
      guard map != "" else { throw TailcatError.unapprovedRelay }
      return try privateKey.withUnsafeBytes { (key: UnsafeRawBufferPointer) in
        guard let start = key.bindMemory(to: UInt8.self).baseAddress else {
          throw TailcatError.invalidKey
        }
        let secret = CTailcatBytes(ptr: start, len: key.count)
        var status: Int32 = 0
        let client = invitation.withTailcatBytes { address in
          (map ?? "").withTailcatBytes { url in
            withExtendedLifetime(self) { tailcat_connect(address, secret, url, handle, &status) }
          }
        }
        guard let client else { throw TailcatError.failure(status) }
        return TailcatClient(handle: client)
      }
    }
  }
}

// Only the immutable port is exposed. No other task accesses the native handle after init.
/// Owns a loopback listener and keeps its session alive. Release it to stop forwarding.
public final class TailcatTunnel: @unchecked Sendable {
  /// The system-assigned local port on `127.0.0.1`, not the remote service port.
  public let port: UInt16
  private let handle: OpaquePointer
  private let client: TailcatClient

  fileprivate init(handle: OpaquePointer, client: TailcatClient) {
    self.handle = handle
    self.client = client
    port = tailcat_port(handle)
  }

  deinit {
    tailcat_tunnel_free(handle)
  }
}

extension String {
  // The terminator supplies a nonnull pointer even for an empty string. Pass an explicit
  // byte count so embedded NULs cannot silently truncate input.
  fileprivate func withTailcatBytes<T>(_ body: (CTailcatBytes) -> T) -> T {
    let count = utf8.count
    return withCString { string in
      string.withMemoryRebound(to: UInt8.self, capacity: count + 1) { pointer in
        body(CTailcatBytes(ptr: pointer, len: count))
      }
    }
  }
}
