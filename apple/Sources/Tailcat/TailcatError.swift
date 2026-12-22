/// A failure category without invitation, key, or relay details.
/// Task cancellation throws `CancellationError` instead.
public enum TailcatError: Int32, Error, Sendable {
  case invalidKey = 1
  case invalidAddress = 2
  case invalidRegion = 3
  case unsupportedHybrid = 4
  case pskRequired = 5
  case unapprovedRelay = 6
  case mapUnavailable = 7
  case relayUnavailable = 8
  case proxyUnavailable = 9
  case networkUnavailable = 10
  case tls = 11
  case discoveryFailed = 12
  case portInUse = 13
  case invalidPort = 14
  case capacity = 15
  case connectionRefused = 16
  case timedOut = 17
  case closed = 18
  case internalFailure = 20

  static func failure(_ status: Int32) -> any Error {
    if status == 19 { return CancellationError() }
    return TailcatError(rawValue: status) ?? .internalFailure
  }
}
