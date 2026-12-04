import Foundation
import LocalAuthentication

enum ApprovalAuthenticationResult: Equatable, Sendable {
    case success
    /// The person dismissed the sheet. The prompt stays up.
    case cancelled
    case failed(String)
    /// Nothing usable: no biometrics or watch, and the password fallback is off.
    case unavailable(String)
}

/// Proves user presence for an approval (§3.1). A click alone never approves: Accessibility
/// malware can click.
@MainActor
protocol ApprovalAuthenticating: AnyObject {
    func authenticate(reason: String, allowsPasswordFallback: Bool) async -> ApprovalAuthenticationResult
    /// Ends an evaluation in progress (the prompt timed out or was voided by a lock).
    func cancel()
}

/// LocalAuthentication, as §3.1 and §3.8 specify:
///
/// - Touch ID or a paired Apple Watch (`.deviceOwnerAuthenticationWithBiometricsOrCompanion`),
///   with no fallback button on that sheet.
/// - Only when that policy cannot be evaluated at all (no sensor, lid closed, biometrics locked
///   out) and the D3 setting allows it, the Mac's login password
///   (`.deviceOwnerAuthentication`).
/// - A fresh `LAContext` per approval, invalidated afterwards, and a reuse duration of zero, so
///   unlocking the screen never approves a request silently.
/// - A change of the biometric domain state (a finger added or removed) is reported through
///   `onDomainStateChange`, which ends every approval window.
@MainActor
final class LocalAuthenticationApprovalAuthenticator: ApprovalAuthenticating {
    var onDomainStateChange: (() -> Void)?
    private var context: LAContext?
    private var lastDomainState: Data?

    func authenticate(reason: String, allowsPasswordFallback: Bool) async -> ApprovalAuthenticationResult {
        cancel()
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = ""
        self.context = context
        defer {
            context.invalidate()
            if self.context === context { self.context = nil }
        }

        let policy: LAPolicy
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometricsOrCompanion, error: nil) {
            policy = .deviceOwnerAuthenticationWithBiometricsOrCompanion
        } else if allowsPasswordFallback, context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) {
            policy = .deviceOwnerAuthentication
        } else {
            return .unavailable("Approving needs Touch ID or an Apple Watch, and the password fallback is turned off.")
        }

        let result: ApprovalAuthenticationResult = await withCheckedContinuation { continuation in
            context.evaluatePolicy(policy, localizedReason: reason) { success, error in
                if success {
                    continuation.resume(returning: .success)
                    return
                }
                switch (error as? LAError)?.code {
                case .userCancel?, .systemCancel?, .appCancel?, .userFallback?:
                    continuation.resume(returning: .cancelled)
                default:
                    continuation.resume(returning: .failed(error?.localizedDescription ?? "Authentication failed."))
                }
            }
        }
        if result == .success { noteDomainState(of: context) }
        return result
    }

    func cancel() {
        context?.invalidate()
        context = nil
    }

    private func noteDomainState(of context: LAContext) {
        let state = context.domainState.biometry.stateHash
        defer { lastDomainState = state }
        if let lastDomainState, let state, lastDomainState != state {
            onDomainStateChange?()
        }
    }
}
