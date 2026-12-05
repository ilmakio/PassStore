import Foundation

/// Where the app reads `VaultCapabilities`, so the item repository and the view models ask the
/// same question of the same session.
@MainActor
final class VaultFeatureGate {
    private weak var sessionManager: VaultSessionManager?

    #if DEBUG
    /// Tests only: an unlocked format 1 vault counts as format 2 here. For tests of sharing paths
    /// that a format 2 vault cannot run yet — importing a share writes a rollback copy first, and
    /// format 2 rollback copies come with vault format v2 PR 7.
    var treatsFormat1AsFormat2ForTesting = false
    #endif

    init(sessionManager: VaultSessionManager) {
        self.sessionManager = sessionManager
    }

    var capabilities: VaultCapabilities {
        guard let sessionManager else { return VaultCapabilities(format: nil, access: .readWrite) }
        let session = sessionManager.capabilities
        #if DEBUG
        if treatsFormat1AsFormat2ForTesting, session.format == .format1 {
            return VaultCapabilities(format: .format2, access: session.access)
        }
        #endif
        return session
    }
}
