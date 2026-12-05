import Foundation
import Security
import Testing
@testable import PassStore

/// A build without Keychain access (unsigned or ad-hoc) gets `errSecMissingEntitlement` for
/// every Keychain call. Touch ID then reports that once, plainly, instead of a removal failure.
struct KeychainEntitlementErrorTests {
    @Test func missingEntitlementIsRecognised() {
        let error: Error = VaultKeyStoreError.unexpectedStatus(errSecMissingEntitlement)
        #expect(error.isMissingKeychainEntitlement)
    }

    @Test func otherKeychainFailuresAreNot() {
        let errors: [Error] = [
            VaultKeyStoreError.unexpectedStatus(errSecInteractionNotAllowed),
            VaultKeyStoreError.itemNotFound,
            VaultKeyStoreError.invalidData,
            CocoaError(.fileReadUnknown),
        ]
        for error in errors {
            #expect(!error.isMissingKeychainEntitlement)
        }
    }

    @Test func theMessageSaysItOnce() {
        let message = VaultSessionManager.touchIDUnavailableInThisBuildMessage
        #expect(message.contains("not available in this build"))
        #expect(!message.contains("could not be removed"))
    }
}
