import Foundation
import Testing
@testable import PassStore

/// Runs an operation against a `SimulatedVaultFileSystem` once uninterrupted, then once per
/// recorded step and interruption mode, each time from the same starting state, and hands every
/// outcome to a verifier.
///
/// This is the harness later work extends: a new write sequence (key rotation, migration) gets
/// its own `operation` and `verify`; the step enumeration, the interruption modes and the
/// restart come from here. Runs are deterministic — the same operation from the same state
/// records the same steps — and the runner checks that.
@MainActor
enum CrashMatrix {
    enum Mode: String, CaseIterable, CustomStringConvertible {
        case processDeath, powerLoss, failure
        var description: String { rawValue }
    }

    struct Outcome: CustomStringConvertible {
        /// The interrupted step, or nil for the uninterrupted run.
        let step: SimulatedVaultFileSystem.Step?
        let mode: Mode?
        /// What the operation threw, if anything. After a crash this is usually `processGone`.
        let error: Error?
        /// A fresh, uninterrupted file system holding what a relaunched process would find.
        let restarted: SimulatedVaultFileSystem

        var wasInterrupted: Bool { step != nil }
        var crashed: Bool { mode == .processDeath || mode == .powerLoss }
        /// True when the operation reported failure without the process dying: the case where
        /// callers roll their state back and disk has to agree.
        var reportedFailure: Bool { mode != .processDeath && mode != .powerLoss && error != nil }

        var description: String {
            guard let step, let mode else { return "uninterrupted run" }
            return "\(mode) at \(step)"
        }
    }

    /// - Returns: the steps the uninterrupted run recorded, so a test can also assert the shape
    ///   of the sequence (for example that a flush precedes every rename).
    @discardableResult
    static func run(
        from initial: SimulatedVaultFileSystem.Snapshot,
        modes: [Mode] = Mode.allCases,
        operation: (SimulatedVaultFileSystem) async throws -> Void,
        verify: (Outcome) async throws -> Void
    ) async throws -> [SimulatedVaultFileSystem.Step] {
        let recording = SimulatedVaultFileSystem(initial)
        var recordedError: Error?
        do { try await operation(recording) } catch { recordedError = error }
        try await verify(Outcome(
            step: nil,
            mode: nil,
            error: recordedError,
            restarted: SimulatedVaultFileSystem(recording.snapshot)
        ))

        let steps = recording.steps
        for step in steps {
            for mode in modes {
                let interruption: SimulatedVaultFileSystem.Interruption = switch mode {
                case .processDeath: .processDeath(afterStep: step.index)
                case .powerLoss: .powerLoss(afterStep: step.index)
                case .failure: .failure(atStep: step.index)
                }
                let fileSystem = SimulatedVaultFileSystem(initial, interruption: interruption)
                var thrown: Error?
                do { try await operation(fileSystem) } catch { thrown = error }
                guard fileSystem.steps.count > step.index,
                      fileSystem.steps[step.index].name == step.name else {
                    Issue.record("Not deterministic: \(mode) run did not reach \(step) (got \(fileSystem.steps.prefix(step.index + 1).last.map(String.init(describing:)) ?? "nothing"))")
                    continue
                }
                try await verify(Outcome(
                    step: step,
                    mode: mode,
                    error: thrown,
                    restarted: SimulatedVaultFileSystem(fileSystem.restartedState)
                ))
            }
        }
        return steps
    }
}

/// Reads a vault folder the way a relaunched app would, and lists what it holds.
@MainActor
enum VaultFolderInspection {
    /// Metadata and envelope a fresh store loads from `directory`, or nil when it finds no vault.
    /// Throws when it finds one it cannot read.
    static func open(
        _ directory: URL,
        in fileSystem: SimulatedVaultFileSystem
    ) throws -> (metadata: VaultMetadata, envelope: VaultEnvelope)? {
        let store = FileEncryptedVaultStore(fileSystem: fileSystem, baseDirectory: directory, managedDirectory: directory)
        guard store.hasVault() else { return nil }
        return (try store.loadMetadata(), try store.loadEnvelope())
    }

    /// Every wrapped vault key written anywhere in `directory`, temporary files included, keyed
    /// by the file it came from. Same scan as `MasterPasswordRotationTests.wrappedKeys`.
    static func wrappedKeys(
        in directory: URL,
        of fileSystem: SimulatedVaultFileSystem
    ) throws -> [(file: String, key: WrappedVaultKey)] {
        var found: [(String, WrappedVaultKey)] = []
        for (name, data) in fileSystem.files(in: directory).sorted(by: { $0.key < $1.key }) {
            guard let json = try? JSONSerialization.jsonObject(with: data) else { continue }
            for object in wrappedKeyObjects(in: json) {
                let encoded = try JSONSerialization.data(withJSONObject: object)
                found.append((name, try JSONDecoder().decode(WrappedVaultKey.self, from: encoded)))
            }
        }
        return found
    }

    private static func wrappedKeyObjects(in json: Any) -> [Any] {
        if let dictionary = json as? [String: Any] {
            var result: [Any] = []
            for (key, value) in dictionary {
                if key == "wrappedVaultKey" { result.append(value) } else {
                    result.append(contentsOf: wrappedKeyObjects(in: value))
                }
            }
            return result
        }
        if let array = json as? [Any] { return array.flatMap(wrappedKeyObjects(in:)) }
        return []
    }
}
