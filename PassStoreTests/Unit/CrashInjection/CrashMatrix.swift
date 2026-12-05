import Foundation
import Testing
@testable import PassStore

/// Runs an operation against a `SimulatedVaultFileSystem` once undisturbed, then once per
/// recorded step and mode, each time from the same starting state, and hands every outcome to a
/// verifier.
///
/// Modes, at step *i*: the process dies after it; the power goes after it (one outcome per state
/// the medium can be in); it fails once; the disk is full from it on; the device fails from it
/// on; directory flushes fail from it on and the power goes when the operation is over.
///
/// This is the harness later work extends: a new write sequence (key rotation, migration) gets
/// its own `operation` and `verify`; the step enumeration, the modes and the restart come from
/// here. To cover a second crash during recovery, run the recovery as an operation of its own
/// from `outcome.restarted.snapshot`. Runs are deterministic — the same operation from the same
/// state records the same steps — and the runner checks that.
///
/// The runner yields the main actor before every run of `operation` and every call to
/// `verify`. Both mostly run synchronous code (unlocks, reads, checks) on the main actor, so
/// without the yields a whole matrix, and a recovery matrix nested in a `verify`, ran as one
/// job: on a three-core CI runner every other main-actor test then waited many seconds for each
/// turn, long enough to exceed its time limit.
@MainActor
enum CrashMatrix {
    enum Mode: String, CaseIterable, CustomStringConvertible {
        case processDeath, powerLoss, failure, diskFull, ioError, directoryFlushFailure
        var description: String { rawValue }

        static let crashes: [Mode] = [.processDeath, .powerLoss]
        static let persistentFailures: [Mode] = [.diskFull, .ioError, .directoryFlushFailure]
    }

    struct Outcome: CustomStringConvertible {
        /// The disturbed step, or nil for the undisturbed run.
        let step: SimulatedVaultFileSystem.Step?
        let mode: Mode?
        /// Which of the possible power-loss states this is, when there are several.
        let variant: Int
        /// What the operation threw, if anything. After a crash this is usually `processGone`.
        let error: Error?
        /// A fresh, healthy file system holding what a relaunched process finds.
        let restarted: SimulatedVaultFileSystem

        var wasDisturbed: Bool { step != nil }
        var crashed: Bool { mode == .processDeath || mode == .powerLoss || mode == .directoryFlushFailure }
        /// True when the operation reported failure and the process lived on to act on it.
        var reportedFailure: Bool { !crashed && error != nil }

        var description: String {
            guard let step, let mode else { return "undisturbed run" }
            return variant == 0 ? "\(mode) at \(step)" : "\(mode) at \(step) (state \(variant))"
        }
    }

    /// - Returns: the steps the undisturbed run recorded, so a test can also assert the shape of
    ///   the sequence (for example that a flush precedes every rename).
    @discardableResult
    static func run(
        from initial: SimulatedVaultFileSystem.Snapshot,
        modes: [Mode] = Mode.allCases,
        operation: (SimulatedVaultFileSystem) async throws -> Void,
        verify: (Outcome) async throws -> Void
    ) async throws -> [SimulatedVaultFileSystem.Step] {
        let recording = SimulatedVaultFileSystem(initial)
        var recordedError: Error?
        await Task.yield()
        do { try await operation(recording) } catch { recordedError = error }
        await Task.yield()
        try await verify(Outcome(
            step: nil,
            mode: nil,
            variant: 0,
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
                case .diskFull: .diskFull(fromStep: step.index)
                case .ioError: .ioError(fromStep: step.index)
                case .directoryFlushFailure: .directoryFlushFailure(fromStep: step.index)
                }
                let fileSystem = SimulatedVaultFileSystem(initial, interruption: interruption)
                var thrown: Error?
                await Task.yield()
                do { try await operation(fileSystem) } catch { thrown = error }
                guard fileSystem.steps.count > step.index,
                      fileSystem.steps[step.index].name == step.name else {
                    Issue.record("Not deterministic: \(mode) run did not reach \(step) (got \(fileSystem.steps.prefix(step.index + 1).last.map(String.init(describing:)) ?? "nothing"))")
                    continue
                }
                let states = mode == .directoryFlushFailure ? fileSystem.powerLossStates : fileSystem.restartedStates
                for (variant, state) in states.enumerated() {
                    await Task.yield()
                    try await verify(Outcome(
                        step: step,
                        mode: mode,
                        variant: variant,
                        error: thrown,
                        restarted: SimulatedVaultFileSystem(state)
                    ))
                }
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
