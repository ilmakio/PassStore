import Foundation

// MARK: - Vault format and the features that need format 2

/// The on-disk format of the open vault.
nonisolated enum VaultFileFormat: Int, Sendable {
    /// `vault.package`, which PassStore 1.x also opens and rewrites.
    case format1 = 1
    /// `vault.v2`, which PassStore 1.x does not open.
    case format2 = 2
}

/// A feature whose data PassStore 1.x would lose if it were stored in a format 1 vault.
///
/// PassStore 1.4 and earlier open a format 1 vault, drop what they do not know and rebuild the
/// rest on their next save: the `sharing` member disappears, and a Key Pair item becomes a Generic
/// Secret. So while a vault is still format 1 these features are off (vault format v2 design,
/// decision 6). Data a vault already holds stays visible.
nonisolated enum VaultFormatFeature: String, CaseIterable, Sendable {
    case sharing
    case keyPairs

    var title: String {
        switch self {
        case .sharing: "Sharing"
        case .keyPairs: "Key Pairs"
        }
    }

    /// "Key Pairs are", "Sharing is": the title reads as plural or singular.
    private var isPlural: Bool { self == .keyPairs }

    /// The verb that agrees with `title`: "is" or "are".
    var titleIs: String { isPlural ? "are" : "is" }

    /// The verb that agrees with `title`: "Needs" or "Need".
    var titleNeeds: String { isPlural ? "Need" : "Needs" }

    /// What PassStore 1.x would do to this feature's data on its next save of a format 1 vault.
    var olderVersionLoss: String {
        switch self {
        case .sharing: "delete your sharing key and contacts"
        case .keyPairs: "turn Key Pair items into Generic Secrets"
        }
    }
}

extension SecretItemType {
    /// The feature an item of this type needs. Nil for every type PassStore 1.x knows.
    nonisolated var requiredFormatFeature: VaultFormatFeature? {
        self == .keyPair ? .keyPairs : nil
    }
}

// MARK: - What the open vault allows

/// Whether a format 2 feature can be used in the open vault, and if not, why.
nonisolated enum VaultFeatureAvailability: Equatable, Sendable {
    case available
    /// The vault is still format 1.
    case needsFormatUpgrade
    /// The session may not write at all.
    case readOnly(featureName: String, minimumAppVersion: String)
    case locked
}

/// The one place that decides which format 2 features the open vault allows. Everything that
/// offers, hides or refuses one of them asks this, so the rule cannot drift between views.
nonisolated struct VaultCapabilities: Equatable, Sendable {
    /// Nil while the vault is locked.
    let format: VaultFileFormat?
    let access: VaultSessionAccess
    /// A format 1 vault can be upgraded from Settings › Data right now, so the notices say where.
    let canUpgradeFormat: Bool

    init(format: VaultFileFormat?, access: VaultSessionAccess, canUpgradeFormat: Bool = false) {
        self.format = format
        self.access = access
        self.canUpgradeFormat = canUpgradeFormat
    }

    /// No restriction at all. For code that runs without a session, such as a repository a test
    /// builds on its own memory store.
    static let unrestricted = VaultCapabilities(format: .format2, access: .readWrite)

    func availability(of feature: VaultFormatFeature) -> VaultFeatureAvailability {
        guard let format else { return .locked }
        if case let .readOnly(featureName, minimumAppVersion) = access {
            return .readOnly(featureName: featureName, minimumAppVersion: minimumAppVersion)
        }
        switch format {
        case .format1: return .needsFormatUpgrade
        case .format2: return .available
        }
    }

    func supports(_ feature: VaultFormatFeature) -> Bool {
        availability(of: feature) == .available
    }

    /// Whether a new item of `type` may be created. Types PassStore 1.x knows always may.
    func allowsCreating(_ type: SecretItemType) -> Bool {
        type.requiredFormatFeature.map(supports) ?? true
    }

    /// Throws the explanation when `feature` cannot be used.
    func require(_ feature: VaultFormatFeature) throws {
        if let error = unavailableNotice(for: feature) {
            throw error
        }
    }

    /// Why `feature` cannot be used, ready to show; nil when it can.
    func unavailableNotice(for feature: VaultFormatFeature) -> VaultFeatureUnavailableError? {
        VaultFeatureUnavailableError(feature: feature, availability: availability(of: feature), canUpgrade: canUpgradeFormat)
    }
}

/// A format 2 feature was asked for where the open vault does not allow it.
nonisolated struct VaultFeatureUnavailableError: LocalizedError, Equatable, Sendable {
    let feature: VaultFormatFeature
    let availability: VaultFeatureAvailability
    /// The upgrade is offered in Settings › Data, so the reason points there.
    let canUpgrade: Bool

    /// Nil when the feature is available: there is nothing to explain.
    init?(feature: VaultFormatFeature, availability: VaultFeatureAvailability, canUpgrade: Bool = false) {
        guard availability != .available else { return nil }
        self.feature = feature
        self.availability = availability
        self.canUpgrade = canUpgrade && availability == .needsFormatUpgrade
    }

    /// Short enough for an alert title or a note's first line. It describes the state; the reason
    /// says where to upgrade when this build can.
    var title: String {
        switch availability {
        case .needsFormatUpgrade: "\(feature.title) \(feature.titleNeeds) the New Vault Format"
        case .readOnly: "This Vault Is Read-Only"
        case .locked, .available: "Unlock the Vault"
        }
    }

    var errorDescription: String? {
        switch availability {
        case .needsFormatUpgrade:
            reason + " Until then PassStore 1.x can still open it, and would \(feature.olderVersionLoss) the next time it saved."
        case let .readOnly(featureName, minimumAppVersion):
            VaultSessionAccess.readOnlyExplanation(featureName: featureName, minimumAppVersion: minimumAppVersion)
        case .locked, .available:
            "Unlock the vault first."
        }
    }

    /// The first sentence of `errorDescription` alone, without what PassStore 1.x would lose: for
    /// a vault that holds none of that data, where the warning would describe nothing.
    var reason: String {
        switch availability {
        case .needsFormatUpgrade:
            "\(feature.title) \(feature.titleIs) available once this vault is upgraded to the PassStore 2 format."
                + (canUpgrade ? " Upgrade it in Settings › Data." : "")
        case .readOnly, .locked, .available:
            errorDescription ?? title
        }
    }
}
