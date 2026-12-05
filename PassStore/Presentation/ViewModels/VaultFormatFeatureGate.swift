import Foundation

/// The templates of one format 2 feature the open vault does not allow, with the reason, for the
/// item-type menu to list as unavailable instead of hiding them without a word.
struct UnavailableTemplateGroup: Identifiable {
    let notice: VaultFeatureUnavailableError
    let templates: [SecretFieldTemplateEntity]

    var id: String { notice.feature.rawValue }
}

/// Every entry point of a format 2 feature asks these, never the session or the format itself:
/// the rule lives in `VaultCapabilities`.
extension VaultViewModel {
    var capabilities: VaultCapabilities { container.featureGate.capabilities }

    func supports(_ feature: VaultFormatFeature) -> Bool {
        capabilities.supports(feature)
    }

    /// True when `feature` can be used. Otherwise shows why, unless the vault is simply locked,
    /// and returns false.
    @discardableResult
    func requireFeature(_ feature: VaultFormatFeature) -> Bool {
        guard let notice = capabilities.unavailableNotice(for: feature) else { return true }
        if notice.availability != .locked {
            presentFailure(notice.title, message: notice.errorDescription ?? "")
        }
        return false
    }

    /// Whether the item-type menu may switch `draft` to `type`. An item that already has a format
    /// 2 type keeps it, so editing one never forces a type change.
    func canChooseItemType(_ type: SecretItemType, for draft: SecretItemDraft) -> Bool {
        if capabilities.allowsCreating(type) { return true }
        guard let id = draft.id, let existing = item(withID: id) else { return false }
        return existing.type == type
    }

    /// The templates in `templates` that the item-type menu offers for `draft`.
    func offeredTemplates(_ templates: [SecretFieldTemplateEntity], for draft: SecretItemDraft) -> [SecretFieldTemplateEntity] {
        templates.filter { canChooseItemType($0.itemType, for: draft) }
    }

    /// The templates the menu does not offer for `draft`, grouped by the feature they need.
    func unavailableTemplateGroups(for draft: SecretItemDraft) -> [UnavailableTemplateGroup] {
        let held = templates.filter { !canChooseItemType($0.itemType, for: draft) }
        return VaultFormatFeature.allCases.compactMap { feature in
            let group = held.filter { $0.itemType.requiredFormatFeature == feature }
            guard !group.isEmpty, let notice = capabilities.unavailableNotice(for: feature) else { return nil }
            return UnavailableTemplateGroup(notice: notice, templates: group)
        }
    }

    /// The item types a custom template may be set to. A saved template keeps the type it has.
    func selectableTemplateItemTypes(for draft: TemplateDraft) -> [SecretItemType] {
        let savedType = draft.id.flatMap { id in templates.first { $0.id == id } }?.itemType
        return SecretItemType.allCases.filter { capabilities.allowsCreating($0) || $0 == savedType }
    }
}
