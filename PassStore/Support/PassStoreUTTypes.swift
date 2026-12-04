import UniformTypeIdentifiers

extension UTType {
    /// Encrypted PassStore backup (`.pstore`). On disk the envelope is JSON; the extension marks the proprietary backup format.
    static var passStoreBackup: UTType {
        UTType(exportedAs: "app.makio.PassStore.pstore", conformingTo: .json)
    }

    /// Secrets sealed for one recipient (`.pshare`). Binary; see `SealedShareFormat`.
    static var passStoreShare: UTType {
        UTType(exportedAs: "app.makio.PassStore.pshare", conformingTo: .data)
    }

    /// A sharing public key (`.pspub`): the same `passstore-pk1:` text "Copy Public Key" copies.
    static var passStoreSharingKey: UTType {
        UTType(exportedAs: "app.makio.PassStore.pspub", conformingTo: .utf8PlainText)
    }
}
