import SwiftUI
import UniformTypeIdentifiers

/// The bytes of a `.pshare` share or a `.pspub` public key, for `fileExporter`.
struct SharingFileDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.passStoreShare, .passStoreSharingKey] }

    var data: Data

    init(data: Data) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        guard let data = configuration.file.regularFileContents else {
            throw CocoaError(.fileReadCorruptFile)
        }
        self.data = data
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

/// A fingerprint as two rows of four groups, large enough to read out loud.
struct SharingFingerprintView: View {
    let groups: [String]
    var font: Font = .system(.title3, design: .monospaced).weight(.semibold)

    var body: some View {
        let rows = stride(from: 0, to: groups.count, by: 4).map { Array(groups[$0..<min($0 + 4, groups.count)]) }
        VStack(alignment: .leading, spacing: VaultSpacing.xs) {
            ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                HStack(spacing: VaultSpacing.m) {
                    ForEach(Array(row.enumerated()), id: \.offset) { _, group in
                        Text(group)
                    }
                }
            }
        }
        .font(font)
        .textSelection(.enabled)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Fingerprint \(groups.joined(separator: " "))")
    }
}

/// "Verified" or "Not verified", the same way everywhere a contact appears.
struct SharingVerificationBadge: View {
    let isVerified: Bool

    var body: some View {
        VaultChip(
            title: isVerified ? "Verified" : "Not verified",
            systemImage: isVerified ? "checkmark.seal.fill" : "exclamationmark.triangle",
            color: isVerified ? .green : .orange
        )
    }
}
