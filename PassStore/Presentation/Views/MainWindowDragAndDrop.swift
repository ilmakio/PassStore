import AppKit
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Dragging items

/// The in-app half of dragging items from the list to the sidebar.
///
/// A drag's pasteboard is a system-wide one: any process can read what is written to it while
/// the drag is in flight. So nothing about the items goes there — no title, no value, no id,
/// no plain-text or file representation and no file promise. The pasteboard carries one
/// private type whose only content is a random token made for this drag. The ids stay here, in
/// this process's memory, and the sidebar looks them up only for a drag that started in this
/// process and carries that type. Dragged out to Finder, Mail or a text field, the drag has
/// nothing those apps accept, and nothing they could read is worth reading.
@MainActor
enum ItemDragSession {
    /// Not declared in Info.plist and not conforming to any public type, so no other app maps it
    /// to anything it would accept.
    nonisolated static let typeIdentifier = "app.makio.PassStore.item-drag"
    nonisolated static let pasteboardType = NSPasteboard.PasteboardType(typeIdentifier)

    private struct Session {
        let token: String
        let itemIDs: [UUID]
    }

    private static var current: Session?

    /// Starts a drag of `itemIDs` and returns what to hand the system: a provider holding only
    /// this drag's token, under the private type.
    static func itemProvider(for itemIDs: [UUID]) -> NSItemProvider {
        let token = UUID().uuidString
        current = Session(token: token, itemIDs: itemIDs)
        let payload = Data(token.utf8)
        let provider = NSItemProvider()
        provider.registerDataRepresentation(forTypeIdentifier: typeIdentifier, visibility: .all) { completion in
            completion(payload, nil)
            return nil
        }
        return provider
    }

    /// The ids of the drag in flight, when it is one of ours: started in this process (a drag
    /// from another app has no source here) and carrying the private type. A newer drag always
    /// replaces the older session, so a drag that was cancelled cannot be mistaken for this one.
    static func itemIDs(pasteboardTypes: [NSPasteboard.PasteboardType]?, hasLocalSource: Bool) -> [UUID]? {
        guard hasLocalSource, pasteboardTypes?.contains(pasteboardType) == true else { return nil }
        return current?.itemIDs
    }

    /// The ids behind a token, for the drag that made it. Nil for any other token.
    static func itemIDs(forToken token: String) -> [UUID]? {
        guard let current, current.token == token else { return nil }
        return current.itemIDs
    }

    static func end() {
        current = nil
    }
}

extension View {
    /// Lets the row be dragged onto a sidebar workspace or environment. See `ItemDragSession`
    /// for why the drag carries nothing another app could use.
    @ViewBuilder
    func itemDragSource(isEnabled: Bool, itemIDs: @escaping () -> [UUID]) -> some View {
        if isEnabled {
            onDrag { ItemDragSession.itemProvider(for: itemIDs()) }
        } else {
            self
        }
    }
}

// MARK: - Dropping files on the window

/// Files dropped anywhere in the main window that no sidebar workspace row claims: a `.env`
/// for the item list, a `.pstore` backup or a `.pshare` file for the window.
struct MainWindowFileDropDelegate: DropDelegate {
    let viewModel: VaultViewModel
    @Binding var isTargeted: Bool

    func validateDrop(info: DropInfo) -> Bool {
        viewModel.acceptsMainWindowDrops && info.hasItemsConforming(to: [.fileURL])
    }

    func dropEntered(info: DropInfo) {
        isTargeted = validateDrop(info: info)
    }

    func dropExited(info: DropInfo) {
        isTargeted = false
    }

    func dropUpdated(info: DropInfo) -> DropProposal? {
        DropProposal(operation: validateDrop(info: info) ? .copy : .forbidden)
    }

    func performDrop(info: DropInfo) -> Bool {
        isTargeted = false
        guard validateDrop(info: info) else { return false }
        let providers = info.itemProviders(for: [.fileURL])
        Task { @MainActor in
            let urls = await Self.fileURLs(from: providers)
            await viewModel.handleDroppedFiles(urls, on: .window)
        }
        return true
    }

    /// The same way the import sheets' own drop zones read a dropped file's URL.
    private static func fileURLs(from providers: [NSItemProvider]) async -> [URL] {
        var urls: [URL] = []
        for provider in providers {
            let url: URL? = await withCheckedContinuation { continuation in
                _ = provider.loadDataRepresentation(forTypeIdentifier: UTType.fileURL.identifier) { data, _ in
                    continuation.resume(returning: data.flatMap { URL(dataRepresentation: $0, relativeTo: nil) })
                }
            }
            if let url { urls.append(url) }
        }
        return urls
    }
}

/// The design system's drop-target look — the same fill and rule the import sheets' drop zones
/// use — drawn over the whole window while files are over it.
struct MainWindowDropHighlight: View {
    let isTargeted: Bool

    var body: some View {
        RoundedRectangle(cornerRadius: VaultRadius.card, style: .continuous)
            .fill(Color.vaultAccent.opacity(0.12))
            .overlay(
                RoundedRectangle(cornerRadius: VaultRadius.card, style: .continuous)
                    .strokeBorder(Color.vaultAccentStrong, lineWidth: 2)
            )
            .padding(VaultSpacing.xs)
            .opacity(isTargeted ? 1 : 0)
            .animation(.easeOut(duration: 0.12), value: isTargeted)
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
}

// MARK: - Dropping on sidebar workspace rows

extension SidebarExternalDrop {
    /// Files and dragged items on the Workspaces section's rows.
    ///
    /// - Parameter target: maps a row id (nil between rows) to where the drop lands.
    static func mainWindowDrops(
        viewModel: VaultViewModel,
        target: @escaping @MainActor (String?) -> MainWindowDropTarget
    ) -> SidebarExternalDrop {
        SidebarExternalDrop(
            acceptedTypes: [.fileURL, ItemDragSession.pasteboardType],
            validate: { info, rowID in
                guard viewModel.acceptsMainWindowDrops else { return [] }
                if let ids = draggedItemIDs(info) {
                    return viewModel.itemDropAction(for: ids, on: target(rowID)) == nil ? [] : .move
                }
                return fileURLs(info).isEmpty ? [] : .copy
            },
            perform: { info, rowID in
                guard viewModel.acceptsMainWindowDrops else { return false }
                if let ids = draggedItemIDs(info) {
                    defer { ItemDragSession.end() }
                    return viewModel.performItemDrop(ids, on: target(rowID))
                }
                let urls = fileURLs(info)
                guard !urls.isEmpty else { return false }
                let destination = target(rowID)
                Task { await viewModel.handleDroppedFiles(urls, on: destination) }
                return true
            }
        )
    }

    private static func draggedItemIDs(_ info: NSDraggingInfo) -> [UUID]? {
        ItemDragSession.itemIDs(
            pasteboardTypes: info.draggingPasteboard.types,
            hasLocalSource: info.draggingSource != nil
        )
    }

    private static func fileURLs(_ info: NSDraggingInfo) -> [URL] {
        let objects = info.draggingPasteboard.readObjects(
            forClasses: [NSURL.self],
            options: [.urlReadingFileURLsOnly: true]
        )
        return (objects as? [URL]) ?? []
    }
}
