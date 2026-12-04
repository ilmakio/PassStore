import Foundation
import PassStoreIPC
import PassStoreRefs

/// §4.4: what `get` writes, and when it refuses.
public enum ValueOutput {
    /// The bytes for stdout, or a refusal.
    ///
    /// - To a terminal without `--reveal`: refused (exit 8), so a value is never shown or kept in
    ///   the scrollback by accident.
    /// - Otherwise the value's exact bytes; `--reveal` adds a newline.
    /// - `--json`: `{"ref":…,"value":…}` and a newline (the same terminal rule applies).
    public static func render(
        _ result: ValueResult,
        stdoutIsTerminal: Bool,
        reveal: Bool,
        json: Bool
    ) throws(CLIFailure) -> [UInt8] {
        if stdoutIsTerminal, !reveal {
            throw CLIFailure(
                .refusedTTY,
                "Refusing to print a value to the terminal.",
                details: ["Pipe it to another command, use 'passstore copy' to put it on the clipboard, or add --reveal to show it."]
            )
        }
        if json {
            let reference = ReferenceParser.format(.id(result.itemID, field: result.fieldKey.isEmpty ? nil : result.fieldKey)) ?? ""
            let object = ["ref": reference, "value": result.value]
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            guard let data = try? encoder.encode(object) else { throw CLIFailure(.internalError, "Could not encode JSON.") }
            return Array(data) + [0x0A]
        }
        var bytes = Array(result.value.utf8)
        if reveal { bytes.append(0x0A) }
        return bytes
    }
}

/// `list`: one line per item, or JSON.
public enum ListOutput {
    public static func render(_ result: ListResult, json: Bool, stdoutIsTerminal: Bool) throws(CLIFailure) -> String {
        if json { return try renderJSON(result) }
        let rows = result.items.map { item -> [String] in
            let fields = item.fields.map { field in
                var name = TerminalText.clean(field.key, limit: 80)
                if field.isOneTimeCode { name += " (code)" } else if field.isSensitive { name += "*" }
                return name
            }
            return [
                ReferenceParser.format(.id(item.id)) ?? item.id.uuidString,
                TerminalText.clean(item.workspace ?? "-", limit: 80),
                TerminalText.clean(item.environment ?? "-", limit: 80),
                TerminalText.clean(item.title, limit: 200) + (item.isArchived ? " (archived)" : ""),
                fields.joined(separator: ", "),
            ]
        }
        guard stdoutIsTerminal else {
            // Tab-separated for scripts. Cleaned names contain no tabs or newlines.
            return rows.map { $0.joined(separator: "\t") + "\n" }.joined()
        }
        if rows.isEmpty { return "No items.\n" }
        let header = ["REFERENCE", "WORKSPACE", "ENVIRONMENT", "ITEM", "FIELDS (* sensitive)"]
        let all = [header] + rows
        let widths = (0..<header.count - 1).map { column in all.map { $0[column].count }.max() ?? 0 }
        return all.map { row in
            row.enumerated().map { index, cell in
                index < widths.count ? cell.padding(toLength: widths[index], withPad: " ", startingAt: 0) : cell
            }.joined(separator: "  ") + "\n"
        }.joined()
    }

    struct JSONItem: Encodable {
        struct Field: Encodable {
            var key: String
            var label: String
            var sensitive: Bool
            var oneTimeCode: Bool
        }

        var ref: String
        var id: String
        var title: String
        var workspace: String?
        var environment: String?
        var archived: Bool
        var fields: [Field]
    }

    static func renderJSON(_ result: ListResult) throws(CLIFailure) -> String {
        let items = result.items.map { item in
            JSONItem(
                ref: ReferenceParser.format(.id(item.id)) ?? "",
                id: item.id.uuidString,
                title: item.title,
                workspace: item.workspace,
                environment: item.environment,
                archived: item.isArchived,
                fields: item.fields.map { .init(key: $0.key, label: $0.label, sensitive: $0.isSensitive, oneTimeCode: $0.isOneTimeCode) }
            )
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes, .prettyPrinted]
        guard let data = try? encoder.encode(items) else { throw CLIFailure(.internalError, "Could not encode JSON.") }
        return String(decoding: data, as: UTF8.self) + "\n"
    }
}

/// `scan` findings, one per line: `path:line: <what matched>`.
///
/// The app reports only where a stored secret appears, not which one: the item is the nil
/// UUID with a generic title and no field. Older answers that do name an item are shown with
/// its reference.
public enum ScanOutput {
    static let anonymousItem = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!

    public static func render(_ result: ScanResult) -> String {
        result.findings.map { finding in
            let location = "\(TerminalText.clean(finding.path, limit: 300)):\(finding.line)"
            if finding.itemID == anonymousItem || finding.fieldKey.isEmpty {
                return "\(location): \(TerminalText.clean(finding.itemTitle.isEmpty ? "a secret stored in PassStore" : finding.itemTitle, limit: 120))\n"
            }
            let reference = ReferenceParser.format(.id(finding.itemID, field: finding.fieldKey)) ?? ""
            return "\(location): value of \(TerminalText.clean(finding.itemTitle, limit: 120)) › \(TerminalText.clean(finding.fieldLabel, limit: 120)) (\(reference))\n"
        }.joined()
    }
}
