import PassStoreIPC

/// `passstore help`: the tool's documentation.
public enum HelpText {
    public static func overview() -> String {
        let width = Verbs.all.map(\.name.count).max() ?? 0
        var lines = [
            "passstore: use PassStore's vault from the terminal. Every request is approved in PassStore.",
            "",
            "Usage: passstore COMMAND [OPTIONS]",
            "",
            "Commands:",
        ]
        for verb in Verbs.all {
            lines.append("  " + verb.name.padding(toLength: width, withPad: " ", startingAt: 0) + "  " + verb.summary)
        }
        lines += [
            "",
            "Options:",
            "  --version   Print the version.",
            "  -h, --help  Show help (also after a command).",
            "",
            "Run 'passstore help COMMAND' for a command, 'passstore help references' for how to name",
            "an item, and 'passstore help exit-codes' for exit statuses.",
        ]
        return lines.joined(separator: "\n") + "\n"
    }

    public static func text(for topic: String) -> String? {
        switch topic {
        case "references": return references
        case "exit-codes": return exitCodes
        default: return Verbs.named(topic).map(verb)
        }
    }

    public static func verb(_ spec: VerbSpec) -> String {
        var lines = [spec.summary, "", "Usage:"]
        lines += spec.usage.map { "  " + $0 }
        if !spec.options.isEmpty {
            lines += ["", "Options:"]
            let width = spec.options.map(\.synopsis.count).max() ?? 0
            for option in spec.options {
                lines.append("  " + option.synopsis.padding(toLength: width, withPad: " ", startingAt: 0) + "  " + option.summary)
            }
        }
        if spec.positional == .reference {
            lines += ["", "REF is a ps:// reference; see 'passstore help references'."]
        }
        for paragraph in spec.discussion {
            lines += [""] + wrap(paragraph, width: 92)
        }
        if !spec.examples.isEmpty {
            lines += ["", "Examples:"]
            lines += spec.examples.map { "  " + $0 }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    static let references = """
    References name an item, and optionally one of its fields:

      ps://WORKSPACE/ENVIRONMENT/ITEM[/FIELD]
      ps://id/UUID[/FIELD]

      WORKSPACE    a workspace name, or - for items in no workspace
      ENVIRONMENT  an environment title (Local, Dev, Staging, Prod or a custom one), or - for any
      ITEM, FIELD  an item title; a field key or label

    Names match case-insensitively, ignoring surrounding spaces. Encode / as %2F and % as %25
    inside a name. A reference that matches more than one item fails with exit 4 and lists each
    match as ps://id/UUID, which keeps working when the item is renamed. Without FIELD, the
    item's single sensitive field is used. Archived and deleted items are not matched unless
    --include-archived is given (deleted items never are).

    The flags --workspace, --env, --item and --field say the same thing without encoding.
    Names are resolved by PassStore, never by passstore.

    Examples:
      ps://api/Prod/Stripe/secretKey
      ps://-/-/GitHub/password
      ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/totp

    """

    static var exitCodes: String {
        let rows: [(ExitCode, String)] = [
            (.success, "success"),
            (.internalError, "internal error"),
            (.usage, "usage error or malformed reference"),
            (.notFound, "not found"),
            (.ambiguous, "ambiguous: the candidates are printed on stderr"),
            (.denied, "denied (in PassStore, by policy, remote session, rate limit, no answer); install/uninstall: not permitted"),
            (.lockedTimeout, "PassStore stayed locked"),
            (.appUnavailable, "PassStore is not running, its terminal access is off, or its version does not match"),
            (.refusedTTY, "get refused to print a value to a terminal (add --reveal)"),
            (.secretsFound, "scan found vault values"),
        ]
        var lines = ["Exit statuses:", ""]
        for (code, meaning) in rows {
            lines.append("  " + String(code.rawValue).padding(toLength: 3, withPad: " ", startingAt: 0) + " " + meaning)
        }
        lines += ["", "For run, these apply only if the command never started; after that, the command's own status is passstore's."]
        return lines.joined(separator: "\n") + "\n"
    }

    static func wrap(_ paragraph: String, width: Int) -> [String] {
        var lines: [String] = []
        var line = ""
        for word in paragraph.split(separator: " ", omittingEmptySubsequences: true) {
            if line.isEmpty {
                line = String(word)
            } else if line.count + 1 + word.count > width {
                lines.append(line)
                line = String(word)
            } else {
                line += " " + word
            }
        }
        if !line.isEmpty { lines.append(line) }
        return lines
    }
}
