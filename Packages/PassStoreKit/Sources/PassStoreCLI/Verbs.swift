/// One verb: what it accepts and how it is documented. The parser, `passstore help` and the
/// shell completions all read this table, so they cannot disagree.
public struct VerbSpec: Hashable, Sendable {
    public var name: String
    public var summary: String
    public var usage: [String]
    public var options: [OptionSpec]
    public var positional: PositionalKind
    /// Paragraphs shown by `passstore help <verb>`.
    public var discussion: [String]
    public var examples: [String]
}

extension OptionSpec {
    static let workspace = OptionSpec("workspace", .value, placeholder: "NAME", "Workspace name, or - for items in no workspace.")
    static let environment = OptionSpec("env", .value, placeholder: "TITLE", "Environment title (Local, Dev, Staging, Prod or a custom one), or - for any.")
    static let item = OptionSpec("item", .value, placeholder: "TITLE", "Item title.")
    static let field = OptionSpec("field", .value, placeholder: "KEY", "Field key or label. Without it, the item's single sensitive field.")
    static let includeArchived = OptionSpec("include-archived", .flag, "Also match archived items.")
    static let json = OptionSpec("json", .flag, "Print JSON.")
}

public enum Verbs {
    public static let status = VerbSpec(
        name: "status",
        summary: "Show whether PassStore is running and locked, and both versions.",
        usage: ["passstore status"],
        options: [],
        positional: .none,
        discussion: [
            "Needs no approval and never opens PassStore. Exits 0 when PassStore answers, 7 when it is not running, its terminal access is off, or it speaks another protocol version.",
        ],
        examples: ["passstore status"]
    )

    public static let list = VerbSpec(
        name: "list",
        summary: "List items: titles, workspaces, environments and field names, never values.",
        usage: ["passstore list [--workspace NAME] [--env TITLE] [--include-archived] [--json]"],
        options: [.workspace, .environment, .includeArchived, .json],
        positional: .none,
        discussion: [
            "Needs an approval in PassStore, which can cover the next requests from this terminal for a while.",
            "Each line gives an item's ps://id/ reference, which stays valid when the item is renamed.",
        ],
        examples: [
            "passstore list --workspace api --env Prod",
            "passstore list --json | jq '.[].title'",
        ]
    )

    public static let get = VerbSpec(
        name: "get",
        summary: "Print one value.",
        usage: [
            "passstore get REF [--reveal] [--json] [--include-archived]",
            "passstore get --item TITLE [--workspace NAME] [--env TITLE] [--field KEY] [--reveal] [--json]",
        ],
        options: [
            .workspace, .environment, .item, .field,
            OptionSpec("reveal", .flag, "Allow printing to a terminal, and end the value with a newline."),
            OptionSpec("json", .flag, "Print {\"ref\": …, \"value\": …} and a newline."),
            .includeArchived,
        ],
        positional: .reference,
        discussion: [
            "Every get needs its own approval in PassStore.",
            "Without --reveal, get refuses to print to a terminal (exit 8), so a value does not end up on screen or in the scrollback by accident: pipe it, or use copy.",
            "Piped output is the value's exact bytes with no trailing newline. --reveal adds one.",
            "A one-time-code field gives the current code, never the secret behind it.",
        ],
        examples: [
            "passstore get ps://api/Prod/Stripe/secretKey | pbcopy",
            "passstore get --workspace api --env Prod --item Stripe --reveal",
            "TOKEN=$(passstore get ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301)",
        ]
    )

    public static let copy = VerbSpec(
        name: "copy",
        summary: "Copy one value to the clipboard from PassStore; the value never passes through the terminal.",
        usage: [
            "passstore copy REF [--include-archived]",
            "passstore copy --item TITLE [--workspace NAME] [--env TITLE] [--field KEY]",
        ],
        options: [.workspace, .environment, .item, .field, .includeArchived],
        positional: .reference,
        discussion: [
            "Every copy needs its own approval. PassStore copies the value and clears the clipboard after the delay set in its settings.",
        ],
        examples: ["passstore copy ps://-/-/GitHub/password"]
    )

    public static let run = VerbSpec(
        name: "run",
        summary: "Run a command with variables from the vault in its environment.",
        usage: ["passstore run [--workspace NAME] [--env TITLE] [--item TITLE]... [--var NAME=REF]... [--no-override] [--allow-reserved] [--include-archived] [--] COMMAND [ARG]..."],
        options: [
            .workspace, .environment,
            OptionSpec("item", .repeatable, placeholder: "TITLE", "Use only this .env item (repeatable)."),
            OptionSpec("var", .repeatable, placeholder: "NAME=REF", "Set NAME to the value REF names, from any kind of item (repeatable)."),
            OptionSpec("no-override", .flag, "Keep a variable's inherited value when the vault defines it too."),
            OptionSpec("allow-reserved", .flag, "Allow names such as PATH, DYLD_* and LD_*."),
            .includeArchived,
        ],
        positional: .command,
        discussion: [
            "The .env items of the selected workspace and environment (or only those named with --item) become variables, one per key. Items of any other kind are used only through --var NAME=REF, so names never collide silently. A name two .env items define is an error (exit 4).",
            "COMMAND is looked up in your PATH before PassStore is asked, and the approval shows that exact path. passstore then replaces itself with the command: same process, same terminal, and the command's exit status or signal is passstore's.",
            "Every --var NAME must come back from PassStore, or nothing runs. Without .env items selected, PassStore may send only the --var names.",
            "Reserved names are never set from a .env item. You can set one yourself with --var NAME=REF --allow-reserved. They are PATH, IFS, SHELL, HOME, TMPDIR, ZDOTDIR, BASH_ENV, ENV, PS4, SHELLOPTS, BASHOPTS, PROMPT_COMMAND, NODE_OPTIONS, NODE_PATH, PYTHONPATH, PYTHONSTARTUP, PYTHONHOME, PERL5OPT, PERL5LIB, PERLLIB, RUBYOPT, RUBYLIB, JAVA_TOOL_OPTIONS, _JAVA_OPTIONS, JDK_JAVA_OPTIONS, GIT_SSH, GIT_SSH_COMMAND, GIT_EXEC_PATH, GIT_ASKPASS, SSH_ASKPASS, GIT_EDITOR, GIT_PAGER, GIT_EXTERNAL_DIFF, GIT_PROXY_COMMAND, GIT_CONFIG, and every name starting with DYLD_, LD_, GIT_CONFIG_ or PASSSTORE_: each can make a program run code it names.",
            "Values are passed in the environment only: never in arguments, never on disk. Other processes running as you can read a process's environment, so run is not a vault-grade boundary. The same goes for the file: passstore reads its identity once, shows it in the approval, and checks the path again just before it runs it, but macOS can only run a file by path, so whoever can write the file or its directory can still swap it in the moment between that check and the start.",
            "DYLD_* variables set in your shell do not reach COMMAND: macOS removes them before passstore starts, because passstore runs with the hardened runtime.",
            "Exit codes 1–10 come from passstore only if the command never started.",
        ],
        examples: [
            "passstore run --workspace api --env Dev -- npm start",
            "passstore run --var STRIPE_KEY=ps://api/Prod/Stripe/secretKey -- ./deploy.sh",
            "passstore run --env Staging --item backend.env --no-override -- make test",
        ]
    )

    public static let scan = VerbSpec(
        name: "scan",
        summary: "Check files for values that are in the vault.",
        usage: [
            "passstore scan --staged [--strict]",
            "passstore scan PATH...",
        ],
        options: [
            OptionSpec("staged", .flag, "Check the files staged in the current git repository (what the next commit will contain)."),
            OptionSpec("strict", .flag, "With --staged: fail when the check cannot run (PassStore locked, not running, or no answer)."),
        ],
        positional: .paths,
        discussion: [
            "PassStore compares the content with the vault and answers with file, line and item, never with a value. Exit 10 when something is found.",
            "--staged reads the staged content from git's index, not the working tree. It is meant for a pre-commit hook, so it never holds a commit up: it does not open PassStore, does not wait for an unlock, and gives up 25 seconds after it starts (git and PassStore together). When the check cannot run (PassStore locked, not running, no answer, the request cancelled or refused, or an error) it warns and exits 0, and the commit goes ahead. Only a denial you give in PassStore, or a value found, stops the commit.",
            "--strict makes every one of those an error, opens PassStore if needed, and waits as long as any request.",
            "git runs with core.fsmonitor off, hooks off, no optional locks, a reduced environment and a time limit, so a repository cannot make the check run its own commands.",
            "Files over 4 MiB and binary files are skipped; one scan sends at most 32 MiB.",
        ],
        examples: [
            "passstore scan --staged",
            "passstore scan .env config/",
        ]
    )

    public static let install = VerbSpec(
        name: "install",
        summary: "Put a passstore link on your PATH that points into PassStore.app.",
        usage: ["passstore install [--dir DIRECTORY] [--force]"],
        options: [
            OptionSpec("dir", .value, placeholder: "DIRECTORY", "Create the link in this directory.", completion: .directory),
            OptionSpec("force", .flag, "Install even when PassStore.app is on a mounted volume (a disk image), where the link breaks once it is ejected."),
        ],
        positional: .none,
        discussion: [
            "Run it as the passstore inside PassStore.app. It creates DIRECTORY/passstore as a symbolic link to that tool, so updates of PassStore update the command too.",
            "Without --dir: ~/.local/bin if it is on your PATH, otherwise /usr/local/bin. When the directory is not writable, nothing is changed and the sudo commands to run yourself are printed (exit 5). They never overwrite a file: an old link into another PassStore.app gets its own rm line.",
            "An existing file that is not a link into a PassStore.app is never replaced (exit 5). PassStore.app on a mounted disk image is refused unless --force; one that is not in an Applications folder only gets a warning.",
        ],
        examples: [
            "/Applications/PassStore.app/Contents/Helpers/passstore install",
            "passstore install --dir ~/bin",
        ]
    )

    public static let uninstall = VerbSpec(
        name: "uninstall",
        summary: "Remove the passstore links that install created.",
        usage: ["passstore uninstall [--dir DIRECTORY]"],
        options: [OptionSpec("dir", .value, placeholder: "DIRECTORY", "Look only in this directory.", completion: .directory)],
        positional: .none,
        discussion: [
            "Removes passstore from ~/.local/bin and /usr/local/bin (or DIRECTORY) only when it is a symbolic link into a PassStore.app. Anything else is left alone. When a directory is not writable, the sudo command is printed instead (exit 5).",
        ],
        examples: ["passstore uninstall"]
    )

    public static let completions = VerbSpec(
        name: "completions",
        summary: "Print a shell completion script.",
        usage: ["passstore completions zsh|bash|fish"],
        options: [],
        positional: .shell,
        discussion: [
            "zsh: passstore completions zsh > \"${fpath[1]}/_passstore\"",
            "bash: passstore completions bash > ~/.local/share/bash-completion/completions/passstore",
            "fish: passstore completions fish > ~/.config/fish/completions/passstore.fish",
        ],
        examples: ["passstore completions zsh"]
    )

    public static let help = VerbSpec(
        name: "help",
        summary: "Show help for a command or topic.",
        usage: ["passstore help [COMMAND | references | exit-codes]"],
        options: [],
        positional: .topic,
        discussion: [],
        examples: ["passstore help run", "passstore help references"]
    )

    /// In the order `help` lists them.
    public static let all: [VerbSpec] = [status, list, get, copy, run, scan, install, uninstall, completions, help]

    public static func named(_ name: String) -> VerbSpec? {
        all.first { $0.name == name }
    }

    /// Help topics that are not verbs.
    public static let topics = ["references", "exit-codes"]
}
