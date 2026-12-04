/// Environment variable names `run` will not set from the vault unless the person names them
/// with `--var NAME=REF --allow-reserved` (§4.3). Each one changes how a program, a shell or a
/// loader starts, or where it looks for code: setting it from an item would let whoever controls
/// the item run code in the command.
///
/// The single list both sides use: the app refuses these names, and the tool, which sets the
/// environment, refuses them too. A reserved name that would come from a `.env` item is refused
/// whatever the flags: what an item defines is not the person's choice of name.
public enum ReservedVariableNames {
    public static let exact: Set<String> = [
        // Search paths and the shell.
        "PATH", "IFS", "SHELL", "HOME", "TMPDIR", "ZDOTDIR", "BASH_ENV", "ENV", "PS4", "SHELLOPTS", "BASHOPTS", "PROMPT_COMMAND",
        // Language runtimes that load code named in a variable.
        "NODE_OPTIONS", "NODE_PATH", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PERL5OPT", "PERL5LIB", "PERLLIB",
        "RUBYOPT", "RUBYLIB", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
        // git and ssh, which start other programs.
        "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_EDITOR", "GIT_PAGER", "GIT_EXTERNAL_DIFF",
        "GIT_PROXY_COMMAND", "GIT_CONFIG",
    ]
    public static let prefixes: [String] = ["DYLD_", "LD_", "GIT_CONFIG_", "PASSSTORE_"]

    public static func isReserved(_ name: String) -> Bool {
        exact.contains(name) || prefixes.contains { name.hasPrefix($0) }
    }
}
