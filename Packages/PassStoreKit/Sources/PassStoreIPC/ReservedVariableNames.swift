/// Environment variable names `run` will not set from the vault unless the person names them
/// with `--var NAME=REF --allow-reserved` (§4.3). Each one changes how a program, a shell or a
/// loader starts, or where it looks for code: setting it from an item would let whoever controls
/// the item run code in the command.
///
/// The single list both sides use: the app refuses these names, and the tool, which sets the
/// environment, refuses them too. A reserved name that would come from a `.env` item is refused
/// whatever the flags: what an item defines is not the person's choice of name.
public enum ReservedVariableNames {
    /// The exact names, in the order the help lists them.
    public static let listed: [String] = [
        // Search paths and the shell.
        "PATH", "IFS", "SHELL", "HOME", "TMPDIR", "ZDOTDIR", "BASH_ENV", "ENV", "PS4", "SHELLOPTS", "BASHOPTS", "PROMPT_COMMAND",
        // Language runtimes that load code named in a variable.
        "NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONBREAKPOINT",
        "PYTHONINSPECT", "PYTHONWARNINGS", "PERL5OPT", "PERL5LIB", "PERLLIB", "PERL5DB", "RUBYOPT", "RUBYLIB", "LUA_INIT",
        "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH", "DOTNET_STARTUP_HOOKS",
        // Programs other programs start for you.
        "EDITOR", "VISUAL", "PAGER", "LESSOPEN", "BROWSER",
        // git and ssh, which start other programs or read configuration named here.
        "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_EDITOR", "GIT_PAGER", "GIT_EXTERNAL_DIFF",
        "GIT_PROXY_COMMAND", "GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_DIR", "GIT_TEMPLATE_DIR", "SSH_AUTH_SOCK",
        // Where network traffic goes, and which certificates it trusts.
        "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY",
        "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR",
    ]
    public static let exact: Set<String> = Set(listed)
    public static let prefixes: [String] = ["DYLD_", "LD_", "GIT_CONFIG_", "PASSSTORE_"]

    /// The list as the help prints it.
    public static var helpText: String {
        let prefixList = prefixes.dropLast().joined(separator: ", ") + " or " + (prefixes.last ?? "")
        return listed.joined(separator: ", ") + ", and every name starting with " + prefixList
    }

    public static func isReserved(_ name: String) -> Bool {
        exact.contains(name) || prefixes.contains { name.hasPrefix($0) }
    }
}
