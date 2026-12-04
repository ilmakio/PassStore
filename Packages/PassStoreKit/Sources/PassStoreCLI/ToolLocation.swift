import Darwin
import Foundation
import PassStoreIPC

/// Where this copy of the tool is, and the PassStore.app around it, if any.
public struct ToolLocation: Hashable, Sendable {
    /// The executable's real path (symlinks resolved): a `passstore` link on the PATH leads here.
    public var executablePath: String

    public init(executablePath: String) {
        self.executablePath = executablePath
    }

    /// `…/X.app` when the tool is `…/X.app/Contents/Helpers/passstore`.
    public var enclosingAppBundle: String? {
        Self.appBundle(containingTool: executablePath)
    }

    public static func appBundle(containingTool path: String) -> String? {
        let suffix = "/Contents/Helpers/passstore"
        guard path.hasSuffix(suffix) else { return nil }
        let bundle = String(path.dropLast(suffix.count))
        guard bundle.hasSuffix(".app"), bundle.count > ".app".count + 1 else { return nil }
        return bundle
    }

    /// This process.
    public static func current() -> ToolLocation {
        var size: UInt32 = 0
        _ = _NSGetExecutablePath(nil, &size)
        var buffer = [CChar](repeating: 0, count: Int(size) + 1)
        guard _NSGetExecutablePath(&buffer, &size) == 0 else {
            return ToolLocation(executablePath: CommandLine.arguments.first ?? "passstore")
        }
        let path = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        guard let resolved = realpath(path, nil) else { return ToolLocation(executablePath: path) }
        defer { free(resolved) }
        return ToolLocation(executablePath: String(cString: resolved))
    }
}

/// The version this tool reports in its `hello` and `--version`.
///
/// The tool ships inside PassStore.app and is built from the same commit, so it reports the
/// version of the bundle it is in. Outside a bundle (a `swift build` of the package) it falls
/// back to its own embedded Info.plist, then to a development marker.
public enum BuildInfo {
    public static func identity(for location: ToolLocation) -> BuildIdentity {
        if let bundle = location.enclosingAppBundle,
           let identity = identity(fromInfoPlistAt: bundle + "/Contents/Info.plist") {
            return identity
        }
        if let info = Bundle.main.infoDictionary, let identity = identity(from: info) {
            return identity
        }
        return BuildIdentity(version: "0.0.0-dev", build: "0")
    }

    static func identity(fromInfoPlistAt path: String) -> BuildIdentity? {
        guard let data = FileManager.default.contents(atPath: path),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else { return nil }
        return identity(from: plist)
    }

    static func identity(from info: [String: Any]) -> BuildIdentity? {
        guard let version = clean(info["CFBundleShortVersionString"] as? String) else { return nil }
        return BuildIdentity(version: version, build: clean(info["CFBundleVersion"] as? String) ?? "0")
    }

    /// The handshake accepts 1–64 bytes without control characters.
    private static func clean(_ value: String?) -> String? {
        guard let value else { return nil }
        let cleaned = String(value.unicodeScalars.filter { $0.properties.generalCategory != .control }.prefix(64))
        guard !cleaned.isEmpty, cleaned.utf8.count <= 64 else { return nil }
        return cleaned
    }

    /// `true` in builds that honour the `PASSSTORE_DEV_*` variables.
    public static var isDevelopmentBuild: Bool {
        #if DEBUG
        true
        #else
        false
        #endif
    }
}
