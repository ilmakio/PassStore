import Foundation

/// Settings that exist only in DEBUG builds of the tool (`swift build`, Xcode Debug), for local
/// development against an unsigned app and for the integration tests. A release build ignores
/// every one of them: it always uses the app's real socket and always verifies the app's
/// signature.
///
/// | Variable | Effect |
/// |---|---|
/// | `PASSSTORE_DEV_SOCKET_DIR` | Connect to `<dir>/cli.sock` instead of the app container's socket, and never open the app. |
/// | `PASSSTORE_DEV_APP_CDHASH` | When this tool is unsigned: accept the app whose code directory hash is this (40 hex digits), or `bundle` for the PassStore.app around this tool. A signed tool ignores it. |
/// | `PASSSTORE_DEV_REPLY_TIMEOUT` | Seconds to wait for the app's answer after a request (default 300). |
/// | `PASSSTORE_DEV_SYSTEM_BIN_DIR` | Stands in for `/usr/local/bin` in `install` and `uninstall`. |
public struct DevelopmentOverrides: Hashable, Sendable {
    public var socketDirectory: String?
    public var appCDHash: String?
    public var replyTimeout: TimeInterval?
    public var systemBinDirectory: String?

    public init(socketDirectory: String? = nil, appCDHash: String? = nil, replyTimeout: TimeInterval? = nil, systemBinDirectory: String? = nil) {
        self.socketDirectory = socketDirectory
        self.appCDHash = appCDHash
        self.replyTimeout = replyTimeout
        self.systemBinDirectory = systemBinDirectory
    }

    public static let none = DevelopmentOverrides()

    public static func from(environment: [String: String]) -> DevelopmentOverrides {
        #if DEBUG
        func value(_ name: String) -> String? {
            guard let value = environment[name], !value.isEmpty else { return nil }
            return value
        }
        return DevelopmentOverrides(
            socketDirectory: value("PASSSTORE_DEV_SOCKET_DIR"),
            appCDHash: value("PASSSTORE_DEV_APP_CDHASH"),
            replyTimeout: value("PASSSTORE_DEV_REPLY_TIMEOUT").flatMap(TimeInterval.init).flatMap { $0 > 0 ? $0 : nil },
            systemBinDirectory: value("PASSSTORE_DEV_SYSTEM_BIN_DIR")
        )
        #else
        return .none
        #endif
    }
}
