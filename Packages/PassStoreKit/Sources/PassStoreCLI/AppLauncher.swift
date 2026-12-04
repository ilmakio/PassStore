import Darwin
import Foundation
import PassStoreIPC

/// Finding and opening PassStore when its socket does not answer (§1.2).
///
/// The tool opens only the PassStore.app it is inside (never one found by searching), in the
/// background, and then waits up to ten seconds for the socket. A `swift build` of the tool is
/// in no bundle and opens nothing.
public enum AppLauncher {
    /// Whether a process of ours runs `…/PassStore.app/Contents/MacOS/PassStore`. Only used to
    /// choose between "not running" and "terminal access is off".
    public static func isPassStoreRunning() -> Bool {
        let capacity = 8192
        var pids = [pid_t](repeating: 0, count: capacity)
        let count = pids.withUnsafeMutableBytes { proc_listallpids($0.baseAddress, Int32($0.count)) }
        guard count > 0 else { return false }
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        for pid in pids.prefix(Int(min(count, Int32(capacity)))) where pid > 0 {
            let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
            guard length > 0 else { continue }
            let path = String(decoding: buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
            if path.hasSuffix(".app/Contents/MacOS/PassStore") { return true }
        }
        return false
    }

    /// Whether `bundle` is a PassStore.app (its Info.plist says so).
    public static func isPassStoreBundle(_ bundle: String) -> Bool {
        guard let data = FileManager.default.contents(atPath: bundle + "/Contents/Info.plist"),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else { return false }
        return plist["CFBundleIdentifier"] as? String == PassStoreSigningIdentifier.app
    }

    /// Opens `bundle` without bringing it to the front. Returns whether `open` succeeded.
    public static func open(_ bundle: String) -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        process.arguments = ["-g", bundle]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            return false
        }
        process.waitUntilExit()
        return process.terminationStatus == 0
    }
}
