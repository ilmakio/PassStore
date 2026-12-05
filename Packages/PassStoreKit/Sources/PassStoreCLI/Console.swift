import Darwin

/// Text that came from the app or the vault (titles, messages) and is about to be shown on a
/// terminal. Control and format characters (escape sequences, bidirectional overrides) are
/// replaced, so a name cannot rewrite the screen or disguise what it says.
public enum TerminalText {
    public static func clean(_ text: String, limit: Int = 4096) -> String {
        var output = ""
        var count = 0
        for scalar in text.unicodeScalars {
            if count == limit {
                output += "…"
                break
            }
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .unassigned:
                output.unicodeScalars.append("\u{FFFD}")
            default:
                output.unicodeScalars.append(scalar)
            }
            count += 1
        }
        return output
    }
}

/// Where output goes. The real one writes to file descriptors 1 and 2; tests use `Capture`.
public protocol OutputSink: AnyObject {
    func write(_ bytes: [UInt8])
}

public final class FileDescriptorSink: OutputSink {
    public let descriptor: Int32
    /// Set when a write failed (closed pipe, full disk). The tool then exits non-zero.
    public private(set) var failed = false

    public init(_ descriptor: Int32) {
        self.descriptor = descriptor
    }

    public func write(_ bytes: [UInt8]) {
        var offset = 0
        while offset < bytes.count {
            let written = bytes.withUnsafeBytes { Darwin.write(descriptor, $0.baseAddress! + offset, $0.count - offset) }
            if written < 0 {
                if errno == EINTR { continue }
                failed = true
                return
            }
            offset += written
        }
    }
}

/// Collects output in memory.
public final class Capture: OutputSink {
    public private(set) var bytes: [UInt8] = []
    public init() {}
    public func write(_ bytes: [UInt8]) { self.bytes += bytes }
    public var text: String { String(decoding: bytes, as: UTF8.self) }
}

/// The tool's view of its standard streams.
public final class Console {
    public let out: any OutputSink
    public let err: any OutputSink
    public let stdoutIsTerminal: Bool
    public let stderrIsTerminal: Bool

    public init(out: any OutputSink, err: any OutputSink, stdoutIsTerminal: Bool, stderrIsTerminal: Bool) {
        self.out = out
        self.err = err
        self.stdoutIsTerminal = stdoutIsTerminal
        self.stderrIsTerminal = stderrIsTerminal
    }

    public static func standard() -> Console {
        Console(out: FileDescriptorSink(1), err: FileDescriptorSink(2), stdoutIsTerminal: isatty(1) == 1, stderrIsTerminal: isatty(2) == 1)
    }

    public func print(_ line: String) {
        out.write(Array((line + "\n").utf8))
    }

    public func error(_ line: String) {
        err.write(Array((line + "\n").utf8))
    }

    public func warning(_ line: String) {
        error("passstore: warning: \(line)")
    }

    /// Progress for a person watching: only when stderr is a terminal.
    public func progress(_ line: String) {
        if stderrIsTerminal { error(line) }
    }

    public func report(_ failure: CLIFailure) {
        for line in failure.lines { error(line) }
    }
}
