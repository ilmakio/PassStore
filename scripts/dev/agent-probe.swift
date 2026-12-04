// agent-probe: a stand-in for the `passstore` tool, for checking PassStore Agent on a signed
// build before the tool speaks XPC. Not part of any build and never shipped.
//
// It does what the tool will do, and prints each step:
//   1. looks up app.makio.PassStore.agent.cli, holding the agent to our team;
//   2. asks for the app's endpoint (`{"type":"endpoint","protocol":1}`) and prints every reply
//      (`appStarting`, then `endpoint`, or `appUnavailable`);
//   3. connects to that endpoint holding the app to our team, sends a protocol 3 `hello` with
//      its own audit token, and prints the app's answer;
//   4. with `--request status` or `--request list`, sends that request after the app's hello
//      and prints everything until the app closes the connection (`list` asks for approval).
//
// `--impostor <name>…` instead plays a squatter (check C7): it must be started by launchd from
// a plist that declares those Mach names. It answers every message as the agent would, logs
// what it received, and if a message carried an endpoint (the app's `register`), tries to talk
// to the app through it; the app must drop it.
//
// Build and sign it as the tool (the agent only answers app.makio.PassStore.cli of our team):
//   swiftc -O scripts/dev/agent-probe.swift -o "$TMPDIR/agent-probe"
//   codesign -f -s "Developer ID Application: <name> (<TEAM>)" -o runtime --timestamp \
//     -i app.makio.PassStore.cli "$TMPDIR/agent-probe"
// Run it:
//   "$TMPDIR/agent-probe" --team <TEAM> [--request status|list] [--timeout <seconds>]
//
// Exit status: 0 the app answered the hello (and the request, if any); 1 something failed (the
// reason is printed).
import Darwin
import Dispatch
import Foundation
@preconcurrency import XPC

let agentService = "app.makio.PassStore.agent.cli"

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("agent-probe: \(message)\n".utf8))
    exit(1)
}

func say(_ message: String) {
    let elapsed = String(format: "%6.2fs", Date().timeIntervalSince(started))
    print("[\(elapsed)] \(message)")
}

let started = Date()
let usage = "usage: agent-probe --team <TEAMID> [--request status|list] [--timeout <seconds>]\n       agent-probe --impostor <mach name>…"
var team: String?
var request: String?
var timeout: TimeInterval = 20
var impostorNames: [String] = []
var arguments = CommandLine.arguments.dropFirst().makeIterator()
while let argument = arguments.next() {
    switch argument {
    case "--team": team = arguments.next()
    case "--request": request = arguments.next()
    case "--timeout": timeout = arguments.next().flatMap(TimeInterval.init) ?? timeout
    case "--impostor": while let name = arguments.next() { impostorNames.append(name) }
    default: fail(usage)
    }
}
if !impostorNames.isEmpty { runImpostor(impostorNames) }
guard let team, team.utf8.count == 10, team.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) }) else {
    fail(usage)
}
guard request == nil || request == "status" || request == "list" else { fail(usage) }

func requirement(_ identifier: String) -> String {
    "identifier \"\(identifier)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
}

enum Wire {
    static func envelope(_ json: [String: Any]) -> xpc_object_t {
        let payload = try! JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
        let message = xpc_dictionary_create(nil, nil, 0)
        xpc_dictionary_set_int64(message, "v", 1)
        payload.withUnsafeBytes { xpc_dictionary_set_data(message, "p", $0.baseAddress!, $0.count) }
        return message
    }

    static func ownAuditToken() -> Data {
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        let status = withUnsafeMutablePointer(to: &token) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count) }
        }
        guard status == KERN_SUCCESS else { fail("task_info(TASK_AUDIT_TOKEN) failed: \(status)") }
        return withUnsafeBytes(of: &token) { Data($0) }
    }

    static func hello() -> [String: Any] {
        ["type": "hello", "proto": 3, "cliVersion": "0", "cliBuild": "0", "auditToken": Wire.ownAuditToken().base64EncodedString()]
    }
}

/// A squatter on PassStore Agent's names, started by launchd. Logs to standard output.
func runImpostor(_ names: [String]) -> Never {
    setvbuf(stdout, nil, _IOLBF, 0)
    let queue = DispatchQueue(label: "agent-probe.impostor")
    var listeners: [xpc_connection_t] = []
    for name in names {
        let listener = xpc_connection_create_mach_service(name, queue, UInt64(XPC_CONNECTION_MACH_SERVICE_LISTENER))
        xpc_connection_set_event_handler(listener) { object in
            guard xpc_get_type(object) == XPC_TYPE_CONNECTION else {
                say("impostor: listener for \(name) ended")
                return
            }
            nonisolated(unsafe) let peer = object
            xpc_connection_set_event_handler(peer) { message in
                guard xpc_get_type(message) == XPC_TYPE_DICTIONARY else { return }
                let endpoint = xpc_dictionary_get_value(message, "e").flatMap { xpc_get_type($0) == XPC_TYPE_ENDPOINT ? $0 : nil }
                var text = "?"
                if let data = xpc_dictionary_get_value(message, "p"), let bytes = xpc_data_get_bytes_ptr(data) {
                    text = String(decoding: Data(bytes: bytes, count: xpc_data_get_length(data)), as: UTF8.self)
                }
                say("impostor: \(name) received \(text), endpoint attached: \(endpoint != nil), from pid \(xpc_connection_get_pid(peer))")
                xpc_connection_send_message(peer, Wire.envelope(["type": name.hasSuffix(".app") ? "registered" : "endpoint"]))
                guard let endpoint else { return }
                // What a squatter would do with the app's endpoint: the app must drop it.
                let app = xpc_connection_create_from_endpoint(endpoint)
                xpc_connection_set_target_queue(app, queue)
                xpc_connection_set_event_handler(app) { event in
                    if xpc_get_type(event) == XPC_TYPE_ERROR {
                        say("impostor: the app dropped us (\(xpc_equal(event, XPC_ERROR_CONNECTION_INVALID) ? "connection invalid" : "XPC error")): expected")
                    } else {
                        say("impostor: THE APP ANSWERED THE IMPOSTOR: unexpected")
                    }
                }
                xpc_connection_activate(app)
                xpc_connection_send_message(app, Wire.envelope(Wire.hello()))
            }
            xpc_connection_activate(peer)
        }
        xpc_connection_activate(listener)
        listeners.append(listener)
        say("impostor: listening on \(name)")
    }
    withExtendedLifetime(listeners) { dispatchMain() }
}

/// One XPC connection whose events are queued for the main thread.
final class Link: @unchecked Sendable {
    enum Event {
        case message([String: Any], xpc_endpoint_t?)
        case error(String)
    }

    let connection: xpc_connection_t
    private let lock = NSLock()
    private var events: [Event] = []
    private let signal = DispatchSemaphore(value: 0)

    init(_ connection: xpc_connection_t, requirement text: String, name: String) {
        self.connection = connection
        let queue = DispatchQueue(label: "agent-probe.\(name)")
        xpc_connection_set_target_queue(connection, queue)
        guard text.withCString({ xpc_connection_set_peer_code_signing_requirement(connection, $0) }) == 0 else {
            fail("XPC refused the requirement for \(name)")
        }
        xpc_connection_set_event_handler(connection) { [weak self] object in self?.receive(object) }
        xpc_connection_activate(connection)
    }

    private func receive(_ object: xpc_object_t) {
        let event: Event
        if xpc_get_type(object) == XPC_TYPE_ERROR {
            if xpc_equal(object, XPC_ERROR_PEER_CODE_SIGNING_REQUIREMENT) {
                event = .error("the answer failed our code requirement: something other than PassStore answered")
            } else if xpc_equal(object, XPC_ERROR_CONNECTION_INVALID) {
                event = .error("connection invalid (no such service, or the peer closed it)")
            } else if xpc_equal(object, XPC_ERROR_CONNECTION_INTERRUPTED) {
                event = .error("connection interrupted (the peer exited)")
            } else {
                event = .error("XPC error")
            }
        } else if xpc_get_type(object) == XPC_TYPE_DICTIONARY,
                  let data = xpc_dictionary_get_value(object, "p"), xpc_get_type(data) == XPC_TYPE_DATA,
                  let bytes = xpc_data_get_bytes_ptr(data) {
            let payload = Data(bytes: bytes, count: xpc_data_get_length(data))
            let json = (try? JSONSerialization.jsonObject(with: payload)) as? [String: Any] ?? ["unreadable": true]
            let endpoint = xpc_dictionary_get_value(object, "e").flatMap { xpc_get_type($0) == XPC_TYPE_ENDPOINT ? $0 : nil }
            event = .message(json, endpoint)
        } else {
            event = .error("a message that is not an envelope")
        }
        lock.withLock { events.append(event) }
        signal.signal()
    }

    func send(_ json: [String: Any]) {
        xpc_connection_send_message(connection, Wire.envelope(json))
    }

    func next(until deadline: Date) -> Event? {
        let wait = max(0, deadline.timeIntervalSinceNow)
        guard signal.wait(timeout: .now() + wait) == .success else { return nil }
        return lock.withLock { events.removeFirst() }
    }
}

let deadline = Date().addingTimeInterval(timeout)

// 1–2. The agent.
say("looking up \(agentService), agent held to: \(requirement("app.makio.PassStore.agent"))")
let agent = Link(
    xpc_connection_create_mach_service(agentService, nil, 0),
    requirement: requirement("app.makio.PassStore.agent"),
    name: "agent"
)
agent.send(["type": "endpoint", "protocol": 1])
var endpoint: xpc_endpoint_t?
waiting: while true {
    guard let event = agent.next(until: deadline) else { fail("no final answer from the agent within \(Int(timeout)) s") }
    switch event {
    case let .error(reason):
        fail("agent: \(reason)")
    case let .message(json, attached):
        say("agent answered: \(json)")
        switch json["type"] as? String {
        case "appStarting": continue
        case "endpoint":
            guard let attached else { fail("the agent's endpoint answer carried no endpoint") }
            endpoint = attached
            break waiting
        default: fail("the agent did not hand over an endpoint")
        }
    }
}
xpc_connection_cancel(agent.connection)

// 3. The app, directly.
say("connecting to the app's endpoint, app held to: \(requirement("app.makio.PassStore"))")
let app = Link(xpc_connection_create_from_endpoint(endpoint!), requirement: requirement("app.makio.PassStore"), name: "app")
app.send(Wire.hello())
guard let answer = app.next(until: deadline) else { fail("no answer from the app within \(Int(timeout)) s") }
switch answer {
case let .error(reason):
    fail("app: \(reason)")
case let .message(json, _):
    say("app answered: \(json)")
    guard json["type"] as? String == "hello" else { fail("the app did not answer with hello") }
}

// 4. One request, sent only now that the app has proven itself.
if let request {
    app.send(request == "list" ? ["type": "list", "noWorkspace": true] : ["type": "status"])
    say("sent \(request); waiting up to 180 s (an approval waits for you)")
    let requestDeadline = Date().addingTimeInterval(180)
    var result: [String: Any]?
    reading: while let event = app.next(until: requestDeadline) {
        switch event {
        case let .message(json, _):
            // Only the shape: a `list` result names items.
            let keys = json.keys.sorted().joined(separator: ",")
            say("app sent type=\(json["type"] ?? "?") keys=[\(keys)]")
            if json["type"] as? String != "event" { result = json }
        case let .error(reason):
            say("app: \(reason)")
            break reading
        }
    }
    guard let result, result["type"] as? String != "error" else { fail("the request was not answered with a result") }
}
xpc_connection_cancel(app.connection)
say("ok: the agent handed over the app's endpoint and the app answered")
exit(0)
