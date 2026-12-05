import Foundation

/// A `UserDefaults` that keeps its values in this object only, for tests that build hundreds of
/// short-lived preference suites: a real suite goes to `cfprefsd` on every read and write, which
/// made up about a third of a crash matrix's time.
///
/// It behaves as a suite does for the calls the app makes: every value must be a property list
/// (anything else traps, as the real one rejects it), is stored as a copy and comes back as the
/// Foundation types a suite returns (an `Int` set comes back as an `NSNumber`, so `as? Int64`
/// works as it does there), and the typed getters convert as documented. Values registered with
/// `register(defaults:)` are the fallback. Nothing is shared with another instance or persisted.
final class InMemoryUserDefaults: UserDefaults, @unchecked Sendable {
    private let lock = NSLock()
    /// Each value as a one-element binary property list, so reads return fresh copies.
    private var stored: [String: Data] = [:]
    private var registered: [String: Data] = [:]
    /// Called after each value is set, with its key and encoded value: lets a test tell which
    /// step of an operation stored what.
    var didSet: ((_ key: String, _ encoded: Data) -> Void)?

    init() {
        // Never consulted: every call the app makes is answered below.
        super.init(suiteName: nil)!
    }

    /// The stored value for each of `keys` that has one, as property list data: equal data means
    /// an equal value.
    func encodedValues(for keys: [String]) -> [String: Data] {
        lock.withLock { stored.filter { keys.contains($0.key) } }
    }

    private static func encode(_ value: Any) -> Data {
        precondition(
            PropertyListSerialization.propertyList([value], isValidFor: .binary),
            "Attempt to insert non-property list object \(value)"
        )
        return try! PropertyListSerialization.data(fromPropertyList: [value], format: .binary, options: 0)
    }

    private static func decode(_ data: Data) -> Any {
        let list = try! PropertyListSerialization.propertyList(from: data, format: nil) as! [Any]
        return list[0]
    }

    override func object(forKey defaultName: String) -> Any? {
        lock.withLock { stored[defaultName] ?? registered[defaultName] }.map(Self.decode)
    }

    override func set(_ value: Any?, forKey defaultName: String) {
        guard let value else { return removeObject(forKey: defaultName) }
        let data = Self.encode(value)
        lock.withLock { stored[defaultName] = data }
        didSet?(defaultName, data)
    }

    override func removeObject(forKey defaultName: String) {
        _ = lock.withLock { stored.removeValue(forKey: defaultName) }
    }

    override func register(defaults registrationDictionary: [String: Any]) {
        let encoded = registrationDictionary.mapValues(Self.encode)
        lock.withLock { registered.merge(encoded) { $1 } }
    }

    override func dictionaryRepresentation() -> [String: Any] {
        lock.withLock { registered.merging(stored) { $1 } }.mapValues(Self.decode)
    }

    override func synchronize() -> Bool { true }

    // MARK: Typed setters, stored as the number a suite stores

    override func set(_ value: Int, forKey defaultName: String) { set(NSNumber(value: value), forKey: defaultName) }
    override func set(_ value: Float, forKey defaultName: String) { set(NSNumber(value: value), forKey: defaultName) }
    override func set(_ value: Double, forKey defaultName: String) { set(NSNumber(value: value), forKey: defaultName) }
    override func set(_ value: Bool, forKey defaultName: String) { set(NSNumber(value: value), forKey: defaultName) }
    override func set(_ url: URL?, forKey defaultName: String) { set(url?.absoluteString, forKey: defaultName) }

    // MARK: Typed getters, with the documented conversions

    override func string(forKey defaultName: String) -> String? {
        switch object(forKey: defaultName) {
        case let string as String: string
        case let number as NSNumber: number.stringValue
        default: nil
        }
    }

    override func array(forKey defaultName: String) -> [Any]? { object(forKey: defaultName) as? [Any] }
    override func dictionary(forKey defaultName: String) -> [String: Any]? { object(forKey: defaultName) as? [String: Any] }
    override func data(forKey defaultName: String) -> Data? { object(forKey: defaultName) as? Data }
    override func stringArray(forKey defaultName: String) -> [String]? { object(forKey: defaultName) as? [String] }
    override func url(forKey defaultName: String) -> URL? { string(forKey: defaultName).flatMap(URL.init(string:)) }

    override func integer(forKey defaultName: String) -> Int {
        switch object(forKey: defaultName) {
        case let number as NSNumber: number.intValue
        case let string as String: (string as NSString).integerValue
        default: 0
        }
    }

    override func float(forKey defaultName: String) -> Float { Float(double(forKey: defaultName)) }

    override func double(forKey defaultName: String) -> Double {
        switch object(forKey: defaultName) {
        case let number as NSNumber: number.doubleValue
        case let string as String: (string as NSString).doubleValue
        default: 0
        }
    }

    override func bool(forKey defaultName: String) -> Bool {
        switch object(forKey: defaultName) {
        case let number as NSNumber: number.boolValue
        case let string as String: ["yes", "true"].contains(string.lowercased()) || (string as NSString).integerValue != 0
        default: false
        }
    }
}
