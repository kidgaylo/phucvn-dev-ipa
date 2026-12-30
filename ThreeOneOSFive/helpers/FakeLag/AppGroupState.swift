import Darwin
import Foundation

enum AppGroupConfig {
    static let suiteName = "group.com.phucvn.3105"
    static let stateChangedNotification = "com.phucvn.fakelag.stateChanged" as CFString
    static let tunnelStatusNotification = "com.phucvn.fakelag.tunnelStatus" as CFString

    static var tunnelBundleId: String {
        if let plugInsURL = Bundle.main.builtInPlugInsURL {
            let appexURL = plugInsURL.appendingPathComponent("FakeLagTunnel.appex")
            if let extBundle = Bundle(url: appexURL),
               let bid = extBundle.bundleIdentifier,
               !bid.isEmpty {
                return bid
            }
        }
        let mainId = Bundle.main.bundleIdentifier ?? "com.apple.mobile.MobileHouseArrest"
        return "\(mainId).FakeLagTunnel"
    }

    static var defaults: UserDefaults {
        let active = ExtDiagLog.resolvedAppGroup() ?? suiteName
        return UserDefaults(suiteName: active) ?? .standard
    }

    enum Keys {
        static let isLicensed = "pkv1_is_licensed"
        static let isFreezeOn = "mode_freeze"
        static let isTelekillOn = "mode_telekill"
        static let isGhostOn = "mode_ghost"
        static let isTunnelRunning = "vpn_tunnel_running"
        static let volumeToggleEnabled = "vol_toggle_enabled"
        static let volumePreset = "vol_preset"
    }

    static var isLicensed: Bool {
        get { defaults.bool(forKey: Keys.isLicensed) }
        set {
            defaults.set(newValue, forKey: Keys.isLicensed)
            defaults.synchronize()
            DarwinNotifier.postStateChanged()
        }
    }

    static var isFreezeOn: Bool {
        get { defaults.bool(forKey: Keys.isFreezeOn) }
        set {
            defaults.set(newValue, forKey: Keys.isFreezeOn)
            defaults.synchronize()
            DarwinNotifier.postStateChanged()
        }
    }

    static var isTelekillOn: Bool {
        get { defaults.bool(forKey: Keys.isTelekillOn) }
        set {
            defaults.set(newValue, forKey: Keys.isTelekillOn)
            defaults.synchronize()
            DarwinNotifier.postStateChanged()
        }
    }

    static var isGhostOn: Bool {
        get { defaults.bool(forKey: Keys.isGhostOn) }
        set {
            defaults.set(newValue, forKey: Keys.isGhostOn)
            defaults.synchronize()
            DarwinNotifier.postStateChanged()
        }
    }

    static var isTunnelRunning: Bool {
        get { defaults.bool(forKey: Keys.isTunnelRunning) }
        set {
            defaults.set(newValue, forKey: Keys.isTunnelRunning)
            defaults.synchronize()
            DarwinNotifier.postTunnelStatusChanged()
        }
    }

    static var volumeToggleEnabled: Bool {
        get { defaults.object(forKey: Keys.volumeToggleEnabled) as? Bool ?? true }
        set {
            defaults.set(newValue, forKey: Keys.volumeToggleEnabled)
            defaults.synchronize()
        }
    }

    static var volumePreset: String {
        get { defaults.string(forKey: Keys.volumePreset) ?? "freeze_tele" }
        set {
            defaults.set(newValue, forKey: Keys.volumePreset)
            defaults.synchronize()
        }
    }

    static func disableAllModes() {
        defaults.set(false, forKey: Keys.isFreezeOn)
        defaults.set(false, forKey: Keys.isTelekillOn)
        defaults.set(false, forKey: Keys.isGhostOn)
        defaults.synchronize()
        DarwinNotifier.postStateChanged()
    }

    static func encodedStatePayload() -> Data {
        let dict: [String: Bool] = [
            "lic": isLicensed,
            "freeze": isFreezeOn,
            "tele": isTelekillOn,
            "ghost": isGhostOn
        ]
        return (try? JSONSerialization.data(withJSONObject: dict, options: [])) ?? Data()
    }
}

enum DarwinNotifier {
    static func postStateChanged() {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(AppGroupConfig.stateChangedNotification),
            nil,
            nil,
            true
        )
    }

    static func postTunnelStatusChanged() {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(AppGroupConfig.tunnelStatusNotification),
            nil,
            nil,
            true
        )
    }

    static func observe(
        name: CFString,
        observer: UnsafeRawPointer,
        callback: @escaping CFNotificationCallback
    ) {
        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            observer,
            callback,
            name,
            nil,
            .deliverImmediately
        )
    }

    static func removeObserver(_ observer: UnsafeRawPointer, name: CFString? = nil) {
        if let name = name {
            CFNotificationCenterRemoveObserver(
                CFNotificationCenterGetDarwinNotifyCenter(),
                observer,
                CFNotificationName(name),
                nil
            )
        } else {
            CFNotificationCenterRemoveEveryObserver(
                CFNotificationCenterGetDarwinNotifyCenter(),
                observer
            )
        }
    }
}

enum ExtDiagLog {
    private static let ioLock = NSRecursiveLock()
    private static var cachedGroup: String?
    private static var didResolveGroup = false

    static func resolvedAppGroup() -> String? {
        ioLock.lock()
        if didResolveGroup {
            let g = cachedGroup
            ioLock.unlock()
            return g
        }
        ioLock.unlock()

        let candidates = secTaskAppGroups() + provisionAppGroups() + [AppGroupConfig.suiteName, "group.com.phucvn.3105", "group.com.phucvn.fakelag"]
        var found: String?
        for group in candidates where !group.isEmpty {
            if let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) {
                found = group
                _ = url
                break
            }
        }

        ioLock.lock()
        cachedGroup = found
        didResolveGroup = true
        ioLock.unlock()
        return found
    }

    private static func logFileURL() -> URL? {
        guard let group = resolvedAppGroup(),
              let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
            return nil
        }
        let caches = container.appendingPathComponent("Library/Caches", isDirectory: true)
        try? FileManager.default.createDirectory(at: caches, withIntermediateDirectories: true)
        return caches.appendingPathComponent("fakelag_ext.log")
    }

    static func clear() {
        ioLock.lock()
        defer { ioLock.unlock() }
        guard let url = logFileURL() else { return }
        try? FileManager.default.removeItem(at: url)
    }

    static func append(_ line: String) {
        ioLock.lock()
        defer { ioLock.unlock() }
        guard let url = logFileURL() else { return }
        let ts = String(format: "%.2f", Date().timeIntervalSince1970)
        let entry = "[\(ts)] \(line)"
        var lines: [String] = []
        if let existing = try? String(contentsOf: url, encoding: .utf8) {
            lines = existing.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
        }
        lines.append(entry)
        if lines.count > 80 {
            lines = Array(lines.suffix(80))
        }
        let joined = lines.joined(separator: "\n") + "\n"
        try? joined.write(to: url, atomically: true, encoding: .utf8)
    }

    static func readLines() -> [String] {
        ioLock.lock()
        defer { ioLock.unlock() }
        guard let url = logFileURL(),
              let content = try? String(contentsOf: url, encoding: .utf8) else {
            return []
        }
        return content.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
    }

    private static func secTaskAppGroups() -> [String] {
        typealias SecTaskCreateFn = @convention(c) (CFAllocator?) -> UnsafeMutableRawPointer?
        typealias SecTaskCopyFn = @convention(c) (UnsafeMutableRawPointer, CFString, UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
        guard let createSym = Darwin.dlsym(nil, "SecTaskCreateFromSelf"),
              let copySym = Darwin.dlsym(nil, "SecTaskCopyValueForEntitlement") else {
            return []
        }
        let createFn = unsafeBitCast(createSym, to: SecTaskCreateFn.self)
        let copyFn = unsafeBitCast(copySym, to: SecTaskCopyFn.self)
        guard let task = createFn(kCFAllocatorDefault) else { return [] }
        defer { Unmanaged<AnyObject>.fromOpaque(task).release() }
        guard let rawVal = copyFn(task, "com.apple.security.application-groups" as CFString, nil) else {
            return []
        }
        let obj = Unmanaged<AnyObject>.fromOpaque(rawVal).takeRetainedValue()
        if let arr = obj as? [String] { return arr }
        if let str = obj as? String { return [str] }
        return []
    }

    private static func provisionAppGroups() -> [String] {
        let urls: [URL] = [
            Bundle.main.bundleURL.appendingPathComponent("embedded.mobileprovision"),
            Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("embedded.mobileprovision")
        ]
        for url in urls {
            guard let raw = try? Data(contentsOf: url),
                  let start = raw.range(of: Data("<plist".utf8)),
                  let end = raw.range(of: Data("</plist>".utf8), in: start.lowerBound..<raw.endIndex) else {
                continue
            }
            let plistData = raw[start.lowerBound..<end.upperBound]
            guard let dict = (try? PropertyListSerialization.propertyList(from: plistData, options: [], format: nil)) as? [String: Any],
                  let ent = dict["Entitlements"] as? [String: Any] else {
                continue
            }
            if let arr = ent["com.apple.security.application-groups"] as? [String] { return arr }
            if let str = ent["com.apple.security.application-groups"] as? String { return [str] }
        }
        return []
    }
}
