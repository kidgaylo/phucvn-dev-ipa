import Darwin
import Foundation

enum FakeLagButtonAction: String, CaseIterable, Identifiable, Codable {
    case none = "none"
    case freeze = "freeze"
    case telekill = "telekill"
    case ghost = "ghost"
    case disableAll = "disable_all"
    case toggleVpn = "toggle_vpn"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .none: return "Không gán"
        case .freeze: return "Freeze (Đóng băng)"
        case .telekill: return "Telekill"
        case .ghost: return "Ghost (Tàng hình)"
        case .disableAll: return "Tắt tất cả (Xả đam)"
        case .toggleVpn: return "Bật / Tắt VPN"
        }
    }
}

enum VolumeButtonSlot: String, CaseIterable, Identifiable {
    case volumeUp = "vol_up"
    case volumeDown = "vol_down"
    case doubleVolumeUp = "vol_double_up"
    case doubleVolumeDown = "vol_double_down"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .volumeUp: return "Nút Tăng Âm Lượng (+)"
        case .volumeDown: return "Nút Giảm Âm Lượng (-)"
        case .doubleVolumeUp: return "Nhấn đúp Tăng (++)"
        case .doubleVolumeDown: return "Nhấn đúp Giảm (--)"
        }
    }
}

struct FakeLagEngineConfig: Codable, Equatable {
    var configVersion: Int = 1
    var minGamePort: UInt16 = 10011
    var maxGamePort: UInt16 = 10020
    var bypassPorts: [UInt16] = [53, 80, 123, 443, 853, 1900, 5353, 8080, 8443]
    var maxHeldPackets: Int = 1800
    var maxUdpPeers: Int = 96
    var freezeMinOutLen: Int = 24
    var freezeHoldInbound: Bool = true
    var freezeMinInLen: Int = 24
    var teleMinOutLen: Int = 45
    var teleHoldOverflow: Bool = false
    var teleBurstBatchSize: Int = 1
    var ghostMinOutLen: Int = 45
    var ghostMaxOutLen: Int = 300
    var ghostPulseEnabled: Bool = false
    var ghostHoldMs: Int = 650
    var ghostReleaseMs: Int = 180
    var flushDelayShortMs: Int = 0
    var flushDelayLongMs: Int = 0
    var flushLongThreshold: Int = 60
    var burstDropMinInLen: Int = 24
    var burstDropMaxInLen: Int = 90
    var burstDropTailMs: Int = 0
    var inboundFlushTailCount: Int = 24
    var tunnelMtu: Int = 1500
    var dnsServers: [String] = ["8.8.8.8", "1.1.1.1"]
    var forceDisableIPv6: Bool = false
    var maxSessionCount: Int = 128
    var connectTimeoutMs: Int = 10000
    var rwTimeoutMs: Int = 60000
    var doublePressWindowMs: Int = 280

    static let defaultConfig = FakeLagEngineConfig()

    var bypassPortSet: Set<UInt16> {
        Set(bypassPorts)
    }

    init() {}

    init(from dict: [String: Any]) {
        func intVal(_ key: String, _ fallback: Int, min lo: Int, max hi: Int) -> Int {
            let n = (dict[key] as? NSNumber)?.intValue ?? fallback
            return Swift.max(lo, Swift.min(hi, n))
        }
        func boolVal(_ key: String, _ fallback: Bool) -> Bool {
            if let b = dict[key] as? Bool { return b }
            if let n = dict[key] as? NSNumber { return n.boolValue }
            return fallback
        }

        configVersion = intVal("config_version", 1, min: 1, max: 999_999)
        let parsedMinPort = intVal("min_game_port", 10011, min: 1, max: 65535)
        minGamePort = UInt16(parsedMinPort)
        maxGamePort = UInt16(intVal("max_game_port", 10020, min: parsedMinPort, max: 65535))
        if let portsArr = dict["bypass_ports"] as? [NSNumber] {
            let filtered = portsArr.map(\.intValue).filter { $0 >= 1 && $0 <= 65535 }.map { UInt16($0) }
            bypassPorts = filtered
        }
        maxHeldPackets = intVal("max_held_packets", 1800, min: 50, max: 4000)
        maxUdpPeers = intVal("max_udp_peers", 96, min: 16, max: 512)
        freezeMinOutLen = intVal("freeze_min_out_len", 24, min: 0, max: 1500)
        freezeHoldInbound = boolVal("freeze_hold_inbound", true)
        freezeMinInLen = intVal("freeze_min_in_len", 24, min: 0, max: 1500)
        teleMinOutLen = intVal("tele_min_out_len", 45, min: 0, max: 1500)
        teleHoldOverflow = boolVal("tele_hold_overflow", false)
        teleBurstBatchSize = intVal("tele_burst_batch_size", 1, min: 1, max: 200)
        ghostMinOutLen = intVal("ghost_min_out_len", 45, min: 0, max: 1500)
        ghostMaxOutLen = intVal("ghost_max_out_len", 300, min: ghostMinOutLen, max: 1500)
        ghostPulseEnabled = boolVal("ghost_pulse_enabled", false)
        ghostHoldMs = intVal("ghost_hold_ms", 650, min: 50, max: 10000)
        ghostReleaseMs = intVal("ghost_release_ms", 180, min: 20, max: 5000)
        flushDelayShortMs = intVal("flush_delay_short_ms", 0, min: 0, max: 100)
        flushDelayLongMs = intVal("flush_delay_long_ms", 0, min: 0, max: 100)
        flushLongThreshold = intVal("flush_long_threshold", 60, min: 1, max: 1000)
        burstDropMinInLen = intVal("burst_drop_min_in_len", 24, min: 0, max: 1500)
        burstDropMaxInLen = intVal("burst_drop_max_in_len", 90, min: burstDropMinInLen, max: 1500)
        burstDropTailMs = intVal("burst_drop_tail_ms", 0, min: 0, max: 5000)
        inboundFlushTailCount = intVal("inbound_flush_tail_count", 24, min: 1, max: 200)
        tunnelMtu = intVal("tunnel_mtu", 1500, min: 1280, max: 1500)
        if let dnsArr = dict["dns_servers"] as? [String] {
            let cleanDns = dnsArr.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
            if !cleanDns.isEmpty { dnsServers = cleanDns }
        }
        forceDisableIPv6 = boolVal("force_disable_ipv6", false)
        maxSessionCount = intVal("max_session_count", 128, min: 32, max: 1024)
        connectTimeoutMs = intVal("connect_timeout_ms", 10000, min: 2000, max: 60000)
        rwTimeoutMs = intVal("rw_timeout_ms", 60000, min: 10000, max: 300000)
        doublePressWindowMs = intVal("double_press_window_ms", 280, min: 120, max: 800)
    }
}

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
        static let volumeUpAction = "btn_vol_up_action"
        static let volumeDownAction = "btn_vol_down_action"
        static let volumeDoubleUpAction = "btn_vol_double_up_action"
        static let volumeDoubleDownAction = "btn_vol_double_down_action"
        static let engineConfigJson = "fakelag_ota_engine_config_v1"
        static let lanRemoteEnabled = "fakelag_lan_remote_enabled"
        static let lanRemoteToken = "fakelag_lan_remote_token"
    }

    static var lanRemoteEnabled: Bool {
        get { defaults.object(forKey: Keys.lanRemoteEnabled) as? Bool ?? true }
        set {
            defaults.set(newValue, forKey: Keys.lanRemoteEnabled)
            defaults.synchronize()
        }
    }

    static var lanRemoteToken: String {
        get {
            if let existing = defaults.string(forKey: Keys.lanRemoteToken), existing.count >= 4 {
                return existing
            }
            let generated = String(format: "%06X", UInt32.random(in: 0x100000...0xFFFFFF))
            defaults.set(generated, forKey: Keys.lanRemoteToken)
            defaults.synchronize()
            return generated
        }
        set {
            defaults.set(newValue, forKey: Keys.lanRemoteToken)
            defaults.synchronize()
        }
    }

    @discardableResult
    static func regenerateLanRemoteToken() -> String {
        let generated = String(format: "%06X", UInt32.random(in: 0x100000...0xFFFFFF))
        lanRemoteToken = generated
        return generated
    }

    static var engineConfig: FakeLagEngineConfig {
        get {
            guard let data = defaults.data(forKey: Keys.engineConfigJson),
                  let decoded = try? JSONDecoder().decode(FakeLagEngineConfig.self, from: data) else {
                return .defaultConfig
            }
            return decoded
        }
        set {
            guard let data = try? JSONEncoder().encode(newValue) else { return }
            defaults.set(data, forKey: Keys.engineConfigJson)
            defaults.synchronize()
            DarwinNotifier.postStateChanged()
        }
    }

    @discardableResult
    static func applyServerEngineConfig(_ dict: [String: Any]?) -> FakeLagEngineConfig? {
        guard let dict, !dict.isEmpty else { return nil }
        let next = FakeLagEngineConfig(from: dict)
        if engineConfig != next {
            engineConfig = next
            return next
        }
        return nil
    }

    static func buttonAction(for slot: VolumeButtonSlot) -> FakeLagButtonAction {
        let key: String
        let fallback: FakeLagButtonAction
        switch slot {
        case .volumeUp:
            key = Keys.volumeUpAction
            fallback = .freeze
        case .volumeDown:
            key = Keys.volumeDownAction
            fallback = .telekill
        case .doubleVolumeUp:
            key = Keys.volumeDoubleUpAction
            fallback = .ghost
        case .doubleVolumeDown:
            key = Keys.volumeDoubleDownAction
            fallback = .disableAll
        }
        guard let raw = defaults.string(forKey: key),
              let parsed = FakeLagButtonAction(rawValue: raw) else {
            return fallback
        }
        return parsed
    }

    static func setButtonAction(_ action: FakeLagButtonAction, for slot: VolumeButtonSlot) {
        let key: String
        switch slot {
        case .volumeUp: key = Keys.volumeUpAction
        case .volumeDown: key = Keys.volumeDownAction
        case .doubleVolumeUp: key = Keys.volumeDoubleUpAction
        case .doubleVolumeDown: key = Keys.volumeDoubleDownAction
        }
        defaults.set(action.rawValue, forKey: key)
        defaults.synchronize()
    }

    static func resetButtonActionsToDefaults() {
        setButtonAction(.freeze, for: .volumeUp)
        setButtonAction(.telekill, for: .volumeDown)
        setButtonAction(.ghost, for: .doubleVolumeUp)
        setButtonAction(.disableAll, for: .doubleVolumeDown)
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
        var dict: [String: Any] = [
            "lic": isLicensed,
            "freeze": isFreezeOn,
            "tele": isTelekillOn,
            "ghost": isGhostOn
        ]
        if let cfgData = try? JSONEncoder().encode(engineConfig) {
            dict["cfgB64"] = cfgData.base64EncodedString()
        }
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
