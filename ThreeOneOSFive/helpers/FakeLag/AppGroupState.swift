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
        UserDefaults(suiteName: suiteName) ?? .standard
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
