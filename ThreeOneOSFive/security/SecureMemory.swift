import Foundation
import Security
import CryptoKit

func secureWipeData(_ data: inout Data) {
    if !data.isEmpty {
        data.withUnsafeMutableBytes { buf in
            p3105_secure_zero(buf.baseAddress, buf.count)
        }
    }
    data.removeAll(keepingCapacity: false)
}

/// Heap-allocated sensitive buffer guaranteed to be scrubbed via volatile writes on wipe/deinit.
final class SecureBytes {
    private var pointer: UnsafeMutablePointer<UInt8>?
    private(set) var count: Int

    init(bytes: UnsafePointer<UInt8>, count: Int) {
        if count > 0 {
            let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: count)
            buf.initialize(from: bytes, count: count)
            self.pointer = buf
            self.count = count
        } else {
            self.pointer = nil
            self.count = 0
        }
    }

    convenience init(data: Data) {
        if data.isEmpty {
            var empty: UInt8 = 0
            self.init(bytes: &empty, count: 0)
        } else {
            self.init(bytes: data.withUnsafeBytes { raw -> UnsafePointer<UInt8> in
                raw.bindMemory(to: UInt8.self).baseAddress!
            }, count: data.count)
        }
    }

    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        guard let pointer, count > 0 else {
            return try body(UnsafeRawBufferPointer(start: nil, count: 0))
        }
        return try body(UnsafeRawBufferPointer(start: pointer, count: count))
    }

    func toDataCopy() -> Data {
        guard let pointer, count > 0 else { return Data() }
        return Data(bytes: pointer, count: count)
    }

    func wipe() {
        guard let ptr = pointer else { return }
        if count > 0 {
            p3105_secure_zero(ptr, count)
        }
        ptr.deallocate()
        pointer = nil
        count = 0
    }

    deinit {
        wipe()
    }
}

/// Keychain vault storing ONLY raw license key strings (never offline unlock flags or cached tickets).
enum KeychainLicenseVault {
    private static let service = "com.apple.mobile.MobileHouseArrest.license-vault"
    private static let account = "active_license_key"
    private static let menuAccount = "active_menu_phucvn_exe_key"

    static func saveLicenseKey(_ key: String) { saveKey(key, account: account) }
    static func loadLicenseKey() -> String? { loadKey(account: account) }
    static func clearLicenseKey() { clearKey(account: account) }

    static func saveMenuKey(_ key: String) { saveKey(key, account: menuAccount) }
    static func loadMenuKey() -> String? { loadKey(account: menuAccount) }
    static func clearMenuKey() { clearKey(account: menuAccount) }

    private static func saveKey(_ key: String, account: String) {
        let trimmed = key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let data = trimmed.data(using: .utf8) else { return }
        var mutable = data
        defer { secureWipeData(&mutable) }

        // Persist encrypted sandbox fallback first so sideloaded IPAs without Keychain entitlements still retain keys.
        saveFallbackKey(trimmed, account: account)

        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]

        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]

        let status = SecItemUpdate(baseQuery as CFDictionary, attrs as CFDictionary)
        if status == errSecItemNotFound {
            var addQuery = baseQuery
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            _ = SecItemAdd(addQuery as CFDictionary, nil)
        }
    }

    private static func loadKey(account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess, var data = result as? Data {
            defer { secureWipeData(&data) }
            if let key = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
               !key.isEmpty {
                saveFallbackKey(key, account: account)
                return key
            }
        }

        if let fallback = loadFallbackKey(account: account) {
            return fallback
        }
        return nil
    }

    private static func clearKey(account: String) {
        clearFallbackKey(account: account)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }

    private static func fallbackSymmetricKey(account: String) -> SymmetricKey {
        let bundleId = Bundle.main.bundleIdentifier ?? "com.phucvn.3105"
        let material = "\(bundleId)|\(service)|\(account)|3105-vault-v1"
        let digest = SHA256.hash(data: Data(material.utf8))
        return SymmetricKey(data: Data(digest))
    }

    private static func fallbackDefaultsKey(account: String) -> String {
        let digest = SHA256.hash(data: Data("ud|\(service)|\(account)".utf8))
        return "v3105_" + digest.map { String(format: "%02x", $0) }.joined().prefix(24)
    }

    private static func fallbackVaultURL() -> URL? {
        guard let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return nil
        }
        if !FileManager.default.fileExists(atPath: appSupport.path) {
            try? FileManager.default.createDirectory(at: appSupport, withIntermediateDirectories: true)
        }
        return appSupport.appendingPathComponent(".3105Vault", isDirectory: false)
    }

    private static func readVaultMap() -> [String: String] {
        guard let url = fallbackVaultURL(),
              let data = try? Data(contentsOf: url),
              let map = try? JSONDecoder().decode([String: String].self, from: data) else {
            return [:]
        }
        return map
    }

    private static func writeVaultMap(_ map: [String: String]) {
        guard let url = fallbackVaultURL() else { return }
        if map.isEmpty {
            try? FileManager.default.removeItem(at: url)
            return
        }
        if let encoded = try? JSONEncoder().encode(map) {
            try? encoded.write(to: url, options: [.atomic])
            var res = URLResourceValues()
            res.isExcludedFromBackup = true
            var mutableURL = url
            try? mutableURL.setResourceValues(res)
        }
    }

    private static func encryptForFallback(_ plaintext: String, account: String) -> String? {
        let key = fallbackSymmetricKey(account: account)
        guard let sealed = try? AES.GCM.seal(Data(plaintext.utf8), using: key),
              let combined = sealed.combined else {
            return nil
        }
        return combined.base64EncodedString()
    }

    private static func decryptFromFallback(_ token: String, account: String) -> String? {
        guard let raw = Data(base64Encoded: token),
              let box = try? AES.GCM.SealedBox(combined: raw) else {
            return nil
        }
        let key = fallbackSymmetricKey(account: account)
        guard var plain = try? AES.GCM.open(box, using: key) else { return nil }
        defer { secureWipeData(&plain) }
        let trimmed = String(data: plain, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
        return (trimmed?.isEmpty == false) ? trimmed : nil
    }

    private static func saveFallbackKey(_ value: String, account: String) {
        guard let encoded = encryptForFallback(value, account: account) else { return }
        let defaultsKey = fallbackDefaultsKey(account: account)
        UserDefaults.standard.set(encoded, forKey: defaultsKey)
        UserDefaults.standard.synchronize()
        var map = readVaultMap()
        map[defaultsKey] = encoded
        writeVaultMap(map)
    }

    private static func loadFallbackKey(account: String) -> String? {
        let defaultsKey = fallbackDefaultsKey(account: account)
        let map = readVaultMap()
        if let fileToken = map[defaultsKey],
           let key = decryptFromFallback(fileToken, account: account) {
            if UserDefaults.standard.string(forKey: defaultsKey) == nil {
                UserDefaults.standard.set(fileToken, forKey: defaultsKey)
                UserDefaults.standard.synchronize()
            }
            return key
        }
        if let udToken = UserDefaults.standard.string(forKey: defaultsKey),
           let key = decryptFromFallback(udToken, account: account) {
            var updated = map
            updated[defaultsKey] = udToken
            writeVaultMap(updated)
            return key
        }
        return nil
    }

    private static func clearFallbackKey(account: String) {
        let defaultsKey = fallbackDefaultsKey(account: account)
        UserDefaults.standard.removeObject(forKey: defaultsKey)
        UserDefaults.standard.synchronize()
        var map = readVaultMap()
        if map.removeValue(forKey: defaultsKey) != nil {
            writeVaultMap(map)
        }
    }
}
