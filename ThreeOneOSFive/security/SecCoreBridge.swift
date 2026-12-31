import CryptoKit
import Darwin
import Foundation
import MachO
import Security

extension Notification.Name {
    static let p3105SecurityBlockDetected = Notification.Name("com.threeoneosfive.sec.block")
}

struct SecLicenseInfo: Equatable {
    let valid: Bool
    let keyMasked: String
    let expiry: String
    let expiryTs: Int64
    let remainingSeconds: Int64
    let isPermanent: Bool
    let role: String
    let usedDevices: Int
    let maxDevices: Int
    let modSkin3DAllowed: Bool
}

struct SecPresetStatus: Equatable {
    let bundleID: String
    let fileName: String
    let label: String
    let status: String
    let message: String
    let source: String
    let deleted: Bool
    let downloadBlocked: Bool
    let gameCategory: String?
    let featureCategory: String?
    let targetBundleID: String?
    let sha256: String?
    let sizeBytes: Int64?
    let downloadPath: String?
    let logMode: String
}

enum SecRemoteDownloadError: Error, Equatable {
    case blocked(String)
    case network(String)
}

struct SecAuthResponse {
    let ok: Bool
    let status: String
    let code: String
    let serverOpen: Bool
    let forceUpdate: Bool
    let securityBypass: Bool
    let minVersion: String
    let latestVersion: String
    let downloadURL: String
    let appBgURL: String
    let appBgSHA256: String
    let message: String
    let ticket: String
    let pkg: String
    let ver: String
    let fp: String
    let reqNonce: String
    let rawEnvelope: String
    let license: SecLicenseInfo?
    let presetStatuses: [String: SecPresetStatus]
    let fakeLagConfig: [String: Any]?
    let actionAuthorized: Bool
    let actionScope: String
    let actionPermit: String
    let modSkinStudioURL: String
    let modSkinResponse: [String: Any]?

    static func failure(status: String, code: String, message: String) -> SecAuthResponse {
        SecAuthResponse(
            ok: false,
            status: status,
            code: code,
            serverOpen: true,
            forceUpdate: false,
            securityBypass: false,
            minVersion: "",
            latestVersion: "",
            downloadURL: "",
            appBgURL: "",
            appBgSHA256: "",
            message: message,
            ticket: "",
            pkg: "",
            ver: "",
            fp: "",
            reqNonce: "",
            rawEnvelope: "",
            license: nil,
            presetStatuses: [:],
            fakeLagConfig: nil,
            actionAuthorized: false,
            actionScope: "",
            actionPermit: "",
            modSkinStudioURL: "",
            modSkinResponse: nil
        )
    }
}

final class SecCoreBridge {
    static let shared = SecCoreBridge()

    var serverApiHost: String {
        let raw = GeneratedSecurityConfig.apiHost.trimmingCharacters(in: .whitespacesAndNewlines)
        return raw.isEmpty ? "20-10.store" : raw
    }

    private typealias FnNoArgRetStr = @convention(c) () -> UnsafeMutablePointer<CChar>?
    private typealias FnStrArgRetStr = @convention(c) (UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
    private typealias FnStrUIntArgRetStr = @convention(c) (UnsafePointer<CChar>?, UInt32) -> UnsafeMutablePointer<CChar>?
    private typealias FnTwoStrArgRetStr = @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
    private typealias FnVerifyTicket = @convention(c) (UnsafePointer<CChar>?) -> Int32
    private typealias FnGuardCheckpoint = @convention(c) (UInt32) -> Int32
    private typealias FnDecryptV4 = @convention(c) (
        UnsafePointer<UInt8>?,
        Int,
        UnsafePointer<CChar>?,
        UnsafeMutablePointer<Int>?
    ) -> UnsafeMutablePointer<UInt8>?
    private typealias FnDownloadPreset = @convention(c) (
        UnsafePointer<CChar>?,
        UnsafePointer<CChar>?,
        UnsafeMutablePointer<Int>?
    ) -> UnsafeMutablePointer<UInt8>?
    private typealias FnVoid = @convention(c) () -> Void
    private typealias FnBool = @convention(c) () -> Bool
    private typealias FnFreeStr = @convention(c) (UnsafeMutablePointer<CChar>?) -> Void
    private typealias FnFreeBytes = @convention(c) (UnsafeMutablePointer<UInt8>?, Int) -> Void

    private static let ticketValidMagic: Int32 = 0x3105_5A17

    private let lock = NSLock()
    private var dylibHandle: UnsafeMutableRawPointer?
    private var securityBypassApproved: Bool = false
    private var activeSessionTicket: String = ""

    private var fnPreflight: FnNoArgRetStr?
    private var fnActivate: FnStrArgRetStr?
    private var fnHeartbeat: FnNoArgRetStr?
    private var fnDecryptV4: FnDecryptV4?
    private var fnVerifyTicket: FnVerifyTicket?
    private var fnWipeSession: FnVoid?
    private var fnDeviceFP: FnNoArgRetStr?
    private var fnTamperDetected: FnBool?
    private var fnFreeString: FnFreeStr?
    private var fnFreeBytes: FnFreeBytes?
    private var fnMenuActivate: FnStrArgRetStr?
    private var fnMenuHeartbeat: FnNoArgRetStr?
    private var fnMenuVerifyTicket: FnVerifyTicket?
    private var fnMenuDecryptV4: FnDecryptV4?
    private var fnMenuWipeSession: FnVoid?
    private var fnDownloadPreset: FnDownloadPreset?
    private var fnAuthorizeAction: FnStrArgRetStr?
    private var fnModSkinApi: FnTwoStrArgRetStr?
    private var fnGuardCheckpoint: FnGuardCheckpoint?
    private var fnReportClientTamper: FnStrUIntArgRetStr?
    private var fnLastBlockReason: FnNoArgRetStr?
    private var fnAttestChallenge: FnStrArgRetStr?

    private init() {
        loadLibraryIfNeeded()
    }

    var isNativeLoaded: Bool {
        lock.lock()
        defer { lock.unlock() }
        return dylibHandle != nil && fnPreflight != nil && fnActivate != nil && fnVerifyTicket != nil
    }

    private func loadLibraryIfNeeded() {
        lock.lock()
        defer { lock.unlock() }
        if dylibHandle != nil { return }

        var candidates: [String] = []
        if let frameworks = Bundle.main.privateFrameworksPath {
            candidates.append((frameworks as NSString).appendingPathComponent("libsec_core.dylib"))
        }
        if let execDir = Bundle.main.executableURL?.deletingLastPathComponent().path {
            candidates.append((execDir as NSString).appendingPathComponent("Frameworks/libsec_core.dylib"))
            candidates.append((execDir as NSString).appendingPathComponent("libsec_core.dylib"))
        }
        candidates.append("@executable_path/Frameworks/libsec_core.dylib")

        for path in candidates {
            if let handle = dlopen(path, RTLD_NOW | RTLD_LOCAL) {
                dylibHandle = handle
                break
            }
        }
        guard let handle = dylibHandle else { return }

        fnPreflight = resolve(handle, GeneratedSecurityConfig.symPreflight, as: FnNoArgRetStr.self)
        fnActivate = resolve(handle, GeneratedSecurityConfig.symActivate, as: FnStrArgRetStr.self)
        fnHeartbeat = resolve(handle, GeneratedSecurityConfig.symHeartbeat, as: FnNoArgRetStr.self)
        fnDecryptV4 = resolve(handle, GeneratedSecurityConfig.symDecryptV4, as: FnDecryptV4.self)
        fnVerifyTicket = resolve(handle, GeneratedSecurityConfig.symVerifyTicket, as: FnVerifyTicket.self)
        fnWipeSession = resolve(handle, GeneratedSecurityConfig.symWipeSession, as: FnVoid.self)
        fnDeviceFP = resolve(handle, GeneratedSecurityConfig.symDeviceFP, as: FnNoArgRetStr.self)
        fnTamperDetected = resolve(handle, GeneratedSecurityConfig.symTamperDetected, as: FnBool.self)
        fnFreeString = resolve(handle, GeneratedSecurityConfig.symFreeString, as: FnFreeStr.self)
        fnFreeBytes = resolve(handle, GeneratedSecurityConfig.symFreeBytes, as: FnFreeBytes.self)
        fnMenuActivate = resolve(handle, GeneratedSecurityConfig.symMenuActivate, as: FnStrArgRetStr.self)
        fnMenuHeartbeat = resolve(handle, GeneratedSecurityConfig.symMenuHeartbeat, as: FnNoArgRetStr.self)
        fnMenuVerifyTicket = resolve(handle, GeneratedSecurityConfig.symMenuVerifyTicket, as: FnVerifyTicket.self)
        fnMenuDecryptV4 = resolve(handle, GeneratedSecurityConfig.symMenuDecryptV4, as: FnDecryptV4.self)
        fnMenuWipeSession = resolve(handle, GeneratedSecurityConfig.symMenuWipeSession, as: FnVoid.self)
        fnDownloadPreset = resolve(handle, GeneratedSecurityConfig.symDownloadPreset, as: FnDownloadPreset.self)
        fnAuthorizeAction = resolve(handle, GeneratedSecurityConfig.symAuthorizeAction, as: FnStrArgRetStr.self)
        fnModSkinApi = resolve(handle, GeneratedSecurityConfig.symModSkinApi, as: FnTwoStrArgRetStr.self)
        fnGuardCheckpoint = resolve(handle, GeneratedSecurityConfig.symGuardCheckpoint, as: FnGuardCheckpoint.self)
        fnReportClientTamper = resolve(handle, GeneratedSecurityConfig.symReportClientTamper, as: FnStrUIntArgRetStr.self)
        fnLastBlockReason = resolve(handle, GeneratedSecurityConfig.symLastBlockReason, as: FnNoArgRetStr.self)
        fnAttestChallenge = resolve(handle, GeneratedSecurityConfig.symAttestChallenge, as: FnStrArgRetStr.self)
    }

    private func resolve<T>(_ handle: UnsafeMutableRawPointer, _ symbol: String, as type: T.Type) -> T? {
        guard let ptr = dlsym(handle, symbol) else { return nil }
        return unsafeBitCast(ptr, to: type)
    }

    private func consumeCString(_ ptr: UnsafeMutablePointer<CChar>?) -> String? {
        guard let ptr else { return nil }
        let value = String(cString: ptr)
        fnFreeString?(ptr)
        return value
    }

    func deviceFingerprint() -> String {
        loadLibraryIfNeeded()
        guard let fn = fnDeviceFP else { return "" }
        return consumeCString(fn()) ?? ""
    }

    func setActiveTicket(_ ticket: String) {
        lock.lock()
        activeSessionTicket = ticket
        lock.unlock()
    }

    func activeTicketSnapshot() -> String {
        lock.lock()
        defer { lock.unlock() }
        return activeSessionTicket
    }

    func v4FormatTagBytes() -> [UInt8] {
        let a = GeneratedSecurityConfig.v4TagA
        let b = GeneratedSecurityConfig.v4TagB
        guard a.count == 4, b.count == 4 else { return [] }
        return (0..<4).map { a[$0] ^ b[$0] }
    }

    func verifyBrandIntegrity() -> Bool {
        if isSecurityBypassApproved {
            return true
        }
        let nameHex = SHA256.hash(data: Data(AppBrand.name.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
        let authorHex = SHA256.hash(data: Data(AppBrand.author.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
        let projectsTitle = Bundle.main.localizedString(forKey: "projects.title", value: "EVEREST TECH", table: nil)
        let homeToolTitle = Bundle.main.localizedString(forKey: "home.tool_projects", value: "EVEREST TECH", table: nil)
        let projHex = SHA256.hash(data: Data(projectsTitle.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
        let toolHex = SHA256.hash(data: Data(homeToolTitle.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
        let expectedName = "f0220dd3ec048ffe184d41c3e4b1f76b2d0dd1aa368f0ca4846c8f44e7f7b379"
        let expectedAuthor = "63b85f6318526969cac2ce3833d68b3051ef52c57a6bd18077b1fb4fba012c22"
        let expectedNexus = "f0220dd3ec048ffe184d41c3e4b1f76b2d0dd1aa368f0ca4846c8f44e7f7b379"
        return nameHex == expectedName
            && authorHex == expectedAuthor
            && projHex == expectedNexus
            && toolHex == expectedNexus
    }

    func reportClientTamper(reason: String, flags: UInt32 = 0x800) -> (blocked: Bool, code: String, message: String) {
        loadLibraryIfNeeded()
        setActiveTicket("")
        guard let fn = fnReportClientTamper else {
            return (true, "TAMPER_DETECTED", "Runtime security violation.")
        }
        let jsonStr = reason.withCString { rPtr in
            consumeCString(fn(rPtr, flags))
        } ?? ""
        return parseBlockStatusJSON(jsonStr)
    }

    func checkBackgroundServerBlock() -> (blocked: Bool, code: String, message: String) {
        if isSecurityBypassApproved {
            return (false, "", "")
        }
        loadLibraryIfNeeded()
        guard let fn = fnLastBlockReason else {
            return (true, "TAMPER_DETECTED", "Security core module unavailable.")
        }
        guard let jsonStr = consumeCString(fn()) else {
            return (false, "", "")
        }
        return parseBlockStatusJSON(jsonStr)
    }

    private func parseBlockStatusJSON(_ jsonStr: String) -> (blocked: Bool, code: String, message: String) {
        guard let data = jsonStr.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return (false, "", "")
        }
        let blocked = (obj["blocked"] as? Bool) ?? false
        let code = (obj["code"] as? String) ?? ""
        let message = (obj["message"] as? String) ?? ""
        return (blocked, code, message)
    }

    /// Proves `libsec_core.dylib` is the exact dylib compiled with this `3105` binary
    /// and is still bound to the original ServerKey host + public keys (prevents swapping dylib to attacker ServerKey).
    func verifyDylibAttestation() -> Bool {
        if isSecurityBypassApproved {
            return true
        }
        let akA = GeneratedSecurityConfig.attestKeyA
        let akB = GeneratedSecurityConfig.attestKeyB
        let sbA = GeneratedSecurityConfig.secretsBindA
        let sbB = GeneratedSecurityConfig.secretsBindB
        guard akA.count == 32, akB.count == 32, sbA.count == 32, sbB.count == 32 else {
            return false
        }
        var attestBytes = [UInt8](repeating: 0, count: 32)
        var bindBytes = [UInt8](repeating: 0, count: 32)
        defer {
            attestBytes.withUnsafeMutableBytes { p3105_secure_zero($0.baseAddress, $0.count) }
            bindBytes.withUnsafeMutableBytes { p3105_secure_zero($0.baseAddress, $0.count) }
        }
        for i in 0..<32 {
            attestBytes[i] = akA[i] ^ akB[i]
            bindBytes[i] = sbA[i] ^ sbB[i]
        }
        if attestBytes.allSatisfy({ $0 == 0 }) && !GeneratedSecurityConfig.enforceStrictCrypto {
            return true
        }
        loadLibraryIfNeeded()
        guard let fn = fnAttestChallenge else { return false }

        var nonceBytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, nonceBytes.count, &nonceBytes) == errSecSuccess else {
            return false
        }
        let nonceHex = nonceBytes.map { String(format: "%02x", $0) }.joined()
        let bindHex = bindBytes.map { String(format: "%02x", $0) }.joined()

        guard let respHex = nonceHex.withCString({ nPtr in consumeCString(fn(nPtr)) })?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased(),
              respHex.count == 64 else {
            return false
        }

        let key = SymmetricKey(data: Data(attestBytes))
        let expectedMac = HMAC<SHA256>.authenticationCode(
            for: Data("\(nonceHex)|\(bindHex)".utf8),
            using: key
        )
        let expectedHex = expectedMac.map { String(format: "%02x", $0) }.joined()
        return respHex == expectedHex
    }

    func verifyBundledParentConfigs() -> Bool {
        if isSecurityBypassApproved {
            return true
        }
        let a = GeneratedSecurityConfig.bundleConfigShaA
        let b = GeneratedSecurityConfig.bundleConfigShaB
        guard a.count == 32, b.count == 32 else {
            return false
        }
        let expected = (0..<32).map { a[$0] ^ b[$0] }
        if expected.allSatisfy({ $0 == 0 }) && !GeneratedSecurityConfig.enforceStrictCrypto {
            return true
        }

        let files: [(String, String)] = [
            ("GameEndpointsConfig", "json"),
            ("GameModulesCatalog", "json")
        ]
        var hasher = SHA256()
        for (base, ext) in files {
            let fullName = "\(base).\(ext)"
            let url = Bundle.main.url(forResource: base, withExtension: ext)
                ?? Bundle.main.url(forResource: base, withExtension: ext, subdirectory: "BundledConfig")
            guard let url, let data = try? Data(contentsOf: url) else {
                return false
            }
            hasher.update(data: Data(fullName.utf8))
            hasher.update(data: Data([0]))
            hasher.update(data: data)
            hasher.update(data: Data([0]))
        }
        guard Array(hasher.finalize()) == expected else {
            return false
        }
        let plistUrl = Bundle.main.url(forResource: "GameVariantsConfig", withExtension: "plist")
            ?? Bundle.main.url(forResource: "GameVariantsConfig", withExtension: "plist", subdirectory: "BundledConfig")
        guard let plistUrl,
              let plistData = try? Data(contentsOf: plistUrl),
              let plistObj = try? PropertyListSerialization.propertyList(from: plistData, options: [], format: nil) as? [String: Any],
              plistObj["Variants"] != nil,
              plistObj["StaticBundleManifest"] != nil else {
            return false
        }
        return true
    }

    func verifyRuntimeGuardCheckpoint(contextCode: UInt32 = 1) -> Bool {
        if isSecurityBypassApproved {
            return true
        }
        if !verifyBrandIntegrity() {
            _ = reportClientTamper(reason: "brand_tampered", flags: 0x800)
            return false
        }
        if !verifyBundledParentConfigs() {
            _ = reportClientTamper(reason: "fake_parent_config", flags: 0x800)
            return false
        }
        guard verifyDylibAttestation() else {
            _ = reportClientTamper(reason: "dylib_serverkey_swapped", flags: 0x800)
            return false
        }
        loadLibraryIfNeeded()
        guard verifyMainTextIntegrityCrossCheck(),
              let fn = fnGuardCheckpoint else {
            _ = reportClientTamper(reason: "integrity_checkpoint_fail", flags: 0x800)
            return false
        }
        return fn(contextCode) == Self.ticketValidMagic
    }

    func wipeSession() {
        loadLibraryIfNeeded()
        setActiveTicket("")
        fnWipeSession?()
    }

    var isSecurityBypassApproved: Bool {
        lock.lock()
        defer { lock.unlock() }
        return securityBypassApproved
    }

    func applyServerSecurityBypass(_ approved: Bool) {
        lock.lock()
        securityBypassApproved = approved
        lock.unlock()
        p3105_rasp_set_security_bypass(approved)
        if approved {
            p3105_rasp_set_crash_armed(false)
        }
    }

    func setRuntimeCrashEnforcementArmed(_ armed: Bool) {
        let shouldArm = armed && !isSecurityBypassApproved
        p3105_rasp_set_crash_armed(shouldArm)
    }

    func tamperDetected() -> Bool {
        if isSecurityBypassApproved {
            return false
        }
        loadLibraryIfNeeded()
        guard let fn = fnTamperDetected else { return true }
        return fn()
    }

    func preflight() -> SecAuthResponse {
        loadLibraryIfNeeded()
        if !verifyBundledParentConfigs() {
            let blk = reportClientTamper(reason: "fake_parent_config", flags: 0x800)
            return .failure(
                status: blk.code == "DEVICE_BANNED" ? "device_banned" : "tampered",
                code: blk.code.isEmpty ? "TAMPER_DETECTED" : blk.code,
                message: blk.message.isEmpty ? "Phát hiện giả mạo / sửa file cấu hình gốc của ứng dụng." : blk.message
            )
        }
        if !verifyBrandIntegrity() || !verifyDylibAttestation() {
            return .failure(
                status: "tampered",
                code: "TAMPER_DETECTED",
                message: "Application or security core binding verification failed."
            )
        }
        _ = verifyMainTextIntegrityCrossCheck()
        guard let fn = fnPreflight else {
            return .failure(
                status: "tampered",
                code: "TAMPER_DETECTED",
                message: "Security core library unavailable."
            )
        }
        guard let jsonText = consumeCString(fn()) else {
            return .failure(status: "network_error", code: "EMPTY_RESPONSE", message: "Empty security core response.")
        }
        return parseResponse(jsonText)
    }

    func authorizeAction(scope: String) -> SecAuthResponse {
        loadLibraryIfNeeded()
        if !verifyBrandIntegrity() {
            let blk = reportClientTamper(reason: "brand_tampered", flags: 0x800)
            return .failure(
                status: blk.code == "DEVICE_BANNED" ? "device_banned" : "tampered",
                code: blk.code.isEmpty ? "TAMPER_DETECTED" : blk.code,
                message: blk.message.isEmpty ? "Application brand integrity check failed." : blk.message
            )
        }
        let bgBlock = checkBackgroundServerBlock()
        if bgBlock.blocked {
            return .failure(
                status: bgBlock.code == "DEVICE_BANNED" ? "device_banned" : "tampered",
                code: bgBlock.code.isEmpty ? "TAMPER_DETECTED" : bgBlock.code,
                message: bgBlock.message.isEmpty ? "Thiết bị đã bị chặn bởi hệ thống bảo mật ServerKey." : bgBlock.message
            )
        }
        guard verifyMainTextIntegrityCrossCheck(),
              verifyRuntimeGuardCheckpoint(contextCode: 2) else {
            return .failure(
                status: "tampered",
                code: "TAMPER_DETECTED",
                message: "Runtime integrity verification failed."
            )
        }
        guard let fn = fnAuthorizeAction else {
            return .failure(
                status: "tampered",
                code: "TAMPER_DETECTED",
                message: "Security core authorization unavailable."
            )
        }
        let rawPtr = scope.withCString { sPtr in fn(sPtr) }
        guard let jsonText = consumeCString(rawPtr) else {
            return .failure(status: "network_error", code: "EMPTY_RESPONSE", message: "Empty server authorization response.")
        }
        let resp = parseResponse(jsonText)
        guard verifyEnvelopeEd25519(response: resp) else {
            return .failure(
                status: "tampered",
                code: "SIGNATURE_INVALID",
                message: "Server authorization signature invalid."
            )
        }
        return resp
    }

    func modSkinEncryptedAPI(action: String, payload: [String: Any]) -> SecAuthResponse {
        loadLibraryIfNeeded()
        if !verifyBrandIntegrity() {
            let blk = reportClientTamper(reason: "brand_tampered_modskin", flags: 0x800)
            return .failure(
                status: blk.code == "DEVICE_BANNED" ? "device_banned" : "tampered",
                code: blk.code.isEmpty ? "TAMPER_DETECTED" : blk.code,
                message: blk.message.isEmpty ? "Application brand integrity check failed." : blk.message
            )
        }
        let bgBlock = checkBackgroundServerBlock()
        if bgBlock.blocked {
            return .failure(
                status: bgBlock.code == "DEVICE_BANNED" ? "device_banned" : "tampered",
                code: bgBlock.code.isEmpty ? "TAMPER_DETECTED" : bgBlock.code,
                message: bgBlock.message.isEmpty ? "Thiết bị đã bị chặn bởi hệ thống bảo mật ServerKey." : bgBlock.message
            )
        }
        guard verifyMainTextIntegrityCrossCheck(),
              verifyRuntimeGuardCheckpoint(contextCode: 2) else {
            return .failure(
                status: "tampered",
                code: "TAMPER_DETECTED",
                message: "Runtime integrity verification failed."
            )
        }
        guard let fn = fnModSkinApi else {
            return .failure(
                status: "tampered",
                code: "TAMPER_DETECTED",
                message: "Encrypted ModSkin core unavailable."
            )
        }
        let jsonPayload: String
        if let encoded = try? JSONSerialization.data(withJSONObject: payload),
           let s = String(data: encoded, encoding: .utf8) {
            jsonPayload = s
        } else {
            jsonPayload = "{}"
        }
        let rawPtr = action.withCString { actPtr in
            jsonPayload.withCString { payPtr in
                fn(actPtr, payPtr)
            }
        }
        guard let jsonText = consumeCString(rawPtr) else {
            return .failure(status: "network_error", code: "EMPTY_RESPONSE", message: "Empty encrypted ModSkin API response.")
        }
        let resp = parseResponse(jsonText)
        guard verifyEnvelopeEd25519(response: resp) else {
            return .failure(
                status: "tampered",
                code: "SIGNATURE_INVALID",
                message: "Server ModSkin API signature invalid."
            )
        }
        return resp
    }

    func activate(licenseKey: String) -> SecAuthResponse {
        activateWith(fnActivate, licenseKey: licenseKey)
    }

    func heartbeat() -> SecAuthResponse {
        heartbeatWith(fnHeartbeat)
    }

    func activateMenu(licenseKey: String) -> SecAuthResponse {
        activateWith(fnMenuActivate, licenseKey: licenseKey)
    }

    func heartbeatMenu() -> SecAuthResponse {
        heartbeatWith(fnMenuHeartbeat)
    }

    func wipeMenuSession() {
        loadLibraryIfNeeded()
        fnMenuWipeSession?()
    }

    func isActiveTicketValid(_ ticket: String) -> Bool {
        verifyTicketWith(fnVerifyTicket, ticket: ticket)
    }

    func isMenuTicketValid(_ ticket: String) -> Bool {
        verifyTicketWith(fnMenuVerifyTicket, ticket: ticket)
    }

    func downloadRemotePresetResult(path: String, expectedSHA256: String) -> Result<Data, SecRemoteDownloadError> {
        loadLibraryIfNeeded()
        guard let fn = fnDownloadPreset else {
            return .failure(.network("Native core unavailable"))
        }
        var outLen = 0
        let ptr: UnsafeMutablePointer<UInt8>? = path.withCString { pPtr in
            expectedSHA256.withCString { sPtr in
                fn(pPtr, sPtr, &outLen)
            }
        }
        guard let ptr, outLen > 0 else {
            return .failure(.network("Preset download or hash verification failed"))
        }
        defer { fnFreeBytes?(ptr, outLen) }
        let data = Data(bytes: ptr, count: outLen)
        if data.starts(with: Data("{\"__3105_dl_err__\":".utf8)),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           (obj["__3105_dl_err__"] as? Bool) == true {
            let code = (obj["code"] as? String) ?? ""
            let msg = ((obj["message"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if code == "FILE_DOWNLOAD_BLOCKED"
                || code == "PRESET_DOWNLOAD_BLOCKED"
                || code == "KEY_PENDING_APPROVAL"
                || code == "KEY_REVOKED"
                || code == "HTTP_403" {
                return .failure(.blocked(msg))
            }
            return .failure(.network(msg))
        }
        return .success(data)
    }

    func downloadRemotePreset(path: String, expectedSHA256: String) -> Data? {
        try? downloadRemotePresetResult(path: path, expectedSHA256: expectedSHA256).get()
    }

    private static let bundleIDCacheLock = NSLock()
    private static var bundleIDCache: [String: String] = [:]

    static func bundleIDHex(forPresetFileName fileName: String) -> String {
        bundleIDCacheLock.lock()
        if let cached = bundleIDCache[fileName] {
            bundleIDCacheLock.unlock()
            return cached
        }
        bundleIDCacheLock.unlock()

        let digest = SHA256.hash(data: Data(("BUNDLE|" + fileName).utf8))
        let hex = digest.prefix(16).map { String(format: "%02x", $0) }.joined()
        bundleIDCacheLock.lock()
        bundleIDCache[fileName] = hex
        bundleIDCacheLock.unlock()
        return hex
    }

    func mainExecutableTextHashHex() -> String {
        guard let digest = verifiedMainTextDigest() else { return "" }
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private func verifiedMainTextDigest() -> [UInt8]? {
        var cDigest = [UInt8](repeating: 0, count: 32)
        var guardMask: UInt32 = 0
        let ok = cDigest.withUnsafeMutableBufferPointer { buf -> Bool in
            guard let base = buf.baseAddress else { return false }
            return p3105_rasp_copy_text_hash_and_guard(base, UInt32(buf.count), &guardMask)
        }
        guard ok, guardMask == 0, let swiftDigest = swiftMainTextSectionDigest() else {
            return nil
        }
        var diff: UInt8 = 0
        for i in 0..<32 {
            diff |= (cDigest[i] ^ swiftDigest[i])
        }
        return diff == 0 ? cDigest : nil
    }

    private func verifyMainTextIntegrityCrossCheck() -> Bool {
        if isSecurityBypassApproved {
            return true
        }
        let inlineMask = p3105_rasp_inline_guard()
        return inlineMask == 0 && verifiedMainTextDigest() != nil
    }

    private func swiftMainTextSectionDigest() -> [UInt8]? {
        guard let hdrPtr = _dyld_get_image_header(0) else { return nil }
        let hdr = UnsafeRawPointer(hdrPtr).load(as: mach_header_64.self)
        guard hdr.magic == MH_MAGIC_64 else { return nil }

        let slide = _dyld_get_image_vmaddr_slide(0)
        var cmdPtr = UnsafeRawPointer(hdrPtr).advanced(by: MemoryLayout<mach_header_64>.size)

        for _ in 0..<hdr.ncmds {
            let lc = cmdPtr.load(as: load_command.self)
            guard lc.cmdsize >= MemoryLayout<load_command>.size else { break }
            if lc.cmd == LC_SEGMENT_64 {
                let seg = cmdPtr.load(as: segment_command_64.self)
                let segName = withUnsafeBytes(of: seg.segname) { raw in
                    String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                }
                if segName == "__TEXT" {
                    var sectPtr = cmdPtr.advanced(by: MemoryLayout<segment_command_64>.size)
                    for _ in 0..<seg.nsects {
                        let sect = sectPtr.load(as: section_64.self)
                        let sectName = withUnsafeBytes(of: sect.sectname) { raw in
                            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                        }
                        if sectName == "__text", sect.size > 0, sect.size < 64 * 1024 * 1024 {
                            let addr = Int(truncatingIfNeeded: sect.addr) &+ slide
                            guard let textPtr = UnsafeRawPointer(bitPattern: addr) else { return nil }
                            let textData = Data(
                                bytesNoCopy: UnsafeMutableRawPointer(mutating: textPtr),
                                count: Int(sect.size),
                                deallocator: .none
                            )
                            return Array(SHA256.hash(data: textData))
                        }
                        sectPtr = sectPtr.advanced(by: MemoryLayout<section_64>.size)
                    }
                }
            }
            cmdPtr = cmdPtr.advanced(by: Int(lc.cmdsize))
        }
        return nil
    }

    private func activateWith(_ fn: FnStrArgRetStr?, licenseKey: String) -> SecAuthResponse {
        loadLibraryIfNeeded()
        _ = verifyMainTextIntegrityCrossCheck()
        guard let fn else {
            return .failure(
                status: "tampered",
                code: "TAMPER_DETECTED",
                message: "Security core library unavailable."
            )
        }
        let rawPtr = licenseKey.withCString { cstr in
            fn(cstr)
        }
        guard let jsonText = consumeCString(rawPtr) else {
            return .failure(status: "network_error", code: "EMPTY_RESPONSE", message: "Empty activation response.")
        }
        return parseResponse(jsonText)
    }

    private func heartbeatWith(_ fn: FnNoArgRetStr?) -> SecAuthResponse {
        loadLibraryIfNeeded()
        _ = verifyMainTextIntegrityCrossCheck()
        guard let fn else {
            return .failure(
                status: "tampered",
                code: "TAMPER_DETECTED",
                message: "Security core library unavailable."
            )
        }
        guard let jsonText = consumeCString(fn()) else {
            return .failure(status: "network_error", code: "EMPTY_RESPONSE", message: "Empty heartbeat response.")
        }
        return parseResponse(jsonText)
    }

    private func verifyTicketWith(_ verifyFn: FnVerifyTicket?, ticket: String) -> Bool {
        guard !ticket.isEmpty else { return false }
        let seed = GeneratedSecurityConfig.opaqueSeed
        let invariant = ((seed &* seed) &+ seed) & 1
        guard invariant == 0 else { return false }

        if !verifyBrandIntegrity() {
            DispatchQueue.global(qos: .utility).async {
                _ = self.reportClientTamper(reason: "brand_tampered", flags: 0x800)
            }
            return false
        }
        if checkBackgroundServerBlock().blocked {
            setActiveTicket("")
            return false
        }
        loadLibraryIfNeeded()
        guard let verifyFn, !tamperDetected(), verifyMainTextIntegrityCrossCheck() else { return false }
        let code = ticket.withCString { cstr in
            verifyFn(cstr)
        }
        return code == Self.ticketValidMagic
    }

    /// Independently verifies V3 response envelope Ed25519 signature, bundle ID, version, and freshness in Swift.
    func verifyEnvelopeEd25519(response: SecAuthResponse) -> Bool {
        guard !response.rawEnvelope.isEmpty else {
            return !GeneratedSecurityConfig.enforceStrictCrypto
        }
        guard let envData = response.rawEnvelope.data(using: .utf8),
              let env = try? JSONSerialization.jsonObject(with: envData) as? [String: Any] else {
            return false
        }
        guard let v = env["v"] as? Int, v == 3,
              let op = env["op"] as? String,
              let pkg = env["pkg"] as? String,
              let ver = env["ver"] as? String,
              let fp = env["fp"] as? String,
              let reqNonce = env["req_nonce"] as? String,
              let sNonce = env["s_nonce"] as? String,
              let sTs = (env["s_ts"] as? NSNumber)?.int64Value,
              let code = env["code"] as? String,
              let ctB64 = env["ct"] as? String,
              let sigHex = env["sig"] as? String else {
            return false
        }

        let expectedBundleID = Bundle.main.bundleIdentifier ?? ""
        let expectedVersion = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? ""
        guard !expectedBundleID.isEmpty,
              pkg == expectedBundleID,
              (expectedVersion.isEmpty || ver == expectedVersion) else {
            return false
        }
        guard op == "preflight"
            || op == "activate"
            || op == "heartbeat"
            || op == "authorize_action"
            || op == "modskin_api" else {
            return false
        }
        if !response.reqNonce.isEmpty && reqNonce.lowercased() != response.reqNonce.lowercased() {
            return false
        }
        if !response.fp.isEmpty && fp != response.fp {
            return false
        }

        let now = Int64(Date().timeIntervalSince1970)
        guard abs(now - sTs) <= 300 else {
            return false
        }

        guard let ctData = Data(base64Encoded: ctB64),
              let sigBytes = Data(hexString: sigHex),
              sigBytes.count == 64 else {
            return false
        }

        var pubBytes = [UInt8](repeating: 0, count: 32)
        defer {
            pubBytes.withUnsafeMutableBytes { buf in
                p3105_secure_zero(buf.baseAddress, buf.count)
            }
        }
        let shareA = GeneratedSecurityConfig.ed25519ShareA
        let shareB = GeneratedSecurityConfig.ed25519ShareB
        guard shareA.count == 32, shareB.count == 32 else { return false }
        for i in 0..<32 {
            pubBytes[i] = shareA[i] ^ shareB[i]
        }

        let isZeroPub = pubBytes.allSatisfy { $0 == 0 }
        if isZeroPub {
            return !GeneratedSecurityConfig.enforceStrictCrypto
        }

        let ctHash = Data(SHA256.hash(data: ctData))
        let prefix = "3105-V3-SIG|V3RES|3|\(op)|\(pkg)|\(ver)|\(fp)|\(reqNonce)|\(sNonce)|\(sTs)|\(code)|"
        var msg = Data(prefix.utf8)
        msg.append(ctHash)

        guard let pubKey = try? Curve25519.Signing.PublicKey(rawRepresentation: pubBytes) else {
            return false
        }
        return pubKey.isValidSignature(sigBytes, for: msg)
    }

    func decryptV4InRAM(assetData: Data, ticket: String) -> SecureBytes? {
        decryptV4With(fnDecryptV4, ticketValidator: isActiveTicketValid, assetData: assetData, ticket: ticket)
    }

    func decryptMenuV4InRAM(assetData: Data, ticket: String) -> SecureBytes? {
        decryptV4With(fnMenuDecryptV4, ticketValidator: isMenuTicketValid, assetData: assetData, ticket: ticket)
    }

    private func decryptV4With(
        _ fn: FnDecryptV4?,
        ticketValidator: (String) -> Bool,
        assetData: Data,
        ticket: String
    ) -> SecureBytes? {
        guard ticketValidator(ticket), assetData.count >= 48 else { return nil }
        let tagA = GeneratedSecurityConfig.v4TagA
        let tagB = GeneratedSecurityConfig.v4TagB
        guard tagA.count == 4, tagB.count == 4 else { return nil }
        for i in 0..<4 {
            if assetData[i] != (tagA[i] ^ tagB[i]) {
                return nil
            }
        }

        loadLibraryIfNeeded()
        guard let fn else { return nil }
        var outLen = 0
        let outPtr: UnsafeMutablePointer<UInt8>? = assetData.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return nil }
            return ticket.withCString { tCstr in
                fn(base, assetData.count, tCstr, &outLen)
            }
        }
        guard let outPtr, outLen > 0 else { return nil }
        defer { fnFreeBytes?(outPtr, outLen) }
        return SecureBytes(bytes: outPtr, count: outLen)
    }

    private func parseResponse(_ jsonText: String) -> SecAuthResponse {
        guard let data = jsonText.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return .failure(status: "crypto_error", code: "BAD_JSON", message: "Invalid security response.")
        }

        var license: SecLicenseInfo?
        if let licDict = root["license"] as? [String: Any] {
            license = SecLicenseInfo(
                valid: (licDict["valid"] as? Bool) ?? false,
                keyMasked: (licDict["key_masked"] as? String) ?? "",
                expiry: (licDict["expiry"] as? String) ?? "",
                expiryTs: (licDict["expiry_ts"] as? NSNumber)?.int64Value ?? 0,
                remainingSeconds: (licDict["remaining_seconds"] as? NSNumber)?.int64Value ?? 0,
                isPermanent: (licDict["is_permanent"] as? Bool) ?? false,
                role: (licDict["role"] as? String) ?? "",
                usedDevices: (licDict["used_devices"] as? NSNumber)?.intValue ?? 0,
                maxDevices: (licDict["max_devices"] as? NSNumber)?.intValue ?? 0,
                modSkin3DAllowed: (licDict["modskin_3d_allowed"] as? Bool) ?? false
            )
        }

        var presets: [String: SecPresetStatus] = [:]
        if let presetMap = root["preset_statuses"] as? [String: [String: Any]] {
            for (k, p) in presetMap {
                presets[k] = SecPresetStatus(
                    bundleID: (p["bundle_id"] as? String) ?? "",
                    fileName: (p["file_name"] as? String) ?? k,
                    label: (p["label"] as? String) ?? k,
                    status: (p["status"] as? String) ?? "active",
                    message: (p["message"] as? String) ?? "",
                    source: (p["source"] as? String) ?? "bundled",
                    deleted: (p["deleted"] as? Bool) ?? false,
                    downloadBlocked: (p["download_blocked"] as? Bool) ?? false,
                    gameCategory: p["game_category"] as? String,
                    featureCategory: p["feature_category"] as? String,
                    targetBundleID: p["target_bundle_id"] as? String,
                    sha256: p["sha256"] as? String,
                    sizeBytes: (p["size_bytes"] as? NSNumber)?.int64Value,
                    downloadPath: p["download_path"] as? String,
                    logMode: (p["log_mode"] as? String) ?? ""
                )
            }
        }

        return SecAuthResponse(
            ok: (root["ok"] as? Bool) ?? false,
            status: (root["status"] as? String) ?? "denied",
            code: (root["code"] as? String) ?? "",
            serverOpen: (root["server_open"] as? Bool) ?? true,
            forceUpdate: (root["force_update"] as? Bool) ?? false,
            securityBypass: (root["security_bypass"] as? Bool) ?? false,
            minVersion: (root["min_version"] as? String) ?? "",
            latestVersion: (root["latest_version"] as? String) ?? "",
            downloadURL: (root["download_url"] as? String) ?? "",
            appBgURL: (root["app_bg_url"] as? String) ?? "",
            appBgSHA256: (root["app_bg_sha256"] as? String) ?? "",
            message: (root["message"] as? String) ?? "",
            ticket: (root["ticket"] as? String) ?? "",
            pkg: (root["pkg"] as? String) ?? "",
            ver: (root["ver"] as? String) ?? "",
            fp: (root["fp"] as? String) ?? "",
            reqNonce: (root["req_nonce"] as? String) ?? "",
            rawEnvelope: (root["raw_envelope"] as? String) ?? "",
            license: license,
            presetStatuses: presets,
            fakeLagConfig: root["fakelag_config"] as? [String: Any],
            actionAuthorized: (root["action_authorized"] as? Bool) ?? ((root["authorized"] as? Bool) ?? false),
            actionScope: (root["action_scope"] as? String) ?? "",
            actionPermit: (root["action_permit"] as? String) ?? "",
            modSkinStudioURL: (root["modskin_studio_url"] as? String) ?? "",
            modSkinResponse: root["modskin_response"] as? [String: Any]
        )
    }
}

private extension Data {
    init?(hexString: String) {
        let clean = hexString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard clean.count % 2 == 0, !clean.isEmpty else { return nil }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(clean.count / 2)
        var index = clean.startIndex
        while index < clean.endIndex {
            let next = clean.index(index, offsetBy: 2)
            guard let byte = UInt8(clean[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }
}
