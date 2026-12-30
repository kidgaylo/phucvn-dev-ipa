import CryptoKit
import Foundation
import Security
import UIKit

struct Pkv1Result {
    let allowed: Bool
    let valid: Bool
    let status: String
    let code: String
    let message: String
    var durationLabel: String = ""
    var expiry: String = ""
    var expiryTs: Int64 = 0
    var remainingSeconds: Int64 = 0
    var isPermanent: Bool = false
    var usedDevices: Int = 0
    var maxDevices: Int = 0
    var bindHwid: Bool = true
    var supportedPlatform: String = ""
    var forceUpdate: Bool = false
    var minVersion: String = ""
    var latestVersion: String = ""
    var downloadUrl: String = ""
    var networkError: Bool = false
}

enum Pkv1Auth {
    static let appVersion = "1.0.0"
    private static let antiReplayWindowSec: Int64 = 300
    private static var cachedHwid: String?

    private static let EP_A: [UInt8] = [24, 111, 64, 246, 84, 61, 50, 101, 62, 120, 16, 123, 190, 188, 139, 21, 179, 83, 85, 27, 53, 156, 41, 103, 152, 131, 35, 211, 254, 235, 108, 113, 38, 249, 98]
    private static let EP_B: [UInt8] = [117, 34, 3, 136, 2, 29, 242, 155, 157, 72, 227, 115, 53, 240, 255, 174, 129, 252, 125, 4, 29, 87, 31, 114, 9, 120, 54, 253, 28, 183, 70, 90, 158, 244, 157]
    private static let EP_C: [UInt8] = [22, 13, 82, 44, 90, 42, 38, 147, 86, 84, 115, 99, 88, 138, 144, 69, 216, 65, 210, 162, 224, 219, 244, 148, 154, 205, 57, 144, 68, 199, 191, 255, 215, 153, 138]

    private static let PI_A: [UInt8] = [9, 70, 255, 232, 250, 108, 236, 7, 122, 97, 105, 26, 106, 204]
    private static let PI_B: [UInt8] = [120, 136, 192, 117, 180, 9, 120, 141, 178, 48, 37, 240, 104, 186]
    private static let PI_C: [UInt8] = [212, 232, 96, 236, 38, 116, 140, 115, 197, 29, 10, 116, 89, 155]

    private static let AT_A: [UInt8] = [244, 66, 226, 227, 124, 182, 252, 148, 136, 223, 106, 7, 50, 80, 234, 11, 12, 159, 62, 76, 177, 23, 205, 219, 50, 63, 62, 54, 198, 18, 194, 145, 171, 221, 94, 39, 186, 247, 207, 56, 48, 156, 129, 183]
    private static let AT_B: [UInt8] = [25, 134, 3, 19, 218, 213, 33, 98, 59, 135, 60, 128, 146, 214, 209, 251, 3, 237, 171, 96, 250, 143, 144, 25, 112, 118, 19, 226, 151, 236, 235, 110, 103, 152, 110, 149, 14, 140, 12, 146, 76, 241, 199, 44]
    private static let AT_C: [UInt8] = [174, 227, 133, 141, 189, 103, 212, 2, 77, 114, 30, 29, 32, 90, 158, 89, 186, 207, 33, 187, 212, 206, 215, 81, 60, 148, 90, 189, 1, 183, 110, 245, 188, 68, 104, 213, 142, 15, 140, 189, 115, 227, 239, 98]

    private static let EK_A: [UInt8] = [84, 55, 230, 146, 237, 246, 1, 181, 179, 156, 184, 56, 251, 251, 133, 6, 230, 117, 211, 96, 26, 3, 71, 123, 227, 42, 83, 211, 118, 254, 47, 135]
    private static let EK_B: [UInt8] = [161, 201, 132, 225, 88, 173, 155, 97, 163, 22, 20, 145, 22, 105, 212, 232, 164, 77, 101, 233, 221, 141, 22, 142, 10, 185, 52, 11, 80, 228, 94, 222]
    private static let EK_C: [UInt8] = [133, 211, 85, 120, 193, 118, 122, 201, 243, 131, 235, 117, 249, 68, 172, 242, 88, 171, 179, 6, 254, 158, 231, 154, 251, 251, 230, 92, 185, 187, 75, 75]

    private static let HK_A: [UInt8] = [225, 176, 103, 68, 178, 94, 117, 112, 55, 186, 63, 132, 160, 19, 248, 142, 40, 91, 227, 200, 233, 188, 35, 133, 48, 24, 232, 151, 2, 250, 69, 166]
    private static let HK_B: [UInt8] = [2, 194, 142, 71, 134, 250, 17, 145, 62, 130, 81, 35, 201, 227, 194, 39, 184, 44, 45, 162, 220, 237, 173, 35, 168, 169, 109, 29, 2, 227, 72, 226]
    private static let HK_C: [UInt8] = [25, 188, 233, 113, 93, 221, 249, 208, 120, 142, 249, 40, 63, 149, 49, 121, 52, 122, 160, 240, 47, 244, 252, 217, 243, 138, 76, 248, 159, 223, 149, 202]

    private static func unseal(_ a: [UInt8], _ b: [UInt8], _ c: [UInt8]) -> Data {
        var out = Data(count: a.count)
        for i in 0..<a.count {
            let offset = (i * 7 + 13) & 0xFF
            let t = (Int(a[i]) - offset) & 0xFF
            out[i] = UInt8(t ^ Int(b[i]) ^ Int(c[i]))
        }
        return out
    }

    private static func randomBytes(count: Int) -> Data {
        var data = Data(count: count)
        let res = data.withUnsafeMutableBytes { ptr in
            SecRandomCopyBytes(kSecRandomDefault, count, ptr.baseAddress!)
        }
        if res != errSecSuccess {
            for i in 0..<count {
                data[i] = UInt8.random(in: 0...255)
            }
        }
        return data
    }

    private static func toHex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    private static func hexToData(_ hex: String) -> Data? {
        guard hex.count % 2 == 0 else { return nil }
        var data = Data(capacity: hex.count / 2)
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let nextIdx = hex.index(idx, offsetBy: 2)
            guard let byte = UInt8(hex[idx..<nextIdx], radix: 16) else { return nil }
            data.append(byte)
            idx = nextIdx
        }
        return data
    }

    private static func isLowerHex(_ value: String, length: Int) -> Bool {
        guard value.count == length else { return false }
        return value.unicodeScalars.allSatisfy {
            ($0.value >= 48 && $0.value <= 57) || ($0.value >= 97 && $0.value <= 102)
        }
    }

    private static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<lhs.count {
            diff |= lhs[i] ^ rhs[i]
        }
        return diff == 0
    }

    private static func machineModel() -> String {
        var systemInfo = utsname()
        uname(&systemInfo)
        let mirror = Mirror(reflecting: systemInfo.machine)
        let identifier = mirror.children.reduce(into: "") { res, element in
            guard let value = element.value as? Int8, value != 0 else { return }
            res.append(String(UnicodeScalar(UInt8(value))))
        }
        return identifier.isEmpty ? "iPhone" : identifier
    }

    static func getHwid() -> String {
        if let cached = cachedHwid {
            return cached
        }
        let keychainUuid = KeychainStore.getOrCreateDeviceUUID()
        let model = machineModel()
        let raw = "IOS|\(keychainUuid)|\(model)"
        let digest = SHA256.hash(data: Data(raw.utf8))
        let hex = digest.map { String(format: "%02x", $0) }.joined()
        let hwid = "IOS-" + String(hex.prefix(32))
        cachedHwid = hwid
        return hwid
    }

    static func getDeviceName() -> String {
        let model = machineModel()
        let osVer = UIDevice.current.systemVersion
        let raw = "\(model) (iOS \(osVer))"
        return String(raw.prefix(64))
    }

    private static func defaultMessage(for code: String, serverMsg: String) -> String {
        if !serverMsg.isEmpty { return serverMsg }
        switch code {
        case "KEY_NOT_FOUND":
            return "Key không tồn tại trong kho riêng của sản phẩm này."
        case "KEY_REVOKED":
            return "Key đã bị thu hồi hoặc khóa."
        case "KEY_BANNED":
            return "Key đã bị khóa."
        case "KEY_EXPIRED":
            return "Key đã hết hạn sử dụng."
        case "KEY_PENDING_APPROVAL":
            return "Key đang chờ Admin duyệt."
        case "DEVICE_MISMATCH":
            return "Key đã ghim cố định cho thiết bị HWID khác (không cho phép dùng trên máy này)."
        case "INVALID_HWID":
            return "Mã HWID của thiết bị không hợp lệ."
        case "MISSING_HWID":
            return "Thiếu mã HWID của thiết bị."
        case "PLATFORM_NOT_ALLOWED":
            return "Sản phẩm chỉ hỗ trợ nền tảng khác với thiết bị hiện tại."
        case "PRODUCT_PAUSED":
            return "Sản phẩm đang tạm đóng bảo trì."
        case "FORCE_UPDATE":
            return "Phiên bản hiện tại đã cũ, vui lòng cập nhật phiên bản mới."
        default:
            return "Xác thực thất bại (\(code))."
        }
    }

    static func callPkv1(op: String, licenseKey: String = "") async -> Pkv1Result {
        let trimmedKey = licenseKey.trimmingCharacters(in: .whitespacesAndNewlines)
        if (op == "activate" || op == "heartbeat") && trimmedKey.isEmpty {
            return Pkv1Result(
                allowed: false,
                valid: false,
                status: "invalid",
                code: "EMPTY_KEY",
                message: "Vui lòng nhập License Key!"
            )
        }

        let endpoint = String(data: unseal(EP_A, EP_B, EP_C), encoding: .ascii) ?? ""
        let productId = String(data: unseal(PI_A, PI_B, PI_C), encoding: .ascii) ?? ""
        let authToken = String(data: unseal(AT_A, AT_B, AT_C), encoding: .utf8) ?? ""
        let aesKeyData = unseal(EK_A, EK_B, EK_C)
        let hmacKeyData = unseal(HK_A, HK_B, HK_C)

        guard let url = URL(string: endpoint) else {
            return Pkv1Result(
                allowed: false,
                valid: false,
                status: "config_error",
                code: "INVALID_ENDPOINT",
                message: "Endpoint xác thực không hợp lệ."
            )
        }

        let nonceData = randomBytes(count: 12)
        let nonce = toHex(nonceData)
        let ts = Int64(Date().timeIntervalSince1970)
        let challengeData = randomBytes(count: 16)
        let challenge = toHex(challengeData)

        let innerDict: [String: Any] = [
            "op": op,
            "auth_token": authToken,
            "key": trimmedKey,
            "hwid": getHwid(),
            "platform": "ios",
            "version": appVersion,
            "device_name": await MainActor.run { getDeviceName() },
            "challenge": challenge
        ]

        let plaintext: Data
        do {
            plaintext = try JSONSerialization.data(withJSONObject: innerDict, options: [])
        } catch {
            return Pkv1Result(
                allowed: false,
                valid: false,
                status: "error",
                code: "JSON_ENCODE_ERROR",
                message: "Không thể đóng gói dữ liệu xác thực."
            )
        }

        let aadStr = "PKV1|REQ|\(productId)|\(ts)|\(nonce)"
        let aadData = Data(aadStr.utf8)

        let ctB64: String
        let tagHex: String
        do {
            let symKey = SymmetricKey(data: aesKeyData)
            let gcmNonce = try AES.GCM.Nonce(data: nonceData)
            let sealed = try AES.GCM.seal(plaintext, using: symKey, nonce: gcmNonce, authenticating: aadData)
            ctB64 = sealed.ciphertext.base64EncodedString()
            tagHex = toHex(sealed.tag)
        } catch {
            return Pkv1Result(
                allowed: false,
                valid: false,
                status: "crypto_error",
                code: "ENCRYPT_ERROR",
                message: "Lỗi mã hóa AES-256-GCM."
            )
        }

        let sigInput = Data("\(aadStr)|\(ctB64)|\(tagHex)".utf8)
        let mac = HMAC<SHA256>.authenticationCode(for: sigInput, using: SymmetricKey(data: hmacKeyData))
        let sigHex = toHex(Data(mac))

        let outerReq: [String: Any] = [
            "v": 1,
            "product_id": productId,
            "ts": ts,
            "nonce": nonce,
            "ct": ctB64,
            "tag": tagHex,
            "sig": sigHex
        ]

        var request = URLRequest(url: url, timeoutInterval: 10)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = try? JSONSerialization.data(withJSONObject: outerReq, options: [])

        let responseData: Data
        let statusCode: Int
        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            responseData = data
            statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
        } catch {
            return Pkv1Result(
                allowed: false,
                valid: false,
                status: "network_error",
                code: "NETWORK_ERROR",
                message: "Lỗi kết nối đến server xác thực.",
                networkError: true
            )
        }

        guard let outerRes = (try? JSONSerialization.jsonObject(with: responseData)) as? [String: Any] else {
            return Pkv1Result(
                allowed: false,
                valid: false,
                status: "invalid_response",
                code: "INVALID_RESPONSE",
                message: "Phản hồi server không hợp lệ (HTTP \(statusCode)).",
                networkError: statusCode >= 500
            )
        }

        let resV = (outerRes["v"] as? NSNumber)?.intValue ?? -1
        let resProductId = outerRes["product_id"] as? String ?? ""
        let resCode = outerRes["code"] as? String ?? ""
        let resReqNonce = outerRes["req_nonce"] as? String ?? ""
        let resSNonce = outerRes["s_nonce"] as? String ?? ""
        let resSTs = (outerRes["s_ts"] as? NSNumber)?.int64Value ?? -1
        let resCt = outerRes["ct"] as? String ?? ""
        let resTag = outerRes["tag"] as? String ?? ""
        let resSig = (outerRes["sig"] as? String ?? "").lowercased()

        guard resV == 1, resProductId == productId, resReqNonce == nonce else {
            return Pkv1Result(
                allowed: false,
                valid: false,
                status: "security_error",
                code: "ENVELOPE_MISMATCH",
                message: "Phản hồi server không khớp Product ID hoặc Nonce!"
            )
        }

        guard !resCode.isEmpty,
              !resCt.isEmpty,
              isLowerHex(resSNonce, length: 24),
              isLowerHex(resTag, length: 32),
              isLowerHex(resSig, length: 64),
              let sNonceData = hexToData(resSNonce),
              let resTagData = hexToData(resTag),
              let actualSigData = hexToData(resSig),
              let resCtData = Data(base64Encoded: resCt) else {
            return Pkv1Result(
                allowed: false,
                valid: false,
                status: "security_error",
                code: "INVALID_CRYPTO_FIELDS",
                message: "Trường chữ ký hoặc nonce từ server không đúng định dạng."
            )
        }

        let nowSec = Int64(Date().timeIntervalSince1970)
        if resSTs <= 0 || abs(nowSec - resSTs) > antiReplayWindowSec {
            return Pkv1Result(
                allowed: false,
                valid: false,
                status: "security_error",
                code: "REPLAY_TIMESTAMP",
                message: "Phản hồi quá hạn thời gian (Anti-Replay). Vui lòng kiểm tra giờ hệ thống!"
            )
        }

        let resAadStr = "PKV1|RES|\(productId)|\(resReqNonce)|\(resSNonce)|\(resSTs)|\(resCode)"
        let resSigInput = Data("\(resAadStr)|\(resCt)|\(resTag)".utf8)
        let expectedSig = Data(HMAC<SHA256>.authenticationCode(for: resSigInput, using: SymmetricKey(data: hmacKeyData)))
        if !constantTimeEqual(expectedSig, actualSigData) {
            return Pkv1Result(
                allowed: false,
                valid: false,
                status: "security_error",
                code: "BAD_SIGNATURE",
                message: "Từ chối phản hồi: Chữ ký HMAC từ server không hợp lệ!"
            )
        }

        let resJson: [String: Any]
        do {
            let gcmNonce = try AES.GCM.Nonce(data: sNonceData)
            let box = try AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: resCtData, tag: resTagData)
            let decData = try AES.GCM.open(box, using: SymmetricKey(data: aesKeyData), authenticating: Data(resAadStr.utf8))
            guard let parsed = try JSONSerialization.jsonObject(with: decData) as? [String: Any] else {
                throw NSError(domain: "PKV1", code: -1)
            }
            resJson = parsed
        } catch {
            return Pkv1Result(
                allowed: false,
                valid: false,
                status: "security_error",
                code: "DECRYPT_FAILED",
                message: "Giải mã phản hồi server thất bại!"
            )
        }

        let innerChallenge = resJson["challenge"] as? String ?? ""
        let innerReqNonce = resJson["req_nonce"] as? String ?? ""
        guard innerChallenge == challenge, innerReqNonce == nonce else {
            return Pkv1Result(
                allowed: false,
                valid: false,
                status: "security_error",
                code: "CHALLENGE_MISMATCH",
                message: "Cảnh báo giả mạo phản hồi (Challenge mismatch)!"
            )
        }

        let valid = (resJson["valid"] as? Bool) ?? false
        let forceUpdate = (resJson["force_update"] as? Bool) ?? false
        let innerCode = (resJson["code"] as? String)?.isEmpty == false ? (resJson["code"] as! String) : resCode
        let innerStatus = resJson["status"] as? String ?? ""
        let rawMsg = resJson["message"] as? String ?? ""
        let allowed = valid && innerCode == "OK" && !forceUpdate

        return Pkv1Result(
            allowed: allowed,
            valid: valid,
            status: innerStatus,
            code: innerCode,
            message: defaultMessage(for: innerCode, serverMsg: rawMsg),
            durationLabel: resJson["duration_label"] as? String ?? "",
            expiry: resJson["expiry"] as? String ?? "",
            expiryTs: (resJson["expiry_ts"] as? NSNumber)?.int64Value ?? 0,
            remainingSeconds: (resJson["remaining_seconds"] as? NSNumber)?.int64Value ?? 0,
            isPermanent: (resJson["is_permanent"] as? Bool) ?? false,
            usedDevices: (resJson["used_devices"] as? NSNumber)?.intValue ?? 0,
            maxDevices: (resJson["max_devices"] as? NSNumber)?.intValue ?? 0,
            bindHwid: (resJson["bind_hwid"] as? Bool) ?? true,
            supportedPlatform: resJson["supported_platform"] as? String ?? "",
            forceUpdate: forceUpdate,
            minVersion: resJson["min_version"] as? String ?? "",
            latestVersion: resJson["latest_version"] as? String ?? "",
            downloadUrl: resJson["download_url"] as? String ?? "",
            networkError: false
        )
    }
}
