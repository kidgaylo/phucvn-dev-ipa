import Foundation

enum ModSkinStudioError: LocalizedError {
    case invalidURL
    case networkFailed(String)
    case invalidResponse
    case containsDisallowedContent
    case missingDownloadURL
    case emptyPackageData
    case exportFailed(String)

    var errorDescription: String? {
        switch self {
        case .invalidURL:
            return "URL Mod Skin 3D không hợp lệ."
        case .networkFailed(let detail):
            return "Lỗi kết nối Mod Skin Studio: \(detail)"
        case .invalidResponse:
            return "Dữ liệu trả về từ Mod Skin API không hợp lệ."
        case .containsDisallowedContent:
            return "Gói mod không hợp lệ cho mục Mod Skin 3D."
        case .missingDownloadURL:
            return "Không tìm thấy liên kết tải gói .3105."
        case .emptyPackageData:
            return "Dữ liệu tệp tải về bị trống hoặc không hợp lệ."
        case .exportFailed(let msg):
            return msg.isEmpty ? "Không thể tạo file Mod Skin .3105." : msg
        }
    }
}

struct ModSkinVersionOption: Identifiable, Hashable {
    let id: String
    let label: String
    let packageID: String

    static let iosDefaults: [ModSkinVersionOption] = [
        ModSkinVersionOption(id: "ios-vn", label: "Free Fire VN", packageID: "com.garena.ffvn"),
        ModSkinVersionOption(id: "ios-th", label: "Free Fire Thường", packageID: "com.dts.freefireth"),
        ModSkinVersionOption(id: "ios-max", label: "Free Fire MAX", packageID: "com.dts.freefiremax")
    ]

    static func versionID(for gameCategory: PatchGameCategory) -> String {
        switch gameCategory {
        case .ffvn: return "ios-vn"
        case .ffth: return "ios-th"
        case .ffmax: return "ios-max"
        }
    }

    static func gameCategory(forVersionOrPackage raw: String) -> PatchGameCategory {
        let lower = raw.lowercased()
        if lower.contains("freefireth") || lower.contains("-th") || lower == "th" {
            return .ffth
        }
        if lower.contains("freefiremax") || lower.contains("-max") || lower == "max" {
            return .ffmax
        }
        return .ffvn
    }
}

struct ModSkinSlotOption: Identifiable, Hashable {
    let id: String
    let label: String
    let defaultItemID: String

    static let defaults: [ModSkinSlotOption] = [
        ModSkinSlotOption(id: "hair", label: "Tóc", defaultItemID: "hair-default"),
        ModSkinSlotOption(id: "top", label: "Áo", defaultItemID: "top-default"),
        ModSkinSlotOption(id: "bottom", label: "Quần", defaultItemID: "bottom-default"),
        ModSkinSlotOption(id: "shoes", label: "Giày", defaultItemID: "shoes-default"),
        ModSkinSlotOption(id: "mask", label: "Mặt nạ", defaultItemID: "mask-default"),
        ModSkinSlotOption(id: "face", label: "Khuôn mặt", defaultItemID: "face-default"),
        ModSkinSlotOption(id: "action", label: "Hành động", defaultItemID: "action-default")
    ]
}

struct ModSkinManifest {
    let versions: [ModSkinVersionOption]
    let slots: [ModSkinSlotOption]
}

struct ModSkinCatalogItem: Identifiable, Hashable {
    let index: Int
    let id: String
    let name: String
    let slot: String
    let isDefault: Bool
    let iconUrl: String?
    let patchable: Bool
}

struct ModSkinExportResponse {
    let ok: Bool
    let aimIncluded: Bool
    let id: String
    let filename: String
    let downloadUrl: String?
    let download3105Url: String?
    let applySchemeUrl: String?
    let message: String?
}

struct ModSkinBridgePayload {
    let event: String
    let type: String
    let aimIncluded: Bool
    let version: String
    let packageID: String
    let filename3105: String
    let download3105Url: String?
    let applySchemeUrl: String?
    let base643105: String?

    init?(rawObject: Any) {
        let dict: [String: Any]?
        if let d = rawObject as? [String: Any] {
            dict = d
        } else if let str = rawObject as? String,
                  let data = str.data(using: .utf8),
                  let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            dict = parsed
        } else {
            dict = nil
        }
        guard let dict else { return nil }

        let evt = (dict["event"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let typ = (dict["type"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !evt.isEmpty || !typ.isEmpty || dict["base643105"] != nil || dict["download3105Url"] != nil else {
            return nil
        }

        self.event = evt
        self.type = typ
        self.aimIncluded = (dict["aimIncluded"] as? Bool) ?? false
        self.version = (dict["version"] as? String) ?? "ios-vn"
        self.packageID = (dict["package"] as? String) ?? "com.garena.ffvn"
        self.filename3105 = (dict["filename3105"] as? String) ?? "ModSkin_3D_PhucVN.3105"
        self.download3105Url = dict["download3105Url"] as? String
        self.applySchemeUrl = dict["applySchemeUrl"] as? String
        self.base643105 = dict["base643105"] as? String
    }
}

struct ModSkinSaveFilePayload {
    let filename: String
    let base64Data: String

    init?(rawObject: Any) {
        let dict: [String: Any]?
        if let d = rawObject as? [String: Any] {
            dict = d
        } else if let str = rawObject as? String,
                  let data = str.data(using: .utf8),
                  let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            dict = parsed
        } else {
            dict = nil
        }
        guard let dict else { return nil }

        let rawB64 = (dict["b64"] as? String)
            ?? (dict["base64"] as? String)
            ?? (dict["data"] as? String)
            ?? ""
        let cleanB64 = rawB64.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanB64.isEmpty else { return nil }

        let rawName = (dict["name"] as? String)
            ?? (dict["filename"] as? String)
            ?? (dict["fileName"] as? String)
            ?? "ModSkin_PhucVN.3105"
        let trimmedName = URL(fileURLWithPath: rawName)
            .lastPathComponent
            .trimmingCharacters(in: .whitespacesAndNewlines)
        self.filename = trimmedName.isEmpty ? "ModSkin_PhucVN.3105" : trimmedName
        self.base64Data = cleanB64
    }
}

enum ModSkinStudioService {
    static let studioOrigin = "https://phuciosvn.com"
    static let studioPageBase = "https://phuciosvn.com/modskin/index.php"
    static let apiBase = "https://phuciosvn.com/api/modskin.php"
    static let callbackScheme = "threeoneosfive"
    static let allowedHosts: Set<String> = ["phuciosvn.com", "www.phuciosvn.com"]

    static func studioURL(version: String) -> URL {
        var comps = URLComponents(string: studioPageBase)!
        comps.queryItems = [
            URLQueryItem(name: "app", value: "1"),
            URLQueryItem(name: "callback", value: callbackScheme),
            URLQueryItem(name: "version", value: version)
        ]
        return comps.url ?? URL(string: "\(studioPageBase)?app=1&callback=\(callbackScheme)")!
    }

    static func isAllowedRemoteURL(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "https",
              let host = url.host?.lowercased(),
              allowedHosts.contains(host) else {
            return false
        }
        return true
    }

    static func extractImportDownloadURL(from schemeURL: URL) -> URL? {
        guard schemeURL.scheme?.lowercased() == callbackScheme,
              schemeURL.host?.lowercased() == "import",
              let comps = URLComponents(url: schemeURL, resolvingAgainstBaseURL: false),
              let raw = comps.queryItems?.first(where: { $0.name == "url" })?.value,
              let url = URL(string: raw),
              isAllowedRemoteURL(url) else {
            return nil
        }
        return url
    }

    static func decodeBase64Package(_ raw: String) -> Data? {
        let clean = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let commaRange = clean.range(of: "base64,", options: .caseInsensitive) {
            let sliced = String(clean[commaRange.upperBound...])
            return sliced.isEmpty ? nil : Data(base64Encoded: sliced, options: .ignoreUnknownCharacters)
        }
        guard !clean.isEmpty else { return nil }
        return Data(base64Encoded: clean, options: .ignoreUnknownCharacters)
    }

    static func saveTempFile(data: Data, filename: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("modskin-exports", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let safeName = URL(fileURLWithPath: filename).lastPathComponent
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let finalName = safeName.isEmpty ? "ModSkin_PhucVN.bin" : safeName
        let fileURL = dir.appendingPathComponent(finalName)
        if FileManager.default.fileExists(atPath: fileURL.path) {
            try? FileManager.default.removeItem(at: fileURL)
        }
        try data.write(to: fileURL, options: .atomic)
        return fileURL
    }

    private static func makeSession() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 30
        cfg.timeoutIntervalForResource = 180
        return URLSession(configuration: cfg)
    }

    static func fetchManifest() async throws -> ModSkinManifest {
        var comps = URLComponents(string: apiBase)!
        comps.queryItems = [URLQueryItem(name: "action", value: "manifest")]
        guard let url = comps.url else { throw ModSkinStudioError.invalidURL }

        let session = makeSession()
        defer { session.invalidateAndCancel() }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(from: url)
        } catch {
            throw ModSkinStudioError.networkFailed(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw ModSkinStudioError.invalidResponse
        }

        let payload = (root["data"] as? [String: Any]) ?? root

        var parsedVersions: [ModSkinVersionOption] = []
        if let rawVersions = payload["versions"] as? [[String: Any]] {
            for item in rawVersions {
                let id = (item["id"] as? String) ?? (item["version"] as? String) ?? ""
                guard !id.isEmpty, id.lowercased().hasPrefix("ios") else { continue }
                let label = (item["label"] as? String) ?? (item["name"] as? String) ?? id.uppercased()
                let pkg = (item["package"] as? String) ?? (item["bundleId"] as? String) ?? ""
                parsedVersions.append(ModSkinVersionOption(id: id, label: label, packageID: pkg))
            }
        } else if let rawVersionsMap = payload["versions"] as? [String: Any] {
            for (k, v) in rawVersionsMap where k.lowercased().hasPrefix("ios") {
                if let info = v as? [String: Any] {
                    let label = (info["label"] as? String) ?? (info["name"] as? String) ?? k.uppercased()
                    let pkg = (info["package"] as? String) ?? ""
                    parsedVersions.append(ModSkinVersionOption(id: k, label: label, packageID: pkg))
                } else if let label = v as? String {
                    parsedVersions.append(ModSkinVersionOption(id: k, label: label, packageID: ""))
                }
            }
            parsedVersions.sort { $0.id < $1.id }
        }
        if parsedVersions.isEmpty {
            parsedVersions = ModSkinVersionOption.iosDefaults
        }

        var parsedSlots: [ModSkinSlotOption] = []
        if let rawSlots = payload["slots"] as? [[String: Any]] {
            for item in rawSlots {
                let id = (item["id"] as? String) ?? (item["slot"] as? String) ?? ""
                guard !id.isEmpty else { continue }
                let label = (item["label"] as? String) ?? (item["name"] as? String) ?? id.capitalized
                let def = (item["default"] as? String) ?? "\(id)-default"
                parsedSlots.append(ModSkinSlotOption(id: id, label: label, defaultItemID: def))
            }
        } else if let rawSlotsStr = payload["slots"] as? [String] {
            let defaultsById = Dictionary(uniqueKeysWithValues: ModSkinSlotOption.defaults.map { ($0.id, $0) })
            for id in rawSlotsStr {
                if let known = defaultsById[id] {
                    parsedSlots.append(known)
                } else {
                    parsedSlots.append(ModSkinSlotOption(id: id, label: id.capitalized, defaultItemID: "\(id)-default"))
                }
            }
        }
        if parsedSlots.isEmpty {
            parsedSlots = ModSkinSlotOption.defaults
        }

        return ModSkinManifest(versions: parsedVersions, slots: parsedSlots)
    }

    static func fetchCatalog(
        slot: String,
        version: String,
        query: String,
        offset: Int = 0,
        limit: Int = 60
    ) async throws -> (items: [ModSkinCatalogItem], hasMore: Bool) {
        var comps = URLComponents(string: apiBase)!
        comps.queryItems = [
            URLQueryItem(name: "action", value: "catalog"),
            URLQueryItem(name: "slot", value: slot),
            URLQueryItem(name: "version", value: version),
            URLQueryItem(name: "q", value: query),
            URLQueryItem(name: "offset", value: String(offset)),
            URLQueryItem(name: "limit", value: String(limit))
        ]
        guard let url = comps.url else { throw ModSkinStudioError.invalidURL }

        let session = makeSession()
        defer { session.invalidateAndCancel() }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(from: url)
        } catch {
            throw ModSkinStudioError.networkFailed(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw ModSkinStudioError.invalidResponse
        }

        let payload = (root["data"] as? [String: Any]) ?? root
        let rawItems = (payload["items"] as? [[String: Any]])
            ?? (root["items"] as? [[String: Any]])
            ?? []

        var result: [ModSkinCatalogItem] = []
        result.reserveCapacity(rawItems.count)
        for (idx, row) in rawItems.enumerated() {
            let id = (row["id"] as? String) ?? ""
            guard !id.isEmpty else { continue }
            let index = (row["index"] as? Int) ?? (offset + idx)
            let name = (row["name"] as? String) ?? id
            let rowSlot = (row["slot"] as? String) ?? slot
            let isDefault = (row["isDefault"] as? Bool) ?? id.hasSuffix("-default")
            let iconUrl = row["iconUrl"] as? String
            let patchable = (row["patchable"] as? Bool) ?? true
            result.append(ModSkinCatalogItem(
                index: index,
                id: id,
                name: name,
                slot: rowSlot,
                isDefault: isDefault,
                iconUrl: iconUrl,
                patchable: patchable
            ))
        }

        let total = (payload["total"] as? Int) ?? (root["total"] as? Int)
        let explicitHasMore = (payload["hasMore"] as? Bool) ?? (root["hasMore"] as? Bool)
        let hasMore = explicitHasMore ?? {
            if let total { return offset + result.count < total }
            return result.count >= limit
        }()

        return (result, hasMore)
    }

    static func exportModSkin(
        version: String,
        selections: [String: String]
    ) async throws -> ModSkinExportResponse {
        var comps = URLComponents(string: apiBase)!
        comps.queryItems = [URLQueryItem(name: "action", value: "export")]
        guard let url = comps.url else { throw ModSkinStudioError.invalidURL }

        var body: [String: Any] = [
            "version": version,
            "hair": selections["hair"] ?? "hair-default",
            "top": selections["top"] ?? "top-default",
            "bottom": selections["bottom"] ?? "bottom-default",
            "shoes": selections["shoes"] ?? "shoes-default",
            "mask": selections["mask"] ?? "mask-default",
            "face": selections["face"] ?? "face-default",
            "action": selections["action"] ?? "action-default",
            "format": "3105",
            "callbackScheme": callbackScheme
        ]
        for slot in ["hair", "top", "bottom", "shoes", "mask", "face", "action"] {
            if let v = selections[slot] { body[slot] = v }
        }

        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)

        let session = makeSession()
        defer { session.invalidateAndCancel() }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: req)
        } catch {
            throw ModSkinStudioError.networkFailed(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
              let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw ModSkinStudioError.invalidResponse
        }

        let ok = (dict["ok"] as? Bool) ?? false
        let aimIncluded = (dict["aimIncluded"] as? Bool) ?? false
        if aimIncluded {
            throw ModSkinStudioError.containsDisallowedContent
        }
        let errMsg = (dict["error"] as? String) ?? (dict["message"] as? String)
        guard ok else {
            throw ModSkinStudioError.exportFailed(errMsg ?? "")
        }

        return ModSkinExportResponse(
            ok: ok,
            aimIncluded: aimIncluded,
            id: (dict["id"] as? String) ?? "",
            filename: (dict["filename"] as? String) ?? "ModSkin_3D_PhucVN.3105",
            downloadUrl: dict["downloadUrl"] as? String,
            download3105Url: dict["download3105Url"] as? String,
            applySchemeUrl: dict["applySchemeUrl"] as? String,
            message: errMsg
        )
    }

    static func downloadPackageToTempAndRead(
        from remoteURL: URL,
        preferredFilename: String? = nil
    ) async throws -> (data: Data, filename: String) {
        guard isAllowedRemoteURL(remoteURL) else {
            throw ModSkinStudioError.invalidURL
        }

        let session = makeSession()
        defer { session.invalidateAndCancel() }

        let tempDownloadURL: URL
        let response: URLResponse
        do {
            (tempDownloadURL, response) = try await session.download(from: remoteURL)
        } catch {
            throw ModSkinStudioError.networkFailed(error.localizedDescription)
        }
        defer { try? FileManager.default.removeItem(at: tempDownloadURL) }

        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw ModSkinStudioError.invalidResponse
        }

        let safeName: String = {
            let candidate = preferredFilename
                ?? (response as? HTTPURLResponse)?.suggestedFilename
                ?? "ModSkin_3D_PhucVN.3105"
            let base = (candidate as NSString).lastPathComponent
            if base.lowercased().hasSuffix(".3105") { return base }
            return base + ".3105"
        }()

        let stagedTemp = FileManager.default.temporaryDirectory
            .appendingPathComponent("modskin-\(UUID().uuidString)-\(safeName)")
        defer { try? FileManager.default.removeItem(at: stagedTemp) }

        try? FileManager.default.removeItem(at: stagedTemp)
        try FileManager.default.moveItem(at: tempDownloadURL, to: stagedTemp)
        let data = try PatchProjectLibrary.readPackage(at: stagedTemp)
        return (data, safeName)
    }
}
