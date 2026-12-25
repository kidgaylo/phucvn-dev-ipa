import Foundation
import Darwin
import UIKit

// MARK: - Models

struct InstalledApp: Identifiable, Hashable {
    let bundleID: String
    let name: String
    let containerPath: String
    let version: String
    let icon: UIImage?

    var id: String { bundleID }
    var displayName: String {
        AppDisplayNamePolicy.resolve(bundleID: bundleID, candidates: [name])
    }

    static func == (lhs: InstalledApp, rhs: InstalledApp) -> Bool { lhs.id == rhs.id }
    func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

struct FileEntry: Identifiable, Hashable {
    let name: String
    let path: String
    let isDirectory: Bool
    let size: Int64
    let modifiedAt: Date?
    let childCount: Int?

    var id: String { path }
    var sizeText: String {
        guard size >= 0 else { return "—" }
        return ByteCountFormatter.string(fromByteCount: size, countStyle: .file)
    }

    init(
        name: String,
        path: String,
        isDirectory: Bool,
        size: Int64,
        modifiedAt: Date? = nil,
        childCount: Int? = nil
    ) {
        self.name = name
        self.path = path
        self.isDirectory = isDirectory
        self.size = size
        self.modifiedAt = modifiedAt
        self.childCount = childCount
    }

    func withDirectorySummary(_ summary: FileBrowserDirectorySummary?) -> FileEntry {
        FileEntry(
            name: name,
            path: path,
            isDirectory: isDirectory,
            size: summary?.byteCount ?? -2,
            modifiedAt: modifiedAt,
            childCount: summary?.childCount
        )
    }
}

// MARK: - Store

enum ContainerStore {
    static let appDataRoot = "/var/mobile/Containers/Data/Application"
    static let systemDataRoot = "/var/mobile/Containers/Data/System"
    private static var shouldUseBadQuery: Bool {
        ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 26
    }
    private static var canReachSystemAreas: Bool {
        ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 27
    }
    private static let badQueryFlagLock = NSLock()
    private static var preferredAltQueryFlags: Bool?
    private static let applicationBundleRoots: [(path: String, nested: Bool)] = [
        ("/var/containers/Bundle/Application", true),
        ("/Applications", false),
        ("/System/Applications", false)
    ]
    static let researchAppIdentifiers = [
        "com.apple.mobilesafari", "com.apple.mobilenotes", "com.apple.Maps",
        "com.apple.facetime", "com.apple.iBooks", "com.apple.podcasts",
        "com.apple.PosterBoard", "com.apple.mobilemail", "com.apple.weather",
        "com.apple.camera", "com.apple.Health", "com.apple.Fitness",
        "com.apple.tips", "com.apple.Passbook", "com.apple.reminders",
        "com.apple.stocks", "com.apple.news", "com.apple.Home", "com.apple.tv",
        "com.apple.shortcuts", "com.apple.freeform", "com.apple.calculator",
        "com.apple.MobileSMS", "com.apple.InCallService", "com.apple.Preferences",
        "com.apple.springboard", "com.apple.Photos", "com.apple.AppStore",
        "com.apple.Music", "com.apple.Bridge", "com.apple.Clock",
        "com.apple.VoiceMemos", "com.apple.Translate", "com.apple.measure",
        "com.apple.compass", "com.apple.Magnifier", "com.apple.DocumentsApp"
    ]

    private static let resolvedContainerCachePrefix = "3105.resolvedContainer."

    static var hasDirectContainerAccess: Bool {
        if KernelExploit.hasSandboxAccess() {
            return true
        }
        let canonicalRoot = canonicalPathOrSelf(appDataRoot)
        guard access(canonicalRoot, R_OK) == 0 else {
            return false
        }
        return (try? FileManager.default.contentsOfDirectory(atPath: canonicalRoot)) != nil
    }

    private static func canonicalPathOrSelf(_ path: String) -> String {
        ContainerDiscoveryMerger.canonicalPath(path)
    }

    static var supportsWorseQueryOnCurrentOS: Bool {
        let v = AppInfo.versionTuple
        return ExploitSupportPolicy.supportsWorseQuery(
            major: v.major,
            minor: v.minor,
            patch: v.patch,
            build: AppInfo.osBuild
        )
    }

    static func resolveAppContainerPath(bundleID: String) -> String? {
        guard (try? PatchPathValidator.canonicalBundleIdentifier(bundleID)) == bundleID else {
            return nil
        }

        if !hasDirectContainerAccess && bs_has_siri_entitlement() {
            _ = bs_wait_if_activating(5.0)
        }

        // 1. Cached resolved path from earlier run (verify existence, lease, & label match).
        if let cached = UserDefaults.standard.string(forKey: resolvedContainerCachePrefix + bundleID),
           isApplicationContainerPath(cached) {
            let canonical = ContainerDiscoveryMerger.canonicalPath(cached)
            _ = MCMActivateContainerPath(2, bundleID, false, nil)
            _ = grantContainerAccess(canonical)
            if FileManager.default.fileExists(atPath: canonical) {
                if let directMeta = readMetadataPlistDirect(containerPath: canonical),
                   directMeta.bundleID == bundleID {
                    log("patch: cached container resolved \(bundleID) -> \(canonical)")
                    return canonical
                }
                if !hasDirectContainerAccess,
                   let verifiedLabel = WQContainerBundleIdentifier(canonical),
                   verifiedLabel == bundleID {
                    log("patch: cached container resolved \(bundleID) -> \(canonical)")
                    return canonical
                }
            }
            UserDefaults.standard.removeObject(forKey: resolvedContainerCachePrefix + bundleID)
        }

        // 2. Fast direct scan when sandbox access is active (blobswap / kexploit / unsandboxed).
        if hasDirectContainerAccess,
           let direct = resolveAppContainerPathDirectly(bundleID: bundleID) {
            let canonical = ContainerDiscoveryMerger.canonicalPath(direct)
            cacheResolvedContainerPath(canonical, for: bundleID)
            log("patch: direct scan resolved \(bundleID) -> \(canonical)")
            return canonical
        }

        // 3. Primary MCM single lookup (works on iOS <= 26 or when entitled).
        var lookupError: NSString?
        if let path = MCMActivateContainerPath(2, bundleID, false, &lookupError),
           isApplicationContainerPath(path) {
            let canonical = ContainerDiscoveryMerger.canonicalPath(path)
            _ = grantContainerAccess(canonical)
            cacheResolvedContainerPath(canonical, for: bundleID)
            log("patch: MHA-C2 resolved \(bundleID) -> \(canonical)")
            return canonical
        }
        let detail = lookupError.map(String.init) ?? "unavailable"
        log("patch: MHA-C2 could not resolve \(bundleID), detail=\(detail)")

        // 4. MCM multi-class enumeration map.
        if let mcmPath = WQMCMContainerPathForBundleID(bundleID),
           isApplicationContainerPath(mcmPath) {
            let canonical = ContainerDiscoveryMerger.canonicalPath(mcmPath)
            _ = grantContainerAccess(canonical)
            cacheResolvedContainerPath(canonical, for: bundleID)
            log("patch: MCM multi-class resolved \(bundleID) -> \(canonical)")
            return canonical
        }

        // 5. LaunchServices API proxy (when permitted by the OS).
        let proxyInfo = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
        if let proxyContainer = proxyInfo["container"] as? String,
           isApplicationContainerPath(proxyContainer) {
            let canonical = ContainerDiscoveryMerger.canonicalPath(proxyContainer)
            if FileManager.default.fileExists(atPath: canonical) || grantContainerAccess(canonical) >= 0 {
                _ = grantContainerAccess(canonical)
                cacheResolvedContainerPath(canonical, for: bundleID)
                log("patch: LS proxy resolved \(bundleID) -> \(canonical)")
                return canonical
            }
        }

        // 6. LaunchServices CSStore2 database lookup (primary fast path on iOS 26.0-27.3b1 worse_query).
        if !hasDirectContainerAccess && supportsWorseQueryOnCurrentOS,
           let lsPath = WQResolveAppContainerPathFast(bundleID),
           isApplicationContainerPath(lsPath) {
            let canonical = ContainerDiscoveryMerger.canonicalPath(lsPath)
            _ = grantContainerAccess(canonical)
            cacheResolvedContainerPath(canonical, for: bundleID)
            log("patch: LaunchServices CSStore2 resolved \(bundleID) -> \(canonical)")
            return canonical
        }

        // 7. Dynamic volume inode scan + container xattr / metadata plist identification (worse_query OS only).
        if !hasDirectContainerAccess && supportsWorseQueryOnCurrentOS,
           let scanned = resolveAppContainerPathByMetadataScan(bundleID: bundleID) {
            let canonical = ContainerDiscoveryMerger.canonicalPath(scanned)
            _ = grantContainerAccess(canonical)
            cacheResolvedContainerPath(canonical, for: bundleID)
            log("patch: filesystem container scan resolved \(bundleID) -> \(canonical)")
            return canonical
        }
        return nil
    }

    private static func resolveAppContainerPathDirectly(bundleID: String) -> String? {
        let root = ContainerDiscoveryMerger.canonicalPath(appDataRoot)
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: root),
              !names.isEmpty else {
            return nil
        }
        let savedStateSuffix = bundleID + ".savedState"
        let prefPlistName = bundleID + ".plist"
        for name in names where UUID(uuidString: name) != nil {
            let dir = (root as NSString).appendingPathComponent(name)
            if let meta = readMetadataPlistDirect(containerPath: dir),
               meta.bundleID == bundleID {
                return dir
            }
            let lib = (dir as NSString).appendingPathComponent("Library")
            let savedState = ((lib as NSString).appendingPathComponent("Saved Application State") as NSString)
                .appendingPathComponent(savedStateSuffix)
            if FileManager.default.fileExists(atPath: savedState) {
                return dir
            }
            let pref = ((lib as NSString).appendingPathComponent("Preferences") as NSString)
                .appendingPathComponent(prefPlistName)
            if FileManager.default.fileExists(atPath: pref) {
                return dir
            }
        }
        return nil
    }

    private static func readMetadataPlistDirect(containerPath: String) -> ContainerMetadata? {
        let metadataPath = metadataPath(for: containerPath)
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: metadataPath)),
              let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else {
            return nil
        }
        let bundleID = (plist["MCMMetadataIdentifier"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !bundleID.isEmpty else { return nil }
        var displayName = ""
        if let info = plist["MCMMetadataInfo"] as? [String: Any] {
            displayName = (info["CFBundleDisplayName"] as? String) ?? (info["CFBundleName"] as? String) ?? ""
        }
        return ContainerMetadata(bundleID: bundleID, displayName: displayName)
    }

    private static func cacheResolvedContainerPath(_ path: String, for bundleID: String) {
        UserDefaults.standard.set(path, forKey: resolvedContainerCachePrefix + bundleID)
    }

    static func resolveAppContainerPathByMetadataScan(bundleID: String) -> String? {
        if !supportsWorseQueryOnCurrentOS && !hasDirectContainerAccess {
            log("patch: metadata scan skipped — sandbox access not active")
            return nil
        }
        if let fastScanned = WQScanApplicationContainersForBundleID(bundleID),
           isApplicationContainerPath(fastScanned) {
            return ContainerDiscoveryMerger.canonicalPath(fastScanned)
        }
        let dirs = enumerateDirectories(path: appDataRoot)
        guard !dirs.isEmpty else {
            log("patch: metadata scan unavailable — no containers enumerated")
            return nil
        }
        for dir in dirs {
            guard UUID(uuidString: (dir as NSString).lastPathComponent) != nil else { continue }
            _ = grantContainerAccess(dir)
            if let ident = WQContainerBundleIdentifier(dir), ident == bundleID {
                let canonical = ContainerDiscoveryMerger.canonicalPath(dir)
                if isApplicationContainerPath(canonical) {
                    return canonical
                }
            }
            guard let metadata = readContainerMetadata(containerPath: dir),
                  metadata.bundleID == bundleID else { continue }
            let canonical = ContainerDiscoveryMerger.canonicalPath(dir)
            guard isApplicationContainerPath(canonical) else { continue }
            return canonical
        }
        return nil
    }

    // MARK: Primary — MobileInstallation / LSApplicationWorkspace

    static func installedAppsFromAPI() -> [InstalledApp] {
        let raw = installedAppInfo() as? [String: [String: Any]] ?? [:]
        var apps: [InstalledApp] = []
        var missingContainer = 0
        for (bundleID, info) in raw {
            var containerPath = info["container"] as? String ?? ""
            if containerPath.isEmpty {
                var lookupError: NSString?
                if let resolved = MCMActivateContainerPath(2, bundleID, false, &lookupError),
                   isApplicationContainerPath(resolved) {
                    containerPath = resolved
                } else {
                    missingContainer += 1
                }
            }
            // Skip entries we cannot browse — empty path is dropped by mergers anyway.
            guard !containerPath.isEmpty else { continue }
            apps.append(InstalledApp(
                bundleID: bundleID,
                name: info["name"] as? String ?? "",
                containerPath: containerPath,
                version: info["version"] as? String ?? "",
                icon: info["icon"] as? UIImage
            ))
        }
        log("browser: LS/API apps=\(apps.count) raw=\(raw.count) missingContainer=\(missingContainer)")
        return apps
    }

    static func applicationBundleMetadataCatalog() -> [String: ApplicationBundleMetadata] {
        var catalog: [String: ApplicationBundleMetadata] = [:]
        for root in applicationBundleRoots {
            for metadata in applicationBundleMetadata(at: root.path, nested: root.nested) {
                catalog[metadata.bundleID] = metadata
            }
        }
        log("browser: app-bundle metadata resolved \(catalog.count) names")
        return catalog
    }

    static func applyingBundleMetadata(
        to apps: [InstalledApp],
        catalog: [String: ApplicationBundleMetadata]
    ) -> [InstalledApp] {
        apps.map { app in
            guard let metadata = catalog[app.bundleID] else { return app }
            return InstalledApp(
                bundleID: app.bundleID,
                name: AppDisplayNamePolicy.resolve(
                    bundleID: app.bundleID,
                    candidates: [metadata.displayName, app.name]
                ),
                containerPath: app.containerPath,
                version: app.version.isEmpty ? metadata.version : app.version,
                icon: app.icon
            )
        }
    }

    static func dynamicAppIdentifiers() -> [String] {
        var enumerationError: NSString?
        let identifiers = MCMEnumerateIdentifiersForClass(2, 1_024, &enumerationError)
        let enumerationDetail = enumerationError.map { String($0) } ?? "none"
        log("browser: MCM class-2 identifiers=\(identifiers.count) detail=\(enumerationDetail)")
        return identifiers
    }

    static func installedAppsFromMCM(
        identifiers: [String]? = nil,
        bundleMetadata: [String: ApplicationBundleMetadata] = [:]
    ) -> [InstalledApp] {
        let identifiers = identifiers ?? dynamicAppIdentifiers()

        var apps: [InstalledApp] = []
        for (index, bundleID) in identifiers.enumerated() {
            var lookupError: NSString?
            guard let containerPath = MCMActivateContainerPath(2, bundleID, false, &lookupError) else {
                let lookupDetail = lookupError.map { String($0) } ?? "no path"
                if index < 3 { log("mcm[\(index)]: \(bundleID) -> \(lookupDetail)") }
                continue
            }
            if index < 3 { log("mcm[\(index)]: \(bundleID) -> \(containerPath)") }

            let rawInfo = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
            let metadata = bundleMetadata[bundleID]
            apps.append(InstalledApp(
                bundleID: bundleID,
                name: AppDisplayNamePolicy.resolve(
                    bundleID: bundleID,
                    candidates: [metadata?.displayName, rawInfo["name"] as? String]
                ),
                containerPath: containerPath,
                version: rawInfo["version"] as? String ?? metadata?.version ?? "",
                icon: rawInfo["icon"] as? UIImage
            ))
        }
        log("browser: MCM resolved \(apps.count)/\(identifiers.count) app paths")
        return apps
    }

    // MARK: LaunchServices store discovery

    static func installedAppsFromMHACandidates(
        identifiers: [String],
        bundleMetadata: [String: ApplicationBundleMetadata] = [:],
        progress: (([InstalledApp]) -> Void)? = nil
    ) -> [InstalledApp] {
        guard !identifiers.isEmpty else {
            log("browser: MHA catalog returned no bundle candidates")
            return []
        }

        var apps: [InstalledApp] = []
        var mhaDeniedCount = 0
        var lastProgressPublication = ProcessInfo.processInfo.systemUptime
        for (index, bundleID) in identifiers.enumerated() {
            var lookupError: NSString?
            guard let containerPath = MCMActivateContainerPath(
                2,
                bundleID,
                false,
                &lookupError
            ),
                  isApplicationContainerPath(containerPath) else {
                let detail = lookupError.map { String($0) } ?? "invalid app-data path"
                if index < 3 {
                    log("mha-candidate[\(index)]: \(bundleID) -> \(detail)")
                }
                if detail.localizedCaseInsensitiveContains("MobileHouseArrest") {
                    mhaDeniedCount += 1
                    if apps.isEmpty && mhaDeniedCount >= 5 {
                        log("browser: MHA-C2 host entitlement denied; skipping remaining \(identifiers.count - index - 1) probes")
                        break
                    }
                }
                continue
            }

            let rawInfo = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
            let metadata = bundleMetadata[bundleID]
            apps.append(InstalledApp(
                bundleID: bundleID,
                name: AppDisplayNamePolicy.resolve(
                    bundleID: bundleID,
                    candidates: [metadata?.displayName, rawInfo["name"] as? String]
                ),
                containerPath: containerPath,
                version: rawInfo["version"] as? String ?? metadata?.version ?? "",
                icon: rawInfo["icon"] as? UIImage
            ))
            if apps.count <= 5 {
                log("browser: MHA-C2 resolved \(bundleID) -> \(containerPath)")
            }
            // Publish at most a few times per second. The old per-8-app callback
            // made SwiftUI repeatedly diff and redraw the whole list during scans.
            if apps.count.isMultiple(of: 32) {
                let now = ProcessInfo.processInfo.systemUptime
                if now - lastProgressPublication >= 0.35 {
                    lastProgressPublication = now
                    progress?(apps)
                }
            }
        }

        progress?(apps)
        log("browser: MHA-C2 resolved \(apps.count)/\(identifiers.count) bundle candidates")
        return apps
    }

    private static func applicationBundleMetadata(
        at rootPath: String,
        nested: Bool
    ) -> [ApplicationBundleMetadata] {
        let grantResult = grantContainerAccess(rootPath)

        let fileManager = FileManager.default
        guard let rootEntries = try? fileManager.contentsOfDirectory(atPath: rootPath) else {
            log("browser: app-bundle metadata unavailable root=\(rootPath) grant=\(grantResult)")
            return []
        }

        let bundlePaths: [String]
        if nested {
            bundlePaths = rootEntries.prefix(2_048).flatMap { entry -> [String] in
                guard UUID(uuidString: entry) != nil else { return [] }
                let containerPath = (rootPath as NSString).appendingPathComponent(entry)
                let children = (try? fileManager.contentsOfDirectory(atPath: containerPath)) ?? []
                return children.prefix(16).compactMap { child in
                    guard child.hasSuffix(".app") else { return nil }
                    return (containerPath as NSString).appendingPathComponent(child)
                }
            }
        } else {
            bundlePaths = rootEntries.prefix(2_048).compactMap { entry in
                guard entry.hasSuffix(".app") else { return nil }
                return (rootPath as NSString).appendingPathComponent(entry)
            }
        }

        return bundlePaths.compactMap { bundlePath in
            let infoPath = (bundlePath as NSString).appendingPathComponent("Info.plist")
            let infoSize = (try? fileManager.attributesOfItem(atPath: infoPath)[.size] as? NSNumber)?
                .int64Value ?? 0
            guard infoSize > 0, infoSize <= 2 * 1_024 * 1_024 else { return nil }
            guard let plistData = try? Data(contentsOf: URL(fileURLWithPath: infoPath)) else {
                return nil
            }
            return ApplicationBundleMetadataReader.metadata(
                from: plistData,
                localizedInfo: Bundle(path: bundlePath)?.localizedInfoDictionary
            )
        }
    }

    static func fastResolvedApps(
        allowInodeScan: Bool = false,
        bundleMetadata: [String: ApplicationBundleMetadata] = [:]
    ) -> [InstalledApp] {
        var resolved: [InstalledApp] = []
        var seenPaths = Set<String>()

        func appendApp(bundleID: String, containerPath: String, directName: String = "") {
            let cleanID = bundleID.trimmingCharacters(in: .whitespacesAndNewlines)
            guard ContainerBundleCandidateResolver.isValidBundleIdentifier(cleanID),
                  !cleanID.hasPrefix("systemgroup.") else {
                return
            }
            let canonicalPath = ContainerDiscoveryMerger.canonicalPath(containerPath)
            guard isApplicationContainerPath(canonicalPath),
                  seenPaths.insert(canonicalPath).inserted else {
                return
            }
            let metadata = bundleMetadata[cleanID]
            let displayName = AppDisplayNamePolicy.resolve(
                bundleID: cleanID,
                candidates: [
                    metadata?.displayName,
                    directName.isEmpty ? nil : directName
                ]
            )
            resolved.append(InstalledApp(
                bundleID: cleanID,
                name: displayName,
                containerPath: canonicalPath,
                version: metadata?.version ?? "",
                icon: nil
            ))
        }

        let canonicalRoot = ContainerDiscoveryMerger.canonicalPath(appDataRoot)
        if hasDirectContainerAccess,
           let entries = try? FileManager.default.contentsOfDirectory(atPath: canonicalRoot) {
            for name in entries where UUID(uuidString: name) != nil {
                let dir = (canonicalRoot as NSString).appendingPathComponent(name)
                if let meta = readMetadataPlistDirect(containerPath: dir) {
                    appendApp(bundleID: meta.bundleID, containerPath: dir, directName: meta.displayName)
                }
            }
            if !resolved.isEmpty {
                log("browser: fast direct container scan resolved \(resolved.count) apps")
                return resolved
            }
        }

        if !hasDirectContainerAccess && (!allowInodeScan || supportsWorseQueryOnCurrentOS) {
            let lsMap = WQLaunchServicesAppContainerMap(allowInodeScan)
            for (containerPath, bundleID) in lsMap {
                appendApp(bundleID: bundleID, containerPath: containerPath)
            }
            if !resolved.isEmpty {
                log("browser: fast LaunchServices CSStore2 map (scan=\(allowInodeScan)) resolved \(resolved.count) apps")
            }
        }

        return resolved
    }

    static func launchServicesStoreIdentifiers() -> [String] {
        let maximumCandidateCount = 65_536
        var identifiers: [String] = []
        var seenIdentifiers = Set<String>()

        for identifier in WQLaunchServicesAllIdentifiers(UInt(maximumCandidateCount), false)
        where seenIdentifiers.insert(identifier).inserted {
            identifiers.append(identifier)
        }
        if !identifiers.isEmpty {
            log("browser: LaunchServices fast snapshot provided \(identifiers.count) candidates")
            return identifiers
        }

        var cachePaths: [String] = []
        var seenCachePaths = Set<String>()

        func addCachePath(_ rawPath: String) {
            let path = ContainerDiscoveryMerger.canonicalPath(rawPath)
            guard !path.isEmpty, seenCachePaths.insert(path).inserted else { return }
            cachePaths.append(path)
        }

        var leasedCachePaths = Set<String>()
        var serviceLookupError: NSString?
        if let servicePath = MCMActivateContainerPath(
            10,
            "com.apple.lsd",
            false,
            &serviceLookupError
        ) {
            let cachePath = (servicePath as NSString).appendingPathComponent("Library/Caches")
            addCachePath(cachePath)
            leasedCachePaths.insert(ContainerDiscoveryMerger.canonicalPath(cachePath))
        } else if shouldUseBadQuery {
            let detail = serviceLookupError.map { String($0) } ?? "no path"
            log("browser: MCM com.apple.lsd activation unavailable detail=\(detail)")
        }

        if canReachSystemAreas {
            let traversedSystemDirectories = enumerateDirectoriesWithTraversalGrant(path: systemDataRoot)
            let systemDirectories = traversedSystemDirectories.isEmpty
                ? enumerateDirectories(path: systemDataRoot)
                : traversedSystemDirectories
            for directory in systemDirectories {
                // Attempt the raw metadata read even without a traversal grant:
                // it succeeds when the sandbox escape is active, which is the
                // only path left when MCM/bad_query grants are denied.
                guard readContainerMetadata(containerPath: directory)?.bundleID == "com.apple.lsd" else {
                    continue
                }
                addCachePath((directory as NSString).appendingPathComponent("Library/Caches"))
            }
        }

        // Older and Simulator layouts keep the same store outside the MCM
        // service-container layout. They are harmless fallbacks on device.
        addCachePath("/var/db/lsd")
        addCachePath("/var/mobile/Library/Caches")

        for cachePath in cachePaths where identifiers.count < maximumCandidateCount {
            let hasLease = leasedCachePaths.contains(
                ContainerDiscoveryMerger.canonicalPath(cachePath)
            )
            if !hasLease, shouldUseBadQuery {
                let handle = grantContainerAccess(cachePath)
                if handle < 0 {
                    log("browser: LaunchServices traversal grant failed \(cachePath) -> \(handle)")
                    continue
                }
            }

            let names = (try? FileManager.default.contentsOfDirectory(atPath: cachePath)) ?? []
            for name in names where identifiers.count < maximumCandidateCount {
                guard name.hasPrefix("com.apple.LaunchServices-"),
                      name.hasSuffix("-v2.csstore") else {
                    continue
                }
                let storePath = (cachePath as NSString).appendingPathComponent(name)
                guard let size = (try? FileManager.default.attributesOfItem(atPath: storePath)[.size]) as? NSNumber,
                      size.uint64Value > 0,
                      size.uint64Value <= 64 * 1_024 * 1_024,
                      let data = try? Data(contentsOf: URL(fileURLWithPath: storePath), options: .mappedIfSafe) else {
                    continue
                }
                let remaining = maximumCandidateCount - identifiers.count
                let extracted = LaunchServicesCandidateExtractor.identifiers(from: data, limit: remaining)
                for identifier in extracted where seenIdentifiers.insert(identifier).inserted {
                    identifiers.append(identifier)
                }
                log("browser: LaunchServices store \(name) bytes=\(data.count) candidates=\(identifiers.count)")
            }
        }

        log("browser: LaunchServices store total candidates=\(identifiers.count)")
        return identifiers
    }

    static func isApplicationContainerPath(_ path: String) -> Bool {
        let canonicalRoot = ContainerDiscoveryMerger.canonicalPath(appDataRoot)
        let canonicalPath = ContainerDiscoveryMerger.canonicalPath(path)
        guard canonicalPath.hasPrefix(canonicalRoot + "/") else { return false }
        return UUID(uuidString: (canonicalPath as NSString).lastPathComponent) != nil
    }

    // MARK: Filesystem discovery

    static func enumerateDirectories(path: String, maxInode: Int64 = 0) -> [String] {
        let clean = path.hasSuffix("/") ? String(path.dropLast()) : path
        guard clean.hasPrefix("/") else { return [] }

        if let names = try? FileManager.default.contentsOfDirectory(atPath: clean), !names.isEmpty {
            return names.map { (clean as NSString).appendingPathComponent($0) }
        }

        let entries = WQEnumerateChildDirectories(clean, maxInode)
        if !entries.isEmpty {
            log("enumerate: dynamic inode/grant enumeration for \(clean) -> \(entries.count) entries")
            return entries
        }

        guard shouldUseBadQuery else {
            log("enumerate: FileManager unavailable for \(clean) on iOS < 26")
            return []
        }

        let effectiveBound = maxInode > 0 ? maxInode : WQVolumeMaxInode()
        guard effectiveBound > 0 else {
            log("enumerate: dynamic max inode unavailable for \(clean)")
            return []
        }
        var pathC = clean.utf8CString.map { Int8($0) }
        guard let result = bad_query_list(&pathC, effectiveBound) else {
            log("enumerate: NULL for \(clean)")
            return []
        }
        defer { free(result) }
        let list = String(cString: result).components(separatedBy: "\n").filter { !$0.isEmpty }
        if !list.isEmpty {
            log("enumerate: inode fallback for \(clean) -> \(list.count) entries")
        } else {
            log("enumerate: FileManager+inode unavailable for \(clean)")
        }
        return list
    }

    static func enumerateDirectoriesWithTraversalGrant(path: String) -> [String] {
        if shouldUseBadQuery {
            _ = grantContainerAccess(path)
        }
        if let names = try? FileManager.default.contentsOfDirectory(atPath: path), !names.isEmpty {
            return names.map { (path as NSString).appendingPathComponent($0) }
        }
        return enumerateDirectories(path: path)
    }

    static func readContainerMetadata(containerPath: String) -> ContainerMetadata? {
        if hasDirectContainerAccess,
           let direct = readMetadataPlistDirect(containerPath: containerPath) {
            return direct
        }
        if shouldUseBadQuery {
            _ = grantContainerAccess(containerPath)
        }
        if let ident = WQContainerBundleIdentifier(containerPath) {
            // Try reading optional display name from metadata plist if readable, otherwise return xattr/LS ID.
            let metadataPath = metadataPath(for: containerPath)
            if let validData = try? Data(contentsOf: URL(fileURLWithPath: metadataPath)),
               let plist = try? PropertyListSerialization.propertyList(from: validData, options: [], format: nil) as? [String: Any],
               let info = plist["MCMMetadataInfo"] as? [String: Any] {
                let displayName = (info["CFBundleDisplayName"] as? String) ?? (info["CFBundleName"] as? String) ?? ""
                return ContainerMetadata(bundleID: ident, displayName: displayName)
            }
            return ContainerMetadata(bundleID: ident, displayName: "")
        }

        let metadataPath = metadataPath(for: containerPath)
        var data: Data?
        if let fd = fopen(metadataPath, "r") {
            var buffer = [UInt8](repeating: 0, count: 65536)
            var bytes: [UInt8] = []
            while true {
                let n = fread(&buffer, 1, buffer.count, fd)
                if n <= 0 { break }
                bytes.append(contentsOf: buffer[0..<n])
            }
            fclose(fd)
            if !bytes.isEmpty { data = Data(bytes) }
        }
        if data == nil { data = try? Data(contentsOf: URL(fileURLWithPath: metadataPath)) }

        guard let validData = data,
              let plist = try? PropertyListSerialization.propertyList(from: validData, options: [], format: nil) as? [String: Any] else {
            return nil
        }

        let bundleID = plist["MCMMetadataIdentifier"] as? String ?? ""
        var displayName = ""
        if let info = plist["MCMMetadataInfo"] as? [String: Any] {
            displayName = (info["CFBundleDisplayName"] as? String) ?? (info["CFBundleName"] as? String) ?? ""
        }
        return ContainerMetadata(bundleID: bundleID, displayName: displayName)
    }

    static func metadataPath(for containerPath: String) -> String {
        (containerPath as NSString).appendingPathComponent(
            ".com.apple.mobile_container_manager.metadata.plist"
        )
    }

    @discardableResult
    static func grantContainerAccess(_ containerPath: String) -> Int64 {
        guard shouldUseBadQuery else { return 0 }
        if KernelExploit.hasSandboxAccess() { return 0 }
        let clean = containerPath.hasSuffix("/") && containerPath.count > 1
            ? String(containerPath.dropLast())
            : containerPath
        return WQGrantPath(clean) ? 1 : -1
    }

    static func ensurePathChainAccess(from containerRoot: URL, to target: URL) {
        guard shouldUseBadQuery, !KernelExploit.hasSandboxAccess() else { return }
        _ = WQGrantPathChain(containerRoot.path, target.path)
    }

    static func ensureDirectoryAccess(_ directory: URL) {
        guard shouldUseBadQuery, !KernelExploit.hasSandboxAccess() else { return }
        _ = WQGrantPath(directory.path)
    }

    static func appGroupDiagnostics() -> String {
        WQAppGroupDiagnosticReport()
    }

    static func containersFromFilesystem() -> [InstalledApp] {
        let grantedDirectories = enumerateDirectoriesWithTraversalGrant(path: appDataRoot)
        let dirs: [String]
        if grantedDirectories.isEmpty {
            dirs = enumerateDirectories(path: appDataRoot)
            log("browser: filesystem root=\(appDataRoot) inode fallback enumerated \(dirs.count) containers")
        } else {
            dirs = grantedDirectories
            log("browser: filesystem root=\(appDataRoot) traversal enumerated \(dirs.count) containers")
        }
        let apps = dirs.compactMap { dir -> InstalledApp? in
            let uuid = (dir as NSString).lastPathComponent
            guard UUID(uuidString: uuid) != nil else { return nil }
            let fallback = ContainerIdentityResolver.fallbackIdentity(containerPath: dir)
            return InstalledApp(
                bundleID: fallback.bundleID,
                name: fallback.displayName,
                containerPath: dir,
                version: "",
                icon: nil
            )
        }
        log("browser: filesystem accepted \(apps.count)/\(dirs.count) app containers")
        return apps
    }

    static func inferredApp(
        for fallback: InstalledApp,
        knownAppsByBundleID: [String: InstalledApp],
        launchServicesIdentifiers: Set<String>
    ) -> InstalledApp? {
        guard UUID(uuidString: fallback.bundleID) != nil else { return fallback }

        // Read the MCM metadata plist directly. With the sandbox escape
        // active the raw read succeeds even when every MCM/bad_query grant
        // is denied; without it the read simply fails and we fall through.
        if let metadata = readContainerMetadata(containerPath: fallback.containerPath) {
            let bundleID = metadata.bundleID.trimmingCharacters(in: .whitespacesAndNewlines)
            if ContainerBundleCandidateResolver.isValidBundleIdentifier(bundleID),
               !bundleID.hasPrefix("systemgroup.") {
                let info = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
                let resolvedName = metadata.displayName.isEmpty
                    ? (info["name"] as? String ?? bundleID)
                    : metadata.displayName
                return InstalledApp(
                    bundleID: bundleID,
                    name: resolvedName,
                    containerPath: fallback.containerPath,
                    version: info["version"] as? String ?? "",
                    icon: info["icon"] as? UIImage
                )
            }
        }

        let _ = grantContainerAccess(fallback.containerPath)

        let libraryPath = (fallback.containerPath as NSString).appendingPathComponent("Library")
        let savedStatePath = (libraryPath as NSString).appendingPathComponent("Saved Application State")
        let preferencesPath = (libraryPath as NSString).appendingPathComponent("Preferences")
        let savedStates = (try? FileManager.default.contentsOfDirectory(atPath: savedStatePath)) ?? []
        let preferences = (try? FileManager.default.contentsOfDirectory(atPath: preferencesPath)) ?? []
        let strongCandidates = ContainerBundleCandidateResolver.candidates(
            savedStateNames: savedStates,
            preferenceFileNames: []
        )
        let candidates = ContainerBundleCandidateResolver.candidates(
            savedStateNames: savedStates,
            preferenceFileNames: preferences
        )

        func resolvedApp(from candidates: [String], source: String) -> InstalledApp? {
            for bundleID in candidates {
                if let known = knownAppsByBundleID[bundleID] {
                    return InstalledApp(
                        bundleID: bundleID,
                        name: known.name,
                        containerPath: fallback.containerPath,
                        version: known.version,
                        icon: known.icon
                    )
                }

                let info = appInfoForBundleID(bundleID) as? [String: Any] ?? [:]
                guard info["found"] as? Bool == true else { continue }
                return InstalledApp(
                    bundleID: bundleID,
                    name: info["name"] as? String ?? bundleID,
                    containerPath: fallback.containerPath,
                    version: info["version"] as? String ?? "",
                    icon: info["icon"] as? UIImage
                )
            }

            guard let bundleID = ContainerBundleCandidateResolver.confirmedCandidate(
                candidates: candidates,
                launchServicesIdentifiers: launchServicesIdentifiers
            ) else {
                return nil
            }
            let uuid = (fallback.containerPath as NSString).lastPathComponent
            log("browser: content+LaunchServices confirmed \(uuid) -> \(bundleID) source=\(source)")
            return InstalledApp(
                bundleID: bundleID,
                name: bundleID,
                containerPath: fallback.containerPath,
                version: "",
                icon: nil
            )
        }

        if let app = resolvedApp(from: candidates, source: "state/preferences") {
            return app
        }
        if let bundleID = strongCandidates.first {
            return InstalledApp(
                bundleID: bundleID,
                name: bundleID,
                containerPath: fallback.containerPath,
                version: "",
                icon: nil
            )
        }

        let artifactPaths = [
            (libraryPath as NSString).appendingPathComponent("SplashBoard/Snapshots"),
            (libraryPath as NSString).appendingPathComponent("Caches/Snapshots"),
            (libraryPath as NSString).appendingPathComponent("Cookies"),
            (libraryPath as NSString).appendingPathComponent("WebKit")
        ]
        let artifactNames = artifactPaths.flatMap {
            (try? FileManager.default.contentsOfDirectory(atPath: $0)) ?? []
        }
        let artifactCandidates = ContainerBundleCandidateResolver.candidates(
            savedStateNames: [],
            preferenceFileNames: [],
            artifactNames: artifactNames
        )
        if let app = resolvedApp(from: artifactCandidates, source: "artifacts") {
            return app
        }

        let uuid = (fallback.containerPath as NSString).lastPathComponent
        let preview = (candidates + artifactCandidates).prefix(6).joined(separator: ",")
        log("browser: unresolved \(uuid) metadata=unavailable savedStates=\(savedStates.count) preferences=\(preferences.count) artifacts=\(artifactNames.count) candidates=[\(preview)]")
        return nil
    }

    static func inferUnidentifiedApps(
        in apps: [InstalledApp],
        knownApps: [InstalledApp],
        launchServicesIdentifiers: Set<String> = []
    ) -> [InstalledApp] {
        let knownByBundleID = Dictionary(knownApps.map { ($0.bundleID, $0) }, uniquingKeysWith: { first, _ in first })
        var inferredCount = 0
        let result = apps.enumerated().map { index, app -> InstalledApp in
            guard UUID(uuidString: app.bundleID) != nil,
                  let inferred = autoreleasepool(invoking: {
                      inferredApp(
                        for: app,
                        knownAppsByBundleID: knownByBundleID,
                        launchServicesIdentifiers: launchServicesIdentifiers
                      )
                  }) else {
                return app
            }
            inferredCount += 1
            if inferredCount <= 5 {
                log("browser: inferred \((app.containerPath as NSString).lastPathComponent) -> \(inferred.bundleID)")
            }
            return inferred
        }
        let unresolvedCount = result.filter { UUID(uuidString: $0.bundleID) != nil }.count
        log("browser: inferred identities for \(inferredCount)/\(apps.count) merged containers; unresolved=\(unresolvedCount)")
        return result
    }

    // MARK: File browsing

    static func listFiles(at path: String) -> [FileEntry] {
        let fm = FileManager.default
        var items = try? fm.contentsOfDirectory(atPath: path)
        if items == nil {
            _ = grantContainerAccess(path)
            items = try? fm.contentsOfDirectory(atPath: path)
        }
        guard let items else {
            log("listFiles: FAILED for \(path) errno=\(errno)")
            return []
        }
        var entries: [FileEntry] = []
        for item in items {
            if item.hasPrefix(".") { continue }
            let full = (path as NSString).appendingPathComponent(item)
            guard let attributes = try? fm.attributesOfItem(atPath: full) else { continue }
            // Never expose symbolic links as folders/files in the browser: resolving a
            // directory link could navigate outside the selected application container.
            if let itemType = attributes[.type] as? FileAttributeType,
               itemType == .typeSymbolicLink {
                continue
            }
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: full, isDirectory: &isDir) else { continue }
            let size = isDir.boolValue
                ? -1
                : (attributes[.size] as? NSNumber)?.int64Value ?? 0
            entries.append(
                FileEntry(
                    name: item,
                    path: full,
                    isDirectory: isDir.boolValue,
                    size: size,
                    modifiedAt: attributes[.modificationDate] as? Date
                )
            )
        }
        return entries.sorted {
            if $0.isDirectory != $1.isDirectory { return $0.isDirectory }
            return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
    }

    static func readTextFile(at path: String, limit: Int = 200_000) -> String {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
            return "Unable to read file."
        }
        let truncated = data.prefix(limit)
        if let text = String(data: truncated, encoding: .utf8) {
            return data.count > limit ? text + "\n… [truncated]" : text
        }
        if let text = String(data: truncated, encoding: .utf16) {
            return data.count > limit ? text + "\n… [truncated]" : text
        }
        return "Binary data (\(data.count) bytes) — not text."
    }
}
