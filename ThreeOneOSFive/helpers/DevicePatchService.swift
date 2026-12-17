import CryptoKit
import Darwin
import Foundation

struct BundledOriginalFile: Identifiable, Equatable {
    let filename: String
    let bundleID: String
    let relativePath: String
    let subdirectory: String

    var id: String { "\(bundleID)|\(filename)" }

    var displayBundleLabel: String {
        if DevicePatchService.sharedFFBundleIDs.contains(bundleID) {
            return "FFVN • FFTH"
        }
        return bundleID
    }

    var bundleURL: URL? {
        Bundle.main.url(forResource: filename, withExtension: nil, subdirectory: subdirectory)
            ?? (subdirectory == "OriginalFiles"
                ? Bundle.main.url(forResource: filename, withExtension: nil)
                : nil)
    }

    var byteCount: Int64 {
        guard let url = bundleURL,
              let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize else {
            return 0
        }
        return Int64(size)
    }

    static func files(for gameCategory: PatchGameCategory) -> [BundledOriginalFile] {
        switch gameCategory {
        case .ffvn, .ffth:
            let bundleID = gameCategory.targetBundleID
            return [
                BundledOriginalFile(
                    filename: "assetindexer.U6Zffc4YIR3DslNj3cXvYGAqz58~3D",
                    bundleID: bundleID,
                    relativePath: "Documents/contentcache/Compulsory/ios/gameassetbundles/avatar/assetindexer.U6Zffc4YIR3DslNj3cXvYGAqz58~3D",
                    subdirectory: "OriginalFiles"
                ),
                BundledOriginalFile(
                    filename: "optionalavatarres_commonab_shader.BNrjwQsbTrqz6jACY9i6FB6DyYI~3D",
                    bundleID: bundleID,
                    relativePath: "Documents/contentcache/Optional/ios/optionalavatarres/gameassetbundles/optionalavatarres_commonab_shader.BNrjwQsbTrqz6jACY9i6FB6DyYI~3D",
                    subdirectory: "OriginalFiles"
                ),
                BundledOriginalFile(
                    filename: "shaders.P0K3UG2TfecMBhWMMV~2Fu8ReudIk~3D",
                    bundleID: bundleID,
                    relativePath: "Documents/contentcache/Optional/ios/gameassetbundles/shaders.P0K3UG2TfecMBhWMMV~2Fu8ReudIk~3D",
                    subdirectory: "OriginalFiles"
                )
            ]
        case .ffmax:
            return [
                BundledOriginalFile(
                    filename: "assetindexer.YJ~2FW7EkU5pRkVg51NrKyx4LXid8~3D",
                    bundleID: PatchGameCategory.ffmax.targetBundleID,
                    relativePath: "Documents/contentcache/Compulsory/ios/gameassetbundles/avatar/assetindexer.YJ~2FW7EkU5pRkVg51NrKyx4LXid8~3D",
                    subdirectory: "OriginalFiles/FFMAX"
                ),
                BundledOriginalFile(
                    filename: "optionalavatarres_commonab_shader.ZOTOLfa7PnFy5QmmkFI10R0wVww~3D",
                    bundleID: PatchGameCategory.ffmax.targetBundleID,
                    relativePath: "Documents/contentcache/Optional/ios/optionalavatarres/gameassetbundles/optionalavatarres_commonab_shader.ZOTOLfa7PnFy5QmmkFI10R0wVww~3D",
                    subdirectory: "OriginalFiles/FFMAX"
                ),
                BundledOriginalFile(
                    filename: "shaders.eDjuzR1ocvtcFd~2BTzimtXF99jqU~3D",
                    bundleID: PatchGameCategory.ffmax.targetBundleID,
                    relativePath: "Documents/contentcache/Optional/ios/gameassetbundles/shaders.eDjuzR1ocvtcFd~2BTzimtXF99jqU~3D",
                    subdirectory: "OriginalFiles/FFMAX"
                )
            ]
        }
    }

    static let all: [BundledOriginalFile] = files(for: .ffvn)
}

enum DevicePatchService {
    static let sharedFFBundleIDs: [String] = ["com.garena.ffvn", "com.dts.freefireth"]
    private static let sharedFFBundleSet = Set(sharedFFBundleIDs)

    static func installedSharedFFBundleIDs() -> [String] {
        sharedFFBundleIDs.filter { bundleID in
            guard let path = ContainerStore.resolveAppContainerPath(bundleID: bundleID) else {
                return false
            }
            return ContainerStore.isApplicationContainerPath(path)
        }
    }

    /// Rewrites FFVN/FFTH leading bundle identifiers at apply time to whichever FF client(s)
    /// are actually installed on this iPhone (FFVN `com.garena.ffvn`, FFTH `com.dts.freefireth`, or both).
    static func adaptiveProjectForInstalledTargets(_ project: PatchProject) -> PatchProject {
        let containsSharedFF = project.allBundleIdentifiers.contains { sharedFFBundleSet.contains($0) }
        guard containsSharedFF else { return project }

        let installedFF = installedSharedFFBundleIDs()
        guard !installedFF.isEmpty else {
            return project
        }

        var updatedBundleIDs: [String] = []
        var seenBundles = Set<String>()
        for bid in project.bundleIdentifiers {
            if sharedFFBundleSet.contains(bid) {
                for target in installedFF where seenBundles.insert(target).inserted {
                    updatedBundleIDs.append(target)
                }
            } else if seenBundles.insert(bid).inserted {
                updatedBundleIDs.append(bid)
            }
        }
        for target in installedFF where seenBundles.insert(target).inserted {
            updatedBundleIDs.append(target)
        }

        var seenDirTargets = Set<String>()
        var updatedDirs: [PatchDirectory] = []
        for dir in project.directories {
            if sharedFFBundleSet.contains(dir.bundleID) {
                for target in installedFF {
                    let key = target + "\0" + dir.relativePath
                    guard seenDirTargets.insert(key).inserted else { continue }
                    let dirID = (target == dir.bundleID)
                        ? dir.id
                        : deterministicTargetUUID(base: dir.id, bundleID: target)
                    updatedDirs.append(PatchDirectory(id: dirID, bundleID: target, relativePath: dir.relativePath))
                }
            } else {
                let key = dir.bundleID + "\0" + dir.relativePath
                if seenDirTargets.insert(key).inserted {
                    updatedDirs.append(dir)
                }
            }
        }

        var seenRuleTargets = Set<String>()
        var updatedRules: [PatchRule] = []
        for rule in project.rules {
            if sharedFFBundleSet.contains(rule.bundleID) {
                for target in installedFF {
                    let key = target + "\0" + rule.relativePath
                    guard seenRuleTargets.insert(key).inserted else { continue }
                    let ruleID = (target == rule.bundleID)
                        ? rule.id
                        : deterministicTargetUUID(base: rule.id, bundleID: target)
                    updatedRules.append(PatchRule(
                        id: ruleID,
                        bundleID: target,
                        relativePath: rule.relativePath,
                        replacementFilename: rule.replacementFilename,
                        replacementData: rule.replacementData
                    ))
                }
            } else {
                let key = rule.bundleID + "\0" + rule.relativePath
                if seenRuleTargets.insert(key).inserted {
                    updatedRules.append(rule)
                }
            }
        }

        return PatchProject(
            id: project.id,
            name: project.name,
            author: project.author,
            isPrivate: project.isPrivate,
            createdAt: project.createdAt,
            updatedAt: project.updatedAt,
            bundleIdentifiers: updatedBundleIDs,
            directories: updatedDirs,
            rules: updatedRules
        )
    }

    private static func deterministicTargetUUID(base: UUID, bundleID: String) -> UUID {
        let digest = Array(SHA256.hash(data: Data("3105-TARGET|\(base.uuidString)|\(bundleID)".utf8)).prefix(16))
        var bytes = digest
        bytes[6] = (bytes[6] & 0x0F) | 0x50
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        let tuple: uuid_t = (
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11],
            bytes[12], bytes[13], bytes[14], bytes[15]
        )
        return UUID(uuid: tuple)
    }

    static func apply(project: PatchProject) throws -> PatchTransactionReceipt {
        let adapted = adaptiveProjectForInstalledTargets(project)
        let bundleIDs = orderedBundleIdentifiers(in: adapted)
        return try withResolvedContainers(bundleIDs: bundleIDs) { roots in
            try PatchTransaction.apply(
                project: adapted,
                backupRoot: try PatchProjectLibrary.backupRootURL(),
                containerResolver: { bundleID in
                    guard let root = roots[bundleID] else {
                        throw PatchPackageError.targetAppUnavailable(bundleID)
                    }
                    return root
                }
            )
        }
    }

    static func inspectRestore(receipt: PatchTransactionReceipt) throws -> PatchRestoreInspection {
        let bundleIDs = try PatchTransaction.requiredBundleIdentifiers(for: receipt)
        return try withResolvedContainers(bundleIDs: bundleIDs) { roots in
            try PatchTransaction.inspectRestore(
                receipt: receipt,
                containerResolver: { bundleID in
                    guard let root = roots[bundleID] else {
                        throw PatchPackageError.targetAppUnavailable(bundleID)
                    }
                    return root
                }
            )
        }
    }

    static func restore(
        receipt: PatchTransactionReceipt,
        allowChangedTargets: Bool = false
    ) throws {
        let bundleIDs = try PatchTransaction.requiredBundleIdentifiers(for: receipt)
        try withResolvedContainers(bundleIDs: bundleIDs) { roots in
            try PatchTransaction.restore(
                receipt: receipt,
                allowChangedTargets: allowChangedTargets,
                containerResolver: { bundleID in
                    guard let root = roots[bundleID] else {
                        throw PatchPackageError.targetAppUnavailable(bundleID)
                    }
                    return root
                }
            )
        }
    }

    static func resetToAppliedState(
        receipt: PatchTransactionReceipt,
        project: PatchProject
    ) throws {
        let bundleIDs = try PatchTransaction.requiredBundleIdentifiers(for: receipt)
        let adaptedFallback = adaptiveProjectForInstalledTargets(project)
        try withResolvedContainers(bundleIDs: bundleIDs) { roots in
            try PatchTransaction.resetToAppliedState(
                receipt: receipt,
                fallbackProject: adaptedFallback,
                containerResolver: { bundleID in
                    guard let root = roots[bundleID] else {
                        throw PatchPackageError.targetAppUnavailable(bundleID)
                    }
                    return root
                }
            )
        }
    }

    static func latestReceipt(projectID: UUID) -> PatchTransactionReceipt? {
        guard let backupRoot = try? PatchProjectLibrary.backupRootURL() else { return nil }
        return PatchTransaction.latestReceipt(projectID: projectID, backupRoot: backupRoot)
    }

    private static func orderedBundleIdentifiers(in project: PatchProject) -> [String] {
        project.allBundleIdentifiers
    }

    private static func resolveContainerURL(for bundleID: String) throws -> URL {
        guard let path = ContainerStore.resolveAppContainerPath(bundleID: bundleID),
              ContainerStore.isApplicationContainerPath(path) else {
            let version = AppInfo.versionTuple
            let needsWorseQuery = ExploitSupportPolicy.supportsWorseQuery(
                major: version.major,
                minor: version.minor,
                patch: version.patch,
                build: AppInfo.osBuild
            )
            if needsWorseQuery,
               !KernelExploit.hasSandboxAccess(),
               !WQHasAppGroup(),
               !WQWorseQueryProbeSampleAppAccess() {
                throw PatchPackageError.missingAppGroupEntitlement(ContainerStore.appGroupDiagnostics())
            }
            throw PatchPackageError.targetAppUnavailable(bundleID)
        }
        _ = ContainerStore.grantContainerAccess(path)
        return PatchPathValidator.canonicalFileURL(URL(fileURLWithPath: path, isDirectory: true))
    }

    private static func withResolvedContainers<T>(
        bundleIDs: [String],
        operation: ([String: URL]) throws -> T
    ) throws -> T {
        var roots: [String: URL] = [:]
        for bundleID in bundleIDs {
            roots[bundleID] = try resolveContainerURL(for: bundleID)
        }
        return try operation(roots)
    }

    static func applyOriginalFiles(
        _ files: [BundledOriginalFile],
        activeProjectIDs: [UUID],
        fileManager: FileManager = .default
    ) throws {
        guard !files.isEmpty else { return }

        let needsSharedFF = files.contains { sharedFFBundleSet.contains($0.bundleID) }
        let installedFF = needsSharedFF ? installedSharedFFBundleIDs() : []
        if needsSharedFF && installedFF.isEmpty {
            throw PatchPackageError.targetAppUnavailable("com.garena.ffvn / com.dts.freefireth")
        }

        var payloads: [(file: BundledOriginalFile, data: Data)] = []
        for file in files {
            guard let url = file.bundleURL,
                  let data = try? Data(contentsOf: url, options: .mappedIfSafe) else {
                throw PatchPackageError.invalidProject
            }
            if sharedFFBundleSet.contains(file.bundleID) {
                for targetBundle in installedFF {
                    let adaptedFile = BundledOriginalFile(
                        filename: file.filename,
                        bundleID: targetBundle,
                        relativePath: file.relativePath,
                        subdirectory: file.subdirectory
                    )
                    payloads.append((adaptedFile, data))
                }
            } else {
                payloads.append((file, data))
            }
        }

        let bundleIDs = Array(Set(payloads.map(\.file.bundleID)))
        var roots: [String: URL] = [:]

        for bundleID in bundleIDs {
            roots[bundleID] = try resolveContainerURL(for: bundleID)
        }

        // Clear any active patch receipts targeting these paths so toggles stay consistent.
        let targetKeys = Set(payloads.map { $0.file.bundleID + "\0" + $0.file.relativePath })
        for projectID in activeProjectIDs {
            guard let receipt = latestReceipt(projectID: projectID) else { continue }
            let receiptTargets = (try? PatchTransaction.requiredBundleIdentifiers(for: receipt)) ?? []
            if !Set(receiptTargets).isDisjoint(with: bundleIDs),
               let journalData = try? Data(contentsOf: receipt.journalURL),
               let plist = try? PropertyListSerialization.propertyList(from: journalData, options: [], format: nil) as? [String: Any],
               let records = plist["records"] as? [[String: Any]] {
                let touchesTarget = records.contains { record in
                    guard let b = record["bundleID"] as? String,
                          let r = record["relativePath"] as? String else { return false }
                    return targetKeys.contains(b + "\0" + r)
                }
                if touchesTarget {
                    try? restore(receipt: receipt, allowChangedTargets: true)
                }
            }
        }

        for (file, data) in payloads {
            guard let root = roots[file.bundleID] else {
                throw PatchPackageError.targetAppUnavailable(file.bundleID)
            }
            let target = try PatchPathValidator.resolveContainedTargetURL(
                relativePath: file.relativePath,
                containerRoot: root
            )
            ContainerStore.ensurePathChainAccess(from: root, to: target)
            let parent = target.deletingLastPathComponent()
            if !fileManager.fileExists(atPath: parent.path) {
                try fileManager.createDirectory(at: parent, withIntermediateDirectories: true)
            }
            ContainerStore.ensurePathChainAccess(from: root, to: target)
            if fileManager.fileExists(atPath: target.path) {
                let values = try target.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey])
                guard values.isSymbolicLink != true, values.isDirectory != true else {
                    throw PatchPackageError.symbolicLinkUnsupported
                }
            }
            try writeOriginalAtomically(data, to: target, fileManager: fileManager)
        }
    }

    private static func writeOriginalAtomically(
        _ data: Data,
        to target: URL,
        fileManager: FileManager
    ) throws {
        try PatchTransaction.writeDataSafely(
            data,
            to: target,
            preservingExistingAttributes: true,
            fileManager: fileManager
        )
    }
}
