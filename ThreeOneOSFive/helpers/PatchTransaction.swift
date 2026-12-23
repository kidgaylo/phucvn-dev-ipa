import CryptoKit
import Darwin
import Foundation

struct PatchTransactionReceipt: Equatable, Identifiable {
    let id: UUID
    let projectID: UUID
    let journalURL: URL
}

enum PatchTargetChangeKind: Equatable {
    case modified
    case missing
}

struct PatchTargetChange: Equatable {
    let bundleID: String
    let relativePath: String
    let kind: PatchTargetChangeKind

    var displayPath: String {
        bundleID + "/" + relativePath
    }
}

struct PatchRestoreInspection: Equatable {
    let changedTargets: [PatchTargetChange]
}

enum PatchTransaction {
    private enum Status: String, Codable {
        case prepared
        case applied
        case rolledBack
        case restored
    }

    private struct Record: Codable {
        let ruleID: UUID
        let bundleID: String
        let relativePath: String
        let containerFingerprint: Data
        let originalExisted: Bool
        let backupFilename: String?
        let originalDigest: Data?
        let replacementDigest: Data
        let appliedFilename: String?
    }

    private struct DirectoryRecord: Codable {
        let bundleID: String
        let relativePath: String
        let containerFingerprint: Data
    }

    private struct Journal: Codable {
        let schemaVersion: Int
        let transactionID: UUID
        let projectID: UUID
        let createdAt: Date
        var status: Status
        let records: [Record]
        let createdDirectories: [DirectoryRecord]?
    }

    private struct ResolvedRule {
        let rule: PatchRule
        let containerRoot: URL
        let target: URL
    }

    private struct ResolvedDirectory {
        let bundleID: String
        let relativePath: String
        let containerRoot: URL
        let target: URL
    }

    private struct ResolvedRecord {
        let record: Record
        let target: URL
    }

    private struct CurrentFileSnapshot {
        let target: URL
        let existed: Bool
        let snapshotURL: URL?
    }

    private enum AppliedSource {
        case file(URL)
        case data(Data)
    }

    private static let minimumSchemaVersion = 1
    private static let schemaVersion = 2
    private static let journalFilename = "journal.plist"

    private struct IndexedProjectEntry {
        let receipt: PatchTransactionReceipt?
        let targetKeys: Set<String>
    }

    private static let indexLock = NSLock()
    private static var receiptIndexByBackupRoot: [String: [UUID: IndexedProjectEntry]] = [:]

    private static func normalizedBackupRootKey(_ backupRoot: URL) -> String {
        PatchPathValidator.canonicalFileURL(backupRoot).path
    }

    private static func updateIndexCache(
        backupRoot: URL,
        projectID: UUID,
        receipt: PatchTransactionReceipt?,
        targetKeys: Set<String>
    ) {
        let rootKey = normalizedBackupRootKey(backupRoot)
        indexLock.lock()
        var byProject = receiptIndexByBackupRoot[rootKey] ?? [:]
        byProject[projectID] = IndexedProjectEntry(receipt: receipt, targetKeys: targetKeys)
        receiptIndexByBackupRoot[rootKey] = byProject
        indexLock.unlock()
    }

    private static func readCachedProjectEntry(
        backupRoot: URL,
        projectID: UUID
    ) -> IndexedProjectEntry? {
        let rootKey = normalizedBackupRootKey(backupRoot)
        indexLock.lock()
        let entry = receiptIndexByBackupRoot[rootKey]?[projectID]
        indexLock.unlock()
        if let receipt = entry?.receipt,
           !FileManager.default.fileExists(atPath: receipt.journalURL.path) {
            invalidateIndexCache(backupRoot: backupRoot, projectID: projectID)
            return nil
        }
        return entry
    }

    static func invalidateIndexCache(backupRoot: URL, projectID: UUID? = nil) {
        let rootKey = normalizedBackupRootKey(backupRoot)
        indexLock.lock()
        if let projectID {
            receiptIndexByBackupRoot[rootKey]?.removeValue(forKey: projectID)
        } else {
            receiptIndexByBackupRoot.removeValue(forKey: rootKey)
        }
        indexLock.unlock()
    }

    private static func scanLatestJournalEntry(
        projectID: UUID,
        backupRoot: URL,
        fileManager: FileManager
    ) -> IndexedProjectEntry {
        let projectDirectory = backupRoot.appendingPathComponent(projectID.uuidString, isDirectory: true)
        guard let directories = try? fileManager.contentsOfDirectory(
            at: projectDirectory,
            includingPropertiesForKeys: [.isDirectoryKey, .contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return IndexedProjectEntry(receipt: nil, targetKeys: [])
        }

        let sortedDirs = directories.sorted { lhs, rhs in
            let lDate = (try? lhs.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast
            let rDate = (try? rhs.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast
            return lDate > rDate
        }

        var best: (journal: Journal, url: URL)?
        for directory in sortedDirs {
            let url = directory.appendingPathComponent(journalFilename)
            guard let journal = try? readJournal(url),
                  (minimumSchemaVersion...schemaVersion).contains(journal.schemaVersion),
                  journal.status == .applied || journal.status == .prepared else {
                continue
            }
            if best == nil || journal.createdAt > best!.journal.createdAt {
                best = (journal, url)
                // Because directories are sorted newest-first, a freshly .applied entry is newest.
                if journal.status == .applied && sortedDirs.count <= 4 {
                    break
                }
            }
        }

        guard let best else {
            return IndexedProjectEntry(receipt: nil, targetKeys: [])
        }
        let receipt = PatchTransactionReceipt(
            id: best.journal.transactionID,
            projectID: best.journal.projectID,
            journalURL: best.url
        )
        let keys = Set(best.journal.records.map { $0.bundleID + "\0" + $0.relativePath })
        return IndexedProjectEntry(receipt: receipt, targetKeys: keys)
    }

    static func apply(
        project: PatchProject,
        backupRoot: URL,
        skipAppliedCopy: Bool = false,
        containerResolver: (String) throws -> URL,
        beforeWrite: ((Int) throws -> Void)? = nil,
        fileManager: FileManager = .default
    ) throws -> PatchTransactionReceipt {
        guard !project.rules.isEmpty || !project.directories.isEmpty else {
            throw PatchPackageError.invalidProject
        }
        guard latestReceipt(
            projectID: project.id,
            backupRoot: backupRoot,
            fileManager: fileManager
        ) == nil else {
            throw PatchPackageError.projectAlreadyApplied
        }

        var roots: [String: URL] = [:]
        var resolvedRules: [ResolvedRule] = []
        var resolvedDirectories: [ResolvedDirectory] = []
        var targetKeys = Set<String>()

        func resolvedRoot(for bundleID: String) throws -> URL {
            if let cached = roots[bundleID] { return cached }
            let root = PatchPathValidator.canonicalFileURL(try containerResolver(bundleID))
            ContainerStore.ensureDirectoryAccess(root)
            roots[bundleID] = root
            return root
        }

        var requestedDirectories = Set<String>()
        for directory in project.directories {
            let bundleID = try PatchPathValidator.canonicalBundleIdentifier(directory.bundleID)
            guard bundleID == directory.bundleID else { throw PatchPackageError.invalidProject }
            requestedDirectories.insert(bundleID + "\0" + directory.relativePath)
        }
        for rule in project.rules {
            let components = try PatchPathValidator.canonicalRelativePath(rule.relativePath)
                .split(separator: "/").map(String.init)
            guard components.count > 1 else { continue }
            for count in 1..<components.count {
                requestedDirectories.insert(
                    rule.bundleID + "\0" + components.prefix(count).joined(separator: "/")
                )
            }
        }

        for key in requestedDirectories.sorted(by: directoryKeySort) {
            let parts = key.split(separator: "\0", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { throw PatchPackageError.invalidProject }
            let bundleID = try PatchPathValidator.canonicalBundleIdentifier(String(parts[0]))
            let relativePath = try PatchPathValidator.canonicalRelativePath(String(parts[1]))
            let root = try resolvedRoot(for: bundleID)
            let target = try PatchPathValidator.resolveContainedTargetURL(
                relativePath: relativePath,
                containerRoot: root
            )
            try validateDirectoryTarget(
                target,
                relativePath: relativePath,
                containerRoot: root,
                fileManager: fileManager
            )
            resolvedDirectories.append(ResolvedDirectory(
                bundleID: bundleID,
                relativePath: relativePath,
                containerRoot: root,
                target: target
            ))
        }

        for rule in project.rules {
            let bundleID = try PatchPathValidator.canonicalBundleIdentifier(rule.bundleID)
            guard bundleID == rule.bundleID else { throw PatchPackageError.invalidProject }
            let root = try resolvedRoot(for: bundleID)
            let target = try PatchPathValidator.resolveContainedTargetURL(
                relativePath: rule.relativePath,
                containerRoot: root
            )
            let targetKey = target.path
            guard targetKeys.insert(targetKey).inserted else {
                throw PatchPackageError.duplicateTarget
            }
            try validateFileTarget(
                target,
                relativePath: rule.relativePath,
                containerRoot: root,
                allowMissingParents: true,
                fileManager: fileManager
            )
            resolvedRules.append(ResolvedRule(rule: rule, containerRoot: root, target: target))
        }

        let occupied = appliedTargetKeys(
            backupRoot: backupRoot,
            excludingProjectID: project.id,
            fileManager: fileManager
        )
        for resolved in resolvedRules {
            let occupancyKey = resolved.rule.bundleID + "\0" + resolved.rule.relativePath
            if occupied.contains(occupancyKey) {
                throw PatchPackageError.targetOccupied(
                    resolved.rule.bundleID + "/" + resolved.rule.relativePath
                )
            }
        }

        let transactionID = UUID()
        let transactionDirectory = backupRoot
            .appendingPathComponent(project.id.uuidString, isDirectory: true)
            .appendingPathComponent(transactionID.uuidString, isDirectory: true)
        do {
            try fileManager.createDirectory(at: transactionDirectory, withIntermediateDirectories: true)
        } catch {
            throw PatchPackageError.applyFailed
        }

        var records: [Record] = []
        let createdDirectories = resolvedDirectories.compactMap { resolved -> DirectoryRecord? in
            guard !fileManager.fileExists(atPath: resolved.target.path) else { return nil }
            return DirectoryRecord(
                bundleID: resolved.bundleID,
                relativePath: resolved.relativePath,
                containerFingerprint: containerFingerprint(resolved.containerRoot)
            )
        }
        do {
            for resolved in resolvedRules {
                let existed = fileManager.fileExists(atPath: resolved.target.path)
                let backupFilename = existed ? "\(resolved.rule.id.uuidString).original" : nil
                let appliedFilename = (project.isPrivate || skipAppliedCopy)
                    ? nil
                    : "\(resolved.rule.id.uuidString).applied"
                var originalDigest: Data?
                if let backupFilename {
                    let backupURL = transactionDirectory.appendingPathComponent(backupFilename)
                    originalDigest = try backupFileAndDigest(
                        from: resolved.target,
                        to: backupURL,
                        containerRoot: resolved.containerRoot,
                        fileManager: fileManager
                    )
                }
                let replacementDigest = digest(resolved.rule.replacementData)
                if let appliedFilename {
                    let appliedURL = transactionDirectory.appendingPathComponent(appliedFilename)
                    try resolved.rule.replacementData.write(to: appliedURL)
                }
                records.append(Record(
                    ruleID: resolved.rule.id,
                    bundleID: resolved.rule.bundleID,
                    relativePath: resolved.rule.relativePath,
                    containerFingerprint: containerFingerprint(resolved.containerRoot),
                    originalExisted: existed,
                    backupFilename: backupFilename,
                    originalDigest: originalDigest,
                    replacementDigest: replacementDigest,
                    appliedFilename: appliedFilename
                ))
            }
        } catch let error as PatchPackageError {
            throw error
        } catch {
            log("patch: prepare/backup failed — \(error) (errno=\(errno))")
            throw PatchPackageError.applyFailed
        }

        let journalURL = transactionDirectory.appendingPathComponent(journalFilename)
        var journal = Journal(
            schemaVersion: schemaVersion,
            transactionID: transactionID,
            projectID: project.id,
            createdAt: Date(),
            status: .prepared,
            records: records,
            createdDirectories: createdDirectories
        )
        do {
            try writeJournal(journal, to: journalURL, atomic: false)
        } catch {
            throw PatchPackageError.applyFailed
        }

        do {
            var ensuredDirectories = Set<String>()
            for resolved in resolvedDirectories {
                let parentPath = resolved.target.deletingLastPathComponent().path
                if ensuredDirectories.insert(parentPath).inserted {
                    ContainerStore.ensurePathChainAccess(from: resolved.containerRoot, to: resolved.target)
                }
                try ensureDirectoryExists(
                    resolved.target,
                    containerRoot: resolved.containerRoot,
                    fileManager: fileManager
                )
                if ensuredDirectories.insert(resolved.target.path).inserted {
                    ContainerStore.ensureDirectoryAccess(resolved.target)
                }
            }
            for (index, resolved) in resolvedRules.enumerated() {
                let parentDir = resolved.target.deletingLastPathComponent()
                let isNewParent = ensuredDirectories.insert(parentDir.path).inserted
                if isNewParent {
                    ContainerStore.ensurePathChainAccess(from: resolved.containerRoot, to: resolved.target)
                    try ensureDirectoryExists(
                        parentDir,
                        containerRoot: resolved.containerRoot,
                        fileManager: fileManager
                    )
                } else {
                    ContainerStore.ensureDirectoryAccess(resolved.target)
                }
                try beforeWrite?(index)
                try atomicWrite(
                    resolved.rule.replacementData,
                    to: resolved.target,
                    containerRoot: resolved.containerRoot,
                    preservingExistingAttributes: true,
                    ensureChainAccess: isNewParent,
                    fileManager: fileManager
                )
                guard verifyWrittenTargetSize(
                    resolved.target,
                    expectedByteCount: resolved.rule.replacementData.count
                ) else {
                    log("patch: target size verification mismatch after write for \(resolved.target.path)")
                    throw PatchPackageError.applyFailed
                }
            }
            journal.status = .applied
            try writeJournal(journal, to: journalURL, atomic: true)
            let receipt = PatchTransactionReceipt(
                id: transactionID,
                projectID: project.id,
                journalURL: journalURL
            )
            let recordTargetKeys = Set(records.map { $0.bundleID + "\0" + $0.relativePath })
            updateIndexCache(
                backupRoot: backupRoot,
                projectID: project.id,
                receipt: receipt,
                targetKeys: recordTargetKeys
            )
            return receipt
        } catch {
            log("patch: apply failed — \(error) (errno=\(errno))")
            invalidateIndexCache(backupRoot: backupRoot, projectID: project.id)
            do {
                try restoreRecords(
                    records,
                    transactionDirectory: transactionDirectory,
                    roots: roots,
                    requirePatchedDigest: false,
                    createdDirectories: createdDirectories,
                    fileManager: fileManager
                )
                journal.status = .rolledBack
                try writeJournal(journal, to: journalURL, atomic: false)
                updateIndexCache(
                    backupRoot: backupRoot,
                    projectID: project.id,
                    receipt: nil,
                    targetKeys: []
                )
            } catch {
                // Preserve the prepared journal and backups for explicit recovery.
            }
            throw PatchPackageError.applyFailed
        }
    }

    static func inspectRestore(
        receipt: PatchTransactionReceipt,
        containerResolver: (String) throws -> URL,
        fileManager: FileManager = .default
    ) throws -> PatchRestoreInspection {
        do {
            let journal = try activeJournal(for: receipt)
            guard journal.status == .applied else {
                return PatchRestoreInspection(changedTargets: [])
            }
            let roots = try resolvedRoots(
                journal: journal,
                containerResolver: containerResolver
            )
            let resolved = try resolvedRecords(
                journal.records,
                transactionDirectory: receipt.journalURL.deletingLastPathComponent(),
                roots: roots,
                fileManager: fileManager
            )
            return PatchRestoreInspection(
                changedTargets: try changedTargets(in: resolved, fileManager: fileManager)
            )
        } catch {
            throw PatchPackageError.restoreFailed
        }
    }

    static func restore(
        receipt: PatchTransactionReceipt,
        allowChangedTargets: Bool = false,
        containerResolver: (String) throws -> URL,
        beforeWrite: ((Int) throws -> Void)? = nil,
        fileManager: FileManager = .default
    ) throws {
        do {
            var journal = try activeJournal(for: receipt)
            let transactionDirectory = receipt.journalURL.deletingLastPathComponent()
            let roots = try resolvedRoots(
                journal: journal,
                containerResolver: containerResolver
            )
            let resolved = try resolvedRecords(
                journal.records,
                transactionDirectory: transactionDirectory,
                roots: roots,
                allowMissingParents: journal.status == .prepared,
                fileManager: fileManager
            )
            let changes = journal.status == .applied
                ? try changedTargets(in: resolved, fileManager: fileManager)
                : []
            if !changes.isEmpty, !allowChangedTargets {
                throw PatchPackageError.restoreTargetsChanged(changes.map(\.displayPath))
            }
            let createdDirectoryURLs = try resolvedCreatedDirectories(
                journal.createdDirectories ?? [],
                roots: roots,
                fileManager: fileManager
            )

            try withCurrentStateRecovery(
                resolved,
                transactionDirectory: transactionDirectory,
                fileManager: fileManager
            ) {
                for (index, item) in resolved.reversed().enumerated() {
                    try beforeWrite?(index)
                    if item.record.originalExisted {
                        guard let backupFilename = item.record.backupFilename else {
                            throw PatchPackageError.restoreFailed
                        }
                        let backup = transactionDirectory.appendingPathComponent(backupFilename)
                        try atomicCopy(backup, to: item.target, fileManager: fileManager)
                    } else if fileManager.fileExists(atPath: item.target.path) {
                        try fileManager.removeItem(at: item.target)
                    }
                }
                journal.status = .restored
                try writeJournal(journal, to: receipt.journalURL, atomic: true)
            }

            let backupRoot = receipt.journalURL
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .deletingLastPathComponent()
            updateIndexCache(
                backupRoot: backupRoot,
                projectID: journal.projectID,
                receipt: nil,
                targetKeys: []
            )
            removeEmptyCreatedDirectories(createdDirectoryURLs, fileManager: fileManager)
            try? fileManager.removeItem(at: transactionDirectory)
            let projectBackupDir = transactionDirectory.deletingLastPathComponent()
            if let remaining = try? fileManager.contentsOfDirectory(atPath: projectBackupDir.path),
               remaining.isEmpty {
                try? fileManager.removeItem(at: projectBackupDir)
            }
        } catch let error as PatchPackageError {
            if case .restoreTargetsChanged = error { throw error }
            throw PatchPackageError.restoreFailed
        } catch {
            throw PatchPackageError.restoreFailed
        }
    }

    static func resetToAppliedState(
        receipt: PatchTransactionReceipt,
        fallbackProject: PatchProject? = nil,
        containerResolver: (String) throws -> URL,
        beforeWrite: ((Int) throws -> Void)? = nil,
        fileManager: FileManager = .default
    ) throws {
        do {
            let journal = try activeJournal(for: receipt)
            guard journal.status == .applied else {
                throw PatchPackageError.resetFailed
            }
            let transactionDirectory = receipt.journalURL.deletingLastPathComponent()
            let roots = try resolvedRoots(
                journal: journal,
                containerResolver: containerResolver
            )
            let resolved = try resolvedRecords(
                journal.records,
                transactionDirectory: transactionDirectory,
                roots: roots,
                fileManager: fileManager
            )
            let fallbackRules = Dictionary(
                uniqueKeysWithValues: (fallbackProject?.rules ?? []).map { ($0.id, $0) }
            )
            let sources = try resolved.map { item -> AppliedSource in
                if let filename = item.record.appliedFilename {
                    let source = transactionDirectory.appendingPathComponent(filename)
                    guard fileManager.fileExists(atPath: source.path),
                          try digestFile(source) == item.record.replacementDigest else {
                        throw PatchPackageError.resetFailed
                    }
                    return .file(source)
                }
                guard let rule = fallbackRules[item.record.ruleID],
                      rule.bundleID == item.record.bundleID,
                      rule.relativePath == item.record.relativePath,
                      digest(rule.replacementData) == item.record.replacementDigest else {
                    throw PatchPackageError.resetFailed
                }
                return .data(rule.replacementData)
            }

            try withCurrentStateRecovery(
                resolved,
                transactionDirectory: transactionDirectory,
                fileManager: fileManager
            ) {
                for (index, item) in resolved.enumerated() {
                    try beforeWrite?(index)
                    switch sources[index] {
                    case .file(let source):
                        try atomicCopy(
                            source,
                            to: item.target,
                            preservingExistingAttributes: true,
                            fileManager: fileManager
                        )
                    case .data(let data):
                        try atomicWrite(
                            data,
                            to: item.target,
                            preservingExistingAttributes: true,
                            fileManager: fileManager
                        )
                    }
                    guard try digestFile(item.target) == item.record.replacementDigest else {
                        throw PatchPackageError.resetFailed
                    }
                }
            }
        } catch {
            throw PatchPackageError.resetFailed
        }
    }

    static func latestReceipt(
        projectID: UUID,
        backupRoot: URL,
        fileManager: FileManager = .default
    ) -> PatchTransactionReceipt? {
        if fileManager === FileManager.default,
           let cached = readCachedProjectEntry(backupRoot: backupRoot, projectID: projectID) {
            return cached.receipt
        }
        let scanned = scanLatestJournalEntry(
            projectID: projectID,
            backupRoot: backupRoot,
            fileManager: fileManager
        )
        if fileManager === FileManager.default {
            updateIndexCache(
                backupRoot: backupRoot,
                projectID: projectID,
                receipt: scanned.receipt,
                targetKeys: scanned.targetKeys
            )
        }
        return scanned.receipt
    }

    static func appliedTargetKeys(
        backupRoot: URL,
        excludingProjectID: UUID? = nil,
        fileManager: FileManager = .default
    ) -> Set<String> {
        guard let projectDirectories = try? fileManager.contentsOfDirectory(
            at: backupRoot,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else { return [] }

        var keys = Set<String>()
        for directory in projectDirectories {
            guard let projectID = UUID(uuidString: directory.lastPathComponent),
                  projectID != excludingProjectID else { continue }
            if fileManager === FileManager.default,
               let cached = readCachedProjectEntry(backupRoot: backupRoot, projectID: projectID) {
                keys.formUnion(cached.targetKeys)
                continue
            }
            let scanned = scanLatestJournalEntry(
                projectID: projectID,
                backupRoot: backupRoot,
                fileManager: fileManager
            )
            if fileManager === FileManager.default {
                updateIndexCache(
                    backupRoot: backupRoot,
                    projectID: projectID,
                    receipt: scanned.receipt,
                    targetKeys: scanned.targetKeys
                )
            }
            keys.formUnion(scanned.targetKeys)
        }
        return keys
    }

    static func conflictingReceipts(
        for project: PatchProject,
        backupRoot: URL,
        fileManager: FileManager = .default
    ) -> [PatchTransactionReceipt] {
        let incomingKeys = Set(project.rules.map { $0.bundleID + "\0" + $0.relativePath })
        guard !incomingKeys.isEmpty,
              let projectDirectories = try? fileManager.contentsOfDirectory(
                at: backupRoot,
                includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsHiddenFiles]
              ) else { return [] }

        var receipts: [PatchTransactionReceipt] = []
        for directory in projectDirectories {
            guard let projectID = UUID(uuidString: directory.lastPathComponent),
                  projectID != project.id else { continue }
            let entry: IndexedProjectEntry
            if fileManager === FileManager.default,
               let cached = readCachedProjectEntry(backupRoot: backupRoot, projectID: projectID) {
                entry = cached
            } else {
                let scanned = scanLatestJournalEntry(
                    projectID: projectID,
                    backupRoot: backupRoot,
                    fileManager: fileManager
                )
                if fileManager === FileManager.default {
                    updateIndexCache(
                        backupRoot: backupRoot,
                        projectID: projectID,
                        receipt: scanned.receipt,
                        targetKeys: scanned.targetKeys
                    )
                }
                entry = scanned
            }
            if let receipt = entry.receipt, !incomingKeys.isDisjoint(with: entry.targetKeys) {
                receipts.append(receipt)
            }
        }
        return receipts
    }

    static func requiredBundleIdentifiers(for receipt: PatchTransactionReceipt) throws -> [String] {
        let journal = try readJournal(receipt.journalURL)
        guard (minimumSchemaVersion...schemaVersion).contains(journal.schemaVersion),
              journal.transactionID == receipt.id,
              journal.projectID == receipt.projectID else {
            throw PatchPackageError.restoreFailed
        }
        var seen = Set<String>()
        return (journal.records.map(\.bundleID)
            + (journal.createdDirectories ?? []).map(\.bundleID)).compactMap { bundleID in
                seen.insert(bundleID).inserted ? bundleID : nil
            }
    }

    private static func activeJournal(for receipt: PatchTransactionReceipt) throws -> Journal {
        let journal = try readJournal(receipt.journalURL)
        guard (minimumSchemaVersion...schemaVersion).contains(journal.schemaVersion),
              journal.transactionID == receipt.id,
              journal.projectID == receipt.projectID,
              journal.status == .applied || journal.status == .prepared else {
            throw PatchPackageError.restoreFailed
        }
        return journal
    }

    private static func resolvedRoots(
        journal: Journal,
        containerResolver: (String) throws -> URL
    ) throws -> [String: URL] {
        var roots: [String: URL] = [:]
        let identities = journal.records.map { ($0.bundleID, $0.containerFingerprint) }
            + (journal.createdDirectories ?? []).map { ($0.bundleID, $0.containerFingerprint) }
        for (bundleID, expectedFingerprint) in identities {
            if let root = roots[bundleID] {
                guard containerFingerprint(root) == expectedFingerprint else {
                    throw PatchPackageError.restoreFailed
                }
                continue
            }
            let root = PatchPathValidator.canonicalFileURL(try containerResolver(bundleID))
            ContainerStore.ensureDirectoryAccess(root)
            guard containerFingerprint(root) == expectedFingerprint else {
                throw PatchPackageError.restoreFailed
            }
            roots[bundleID] = root
        }
        return roots
    }

    private static func resolvedRecords(
        _ records: [Record],
        transactionDirectory: URL,
        roots: [String: URL],
        allowMissingParents: Bool = false,
        fileManager: FileManager
    ) throws -> [ResolvedRecord] {
        try records.map { record in
            guard let root = roots[record.bundleID],
                  containerFingerprint(root) == record.containerFingerprint else {
                throw PatchPackageError.restoreFailed
            }
            let target = try PatchPathValidator.resolveContainedTargetURL(
                relativePath: record.relativePath,
                containerRoot: root
            )
            ContainerStore.ensurePathChainAccess(from: root, to: target)
            try validateFileTarget(
                target,
                relativePath: record.relativePath,
                containerRoot: root,
                allowMissingParents: allowMissingParents,
                fileManager: fileManager
            )
            if record.originalExisted {
                guard let backupFilename = record.backupFilename,
                      let expectedDigest = record.originalDigest else {
                    throw PatchPackageError.restoreFailed
                }
                let backup = transactionDirectory.appendingPathComponent(backupFilename)
                guard fileManager.fileExists(atPath: backup.path),
                      try digestFile(backup) == expectedDigest else {
                    throw PatchPackageError.restoreFailed
                }
            }
            return ResolvedRecord(record: record, target: target)
        }
    }

    private static func changedTargets(
        in resolved: [ResolvedRecord],
        fileManager: FileManager
    ) throws -> [PatchTargetChange] {
        try resolved.compactMap { item in
            ContainerStore.ensureDirectoryAccess(item.target.deletingLastPathComponent())
            ContainerStore.ensureDirectoryAccess(item.target)
            guard fileManager.fileExists(atPath: item.target.path) else {
                return PatchTargetChange(
                    bundleID: item.record.bundleID,
                    relativePath: item.record.relativePath,
                    kind: .missing
                )
            }
            guard try digestFile(item.target) != item.record.replacementDigest else {
                return nil
            }
            return PatchTargetChange(
                bundleID: item.record.bundleID,
                relativePath: item.record.relativePath,
                kind: .modified
            )
        }
    }

    private static func resolvedCreatedDirectories(
        _ directories: [DirectoryRecord],
        roots: [String: URL],
        fileManager: FileManager
    ) throws -> [URL] {
        try directories.map { directory in
            guard let root = roots[directory.bundleID],
                  containerFingerprint(root) == directory.containerFingerprint else {
                throw PatchPackageError.restoreFailed
            }
            let target = try PatchPathValidator.resolveContainedTargetURL(
                relativePath: directory.relativePath,
                containerRoot: root
            )
            if fileManager.fileExists(atPath: target.path) {
                let values = try target.resourceValues(
                    forKeys: [.isDirectoryKey, .isSymbolicLinkKey]
                )
                guard values.isSymbolicLink != true, values.isDirectory == true else {
                    throw PatchPackageError.restoreFailed
                }
            }
            return target
        }
    }

    private static func withCurrentStateRecovery(
        _ resolved: [ResolvedRecord],
        transactionDirectory: URL,
        fileManager: FileManager,
        operation: () throws -> Void
    ) throws {
        let recoveryDirectory = transactionDirectory.appendingPathComponent(
            ".recovery-\(UUID().uuidString)",
            isDirectory: true
        )
        try fileManager.createDirectory(at: recoveryDirectory, withIntermediateDirectories: false)
        var snapshots: [CurrentFileSnapshot] = []
        do {
            for (index, item) in resolved.enumerated() {
                guard fileManager.fileExists(atPath: item.target.path) else {
                    snapshots.append(CurrentFileSnapshot(
                        target: item.target,
                        existed: false,
                        snapshotURL: nil
                    ))
                    continue
                }
                let snapshotURL = recoveryDirectory.appendingPathComponent("\(index).current")
                try copyFileSafely(
                    from: item.target,
                    to: snapshotURL,
                    containerRoot: item.target.deletingLastPathComponent(),
                    fileManager: fileManager
                )
                guard try digestFile(snapshotURL) == digestFile(item.target) else {
                    throw PatchPackageError.restoreFailed
                }
                snapshots.append(CurrentFileSnapshot(
                    target: item.target,
                    existed: true,
                    snapshotURL: snapshotURL
                ))
            }
        } catch {
            try? fileManager.removeItem(at: recoveryDirectory)
            throw error
        }

        do {
            try operation()
        } catch {
            do {
                for snapshot in snapshots.reversed() {
                    if snapshot.existed, let snapshotURL = snapshot.snapshotURL {
                        try atomicCopy(snapshotURL, to: snapshot.target, fileManager: fileManager)
                    } else if fileManager.fileExists(atPath: snapshot.target.path) {
                        try fileManager.removeItem(at: snapshot.target)
                    }
                }
                try? fileManager.removeItem(at: recoveryDirectory)
            } catch {
                // Keep the recovery directory when rollback cannot complete.
                throw PatchPackageError.restoreFailed
            }
            throw error
        }
        try? fileManager.removeItem(at: recoveryDirectory)
    }

    private static func removeEmptyCreatedDirectories(
        _ directories: [URL],
        fileManager: FileManager
    ) {
        for directory in directories.reversed() {
            guard fileManager.fileExists(atPath: directory.path),
                  let values = try? directory.resourceValues(
                    forKeys: [.isDirectoryKey, .isSymbolicLinkKey]
                  ),
                  values.isSymbolicLink != true,
                  values.isDirectory == true,
                  let contents = try? fileManager.contentsOfDirectory(atPath: directory.path),
                  contents.isEmpty else { continue }
            try? fileManager.removeItem(at: directory)
        }
    }

    private static func restoreRecords(
        _ records: [Record],
        transactionDirectory: URL,
        roots: [String: URL],
        requirePatchedDigest: Bool,
        createdDirectories: [DirectoryRecord],
        fileManager: FileManager
    ) throws {
        var resolvedTargets: [(Record, URL)] = []
        for record in records {
            guard let root = roots[record.bundleID],
                  containerFingerprint(root) == record.containerFingerprint else {
                throw PatchPackageError.restoreFailed
            }
            let target = try PatchPathValidator.resolveContainedTargetURL(
                relativePath: record.relativePath,
                containerRoot: root
            )
            ContainerStore.ensurePathChainAccess(from: root, to: target)
            try validateFileTarget(
                target,
                relativePath: record.relativePath,
                containerRoot: root,
                allowMissingParents: !requirePatchedDigest,
                fileManager: fileManager
            )

            if requirePatchedDigest {
                guard fileManager.fileExists(atPath: target.path),
                      try digestFile(target) == record.replacementDigest else {
                    throw PatchPackageError.restoreFailed
                }
            }
            if record.originalExisted {
                guard let backupFilename = record.backupFilename,
                      let expectedDigest = record.originalDigest else {
                    throw PatchPackageError.restoreFailed
                }
                let backup = transactionDirectory.appendingPathComponent(backupFilename)
                guard fileManager.fileExists(atPath: backup.path),
                      try digestFile(backup) == expectedDigest else {
                    throw PatchPackageError.restoreFailed
                }
            }
            resolvedTargets.append((record, target))
        }

        for (record, target) in resolvedTargets.reversed() {
            if record.originalExisted {
                guard let backupFilename = record.backupFilename else {
                    throw PatchPackageError.restoreFailed
                }
                let backup = transactionDirectory.appendingPathComponent(backupFilename)
                try atomicCopy(backup, to: target, fileManager: fileManager)
            } else if fileManager.fileExists(atPath: target.path) {
                try fileManager.removeItem(at: target)
            }
        }

        for directory in createdDirectories.reversed() {
            guard let root = roots[directory.bundleID],
                  containerFingerprint(root) == directory.containerFingerprint else {
                throw PatchPackageError.restoreFailed
            }
            let target = try PatchPathValidator.resolveContainedTargetURL(
                relativePath: directory.relativePath,
                containerRoot: root
            )
            guard fileManager.fileExists(atPath: target.path) else { continue }
            let values = try target.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            guard values.isSymbolicLink != true, values.isDirectory == true else {
                throw PatchPackageError.restoreFailed
            }
            let contents = try fileManager.contentsOfDirectory(atPath: target.path)
            if contents.isEmpty {
                try fileManager.removeItem(at: target)
            }
        }
    }

    private static func validateFileTarget(
        _ target: URL,
        relativePath: String,
        containerRoot: URL,
        allowMissingParents: Bool,
        fileManager: FileManager
    ) throws {
        let components = try PatchPathValidator.canonicalRelativePath(relativePath)
            .split(separator: "/")
            .map(String.init)
        var cursor = PatchPathValidator.canonicalFileURL(containerRoot)
        ContainerStore.ensureDirectoryAccess(cursor)
        for component in components.dropLast() {
            cursor.appendPathComponent(component, isDirectory: true)
            ContainerStore.ensureDirectoryAccess(cursor)
            guard fileManager.fileExists(atPath: cursor.path) else {
                if allowMissingParents { break }
                throw PatchPackageError.applyFailed
            }
            let values = try cursor.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            guard values.isSymbolicLink != true else {
                throw PatchPackageError.symbolicLinkUnsupported
            }
            guard values.isDirectory == true else {
                throw PatchPackageError.applyFailed
            }
        }
        ContainerStore.ensureDirectoryAccess(target)
        if fileManager.fileExists(atPath: target.path) {
            let values = try target.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            guard values.isSymbolicLink != true else {
                throw PatchPackageError.symbolicLinkUnsupported
            }
            guard values.isDirectory != true else {
                throw PatchPackageError.applyFailed
            }
        }
    }

    private static func validateDirectoryTarget(
        _ target: URL,
        relativePath: String,
        containerRoot: URL,
        fileManager: FileManager
    ) throws {
        let components = try PatchPathValidator.canonicalRelativePath(relativePath)
            .split(separator: "/").map(String.init)
        var cursor = PatchPathValidator.canonicalFileURL(containerRoot)
        ContainerStore.ensureDirectoryAccess(cursor)
        for component in components {
            cursor.appendPathComponent(component, isDirectory: true)
            ContainerStore.ensureDirectoryAccess(cursor)
            guard fileManager.fileExists(atPath: cursor.path) else { break }
            let values = try cursor.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            guard values.isSymbolicLink != true else {
                throw PatchPackageError.symbolicLinkUnsupported
            }
            guard values.isDirectory == true else {
                throw PatchPackageError.applyFailed
            }
        }
        if fileManager.fileExists(atPath: target.path) {
            let values = try target.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            guard values.isSymbolicLink != true, values.isDirectory == true else {
                throw PatchPackageError.applyFailed
            }
        }
    }

    private static func directoryKeySort(_ lhs: String, _ rhs: String) -> Bool {
        let leftDepth = lhs.filter { $0 == "/" }.count
        let rightDepth = rhs.filter { $0 == "/" }.count
        return leftDepth == rightDepth ? lhs < rhs : leftDepth < rightDepth
    }

    static func writeDataSafely(
        _ data: Data,
        to target: URL,
        preservingExistingAttributes: Bool,
        fileManager: FileManager = .default
    ) throws {
        try atomicWrite(
            data,
            to: target,
            preservingExistingAttributes: preservingExistingAttributes,
            fileManager: fileManager
        )
    }

    private static func atomicWrite(
        _ data: Data,
        to target: URL,
        containerRoot: URL? = nil,
        preservingExistingAttributes: Bool,
        ensureChainAccess: Bool = true,
        fileManager: FileManager
    ) throws {
        let parentDir = target.deletingLastPathComponent()
        if ensureChainAccess {
            if let containerRoot {
                ContainerStore.ensurePathChainAccess(from: containerRoot, to: target)
            }
            ContainerStore.ensureDirectoryAccess(parentDir)
        }
        ContainerStore.ensureDirectoryAccess(target)

        let targetExistedBefore = fileManager.fileExists(atPath: target.path)
        var restoredAttributes: [FileAttributeKey: Any] = [:]
        if preservingExistingAttributes,
           targetExistedBefore,
           let current = try? fileManager.attributesOfItem(atPath: target.path) {
            if let permissions = current[.posixPermissions] { restoredAttributes[.posixPermissions] = permissions }
            if let protection = current[.protectionKey] { restoredAttributes[.protectionKey] = protection }
        }

        let staging = parentDir.appendingPathComponent(".3105-patch-\(UUID().uuidString)")
        let wroteStaging = writeDirectPOSIX(
            data,
            to: staging,
            createIfMissing: true,
            ensureParentAccess: false,
            syncToDisk: false
        ) || fileManager.createFile(atPath: staging.path, contents: data, attributes: nil)
        if wroteStaging {
            defer { try? fileManager.removeItem(at: staging) }
            var renamed = rename(staging.path, target.path) == 0
            if !renamed && (errno == EPERM || errno == EACCES || errno == ENOENT) {
                if let containerRoot {
                    ContainerStore.ensurePathChainAccess(from: containerRoot, to: target)
                }
                ContainerStore.ensureDirectoryAccess(parentDir)
                ContainerStore.ensureDirectoryAccess(target)
                if targetExistedBefore {
                    _ = chmod(target.path, 0o644)
                }
                renamed = rename(staging.path, target.path) == 0
            }
            if renamed {
                if !restoredAttributes.isEmpty {
                    try? fileManager.setAttributes(restoredAttributes, ofItemAtPath: target.path)
                }
                return
            }
            let renameErrno = errno
            log("patch: rename failed \(staging.path) -> \(target.path) errno=\(renameErrno), trying direct POSIX fallback")
        } else {
            log("patch: staging create failed \(staging.path) errno=\(errno), trying direct POSIX fallback")
        }

        // Direct POSIX fallback: works on iOS 26/27 worse_query (existing targets via in-place truncate)
        // AND on iOS 16–27 when creating brand-new ModSkin files without staging rename permission.
        if let containerRoot {
            ContainerStore.ensurePathChainAccess(from: containerRoot, to: target)
        }
        ContainerStore.ensureDirectoryAccess(parentDir)
        ContainerStore.ensureDirectoryAccess(target)
        if targetExistedBefore {
            _ = chmod(target.path, 0o644)
        }
        if writeDirectPOSIX(
            data,
            to: target,
            createIfMissing: true,
            ensureParentAccess: false,
            syncToDisk: false
        ) {
            if !restoredAttributes.isEmpty {
                try? fileManager.setAttributes(restoredAttributes, ofItemAtPath: target.path)
            }
            return
        }

        log("patch: atomicWrite failed completely for \(target.path) errno=\(errno)")
        throw PatchPackageError.applyFailed
    }

    private static func verifyWrittenTargetSize(_ target: URL, expectedByteCount: Int) -> Bool {
        var st = stat()
        guard lstat(target.path, &st) == 0 else { return false }
        return Int64(st.st_size) == Int64(expectedByteCount)
    }

    private static func backupFileAndDigest(
        from source: URL,
        to destination: URL,
        containerRoot: URL,
        fileManager: FileManager
    ) throws -> Data {
        ContainerStore.ensurePathChainAccess(from: containerRoot, to: source)
        ContainerStore.ensureDirectoryAccess(source.deletingLastPathComponent())
        ContainerStore.ensureDirectoryAccess(source)

        if let raw = try? Data(contentsOf: source, options: .mappedIfSafe) {
            try raw.write(to: destination)
            return Data(SHA256.hash(data: raw))
        }

        let inFd = open(source.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if inFd >= 0 {
            defer { close(inFd) }
            let outFd = open(
                destination.path,
                O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                mode_t(0o600)
            )
            if outFd >= 0 {
                defer { close(outFd) }
                var hasher = SHA256()
                var buf = [UInt8](repeating: 0, count: 1_048_576)
                while true {
                    let n = read(inFd, &buf, buf.count)
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw PatchPackageError.applyFailed
                    }
                    if n == 0 { break }
                    buf.withUnsafeBytes { rawBuf in
                        if let base = rawBuf.baseAddress {
                            hasher.update(bufferPointer: UnsafeRawBufferPointer(start: base, count: n))
                        }
                    }
                    var writtenTotal = 0
                    while writtenTotal < n {
                        let w = buf.withUnsafeBytes { rawBuf -> Int in
                            guard let base = rawBuf.baseAddress else { return -1 }
                            return write(outFd, base.advanced(by: writtenTotal), n - writtenTotal)
                        }
                        if w < 0 {
                            if errno == EINTR { continue }
                            throw PatchPackageError.applyFailed
                        }
                        if w == 0 { throw PatchPackageError.applyFailed }
                        writtenTotal += w
                    }
                }
                return Data(hasher.finalize())
            }
        }

        try fileManager.copyItem(at: source, to: destination)
        return try digestFile(destination)
    }

    private static func ensureDirectoryExists(
        _ directory: URL,
        containerRoot: URL,
        fileManager: FileManager
    ) throws {
        var isDir: ObjCBool = false
        if fileManager.fileExists(atPath: directory.path, isDirectory: &isDir) {
            if isDir.boolValue { return }
            log("patch: path exists as non-directory at \(directory.path)")
            throw PatchPackageError.applyFailed
        }
        do {
            try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
            return
        } catch {
            var postDir: ObjCBool = false
            if fileManager.fileExists(atPath: directory.path, isDirectory: &postDir), postDir.boolValue {
                return
            }
        }
        // POSIX mkdir fallback component-by-component inside containerRoot
        let rootPath = PatchPathValidator.canonicalFileURL(containerRoot).path
        let targetPath = PatchPathValidator.canonicalFileURL(directory).path
        guard targetPath == rootPath || targetPath.hasPrefix(rootPath + "/") else {
            throw PatchPackageError.unsafeTargetPath
        }
        let relative = targetPath == rootPath
            ? ""
            : String(targetPath.dropFirst(rootPath.count + 1))
        var cursor = rootPath
        ContainerStore.ensureDirectoryAccess(URL(fileURLWithPath: cursor, isDirectory: true))
        for component in relative.split(separator: "/") {
            cursor += "/" + component
            ContainerStore.ensureDirectoryAccess(URL(fileURLWithPath: cursor, isDirectory: true))
            if mkdir(cursor, 0o755) != 0 && errno != EEXIST {
                log("patch: mkdir failed at \(cursor) errno=\(errno)")
                throw PatchPackageError.applyFailed
            }
            ContainerStore.ensureDirectoryAccess(URL(fileURLWithPath: cursor, isDirectory: true))
        }
    }

    private static func copyFileSafely(
        from source: URL,
        to destination: URL,
        containerRoot: URL,
        fileManager: FileManager
    ) throws {
        ContainerStore.ensurePathChainAccess(from: containerRoot, to: source)
        ContainerStore.ensureDirectoryAccess(source.deletingLastPathComponent())
        ContainerStore.ensureDirectoryAccess(source)
        do {
            try fileManager.copyItem(at: source, to: destination)
            return
        } catch {
            log("patch: copyItem fallback for \(source.lastPathComponent): \(error)")
        }
        if let raw = try? Data(contentsOf: source, options: .mappedIfSafe) {
            try raw.write(to: destination, options: .atomic)
            return
        }
        let inFd = open(source.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard inFd >= 0 else {
            log("patch: POSIX copy open failed \(source.path) errno=\(errno)")
            throw PatchPackageError.applyFailed
        }
        defer { close(inFd) }
        var bytes = Data()
        var buf = [UInt8](repeating: 0, count: 65_536)
        while true {
            let n = read(inFd, &buf, buf.count)
            if n < 0 {
                if errno == EINTR { continue }
                throw PatchPackageError.applyFailed
            }
            if n == 0 { break }
            bytes.append(contentsOf: buf[0..<n])
        }
        try bytes.write(to: destination, options: .atomic)
    }

    private static func atomicCopy(
        _ source: URL,
        to target: URL,
        preservingExistingAttributes: Bool = false,
        fileManager: FileManager
    ) throws {
        let parentDir = target.deletingLastPathComponent()
        ContainerStore.ensureDirectoryAccess(parentDir)
        ContainerStore.ensureDirectoryAccess(target)

        let staging = parentDir.appendingPathComponent(".3105-restore-\(UUID().uuidString)")
        defer { try? fileManager.removeItem(at: staging) }
        try fileManager.copyItem(at: source, to: staging)
        if preservingExistingAttributes,
           let current = try? fileManager.attributesOfItem(atPath: target.path) {
            var attributes: [FileAttributeKey: Any] = [:]
            if let permissions = current[.posixPermissions] {
                attributes[.posixPermissions] = permissions
            }
            if let protection = current[.protectionKey] {
                attributes[.protectionKey] = protection
            }
            if !attributes.isEmpty {
                try? fileManager.setAttributes(attributes, ofItemAtPath: staging.path)
            }
        }
        let handle = try FileHandle(forWritingTo: staging)
        try handle.synchronize()
        try handle.close()

        var renamed = rename(staging.path, target.path) == 0
        if !renamed && (errno == EPERM || errno == EACCES) {
            ContainerStore.ensureDirectoryAccess(parentDir)
            ContainerStore.ensureDirectoryAccess(target)
            renamed = rename(staging.path, target.path) == 0
        }
        if renamed {
            return
        }

        let renameErrno = errno
        if fileManager.fileExists(atPath: target.path),
           (renameErrno == EPERM || renameErrno == EACCES),
           let sourceData = try? Data(contentsOf: source, options: .mappedIfSafe),
           writeDirectPOSIX(sourceData, to: target, createIfMissing: false) {
            return
        }
        log("patch: atomicCopy rename failed \(staging.path) -> \(target.path) errno=\(renameErrno)")
        throw PatchPackageError.restoreFailed
    }

    private static func writeDirectPOSIX(
        _ data: Data,
        to target: URL,
        createIfMissing: Bool,
        ensureParentAccess: Bool = true,
        syncToDisk: Bool = false
    ) -> Bool {
        if ensureParentAccess {
            let parentDir = target.deletingLastPathComponent()
            ContainerStore.ensureDirectoryAccess(parentDir)
            ContainerStore.ensureDirectoryAccess(target)
        }
        let flags: Int32 = createIfMissing
            ? (O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC)
            : (O_RDWR | O_NOFOLLOW | O_CLOEXEC)
        let fd = createIfMissing
            ? open(target.path, flags, mode_t(0o644))
            : open(target.path, flags)
        guard fd >= 0 else {
            log("patch: POSIX open failed \(target.path) create=\(createIfMissing) errno=\(errno)")
            return false
        }
        defer { close(fd) }
        if !createIfMissing {
            guard ftruncate(fd, 0) == 0 else {
                log("patch: POSIX ftruncate failed \(target.path) errno=\(errno)")
                return false
            }
        }
        let ok = data.withUnsafeBytes { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return true }
            var offset = 0
            while offset < data.count {
                let written = write(fd, base.advanced(by: offset), data.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    log("patch: POSIX write failed \(target.path) errno=\(errno)")
                    return false
                }
                if written == 0 { return false }
                offset += written
            }
            return true
        }
        guard ok else { return false }
        if syncToDisk && fsync(fd) != 0 {
            log("patch: POSIX fsync warning \(target.path) errno=\(errno)")
        }
        return true
    }

    private static func writeJournal(_ journal: Journal, to url: URL, atomic: Bool = true) throws {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let encoded = try encoder.encode(journal)
        if atomic {
            try encoded.write(to: url, options: .atomic)
        } else {
            try encoded.write(to: url)
        }
    }

    private static func readJournal(_ url: URL) throws -> Journal {
        try PropertyListDecoder().decode(Journal.self, from: Data(contentsOf: url))
    }

    private static func digest(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    private static func digestFile(_ url: URL) throws -> Data {
        if let handle = try? FileHandle(forReadingFrom: url) {
            defer { try? handle.close() }
            var hasher = SHA256()
            while let chunk = try handle.read(upToCount: 1_024 * 1_024), !chunk.isEmpty {
                hasher.update(data: chunk)
            }
            return Data(hasher.finalize())
        }
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
            log("patch: digest open failed \(url.path) errno=\(errno)")
            throw PatchPackageError.applyFailed
        }
        defer { close(fd) }
        var hasher = SHA256()
        var buf = [UInt8](repeating: 0, count: 1_024 * 1_024)
        while true {
            let n = read(fd, &buf, buf.count)
            if n < 0 {
                if errno == EINTR { continue }
                throw PatchPackageError.applyFailed
            }
            if n == 0 { break }
            buf.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    hasher.update(bufferPointer: UnsafeRawBufferPointer(start: base, count: n))
                }
            }
        }
        return Data(hasher.finalize())
    }

    private static func containerFingerprint(_ url: URL) -> Data {
        digest(Data(PatchPathValidator.canonicalFileURL(url).path.utf8))
    }
}
