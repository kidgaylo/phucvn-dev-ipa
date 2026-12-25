import Foundation

struct PatchStoreAlert: Identifiable {
    let id = UUID()
    let titleKey: String
    let messageKey: String
    var messageArgument: String?
    var rawMessage: String?

    init(
        titleKey: String,
        messageKey: String = "",
        messageArgument: String? = nil,
        rawMessage: String? = nil
    ) {
        self.titleKey = titleKey
        self.messageKey = messageKey
        self.messageArgument = messageArgument
        self.rawMessage = rawMessage
    }

    func message(language: AppLanguage) -> String {
        if let rawMessage, !rawMessage.isEmpty {
            return rawMessage
        }
        if let messageArgument {
            return language.text(messageKey, messageArgument)
        }
        return language.text(messageKey)
    }
}

struct PendingForceRestore: Identifiable {
    let id = UUID()
    let projectID: UUID
    let projectName: String
    let isPrivate: Bool
    let isAuthorCopy: Bool
    let receipt: PatchTransactionReceipt
    let changedPaths: [String]

    func message(language: AppLanguage) -> String {
        guard !isPrivate || isAuthorCopy else {
            return language.text(
                "patch.restore_changed_private_message",
                Int64(changedPaths.count)
            )
        }
        var visiblePaths = changedPaths.prefix(5).joined(separator: "\n")
        if changedPaths.count > 5 {
            visiblePaths += "\n…"
        }
        return language.text(
            "patch.restore_changed_message",
            Int64(changedPaths.count),
            visiblePaths
        )
    }
}

@MainActor
final class PatchProjectStore: ObservableObject {
    @Published private(set) var items: [PatchLibraryItem] = []
    @Published private(set) var activeProjectIDs: Set<UUID> = []
    @Published private(set) var togglingProjectIDs: Set<UUID> = []
    @Published private(set) var applyingOriginalFileIDs: Set<String> = []
    @Published private(set) var loadingGameCategories: Set<PatchGameCategory> = []
    @Published private(set) var loadedGameCategories: Set<PatchGameCategory> = []
    @Published private(set) var isBusy = false
    @Published var passwordRequest: PatchPasswordRequest?
    @Published var pendingForceRestore: PendingForceRestore?
    @Published var alert: PatchStoreAlert?
    @Published var unlockErrorKey: String?

    private struct PendingUnlock {
        let data: Data
        let summary: PatchPackageSummary
        let existingURL: URL?
        let origin: PatchPackageOrigin?
    }

    private var pendingUnlock: PendingUnlock?
    private var reloadGeneration = 0
    private var lastSyncedCatalogSignature: [ServerPresetCatalogEntry] = []
    private var isServerSyncInFlight = false
    private var pendingSyncEntries: [String: ServerPresetCatalogEntry]?
    private var pendingSyncForce = false
    private var pendingSyncDownloader: ((String, String) -> Data?)?

    init() {
        isBusy = true
        reloadGeneration += 1
        let generation = reloadGeneration
        Task.detached(priority: .userInitiated) { [weak self] in
            let loadedItems = PatchProjectLibrary.load(seeding: .ffvn)
            let activeIDs = Self.computeActiveProjectIDs(from: loadedItems)
            await self?.finishInitialLoad(loadedItems, activeIDs: activeIDs, generation: generation)
        }
    }

    func reload() {
        reloadGeneration += 1
        let generation = reloadGeneration
        let seededCategories = loadedGameCategories.isEmpty ? [.ffvn] : Array(loadedGameCategories)
        Task.detached(priority: .userInitiated) { [weak self] in
            var loadedItems: [PatchLibraryItem] = []
            for category in seededCategories {
                loadedItems = PatchProjectLibrary.load(seeding: category)
            }
            let activeIDs = Self.computeActiveProjectIDs(from: loadedItems)
            await self?.applyReload(loadedItems, activeIDs: activeIDs, generation: generation)
        }
    }

    func syncServerPresets(
        _ entries: [String: ServerPresetCatalogEntry],
        force: Bool = false,
        downloader: @escaping (String, String) -> Data?
    ) {
        guard !entries.isEmpty else { return }
        if entries.values.contains(where: { $0.downloadBlocked }) {
            Self.invalidateVerifiedAuthorization()
        }
        if isServerSyncInFlight {
            pendingSyncEntries = entries
            pendingSyncForce = pendingSyncForce || force
            pendingSyncDownloader = downloader
            return
        }
        let sortedSignature = entries.values.sorted { $0.bundleID < $1.bundleID }
        if !force && sortedSignature == lastSyncedCatalogSignature {
            return
        }
        lastSyncedCatalogSignature = sortedSignature
        isServerSyncInFlight = true
        let seededCategories = loadedGameCategories.isEmpty ? [.ffvn] : Array(loadedGameCategories)
        Task.detached(priority: .utility) { [weak self] in
            let changed = PatchProjectLibrary.syncWithServerCatalog(entries, downloader: downloader)
            var loadedItems: [PatchLibraryItem]?
            var activeIDs: Set<UUID>?
            if changed {
                var itemsOut: [PatchLibraryItem] = []
                for category in seededCategories {
                    itemsOut = PatchProjectLibrary.load(seeding: category)
                }
                loadedItems = itemsOut
                activeIDs = Self.computeActiveProjectIDs(from: itemsOut)
            }
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.isServerSyncInFlight = false
                if let loadedItems, let activeIDs {
                    self.reloadGeneration += 1
                    self.items = loadedItems
                    self.activeProjectIDs = activeIDs
                }
                if let nextEntries = self.pendingSyncEntries,
                   let nextDownloader = self.pendingSyncDownloader {
                    let nextForce = self.pendingSyncForce
                    self.pendingSyncEntries = nil
                    self.pendingSyncForce = false
                    self.pendingSyncDownloader = nil
                    self.syncServerPresets(nextEntries, force: nextForce, downloader: nextDownloader)
                }
            }
        }
    }

    func isLoadingGameCategory(_ category: PatchGameCategory) -> Bool {
        loadingGameCategories.contains(category)
    }

    func loadBundledCategory(_ category: PatchGameCategory) {
        guard !loadedGameCategories.contains(category),
              !loadingGameCategories.contains(category) else {
            return
        }
        loadingGameCategories.insert(category)
        reloadGeneration += 1
        let generation = reloadGeneration
        Task.detached(priority: .userInitiated) { [weak self] in
            let loadedItems = PatchProjectLibrary.load(seeding: category)
            let activeIDs = Self.computeActiveProjectIDs(from: loadedItems)
            await self?.finishCategoryLoad(
                category,
                items: loadedItems,
                activeIDs: activeIDs,
                generation: generation
            )
        }
    }

    func isApplied(_ projectID: UUID) -> Bool {
        activeProjectIDs.contains(projectID)
    }

    func isToggling(_ projectID: UUID) -> Bool {
        togglingProjectIDs.contains(projectID)
    }

    func isApplyingOriginalFile(_ fileID: String) -> Bool {
        applyingOriginalFileIDs.contains(fileID)
    }

    var isApplyingAnyOriginalFile: Bool {
        !applyingOriginalFileIDs.isEmpty
    }

    func applyOriginalFile(_ file: BundledOriginalFile) {
        applyOriginalFiles([file])
    }

    func applyAllOriginalFiles(for gameCategory: PatchGameCategory = .ffvn) {
        applyOriginalFiles(BundledOriginalFile.files(for: gameCategory))
    }

    private func applyOriginalFiles(_ files: [BundledOriginalFile]) {
        let ids = Set(files.map(\.id))
        guard applyingOriginalFileIDs.isDisjoint(with: ids) else { return }
        applyingOriginalFileIDs.formUnion(ids)
        let currentItems = items
        let currentActiveIDs = Array(activeProjectIDs)

        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                try DevicePatchService.applyOriginalFiles(
                    files,
                    activeProjectIDs: currentActiveIDs
                )
                let refreshedActive = Self.computeActiveProjectIDs(from: currentItems)
                await self?.finishApplyOriginalFiles(
                    ids: ids,
                    activeIDs: refreshedActive,
                    count: files.count
                )
            } catch let error as PatchPackageError {
                await self?.failApplyOriginalFiles(ids: ids, error: error)
            } catch {
                await self?.failApplyOriginalFiles(ids: ids, error: .applyFailed)
            }
        }
    }

    private func finishApplyOriginalFiles(
        ids: Set<String>,
        activeIDs: Set<UUID>,
        count: Int
    ) {
        applyingOriginalFileIDs.subtract(ids)
        activeProjectIDs = activeIDs
        alert = PatchStoreAlert(
            titleKey: "common.done",
            messageKey: count > 1 ? "original.applied_all_message" : "original.applied_one_message"
        )
    }

    private func failApplyOriginalFiles(
        ids: Set<String>,
        error: PatchPackageError
    ) {
        applyingOriginalFileIDs.subtract(ids)
        present(error)
    }

    func refreshActivationStates() {
        let currentItems = items
        Task.detached(priority: .userInitiated) { [weak self] in
            let activeIDs = Self.computeActiveProjectIDs(from: currentItems)
            await MainActor.run {
                self?.activeProjectIDs = activeIDs
            }
        }
    }

    func setEnabled(_ enabled: Bool, for item: PatchLibraryItem) {
        guard !togglingProjectIDs.contains(item.id),
              item.project != nil || item.isRemoteOnDemand else {
            return
        }
        togglingProjectIDs.insert(item.id)
        let projectID = item.id
        let fallbackName = item.remoteMetadata?.label ?? item.packageURL.deletingPathExtension().lastPathComponent
        let projectName = item.displayName(fallback: item.project?.name ?? fallbackName)
        let isPrivate = item.project?.isPrivate ?? false
        let isAuthorCopy = item.isAuthorCopy
        let isRemoteOnDemand = item.isRemoteOnDemand
        let isRemoteLocal = PatchProjectLibrary.isRemoteServerPreset(for: item)
        let shouldSyncWorkspace = !isRemoteOnDemand && item.isWorkspaceSchema && item.canInspectContents
        let baseProject = item.project
        let remoteBundleID = item.remoteMetadata?.serverBundleID
            ?? PatchProjectLibrary.serverBundleID(for: item)

        Task.detached(priority: .userInitiated) { [weak self] in
            if enabled {
                do {
                    let leaseCheck = try Self.verifyAuthorizationForApply(scope: "create_aim")
                    let project: PatchProject
                    if isRemoteOnDemand {
                        let liveStatus = try Self.resolveAndConsumeRemoteDownloadStatus(
                            bundleID: remoteBundleID,
                            initialStatuses: leaseCheck.presetStatuses,
                            cachedMeta: item.remoteMetadata
                        )
                        project = try PatchProjectLibrary.downloadAndPrepareRemoteProject(
                            for: item,
                            liveStatus: liveStatus,
                            download: { dlPath, sha in
                                SecCoreBridge.shared.downloadRemotePresetResult(
                                    path: dlPath,
                                    expectedSHA256: sha
                                )
                            }
                        )
                    } else if shouldSyncWorkspace {
                        project = try PatchProjectLibrary.synchronizeWorkspace(item: item)
                    } else if let baseProject {
                        project = baseProject
                    } else {
                        throw PatchPackageError.invalidProject
                    }
                    _ = try DevicePatchService.apply(
                        project: project,
                        skipAppliedCopy: isRemoteOnDemand || isRemoteLocal
                    )
                    let refreshedItems = shouldSyncWorkspace ? PatchProjectLibrary.load() : nil
                    await self?.finishToggleApply(
                        projectID: projectID,
                        refreshedItems: refreshedItems
                    )
                    if leaseCheck.needsBackgroundRefresh {
                        Self.reverifyApplyAuthorizationInBackground(
                            projectID: projectID,
                            store: self
                        )
                    }
                } catch let error as PatchPackageError {
                    if case .serverAuthorizationDenied = error {
                        Self.invalidateVerifiedAuthorization()
                    }
                    await self?.failToggle(
                        projectID: projectID,
                        isPrivate: isPrivate,
                        isAuthorCopy: isAuthorCopy,
                        error: error
                    )
                } catch {
                    await self?.failToggle(
                        projectID: projectID,
                        isPrivate: isPrivate,
                        isAuthorCopy: isAuthorCopy,
                        error: .applyFailed
                    )
                }
            } else {
                guard let receipt = DevicePatchService.latestReceipt(projectID: projectID) else {
                    await self?.finishToggleRestore(projectID: projectID, showAlert: false)
                    return
                }
                do {
                    let inspection = try DevicePatchService.inspectRestore(receipt: receipt)
                    if inspection.changedTargets.isEmpty {
                        try DevicePatchService.restore(receipt: receipt)
                        await self?.finishToggleRestore(projectID: projectID, showAlert: true)
                    } else {
                        let changedPaths = inspection.changedTargets.map(\.displayPath)
                        await self?.requestForceRestore(
                            PendingForceRestore(
                                projectID: projectID,
                                projectName: projectName,
                                isPrivate: isPrivate,
                                isAuthorCopy: isAuthorCopy,
                                receipt: receipt,
                                changedPaths: changedPaths
                            )
                        )
                    }
                } catch let error as PatchPackageError {
                    await self?.failToggle(
                        projectID: projectID,
                        isPrivate: isPrivate,
                        isAuthorCopy: isAuthorCopy,
                        error: error
                    )
                } catch {
                    await self?.failToggle(
                        projectID: projectID,
                        isPrivate: isPrivate,
                        isAuthorCopy: isAuthorCopy,
                        error: .restoreFailed
                    )
                }
            }
        }
    }

    func confirmForceRestore() {
        guard let pending = pendingForceRestore else { return }
        pendingForceRestore = nil
        togglingProjectIDs.insert(pending.projectID)
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                try DevicePatchService.restore(
                    receipt: pending.receipt,
                    allowChangedTargets: true
                )
                await self?.finishToggleRestore(projectID: pending.projectID, showAlert: true)
            } catch let error as PatchPackageError {
                await self?.failToggle(
                    projectID: pending.projectID,
                    isPrivate: pending.isPrivate,
                    isAuthorCopy: pending.isAuthorCopy,
                    error: error
                )
            } catch {
                await self?.failToggle(
                    projectID: pending.projectID,
                    isPrivate: pending.isPrivate,
                    isAuthorCopy: pending.isAuthorCopy,
                    error: .restoreFailed
                )
            }
        }
    }

    func cancelForceRestore() {
        pendingForceRestore = nil
    }

    private func finishInitialLoad(
        _ loadedItems: [PatchLibraryItem],
        activeIDs: Set<UUID>,
        generation: Int
    ) {
        loadedGameCategories.insert(.ffvn)
        guard generation == reloadGeneration else { return }
        items = loadedItems
        activeProjectIDs = activeIDs
        isBusy = false
    }

    private func finishCategoryLoad(
        _ category: PatchGameCategory,
        items loadedItems: [PatchLibraryItem],
        activeIDs: Set<UUID>,
        generation: Int
    ) {
        loadingGameCategories.remove(category)
        loadedGameCategories.insert(category)
        guard generation >= reloadGeneration || items.count <= loadedItems.count else { return }
        items = loadedItems
        activeProjectIDs = activeIDs
    }

    private func applyReload(
        _ loadedItems: [PatchLibraryItem],
        activeIDs: Set<UUID>,
        generation: Int
    ) {
        guard generation == reloadGeneration else { return }
        items = loadedItems
        activeProjectIDs = activeIDs
    }

    func create(project: PatchProject, password: String?) {
        runOperation(successMessageKey: "patch.created_message") {
            try Self.verifyLiveServerKeyAuthorization(scope: "create_aim")
            let encoded = try PatchPackageCodec.encodeNew(project: project, password: password)
            let summary = try PatchPackageCodec.inspect(encoded.data)
            let workspace = try PatchWorkspaceService.createWorkspace(for: project)
            var savedURL: URL?
            do {
                if summary.isPasswordProtected {
                    try PatchKeyStore.store(encoded.contentKey, for: summary)
                }
                savedURL = try PatchProjectLibrary.save(
                    data: encoded.data,
                    projectName: project.name
                )
                try PatchProjectLibrary.markAsAuthorCopy(packageID: project.id)
            } catch {
                try? FileManager.default.removeItem(at: workspace)
                if let savedURL {
                    try? FileManager.default.removeItem(at: savedURL)
                }
                try? PatchKeyStore.delete(for: summary)
                throw error
            }
        }
    }

    func update(project: PatchProject) {
        guard let item = items.first(where: { $0.id == project.id }),
              let contentKey = item.contentKey else {
            present(.invalidProject)
            return
        }
        runOperation(successMessageKey: "patch.updated_message") {
            let original = try PatchProjectLibrary.readPackage(at: item.packageURL)
            let updated = try PatchPackageCodec.update(
                original,
                project: project,
                contentKey: contentKey,
                schemaVersion: PatchPackageCodec.latestSchemaVersion
            )
            _ = try PatchProjectLibrary.save(
                data: updated,
                projectName: project.name,
                existingURL: item.packageURL
            )
        }
    }

    func importPackage(at sourceURL: URL) {
        guard !isBusy else { return }
        isBusy = true
        let hasAccess = sourceURL.startAccessingSecurityScopedResource()
        Task.detached(priority: .userInitiated) { [weak self] in
            defer {
                if hasAccess { sourceURL.stopAccessingSecurityScopedResource() }
            }
            do {
                try Self.verifyLiveServerKeyAuthorization(scope: "create_aim")
                let data = try PatchProjectLibrary.readPackage(at: sourceURL)
                let summary = try PatchPackageCodec.inspect(data)
                let existingURL = await self?.existingPackageURL(for: summary.packageID)
                if let pending = try Self.persistImportedPackage(
                    data: data,
                    summary: summary,
                    existingURL: existingURL
                ) {
                    await self?.requestPassword(pending: pending)
                } else {
                    let loadedItems = PatchProjectLibrary.load()
                    let activeIDs = Self.computeActiveProjectIDs(from: loadedItems)
                    await self?.finishOperation(
                        loadedItems: loadedItems,
                        activeIDs: activeIDs,
                        successMessageKey: "patch.imported_message"
                    )
                }
            } catch let error as PatchPackageError {
                await self?.failOperation(error)
            } catch {
                await self?.failOperation(.unsupportedFormat)
            }
        }
    }

    @discardableResult
    func importPackage(
        data: Data,
        password: String? = nil,
        origin: PatchPackageOrigin? = nil
    ) -> Bool {
        guard !isBusy else { return false }
        isBusy = true
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                try Self.verifyLiveServerKeyAuthorization(scope: "create_aim")
                let summary = try PatchPackageCodec.inspect(data)
                let existingURL = await self?.existingPackageURL(for: summary.packageID)
                if let pending = try Self.persistImportedPackage(
                    data: data,
                    summary: summary,
                    existingURL: existingURL,
                    password: password,
                    origin: origin
                ) {
                    await self?.requestPassword(pending: pending)
                } else {
                    let loadedItems = PatchProjectLibrary.load()
                    let activeIDs = Self.computeActiveProjectIDs(from: loadedItems)
                    await self?.finishOperation(
                        loadedItems: loadedItems,
                        activeIDs: activeIDs,
                        successMessageKey: "patch.imported_message"
                    )
                }
            } catch let error as PatchPackageError {
                await self?.failOperation(error)
            } catch {
                await self?.failOperation(.unsupportedFormat)
            }
        }
        return true
    }

    func presentImportError(_ error: PatchPackageError) {
        present(error)
    }

    func importAndApplyModSkinPackage(
        data: Data,
        preferredFilename: String?,
        autoApply: Bool = true,
        skipLiveAuthCheck: Bool = false
    ) async -> Result<String, PatchPackageError> {
        var waitedMs = 0
        while isBusy && waitedMs < 3000 {
            try? await Task.sleep(nanoseconds: 100_000_000)
            waitedMs += 100
        }
        guard !isBusy else {
            log("patch: importAndApplyModSkinPackage aborted — store remained busy")
            return .failure(.applyFailed)
        }
        isBusy = true
        defer { isBusy = false }

        do {
            let existingURLsByID = Dictionary(items.map { ($0.id, $0.packageURL) }, uniquingKeysWith: { first, _ in first })
            let outcome = try await Task.detached(priority: .userInitiated) {
                if !skipLiveAuthCheck {
                    try Self.verifyLiveServerKeyAuthorization(scope: "create_modskin")
                }

                let summary = try PatchPackageCodec.inspect(data)
                let decoded: DecodedPatchPackage
                if let contentKey = try PatchKeyStore.load(for: summary) {
                    decoded = try PatchPackageCodec.decode(data, contentKey: contentKey)
                } else {
                    guard !summary.isPasswordProtected else {
                        throw PatchPackageError.privatePatchRequiresPassword
                    }
                    decoded = try PatchPackageCodec.decode(data, password: nil)
                }

                if autoApply {
                    if let oldReceipt = DevicePatchService.latestReceipt(projectID: summary.packageID) {
                        try DevicePatchService.restore(receipt: oldReceipt, allowChangedTargets: true)
                    }
                    for conflictReceipt in DevicePatchService.conflictingReceipts(for: decoded.project) {
                        try DevicePatchService.restore(receipt: conflictReceipt, allowChangedTargets: true)
                    }
                }

                let existingURL = existingURLsByID[summary.packageID]
                try PatchProjectLibrary.installImportedPackage(
                    data: data,
                    decoded: decoded,
                    summary: summary,
                    existingURL: existingURL,
                    origin: nil
                )

                if autoApply {
                    _ = try DevicePatchService.apply(project: decoded.project, skipAppliedCopy: true)
                }

                let loadedItems = PatchProjectLibrary.load()
                let activeIDs = Self.computeActiveProjectIDs(from: loadedItems)
                return (loadedItems, activeIDs, decoded.project.name)
            }.value

            reloadGeneration += 1
            items = outcome.0
            activeProjectIDs = outcome.1

            let displayName: String
            if let preferredFilename, !preferredFilename.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                displayName = preferredFilename
            } else {
                displayName = outcome.2
            }
            return .success(displayName)
        } catch let error as PatchPackageError {
            return .failure(error)
        } catch {
            return .failure(.applyFailed)
        }
    }

    func importPackage(from source: PatchImportSource) {
        switch source {
        case .file(let url):
            importPackage(at: url)
        case .remote(let url):
            importPackage(fromRemoteURL: url)
        case .invalid:
            present(.invalidImportLink)
        }
    }

    private func importPackage(fromRemoteURL remoteURL: URL) {
        guard !isBusy,
              PatchImportRoute.validatedRemoteURL(remoteURL) != nil else {
            if !isBusy { present(.invalidImportLink) }
            return
        }
        isBusy = true
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                try Self.verifyLiveServerKeyAuthorization(scope: "create_aim")
                let configuration = URLSessionConfiguration.ephemeral
                configuration.timeoutIntervalForRequest = 60
                configuration.timeoutIntervalForResource = 600
                let session = URLSession(configuration: configuration)
                defer { session.invalidateAndCancel() }

                let (temporaryURL, response) = try await session.download(from: remoteURL)
                defer { try? FileManager.default.removeItem(at: temporaryURL) }
                guard let response = response as? HTTPURLResponse,
                      (200..<300).contains(response.statusCode),
                      let finalURL = response.url,
                      PatchImportRoute.validatedRemoteURL(finalURL) != nil else {
                    throw PatchPackageError.remoteImportFailed
                }

                let data = try PatchProjectLibrary.readPackage(at: temporaryURL)
                let summary = try PatchPackageCodec.inspect(data)
                let existingURL = await self?.existingPackageURL(for: summary.packageID)
                if let pending = try Self.persistImportedPackage(
                    data: data,
                    summary: summary,
                    existingURL: existingURL
                ) {
                    await self?.requestPassword(pending: pending)
                } else {
                    let loadedItems = PatchProjectLibrary.load()
                    let activeIDs = Self.computeActiveProjectIDs(from: loadedItems)
                    await self?.finishOperation(
                        loadedItems: loadedItems,
                        activeIDs: activeIDs,
                        successMessageKey: "patch.imported_message"
                    )
                }
            } catch let error as PatchPackageError {
                await self?.failOperation(error)
            } catch {
                await self?.failOperation(.remoteImportFailed)
            }
        }
    }

    func requestUnlock(for item: PatchLibraryItem) {
        guard item.isLocked, !isBusy else { return }
        do {
            let data = try PatchProjectLibrary.readPackage(at: item.packageURL)
            pendingUnlock = PendingUnlock(
                data: data,
                summary: item.summary,
                existingURL: item.packageURL,
                origin: item.origin
            )
            passwordRequest = PatchPasswordRequest(
                summary: item.summary,
                origin: item.origin
            )
        } catch let error as PatchPackageError {
            present(error)
        } catch {
            present(.unsupportedFormat)
        }
    }

    func unlock(password: String) {
        guard let pending = pendingUnlock, !isBusy else { return }
        isBusy = true
        unlockErrorKey = nil
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                let decoded = try PatchPackageCodec.decode(pending.data, password: password)
                try PatchKeyStore.store(decoded.contentKey, for: pending.summary)
                do {
                    try PatchProjectLibrary.installImportedPackage(
                        data: pending.data,
                        decoded: decoded,
                        summary: pending.summary,
                        existingURL: pending.existingURL,
                        origin: pending.origin
                    )
                } catch {
                    try? PatchKeyStore.delete(for: pending.summary)
                    throw error
                }
                await self?.clearPendingUnlock()
                let loadedItems = PatchProjectLibrary.load()
                let activeIDs = Self.computeActiveProjectIDs(from: loadedItems)
                await self?.finishOperation(
                    loadedItems: loadedItems,
                    activeIDs: activeIDs,
                    successMessageKey: "patch.unlocked_message"
                )
            } catch let error as PatchPackageError {
                await self?.failUnlock(error)
            } catch {
                await self?.failUnlock(.invalidPasswordOrCorruptedPackage)
            }
        }
    }

    func cancelUnlock() {
        clearPendingUnlock()
        isBusy = false
    }

    func clearUnlockError() {
        unlockErrorKey = nil
    }

    func delete(_ item: PatchLibraryItem) {
        guard !item.isRemoteOnDemand,
              !PatchProjectLibrary.isRemoteServerPreset(for: item) else {
            return
        }
        do {
            try PatchProjectLibrary.delete(item)
            items.removeAll { $0.id == item.id }
            reload()
        } catch let error as PatchPackageError {
            present(error)
        } catch {
            present(.invalidProject)
        }
    }

    func synchronizeWorkspace(projectID: UUID, reportsSuccess: Bool = false) {
        guard let item = items.first(where: { $0.id == projectID }),
              item.isWorkspaceSchema,
              !isBusy else { return }
        isBusy = true
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                _ = try PatchProjectLibrary.synchronizeWorkspace(item: item)
                let loadedItems = PatchProjectLibrary.load()
                let activeIDs = Self.computeActiveProjectIDs(from: loadedItems)
                await self?.finishWorkspaceSynchronization(
                    loadedItems: loadedItems,
                    activeIDs: activeIDs,
                    reportsSuccess: reportsSuccess
                )
            } catch let error as PatchPackageError {
                await self?.failOperation(error)
            } catch {
                await self?.failOperation(.invalidProject)
            }
        }
    }

    private func finishWorkspaceSynchronization(
        loadedItems: [PatchLibraryItem],
        activeIDs: Set<UUID>,
        reportsSuccess: Bool
    ) {
        reloadGeneration += 1
        items = loadedItems
        activeProjectIDs = activeIDs
        isBusy = false
        if reportsSuccess {
            alert = PatchStoreAlert(
                titleKey: "common.done",
                messageKey: "patch.workspace_synced_message"
            )
        }
    }

    private func runOperation(
        successMessageKey: String,
        operation: @escaping () throws -> Void
    ) {
        guard !isBusy else { return }
        isBusy = true
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                try operation()
                let loadedItems = PatchProjectLibrary.load()
                let activeIDs = Self.computeActiveProjectIDs(from: loadedItems)
                await self?.finishOperation(
                    loadedItems: loadedItems,
                    activeIDs: activeIDs,
                    successMessageKey: successMessageKey
                )
            } catch let error as PatchPackageError {
                await self?.failOperation(error)
            } catch {
                await self?.failOperation(.invalidProject)
            }
        }
    }

    private func requestPassword(pending: PendingUnlock) {
        pendingUnlock = pending
        passwordRequest = PatchPasswordRequest(
            summary: pending.summary,
            origin: pending.origin
        )
        isBusy = false
    }

    private func existingPackageURL(for packageID: UUID) -> URL? {
        items.first(where: { $0.id == packageID })?.packageURL
    }

    private nonisolated static func persistImportedPackage(
        data: Data,
        summary: PatchPackageSummary,
        existingURL: URL?,
        password: String? = nil,
        origin: PatchPackageOrigin? = nil
    ) throws -> PendingUnlock? {
        if let key = try PatchKeyStore.load(for: summary) {
            let decoded = try PatchPackageCodec.decode(data, contentKey: key)
            try PatchProjectLibrary.installImportedPackage(
                data: data,
                decoded: decoded,
                summary: summary,
                existingURL: existingURL,
                origin: origin
            )
            return nil
        }
        if summary.isPasswordProtected {
            guard let password else {
                return PendingUnlock(
                    data: data,
                    summary: summary,
                    existingURL: existingURL,
                    origin: origin
                )
            }
            let decoded = try PatchPackageCodec.decode(data, password: password)
            try PatchKeyStore.store(decoded.contentKey, for: summary)
            do {
                try PatchProjectLibrary.installImportedPackage(
                    data: data,
                    decoded: decoded,
                    summary: summary,
                    existingURL: existingURL,
                    origin: origin
                )
            } catch {
                try? PatchKeyStore.delete(for: summary)
                throw error
            }
            return nil
        }
        let decoded = try PatchPackageCodec.decode(data, password: nil)
        try PatchProjectLibrary.installImportedPackage(
            data: data,
            decoded: decoded,
            summary: summary,
            existingURL: existingURL,
            origin: origin
        )
        return nil
    }

    private func clearPendingUnlock() {
        pendingUnlock = nil
        passwordRequest = nil
        unlockErrorKey = nil
    }

    private func finishOperation(
        loadedItems: [PatchLibraryItem],
        activeIDs: Set<UUID>,
        successMessageKey: String
    ) {
        reloadGeneration += 1
        items = loadedItems
        activeProjectIDs = activeIDs
        isBusy = false
        alert = PatchStoreAlert(titleKey: "common.done", messageKey: successMessageKey)
    }

    private func finishToggleApply(
        projectID: UUID,
        refreshedItems: [PatchLibraryItem]?
    ) {
        if let refreshedItems {
            reloadGeneration += 1
            items = refreshedItems
        }
        togglingProjectIDs.remove(projectID)
        activeProjectIDs.insert(projectID)
        alert = PatchStoreAlert(titleKey: "common.done", messageKey: "patch.applied_message")
    }

    private func finishToggleRestore(
        projectID: UUID,
        showAlert: Bool
    ) {
        togglingProjectIDs.remove(projectID)
        activeProjectIDs.remove(projectID)
        if showAlert {
            alert = PatchStoreAlert(titleKey: "common.done", messageKey: "patch.restored_message")
        }
    }

    private func requestForceRestore(_ pending: PendingForceRestore) {
        togglingProjectIDs.remove(pending.projectID)
        pendingForceRestore = pending
    }

    private func failToggle(
        projectID: UUID,
        isPrivate: Bool,
        isAuthorCopy: Bool,
        error: PatchPackageError
    ) {
        togglingProjectIDs.remove(projectID)
        switch error {
        case .serverAuthorizationDenied,
             .missingAppGroupEntitlement,
             .missingSiriEntitlement:
            present(error)
        default:
            if isPrivate && !isAuthorCopy {
                alert = PatchStoreAlert(
                    titleKey: "common.failed",
                    messageKey: "patch.error.private_operation"
                )
            } else {
                present(error)
            }
        }
    }

    func markProjectApplied(_ projectID: UUID, needsReload: Bool = false) {
        activeProjectIDs.insert(projectID)
        if needsReload {
            reload()
        }
    }

    private struct VerifiedAuthorizationLease {
        var verifiedAt: Date
        var modSkinAllowed: Bool
        var presetStatuses: [String: SecPresetStatus]
    }

    private nonisolated static let authLeaseLock = NSLock()
    private nonisolated(unsafe) static var authLease: VerifiedAuthorizationLease?
    private nonisolated(unsafe) static var consumedDownloadPaths = Set<String>()
    private nonisolated static let applyLeaseMaxAge: TimeInterval = 8
    private nonisolated static let applyLeaseBackgroundRefreshAge: TimeInterval = 4

    nonisolated static func recordVerifiedAuthorization(
        modSkinAllowed: Bool,
        presetStatuses: [String: SecPresetStatus] = [:]
    ) {
        authLeaseLock.lock()
        let preservedStatuses = presetStatuses.isEmpty ? (authLease?.presetStatuses ?? [:]) : presetStatuses
        authLease = VerifiedAuthorizationLease(
            verifiedAt: Date(),
            modSkinAllowed: modSkinAllowed,
            presetStatuses: preservedStatuses
        )
        authLeaseLock.unlock()
    }

    nonisolated static func invalidateVerifiedAuthorization() {
        authLeaseLock.lock()
        authLease = nil
        authLeaseLock.unlock()
    }

    /// Ensures one-time `jti` + 180s `exp` download URLs are never reused after being consumed or nearing expiry.
    nonisolated static func resolveAndConsumeRemoteDownloadStatus(
        bundleID: String?,
        initialStatuses: [String: SecPresetStatus],
        cachedMeta: PatchRemoteCatalogMetadata?
    ) throws -> SecPresetStatus? {
        guard let bundleID, !bundleID.isEmpty else {
            return nil
        }
        let candidate = initialStatuses[bundleID]
        let candidatePath = candidate?.downloadPath ?? cachedMeta?.downloadPath ?? ""

        var needsRefresh = candidatePath.isEmpty
        if !needsRefresh, let comps = URLComponents(string: "https://host" + candidatePath),
           let expStr = comps.queryItems?.first(where: { $0.name == "exp" })?.value,
           let expTs = TimeInterval(expStr) {
            if expTs - Date().timeIntervalSince1970 < 20 {
                needsRefresh = true
            }
        }
        if !needsRefresh {
            authLeaseLock.lock()
            if consumedDownloadPaths.contains(candidatePath) {
                needsRefresh = true
            } else {
                consumedDownloadPaths.insert(candidatePath)
                if consumedDownloadPaths.count > 256 {
                    consumedDownloadPaths.removeAll(keepingCapacity: true)
                }
            }
            authLeaseLock.unlock()
        }

        if needsRefresh {
            let freshStatuses = try verifyLiveServerKeyAuthorizationWithStatuses(scope: "create_aim")
            let fresh = freshStatuses[bundleID]
            if let freshPath = fresh?.downloadPath, !freshPath.isEmpty {
                authLeaseLock.lock()
                consumedDownloadPaths.insert(freshPath)
                authLeaseLock.unlock()
            }
            return fresh
        }
        return candidate
    }

    @discardableResult
    nonisolated static func verifyAuthorizationForApply(
        scope: String
    ) throws -> (ok: Bool, needsBackgroundRefresh: Bool, presetStatuses: [String: SecPresetStatus]) {
        guard SecCoreBridge.shared.verifyRuntimeGuardCheckpoint(contextCode: 2) else {
            invalidateVerifiedAuthorization()
            NotificationCenter.default.post(name: .p3105SecurityBlockDetected, object: nil)
            let blk = SecCoreBridge.shared.checkBackgroundServerBlock()
            let msg = blk.message.isEmpty
                ? "Phiên bảo mật chưa hợp lệ hoặc phát hiện can thiệp ứng dụng."
                : blk.message
            throw PatchPackageError.serverAuthorizationDenied(msg)
        }
        let now = Date()
        authLeaseLock.lock()
        let currentLease = authLease
        authLeaseLock.unlock()

        if let currentLease {
            let age = now.timeIntervalSince(currentLease.verifiedAt)
            if age < applyLeaseMaxAge,
               (scope != "create_modskin" || currentLease.modSkinAllowed) {
                return (true, age >= applyLeaseBackgroundRefreshAge, currentLease.presetStatuses)
            }
        }

        let statuses = try verifyLiveServerKeyAuthorizationWithStatuses(scope: scope)
        return (true, false, statuses)
    }

    private nonisolated static func reverifyApplyAuthorizationInBackground(
        projectID: UUID,
        store: PatchProjectStore?
    ) {
        Task.detached(priority: .utility) { [weak store] in
            do {
                try verifyLiveServerKeyAuthorization(scope: "create_aim")
            } catch let error as PatchPackageError {
                if let receipt = DevicePatchService.latestReceipt(projectID: projectID) {
                    try? DevicePatchService.restore(receipt: receipt, allowChangedTargets: true)
                }
                await MainActor.run {
                    guard let store else { return }
                    store.activeProjectIDs.remove(projectID)
                    store.present(error)
                }
            } catch {
                // Keep applied on transient offline errors while ticket stays valid.
            }
        }
    }

    nonisolated static func verifyLiveServerKeyAuthorization(scope: String) throws {
        _ = try verifyLiveServerKeyAuthorizationWithStatuses(scope: scope)
    }

    @discardableResult
    nonisolated static func verifyLiveServerKeyAuthorizationWithStatuses(
        scope: String
    ) throws -> [String: SecPresetStatus] {
        let resp = SecCoreBridge.shared.authorizeAction(scope: scope)
        let modSkinOk = (scope == "create_modskin")
            ? (resp.license?.modSkin3DAllowed == true)
            : true
        guard resp.ok,
              resp.serverOpen,
              !resp.forceUpdate,
              resp.actionAuthorized,
              resp.license?.valid == true,
              modSkinOk else {
            if !resp.serverOpen || resp.forceUpdate || resp.code == "KEY_REVOKED" || resp.code == "KEY_EXPIRED" || resp.code == "DEVICE_BANNED" || resp.code == "TAMPER_DETECTED" || resp.code == "FILE_DOWNLOAD_BLOCKED" {
                invalidateVerifiedAuthorization()
            }
            let reason = resp.message.trimmingCharacters(in: .whitespacesAndNewlines)
            throw PatchPackageError.serverAuthorizationDenied(
                reason.isEmpty
                    ? "Xác thực bản quyền ServerKey thất bại."
                    : reason
            )
        }
        recordVerifiedAuthorization(
            modSkinAllowed: resp.license?.modSkin3DAllowed == true,
            presetStatuses: resp.presetStatuses
        )
        return resp.presetStatuses
    }

    private nonisolated static func computeActiveProjectIDs(
        from items: [PatchLibraryItem]
    ) -> Set<UUID> {
        var active = Set<UUID>()
        for item in items where DevicePatchService.latestReceipt(projectID: item.id) != nil {
            active.insert(item.id)
        }
        return active
    }

    private func failOperation(_ error: PatchPackageError) {
        isBusy = false
        present(error)
    }

    private func failUnlock(_ error: PatchPackageError) {
        isBusy = false
        // Keep the password sheet open so the user can retry.
        // Presenting an alert while dismissing the sheet swallows the message.
        if case .invalidPasswordOrCorruptedPackage = error {
            unlockErrorKey = "patch.error.wrong_password"
        } else {
            unlockErrorKey = error.localizationKey
        }
    }

    private func present(_ error: PatchPackageError) {
        alert = PatchStoreAlert(
            titleKey: "common.failed",
            messageKey: error.localizationKey,
            messageArgument: error.localizationArgument
        )
    }
}
