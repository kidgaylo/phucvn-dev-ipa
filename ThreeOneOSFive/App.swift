import SwiftUI

@main
struct ThreeOneOSFiveApp: App {
    @StateObject private var appState = AppState()
    @StateObject private var keyAuthManager = KeyAuthManager()
    @StateObject private var languageStore = LanguageSettingsStore()
    @StateObject private var patchDraftCoordinator = PatchDraftCoordinator()
    @StateObject private var fileOperationCoordinator = FileOperationCoordinator()
    @StateObject private var patchStore = PatchProjectStore()
    @State private var showOnboarding = OnboardingStore.shouldShow()
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init() {
        if #unavailable(iOS 16.0) {
            UITableView.appearance().backgroundColor = .clear
        }
        p3105_rasp_bootstrap()
        SecCoreBridge.shared.setRuntimeCrashEnforcementArmed(true)
        setupLogCapture()
        log("app: EVEREST TECH launching — iOS \(AppInfo.osVersion) (\(AppInfo.osBuild)) \(AppInfo.machineName)")
    }

    var body: some Scene {
        WindowGroup {
            Group {
                if case .unlocked(let ticket) = keyAuthManager.phase,
                   SecCoreBridge.shared.isActiveTicketValid(ticket) {
                    ZStack {
                        ContentView()
                            .environmentObject(appState)
                            .environmentObject(keyAuthManager)
                            .environmentObject(languageStore)
                            .environmentObject(patchDraftCoordinator)
                            .environmentObject(fileOperationCoordinator)
                            .environmentObject(patchStore)
                            .environment(\.appLanguage, languageStore.language)
                            .environment(\.locale, languageStore.language.locale)
                            .opacity(showOnboarding ? 0 : 1)
                            .allowsHitTesting(!showOnboarding)

                        if showOnboarding {
                            OnboardingView {
                                OnboardingStore.markCompleted()
                                withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.24)) {
                                    showOnboarding = false
                                }
                                appState.detectSupport()
                            }
                            .environmentObject(languageStore)
                            .environment(\.appLanguage, languageStore.language)
                            .environment(\.locale, languageStore.language.locale)
                            .transition(
                                reduceMotion
                                    ? .opacity
                                    : .opacity.combined(with: .scale(scale: 0.98))
                            )
                            .zIndex(1)
                        }
                    }
                    .onAppear {
                        if !showOnboarding {
                            appState.detectSupport()
                        }
                        syncServerPresetCatalog(force: true)
                        if ContainerStore.hasDirectContainerAccess {
                            DispatchQueue.global(qos: .utility).async {
                                DevicePatchService.prewarmGameContainers()
                            }
                        }
                    }
                    .onChange(of: appState.exploitStatus) { status in
                        if status.isSuccess {
                            DispatchQueue.global(qos: .utility).async {
                                DevicePatchService.prewarmGameContainers()
                            }
                        }
                    }
                    .onOpenURL { url in
                        if FakeLagShortcutRouter.handleURL(url) {
                            return
                        }
                        patchDraftCoordinator.presentImport(url)
                    }
                } else {
                    KeyGatekeeperView(manager: keyAuthManager)
                        .environment(\.appLanguage, languageStore.language)
                        .environment(\.locale, languageStore.language.locale)
                }
            }
            .overlay(alignment: .top) {
                if let notice = keyAuthManager.fakeLagOtaNotice {
                    HStack(spacing: 8) {
                        Image(systemName: "checkmark.seal.fill")
                            .foregroundColor(Color(red: 56 / 255, green: 239 / 255, blue: 125 / 255))
                        Text(notice)
                            .font(.system(size: 12.5, weight: .bold))
                            .foregroundColor(.white)
                            .lineLimit(2)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(Color(red: 18 / 255, green: 28 / 255, blue: 22 / 255).opacity(0.95))
                            .overlay(
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .stroke(Color(red: 56 / 255, green: 239 / 255, blue: 125 / 255).opacity(0.65), lineWidth: 1)
                            )
                    )
                    .shadow(color: .black.opacity(0.4), radius: 10, y: 4)
                    .padding(.horizontal, 16)
                    .padding(.top, 10)
                    .transition(.move(edge: .top).combined(with: .opacity))
                    .allowsHitTesting(false)
                }
            }
            .animation(.easeInOut(duration: 0.22), value: keyAuthManager.fakeLagOtaNotice)
            .onAppear {
                keyAuthManager.startIfNeeded()
                syncFakeLagSharedSession()
                CustomThemeImageStore.shared.fetchServerDefaultThemeMeta(
                    apiHost: SecCoreBridge.shared.serverApiHost,
                    force: true
                )
                syncServerPresetCatalog(force: false)
                BackgroundMusicPlayer.shared.playIfNeeded()
            }
            .onChange(of: keyAuthManager.phase) { _ in
                syncFakeLagSharedSession()
            }
            .onChange(of: keyAuthManager.presetStatuses) { _ in
                syncServerPresetCatalog(force: false)
            }
            .onChange(of: scenePhase) { phase in
                let isActive = (phase == .active)
                BackgroundMusicPlayer.shared.handleScenePhase(isActive)
                CustomThemeImageStore.shared.handleScenePhase(isActive)
                if isActive {
                    keyAuthManager.handleForegroundReturn()
                    CustomThemeImageStore.shared.fetchServerDefaultThemeMeta(
                        apiHost: SecCoreBridge.shared.serverApiHost
                    )
                    if !showOnboarding {
                        appState.detectSupport()
                    }
                }
            }
            .preferredColorScheme(.dark)
        }
    }

    private func syncFakeLagSharedSession() {
        let unlocked: Bool
        if case .unlocked(let ticket) = keyAuthManager.phase,
           SecCoreBridge.shared.isActiveTicketValid(ticket) {
            unlocked = true
        } else {
            unlocked = false
        }
        FakeLagController.shared.syncWithMainAppSession(
            isUnlocked: unlocked,
            licenseInfo: keyAuthManager.licenseInfo,
            expiresAt: keyAuthManager.licenseExpiresAt
        )
    }

    private func syncServerPresetCatalog(force: Bool) {
        guard case .unlocked(let ticket) = keyAuthManager.phase,
              SecCoreBridge.shared.isActiveTicketValid(ticket) else {
            return
        }
        let rawStatuses = keyAuthManager.presetStatuses
        guard !rawStatuses.isEmpty else { return }
        var converted: [String: ServerPresetCatalogEntry] = [:]
        converted.reserveCapacity(rawStatuses.count)
        for (k, v) in rawStatuses {
            converted[k] = ServerPresetCatalogEntry(
                bundleID: v.bundleID,
                fileName: v.fileName,
                label: v.label,
                status: v.status,
                message: v.message,
                source: v.source,
                deleted: v.deleted,
                downloadBlocked: v.downloadBlocked,
                gameCategory: v.gameCategory,
                featureCategory: v.featureCategory,
                targetBundleID: v.targetBundleID,
                sha256: v.sha256,
                sizeBytes: v.sizeBytes,
                downloadPath: v.downloadPath,
                logMode: v.logMode
            )
        }
        patchStore.syncServerPresets(converted, force: force) { dlPath, expectedSHA in
            SecCoreBridge.shared.downloadRemotePreset(path: dlPath, expectedSHA256: expectedSHA)
        }
    }
}

class AppState: ObservableObject {
    @Published var exploitStatus: ExploitStatus = .notStarted
    @Published var unsupportedMessage: String?
    @Published var kernelExploitRunning = false

    private var autoRunAttempted = false
    private var blobSwapAttempted = false

    var kernelExploitApplicable: Bool {
        KernelExploit.isApplicable(
            major: AppInfo.versionTuple.major,
            minor: AppInfo.versionTuple.minor,
            patch: AppInfo.versionTuple.patch,
            build: AppInfo.osBuild
        )
    }

    var isSupported: Bool { unsupportedMessage == nil }

    func detectSupport() {
        if ContainerStore.hasDirectContainerAccess {
            unsupportedMessage = nil
            exploitStatus = .success(method: bs_has_access() ? "blobswap" : "direct")
            return
        }

        let v = AppInfo.versionTuple
        let supported = ExploitSupportPolicy.isSupported(
            major: v.major,
            minor: v.minor,
            patch: v.patch,
            build: AppInfo.osBuild
        )
#if targetEnvironment(simulator)
        if ProcessInfo.processInfo.arguments.contains("--simulate-access") {
            exploitStatus = .success(method: "Simulator preview")
        }
#endif

        unsupportedMessage = supported ? nil : "iOS \(AppInfo.osVersion) (\(AppInfo.osBuild))"
        if let unsupportedMessage {
            exploitStatus = .unsupported(unsupportedMessage)
            return
        }

        let applicable = KernelExploit.isApplicable(
            major: v.major,
            minor: v.minor,
            patch: v.patch,
            build: AppInfo.osBuild
        )
        guard applicable else {
            if ExploitSupportPolicy.supportsWorseQuery(
                major: v.major,
                minor: v.minor,
                patch: v.patch,
                build: AppInfo.osBuild
            ) {
                if WQHasAppGroup() || !bs_has_siri_entitlement() {
                    exploitStatus = .success(method: "worse_query")
                    WQWarmupAccess()
                } else {
                    maybeAutoRunBlobSwap()
                }
            } else if ExploitSupportPolicy.supportsBlobSwap(
                major: v.major,
                minor: v.minor,
                patch: v.patch
            ) {
                if ContainerStore.hasDirectContainerAccess {
                    exploitStatus = .success(method: bs_has_access() ? "blobswap" : "direct")
                } else if v.major >= 17 || bs_has_siri_entitlement() {
                    maybeAutoRunBlobSwap()
                } else {
                    exploitStatus = .failed(method: "blobswap", code: -2)
                    log("app: blobswap unavailable on iOS \(AppInfo.osVersion) — missing com.apple.developer.siri entitlement")
                }
            }
            return
        }

        refreshKernelExploitStatus()
        maybeAutoRunKernelExploit()
    }

    private func maybeAutoRunBlobSwap() {
        guard !kernelExploitRunning, !blobSwapAttempted else { return }
        if bs_has_access() {
            exploitStatus = .success(method: "blobswap")
            return
        }
        blobSwapAttempted = true
        runBlobSwapIfNeeded()
    }

    func runBlobSwapIfNeeded() {
        guard !kernelExploitRunning else { return }
        if bs_has_access() {
            exploitStatus = .success(method: "blobswap")
            return
        }
        kernelExploitRunning = true
        exploitStatus = .notStarted
        log("app: starting blobswap (hotd0g / Siri) activation...")
        DispatchQueue.global(qos: .userInitiated).async {
            let hasSiri = bs_has_siri_entitlement()
            let ok = bs_activate_all()
            let logText = bs_copy_log()
            let diag = ok ? "" : bs_diagnostic_report()
            DispatchQueue.main.async {
                self.kernelExploitRunning = false
                if !logText.isEmpty {
                    log(logText)
                }
                if ok {
                    self.exploitStatus = .success(method: "blobswap")
                    log("app: blobswap (Siri) activated successfully")
                } else {
                    if !hasSiri {
                        log("app: blobswap failed — missing com.apple.developer.siri entitlement")
                    }
                    if !diag.isEmpty {
                        log("app: blobswap diag:\n\(diag)")
                    }
                    self.exploitStatus = .failed(method: "blobswap", code: hasSiri ? -1 : -2)
                }
            }
        }
    }

    private func maybeAutoRunKernelExploit() {
        guard !kernelExploitRunning,
              !exploitStatus.isSuccess,
              !exploitStatus.isFailed,
              !autoRunAttempted else { return }
        autoRunAttempted = true
        log("app: starting kernel exploit automatically")
        runKernelExploitIfNeeded()
    }

    private func refreshKernelExploitStatus() {
        guard !kernelExploitRunning else { return }

        // iOS < 26: kernel R/W success persists (no sandbox probe)
        // iOS >= 26: verify full sandbox escape is still active
        if KernelExploit.requiresSandboxEscape {
            if KernelExploit.hasSandboxAccess() {
                if !exploitStatus.isSuccess {
                    exploitStatus = .success(method: "kexploit")
                    log("app: existing sandbox access is still active; skipping kernel exploit")
                }
            } else if exploitStatus.isSuccess {
                exploitStatus = .notStarted
                log("app: sandbox access is no longer active")
            }
        }
    }

    func runKernelExploitIfNeeded() {
        refreshKernelExploitStatus()
        guard !kernelExploitRunning,
              !exploitStatus.isSuccess,
              !exploitStatus.isFailed else { return }
        kernelExploitRunning = true
        exploitStatus = .notStarted
        log("app: running kernel exploit on background...")
        DispatchQueue.global(qos: .userInitiated).async {
            let ok = KernelExploit.run()
            DispatchQueue.main.async {
                self.kernelExploitRunning = false
                if ok {
                    self.exploitStatus = .success(method: "kexploit")
                    if KernelExploit.requiresSandboxEscape {
                        log("app: kernel exploit success — sandbox access verified")
                    } else {
                        log("app: kernel exploit success — kernel access active")
                    }
                } else if ExploitSupportPolicy.supportsBlobSwap(
                    major: AppInfo.versionTuple.major,
                    minor: AppInfo.versionTuple.minor,
                    patch: AppInfo.versionTuple.patch
                ) && bs_has_siri_entitlement() {
                    log("app: kexploit failed; falling back to blobswap (Siri)")
                    self.runBlobSwapIfNeeded()
                } else {
                    self.exploitStatus = .failed(method: "kexploit", code: -1)
                    log("app: kernel exploit failed — relaunch the app before retrying")
                }
            }
        }
    }
}
