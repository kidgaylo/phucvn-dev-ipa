import SwiftUI

enum GateTimeFormatter {
    static func clampedRemainingSeconds(until expiresAt: Date?, now: Date = Date()) -> Int64 {
        guard let expiresAt else { return 0 }
        let raw = expiresAt.timeIntervalSince(now).rounded(.down)
        guard raw.isFinite, raw > 0 else { return 0 }
        let maxSafe = Double(Int64.max / 2)
        return raw >= maxSafe ? Int64.max / 2 : Int64(raw)
    }

    static func format(remainingSeconds: Int64, isPermanent: Bool, language: AppLanguage) -> String {
        if isPermanent {
            return language.text("gate.permanent_label")
        }
        let secs = max(0, remainingSeconds)
        let days = secs / 86_400
        let hours = (secs % 86_400) / 3_600
        let mins = (secs % 3_600) / 60
        let remSecs = secs % 60
        let clock = String(format: "%02d:%02d:%02d", Int(hours), Int(mins), Int(remSecs))
        if days > 0 {
            return "\(days) \(language.text("gate.days_short")) · \(clock)"
        }
        return clock
    }
}

/// Self-updating countdown label isolated from parent view hierarchies so 1s ticks never re-render tabs or scroll views.
struct LiveLicenseCountdownText: View {
    let expiresAt: Date?
    let isPermanent: Bool
    let language: AppLanguage

    var body: some View {
        if isPermanent {
            Text(language.text("gate.permanent_label"))
        } else {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let remaining = GateTimeFormatter.clampedRemainingSeconds(until: expiresAt, now: context.date)
                Text(GateTimeFormatter.format(
                    remainingSeconds: remaining,
                    isPermanent: false,
                    language: language
                ))
            }
        }
    }
}

struct MenuModuleSpec: Identifiable, Codable, Equatable {
    let id: String
    let title: String
    let detail: String
    let category: String
    let defaultEnabled: Bool

    enum CodingKeys: String, CodingKey {
        case id, title, detail, category
        case defaultEnabled = "default_enabled"
    }
}

struct MenuV4Manifest: Codable, Equatable {
    let schema: Int
    let menuName: String
    let presetFile: String
    let targetGame: String
    let version: String
    let modules: [MenuModuleSpec]

    enum CodingKeys: String, CodingKey {
        case schema, version, modules
        case menuName = "menu_name"
        case presetFile = "preset_file"
        case targetGame = "target_game"
    }
}

enum SecurityGatePhase: Equatable {
    case checking
    case connectionError(String)
    case serverClosed(String)
    case deviceBanned(String)
    case forceUpdate(message: String, minVersion: String, latestVersion: String, downloadURL: String)
    case tampered(String)
    case pendingApproval(String)
    case requiresKey(message: String?)
    case unlocked(ticket: String)
}

@MainActor
final class KeyAuthManager: ObservableObject {
    @Published var phase: SecurityGatePhase = .checking
    @Published var licenseInfo: SecLicenseInfo?
    @Published var deviceFP: String = ""
    @Published private(set) var licenseExpiresAt: Date?
    @Published var isSubmitting: Bool = false
    @Published var presetStatuses: [String: SecPresetStatus] = [:]
    @Published var latestDownloadURL: String = ""
    @Published var fakeLagOtaNotice: String? = nil

    private var watchdogTask: Task<Void, Never>?
    private var heartbeatTask: Task<Void, Never>?
    private var securityMonitorTask: Task<Void, Never>?
    private var countdownTask: Task<Void, Never>?
    private var started = false
    private var isHeartbeatInFlight = false
    private var lastForegroundHeartbeatAt: Date = .distantPast
    private var securityBlockObserver: NSObjectProtocol?
    private var otaNoticeGen = 0

    private func applyFakeLagConfigFromServer(_ flCfg: [String: Any]?) {
        guard let flCfg else { return }
        let updated = AppGroupConfig.applyServerEngineConfig(flCfg)
        VolumeButtonController.shared.doublePressWindowSeconds = Double(AppGroupConfig.engineConfig.doublePressWindowMs) / 1000.0
        if let updated {
            otaNoticeGen += 1
            let token = otaNoticeGen
            fakeLagOtaNotice = "Load logic FAKELAG PC mới thành công (OTA v\(updated.configVersion))"
            Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 3_800_000_000)
                guard let self, self.otaNoticeGen == token else { return }
                self.fakeLagOtaNotice = nil
            }
        }
    }

    func startIfNeeded() {
        guard !started else { return }
        started = true
        if securityBlockObserver == nil {
            securityBlockObserver = NotificationCenter.default.addObserver(
                forName: .p3105SecurityBlockDetected,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                self?.evaluateContinuousSecurityGuard()
            }
        }
        startSecurityMonitorLoop()
        bootstrap()
    }

    func retry() {
        bootstrap()
    }

    func refreshCatalogNow() async {
        await performHeartbeat()
    }

    func handleForegroundReturn() {
        guard started else {
            startIfNeeded()
            return
        }
        evaluateContinuousSecurityGuard()
        switch phase {
        case .unlocked(let ticket):
            if !SecCoreBridge.shared.isActiveTicketValid(ticket) {
                if let savedKey = KeychainLicenseVault.loadLicenseKey(), !savedKey.isEmpty {
                    Task { await performActivation(key: savedKey, isAuto: true) }
                } else {
                    lockSessionOnly()
                    bootstrap()
                }
                return
            }
            if !isHeartbeatInFlight, Date().timeIntervalSince(lastForegroundHeartbeatAt) >= 10 {
                lastForegroundHeartbeatAt = Date()
                Task { await performHeartbeat() }
            }
        case .checking:
            break
        case .requiresKey:
            if let savedKey = KeychainLicenseVault.loadLicenseKey(), !savedKey.isEmpty {
                bootstrap()
            }
        default:
            bootstrap()
        }
    }

    func submitKey(_ rawKey: String) {
        let trimmed = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isSubmitting else { return }
        isSubmitting = true
        Task {
            await performActivation(key: trimmed, isAuto: false)
        }
    }

    func logout() {
        KeychainLicenseVault.clearLicenseKey()
        lockWithSessionWipe(message: nil)
    }

    var canUseModSkin3D: Bool {
        guard case .unlocked = phase, let license = licenseInfo, license.valid else {
            return false
        }
        return license.modSkin3DAllowed
    }

    func formattedRemainingTime(language: AppLanguage, now: Date = Date()) -> String {
        if licenseInfo?.isPermanent == true {
            return language.text("gate.permanent_label")
        }
        let secs = GateTimeFormatter.clampedRemainingSeconds(until: licenseExpiresAt, now: now)
        return GateTimeFormatter.format(
            remainingSeconds: secs,
            isPermanent: false,
            language: language
        )
    }

    private func bootstrap() {
        cancelTimers()
        phase = .checking
        startWatchdog()

        Task {
            let fp = await Task.detached(priority: .userInitiated) {
                SecCoreBridge.shared.deviceFingerprint()
            }.value
            if self.deviceFP != fp {
                self.deviceFP = fp
            }

            let resp = await Task.detached(priority: .userInitiated) {
                SecCoreBridge.shared.preflight()
            }.value
            self.cancelWatchdog()

            if !resp.ok {
                self.handleNonOkResponse(resp, isAuto: true)
                return
            }

            guard SecCoreBridge.shared.verifyEnvelopeEd25519(response: resp) else {
                self.lockWithSessionWipe(tamperMessage: "Server response signature verification failed.")
                return
            }

            SecCoreBridge.shared.applyServerSecurityBypass(resp.securityBypass)

            self.presetStatuses = resp.presetStatuses
            if !resp.downloadURL.isEmpty {
                self.latestDownloadURL = resp.downloadURL
            }
            if !resp.appBgURL.isEmpty {
                CustomThemeImageStore.shared.syncServerDefaultBackground(
                    urlString: resp.appBgURL,
                    sha256: resp.appBgSHA256
                )
            }
            applyFakeLagConfigFromServer(resp.fakeLagConfig)

            if let terminalPhase = self.terminalPhase(from: resp) {
                self.lockSessionOnly()
                self.phase = terminalPhase
                return
            }

            if !resp.securityBypass && SecCoreBridge.shared.tamperDetected() {
                self.lockWithSessionWipe(tamperMessage: "Runtime environment integrity check failed.")
                return
            }

            if let savedKey = KeychainLicenseVault.loadLicenseKey(), !savedKey.isEmpty {
                await self.performActivation(key: savedKey, isAuto: true)
            } else {
                self.phase = .requiresKey(message: nil)
            }
        }
    }

    private func performActivation(key: String, isAuto: Bool) async {
        defer { isSubmitting = false }
        let resp = await Task.detached(priority: .userInitiated) {
            SecCoreBridge.shared.activate(licenseKey: key)
        }.value

        if !resp.ok {
            handleNonOkResponse(resp, isAuto: isAuto, submittedKey: key)
            return
        }

        guard SecCoreBridge.shared.verifyEnvelopeEd25519(response: resp) else {
            lockWithSessionWipe(tamperMessage: "Server signature forgery detected.")
            return
        }

        SecCoreBridge.shared.applyServerSecurityBypass(resp.securityBypass)

        if presetStatuses != resp.presetStatuses {
            presetStatuses = resp.presetStatuses
        }
        if !resp.downloadURL.isEmpty {
            latestDownloadURL = resp.downloadURL
        }
        if !resp.appBgURL.isEmpty {
            CustomThemeImageStore.shared.syncServerDefaultBackground(
                urlString: resp.appBgURL,
                sha256: resp.appBgSHA256
            )
        }
        applyFakeLagConfigFromServer(resp.fakeLagConfig)

        if let terminalPhase = terminalPhase(from: resp) {
            lockSessionOnly()
            phase = terminalPhase
            return
        }

        let isAuthorized = resp.status == "ok"
            && resp.serverOpen
            && !resp.forceUpdate
            && (resp.license?.valid == true)
            && !resp.ticket.isEmpty
            && SecCoreBridge.shared.isActiveTicketValid(resp.ticket)

        if isAuthorized {
            KeychainLicenseVault.saveLicenseKey(key)
            SecCoreBridge.shared.setActiveTicket(resp.ticket)
            AppGroupConfig.isLicensed = true
            PatchProjectStore.recordVerifiedAuthorization(
                modSkinAllowed: resp.license?.modSkin3DAllowed == true
            )
            if licenseInfo != resp.license {
                licenseInfo = resp.license
            }
            if resp.license?.isPermanent == true {
                licenseExpiresAt = nil
            } else {
                let secs = min(max(0, resp.license?.remainingSeconds ?? 0), Int64.max / 2)
                licenseExpiresAt = secs > 0 ? Date().addingTimeInterval(TimeInterval(secs)) : nil
            }
            phase = .unlocked(ticket: resp.ticket)
            SecCoreBridge.shared.setRuntimeCrashEnforcementArmed(!resp.securityBypass)
            lastForegroundHeartbeatAt = Date()
            startHeartbeatLoop()
            startCountdownLoop()
        } else {
            if isAuto && shouldClearSavedKey(for: resp) {
                KeychainLicenseVault.clearLicenseKey()
            }
            lockWithSessionWipe(message: resp.message.isEmpty ? nil : resp.message)
        }
    }

    private func performHeartbeat() async {
        guard !isHeartbeatInFlight else { return }
        guard case .unlocked(let currentTicket) = phase else { return }
        if !SecCoreBridge.shared.isActiveTicketValid(currentTicket) {
            lockWithSessionWipe(message: nil)
            return
        }
        isHeartbeatInFlight = true
        lastForegroundHeartbeatAt = Date()
        defer { isHeartbeatInFlight = false }

        let resp = await Task.detached(priority: .utility) {
            SecCoreBridge.shared.heartbeat()
        }.value

        lastForegroundHeartbeatAt = Date()

        if !resp.ok {
            if resp.status == "pending_approval" || resp.code == "KEY_PENDING_APPROVAL" {
                lockSessionOnly()
                phase = .pendingApproval(resp.message)
                return
            }
            if resp.status == "tampered" || resp.code == "TAMPER_DETECTED" {
                SecCoreBridge.shared.applyServerSecurityBypass(false)
                lockWithSessionWipe(tamperMessage: resp.message)
            } else if resp.code == "NO_SESSION" {
                if let savedKey = KeychainLicenseVault.loadLicenseKey(), !savedKey.isEmpty {
                    await performActivation(key: savedKey, isAuto: true)
                } else {
                    lockWithSessionWipe(message: resp.message)
                }
            }
            return
        }

        guard SecCoreBridge.shared.verifyEnvelopeEd25519(response: resp) else {
            lockWithSessionWipe(tamperMessage: "Heartbeat signature verification failed.")
            return
        }

        SecCoreBridge.shared.applyServerSecurityBypass(resp.securityBypass)
        SecCoreBridge.shared.setRuntimeCrashEnforcementArmed(!resp.securityBypass)

        if presetStatuses != resp.presetStatuses {
            presetStatuses = resp.presetStatuses
        }
        if !resp.appBgURL.isEmpty {
            CustomThemeImageStore.shared.syncServerDefaultBackground(
                urlString: resp.appBgURL,
                sha256: resp.appBgSHA256
            )
        }
        applyFakeLagConfigFromServer(resp.fakeLagConfig)

        if let terminalPhase = terminalPhase(from: resp) {
            lockSessionOnly()
            phase = terminalPhase
            return
        }

        let stillValid = resp.status == "ok"
            && resp.serverOpen
            && !resp.forceUpdate
            && (resp.license?.valid == true)
            && !resp.ticket.isEmpty
            && SecCoreBridge.shared.isActiveTicketValid(resp.ticket)

        if stillValid {
            SecCoreBridge.shared.setActiveTicket(resp.ticket)
            AppGroupConfig.isLicensed = true
            PatchProjectStore.recordVerifiedAuthorization(
                modSkinAllowed: resp.license?.modSkin3DAllowed == true
            )
            if licenseInfo != resp.license {
                licenseInfo = resp.license
            }
            if resp.license?.isPermanent == true {
                licenseExpiresAt = nil
            } else {
                let secs = min(max(0, resp.license?.remainingSeconds ?? 0), Int64.max / 2)
                licenseExpiresAt = secs > 0 ? Date().addingTimeInterval(TimeInterval(secs)) : nil
            }
            if case .unlocked(let prevTicket) = phase, prevTicket == resp.ticket {
                // Keep view identity steady when ticket is unchanged.
            } else {
                phase = .unlocked(ticket: resp.ticket)
            }
        } else {
            if shouldClearSavedKey(for: resp) {
                KeychainLicenseVault.clearLicenseKey()
            }
            lockWithSessionWipe(message: resp.message.isEmpty ? nil : resp.message)
        }
    }

    private func shouldClearSavedKey(for resp: SecAuthResponse) -> Bool {
        let code = resp.code.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        switch code {
        case "INVALID_KEY", "KEY_REVOKED", "KEY_EXPIRED", "KEY_BANNED",
             "DEVICE_LIMIT", "KEY_IN_USE", "PACKAGE_DENIED", "KEY_DISABLED":
            return true
        default:
            return false
        }
    }

    private func terminalPhase(from resp: SecAuthResponse) -> SecurityGatePhase? {
        if resp.status == "tampered" || resp.code == "TAMPER_DETECTED" {
            return .tampered(resp.message)
        }
        if resp.status == "device_banned" || resp.code == "DEVICE_BANNED" {
            return .deviceBanned(resp.message)
        }
        if !resp.serverOpen || resp.status == "server_closed" || resp.code == "SERVER_CLOSED" {
            return .serverClosed(resp.message)
        }
        if resp.forceUpdate || resp.status == "force_update" || resp.code == "FORCE_UPDATE" {
            return .forceUpdate(
                message: resp.message,
                minVersion: resp.minVersion,
                latestVersion: resp.latestVersion,
                downloadURL: resp.downloadURL
            )
        }
        if resp.status == "pending_approval" || resp.code == "KEY_PENDING_APPROVAL" {
            return .pendingApproval(resp.message)
        }
        return nil
    }

    private func handleNonOkResponse(_ resp: SecAuthResponse, isAuto: Bool, submittedKey: String? = nil) {
        if resp.status == "pending_approval" || resp.code == "KEY_PENDING_APPROVAL" {
            if let submittedKey, !submittedKey.isEmpty {
                KeychainLicenseVault.saveLicenseKey(submittedKey)
            }
            lockSessionOnly()
            phase = .pendingApproval(resp.message)
            return
        }
        if resp.status == "device_banned" || resp.code == "DEVICE_BANNED" {
            KeychainLicenseVault.clearLicenseKey()
            lockSessionOnly()
            phase = .deviceBanned(resp.message)
            return
        }
        if resp.status == "tampered" || resp.code == "TAMPER_DETECTED" {
            SecCoreBridge.shared.applyServerSecurityBypass(false)
            lockWithSessionWipe(tamperMessage: resp.message)
            return
        }
        if resp.status == "network_error" || resp.status == "crypto_error" {
            if SecCoreBridge.shared.tamperDetected() {
                lockWithSessionWipe(tamperMessage: "Phát hiện tiêm Dylib hoặc can thiệp môi trường thực thi.")
                return
            }
            lockSessionOnly()
            phase = .connectionError(resp.message)
            return
        }
        if let terminalPhase = terminalPhase(from: resp) {
            lockSessionOnly()
            phase = terminalPhase
            return
        }
        if isAuto && shouldClearSavedKey(for: resp) {
            KeychainLicenseVault.clearLicenseKey()
        }
        lockWithSessionWipe(message: resp.message.isEmpty ? nil : resp.message)
    }

    private func lockSessionOnly() {
        cancelHeartbeatAndCountdown()
        PatchProjectStore.invalidateVerifiedAuthorization()
        SecCoreBridge.shared.setRuntimeCrashEnforcementArmed(false)
        SecCoreBridge.shared.wipeSession()
        AppGroupConfig.isLicensed = false
        AppGroupConfig.disableAllModes()
        VolumeButtonController.shared.stopMonitoring()
        licenseInfo = nil
        licenseExpiresAt = nil
    }

    private func lockWithSessionWipe(message: String?) {
        lockSessionOnly()
        phase = .requiresKey(message: message)
    }

    private func lockWithSessionWipe(tamperMessage: String) {
        lockSessionOnly()
        phase = .tampered(tamperMessage)
    }

    private func startWatchdog() {
        cancelWatchdog()
        watchdogTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 20_000_000_000)
            guard !Task.isCancelled, let self else { return }
            if case .checking = self.phase {
                self.phase = .connectionError("Timed out verifying security status.")
            }
        }
    }

    private func cancelWatchdog() {
        watchdogTask?.cancel()
        watchdogTask = nil
    }

    private func startHeartbeatLoop() {
        heartbeatTask?.cancel()
        heartbeatTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 45_000_000_000)
                guard !Task.isCancelled, let self else { break }
                await self.performHeartbeat()
            }
        }
    }

    private func startCountdownLoop() {
        countdownTask?.cancel()
        countdownTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                guard case .unlocked = self.phase else { break }
                if self.licenseInfo?.isPermanent == true {
                    try? await Task.sleep(nanoseconds: 60_000_000_000)
                    continue
                }
                guard let expiresAt = self.licenseExpiresAt else {
                    try? await Task.sleep(nanoseconds: 15_000_000_000)
                    continue
                }
                let remaining = expiresAt.timeIntervalSinceNow
                if remaining <= 0 {
                    KeychainLicenseVault.clearLicenseKey()
                    self.lockWithSessionWipe(message: nil)
                    break
                }
                let sleepSec = min(max(remaining, 1.0), 30.0)
                try? await Task.sleep(nanoseconds: UInt64(sleepSec * 1_000_000_000))
            }
        }
    }

    private func startSecurityMonitorLoop() {
        securityMonitorTask?.cancel()
        securityMonitorTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_500_000_000)
                guard !Task.isCancelled, let self else { break }
                await MainActor.run {
                    self.evaluateContinuousSecurityGuard()
                }
            }
        }
    }

    private func evaluateContinuousSecurityGuard() {
        let blk = SecCoreBridge.shared.checkBackgroundServerBlock()
        if blk.blocked {
            if blk.code == "DEVICE_BANNED" {
                KeychainLicenseVault.clearLicenseKey()
            }
            lockSessionOnly()
            if blk.code == "DEVICE_BANNED" {
                phase = .deviceBanned(blk.message)
            } else {
                phase = .tampered(blk.message.isEmpty ? "Phát hiện can thiệp bảo mật hoặc crack ứng dụng." : blk.message)
            }
            return
        }

        switch phase {
        case .checking, .tampered, .deviceBanned:
            return
        default:
            break
        }

        if !SecCoreBridge.shared.isSecurityBypassApproved {
            let currentPhase = phase
            Task.detached(priority: .utility) { [weak self] in
                let raspMask = p3105_rasp_inline_guard()
                let parentOk = SecCoreBridge.shared.verifyBundledParentConfigs()
                let brandOk = SecCoreBridge.shared.verifyBrandIntegrity()
                let dylibOk = SecCoreBridge.shared.verifyDylibAttestation()
                let hardwareTamper = SecCoreBridge.shared.tamperDetected()

                var localReason: String?
                if raspMask != 0 || hardwareTamper {
                    localReason = "runtime_tamper_device"
                } else if !parentOk {
                    localReason = "fake_parent_config"
                } else if !brandOk {
                    localReason = "brand_tampered"
                } else if !dylibOk {
                    localReason = "dylib_serverkey_swapped"
                }

                if let reason = localReason {
                    let postBlk = SecCoreBridge.shared.reportClientTamper(reason: reason, flags: raspMask | 0x800)
                    await MainActor.run {
                        guard let self else { return }
                        if case .tampered = self.phase { return }
                        if case .deviceBanned = self.phase { return }
                        if postBlk.blocked && postBlk.code == "DEVICE_BANNED" {
                            KeychainLicenseVault.clearLicenseKey()
                        }
                        self.lockSessionOnly()
                        if postBlk.blocked && postBlk.code == "DEVICE_BANNED" {
                            self.phase = .deviceBanned(postBlk.message)
                        } else {
                            self.phase = .tampered(
                                postBlk.message.isEmpty
                                    ? "Phát hiện can thiệp / dump / fake file hoặc tiêm Dylib trên thiết bị."
                                    : postBlk.message
                            )
                        }
                    }
                    return
                }

                if case .unlocked(let startTicket) = currentPhase {
                    guard SecCoreBridge.shared.isActiveTicketValid(startTicket) else {
                        await MainActor.run {
                            guard let self else { return }
                            guard case .unlocked(let currentTicket) = self.phase,
                                  currentTicket == startTicket else {
                                return
                            }
                            if let savedKey = KeychainLicenseVault.loadLicenseKey(), !savedKey.isEmpty {
                                Task { await self.performActivation(key: savedKey, isAuto: true) }
                            } else {
                                self.lockWithSessionWipe(message: nil)
                            }
                        }
                        return
                    }
                    if !SecCoreBridge.shared.verifyRuntimeGuardCheckpoint(contextCode: 1) {
                        let postBlk = SecCoreBridge.shared.checkBackgroundServerBlock()
                        let hwTamper = SecCoreBridge.shared.tamperDetected()
                        await MainActor.run {
                            guard let self else { return }
                            guard case .unlocked(let currentTicket) = self.phase,
                                  currentTicket == startTicket else {
                                return
                            }
                            if postBlk.blocked && postBlk.code == "DEVICE_BANNED" {
                                KeychainLicenseVault.clearLicenseKey()
                            }
                            self.lockSessionOnly()
                            if postBlk.blocked && postBlk.code == "DEVICE_BANNED" {
                                self.phase = .deviceBanned(postBlk.message)
                            } else if postBlk.blocked || hwTamper {
                                self.phase = .tampered(
                                    postBlk.message.isEmpty
                                        ? "Phát hiện can thiệp môi trường thực thi hoặc bỏ qua xác thực ServerKey."
                                        : postBlk.message
                                )
                            } else if let savedKey = KeychainLicenseVault.loadLicenseKey(), !savedKey.isEmpty {
                                Task { await self.performActivation(key: savedKey, isAuto: true) }
                            } else {
                                self.phase = .requiresKey(message: nil)
                            }
                        }
                    }
                }
            }
        }
    }

    private func cancelHeartbeatAndCountdown() {
        heartbeatTask?.cancel()
        heartbeatTask = nil
        countdownTask?.cancel()
        countdownTask = nil
    }

    private func cancelTimers() {
        cancelWatchdog()
        cancelHeartbeatAndCountdown()
    }
}

struct KeyGatekeeperView: View {
    @ObservedObject var manager: KeyAuthManager
    @Environment(\.appLanguage) private var language
    @Environment(\.openURL) private var openURL
    @State private var keyInput: String = ""
    @State private var copiedFP: Bool = false

    var body: some View {
        ZStack {
            AppPageBackground()

            ScrollView(showsIndicators: false) {
                VStack(spacing: 22) {
                    headerCard
                    mainCard
                    if !manager.deviceFP.isEmpty {
                        fingerprintCard
                    }
                    if ExploitSupportPolicy.requiresProvisioningBundleIDNotice(
                        major: AppInfo.versionTuple.major,
                        minor: AppInfo.versionTuple.minor,
                        patch: AppInfo.versionTuple.patch,
                        build: AppInfo.osBuild
                    ) {
                        ProvisioningBundleIDNoticeCard(language: language)
                    }
                }
                .frame(maxWidth: 480)
                .frame(maxWidth: .infinity)
                .padding(.horizontal, AppTheme.pageInset)
                .padding(.vertical, 34)
            }
        }
        .onAppear {
            if keyInput.isEmpty,
               let saved = KeychainLicenseVault.loadLicenseKey(),
               !saved.isEmpty {
                keyInput = saved
            }
        }
    }

    private var headerCard: some View {
        VStack(spacing: 12) {
            AppLogo(size: 76)
            VStack(spacing: 6) {
                Text(AppBrand.name)
                    .font(.system(size: 23, weight: .heavy, design: .rounded))
                    .appTracking(-0.4)
                    .foregroundStyle(
                        LinearGradient(
                            colors: [.white, AppTheme.goldSoft],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                Capsule()
                    .fill(AppTheme.goldGradient)
                    .frame(width: 44, height: 2.5)
                    .opacity(0.85)
                Text(language.text("gate.security_subtitle"))
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(AppTheme.subduedText)
                    .multilineTextAlignment(.center)
            }
        }
        .padding(.top, 12)
    }

    @ViewBuilder
    private var mainCard: some View {
        StudioPanel {
            switch manager.phase {
            case .checking:
                VStack(spacing: 14) {
                    ProgressView()
                        .controlSize(.large)
                        .tint(AppTheme.accent)
                    Text(language.text("gate.checking_title"))
                        .font(.headline.weight(.bold))
                        .foregroundStyle(.white)
                    Text(language.text("gate.checking_message"))
                        .font(.caption)
                        .foregroundStyle(AppTheme.subduedText)
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)

            case .connectionError(let detail):
                statusBlock(
                    symbol: "wifi.exclamationmark",
                    tint: AppTheme.warning,
                    title: language.text("gate.connection_error_title"),
                    message: detail.isEmpty ? language.text("gate.connection_error_message") : detail,
                    buttonTitle: language.text("gate.retry_button")
                ) {
                    manager.retry()
                }

            case .serverClosed(let detail):
                statusBlock(
                    symbol: "lock.shield.fill",
                    tint: AppTheme.warning,
                    title: language.text("gate.server_closed_title"),
                    message: detail.isEmpty ? language.text("gate.server_closed_message") : detail,
                    buttonTitle: language.text("gate.retry_button")
                ) {
                    manager.retry()
                }

            case .deviceBanned(let detail):
                statusBlock(
                    symbol: "hand.raised.slash.fill",
                    tint: AppTheme.danger,
                    title: language.text("gate.device_banned_title"),
                    message: detail.isEmpty ? language.text("gate.device_banned_message") : detail,
                    buttonTitle: nil,
                    action: nil
                )

            case .tampered(let detail):
                let baseMsg = detail.isEmpty ? language.text("gate.tampered_message") : detail
                let fullMsg = "\(baseMsg)\n\n\(language.text("gate.tampered_hwid_hint"))"
                let buildURL = URL(string: manager.latestDownloadURL.trimmingCharacters(in: .whitespacesAndNewlines))
                    .flatMap { ($0.scheme == "https" || $0.scheme == "http") ? $0 : nil }
                    ?? URL(string: "https://zalo.me/g/srlox1o3uvlvxvjhrozh")!
                VStack(spacing: 12) {
                    statusBlock(
                        symbol: "exclamationmark.shield.fill",
                        tint: AppTheme.danger,
                        title: language.text("gate.tampered_title"),
                        message: fullMsg,
                        buttonTitle: language.text("gate.retry_button")
                    ) {
                        manager.retry()
                    }
                    Button {
                        openURL(buildURL)
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "arrow.down.circle.fill")
                                .font(.system(size: 15, weight: .bold))
                            Text(language.text("gate.download_new_build_button"))
                                .font(.subheadline.weight(.bold))
                        }
                        .foregroundStyle(AppTheme.goldSoft)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 13)
                        .background(
                            AppTheme.gold.opacity(0.14),
                            in: RoundedRectangle(cornerRadius: 14, style: .continuous)
                        )
                        .overlay {
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .strokeBorder(AppTheme.goldSoft.opacity(0.45), lineWidth: 1)
                        }
                    }
                    .buttonStyle(AppPressableStyle())
                }

            case .pendingApproval(let detail):
                VStack(spacing: 14) {
                    AppRowIcon(systemName: "clock.badge.checkmark.fill", tint: AppTheme.warning, symbolSize: 22, frameSize: 52)
                    Text(language.text("gate.pending_approval_title"))
                        .font(.headline.weight(.bold))
                        .foregroundStyle(.white)
                    Text(detail.isEmpty ? language.text("gate.pending_approval_message") : detail)
                        .font(.subheadline)
                        .foregroundStyle(AppTheme.subduedText)
                        .multilineTextAlignment(.center)
                    Button {
                        manager.retry()
                    } label: {
                        Text(language.text("gate.check_approval_button"))
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(AppTheme.pageBackground)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 13)
                            .background(AppTheme.goldGradient, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }
                    .buttonStyle(AppPressableStyle())
                    Button {
                        manager.logout()
                    } label: {
                        Text(language.text("gate.use_other_key_button"))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(AppTheme.accentSoft)
                    }
                    .buttonStyle(.plain)
                }
                .frame(maxWidth: .infinity)

            case .forceUpdate(let message, let minVersion, let latestVersion, let downloadURL):
                VStack(spacing: 14) {
                    AppRowIcon(systemName: "arrow.down.app.fill", tint: AppTheme.info, symbolSize: 22, frameSize: 52)
                    Text(language.text("gate.force_update_title"))
                        .font(.headline.weight(.bold))
                        .foregroundStyle(.white)
                    Text(message.isEmpty ? language.text("gate.force_update_message") : message)
                        .font(.subheadline)
                        .foregroundStyle(AppTheme.subduedText)
                        .multilineTextAlignment(.center)
                    if !minVersion.isEmpty || !latestVersion.isEmpty {
                        Text("\(minVersion) -> \(latestVersion)")
                            .font(.caption.monospaced().weight(.semibold))
                            .foregroundStyle(AppTheme.accentSoft)
                    }
                    let targetURL = URL(string: downloadURL.trimmingCharacters(in: .whitespacesAndNewlines))
                        .flatMap { ($0.scheme == "https" || $0.scheme == "http") ? $0 : nil }
                        ?? URL(string: "https://zalo.me/g/srlox1o3uvlvxvjhrozh")!
                    Button {
                        openURL(targetURL)
                    } label: {
                        Text(language.text("gate.download_update"))
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(AppTheme.pageBackground)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 13)
                            .background(AppTheme.goldGradient, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    }
                    .buttonStyle(AppPressableStyle())
                    Button {
                        manager.retry()
                    } label: {
                        Text(language.text("gate.retry_button"))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(AppTheme.accentSoft)
                    }
                }
                .frame(maxWidth: .infinity)

            case .requiresKey(let serverMessage):
                VStack(alignment: .leading, spacing: 16) {
                    HStack(spacing: 12) {
                        AppRowIcon(systemName: "key.fill", tint: AppTheme.gold, symbolSize: 18, frameSize: 44)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(language.text("gate.enter_key_title"))
                                .font(.system(size: 17, weight: .bold, design: .rounded))
                                .foregroundStyle(.white)
                            Text(language.text("gate.enter_key_subtitle"))
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(AppTheme.subduedText)
                        }
                    }

                    if let serverMessage, !serverMessage.isEmpty {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 12, weight: .bold))
                                .foregroundStyle(AppTheme.danger)
                            Text(serverMessage)
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(AppTheme.danger)
                        }
                        .padding(11)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(AppTheme.danger.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .overlay {
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .strokeBorder(AppTheme.danger.opacity(0.28), lineWidth: 0.9)
                        }
                    }

                    HStack(spacing: 10) {
                        HStack(spacing: 8) {
                            Image(systemName: "lock.fill")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(AppTheme.gold.opacity(0.85))
                            TextField(language.text("gate.key_placeholder"), text: $keyInput)
                                .textInputAutocapitalization(.characters)
                                .autocorrectionDisabled(true)
                                .font(.system(size: 14, weight: .semibold, design: .monospaced))
                                .foregroundStyle(.white)
                        }
                        .padding(.horizontal, 13)
                        .padding(.vertical, 13)
                        .background(AppTheme.pageBackground.opacity(0.88), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .overlay {
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .strokeBorder(
                                    keyInput.isEmpty ? AppTheme.hairline : AppTheme.gold.opacity(0.45),
                                    lineWidth: 1
                                )
                        }

                        Button {
                            if let clip = UIPasteboard.general.string {
                                keyInput = clip.trimmingCharacters(in: .whitespacesAndNewlines)
                            }
                        } label: {
                            Image(systemName: "doc.on.clipboard")
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(AppTheme.goldSoft)
                                .frame(width: 46, height: 46)
                                .background(AppTheme.gold.opacity(0.12), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                                .overlay {
                                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                                        .strokeBorder(AppTheme.gold.opacity(0.28), lineWidth: 1)
                                }
                        }
                        .buttonStyle(AppPressableStyle())
                        .accessibilityLabel(language.text("gate.paste_key"))
                    }

                    let isDisabled = keyInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || manager.isSubmitting
                    Button {
                        manager.submitKey(keyInput)
                    } label: {
                        HStack(spacing: 8) {
                            if manager.isSubmitting {
                                ProgressView()
                                    .controlSize(.small)
                                    .tint(AppTheme.pageBackground)
                            } else {
                                Image(systemName: "sparkles")
                                    .font(.system(size: 13, weight: .bold))
                            }
                            Text(language.text("gate.activate_button"))
                                .font(.system(size: 15, weight: .bold, design: .rounded))
                        }
                        .foregroundStyle(AppTheme.pageBackground)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                        .background(
                            AppTheme.goldGradient.opacity(isDisabled ? 0.42 : 1.0),
                            in: RoundedRectangle(cornerRadius: 15, style: .continuous)
                        )
                        .shadow(color: AppTheme.gold.opacity(isDisabled ? 0 : 0.24), radius: 14, y: 5)
                    }
                    .buttonStyle(AppPressableStyle())
                    .disabled(isDisabled)
                }

            case .unlocked:
                EmptyView()
            }
        }
    }

    private var fingerprintCard: some View {
        StudioPanel(padding: 13) {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(language.text("gate.device_id_label"))
                        .font(.system(size: 9, weight: .bold, design: .rounded))
                        .appTracking(1.1)
                        .foregroundStyle(AppTheme.accentSoft)
                    Text(manager.deviceFP)
                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                        .foregroundStyle(AppTheme.subduedText)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer(minLength: 8)
                Button {
                    UIPasteboard.general.string = manager.deviceFP
                    copiedFP = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                        copiedFP = false
                    }
                } label: {
                    Image(systemName: copiedFP ? "checkmark" : "doc.on.doc")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(copiedFP ? AppTheme.success : AppTheme.accent)
                        .frame(width: 34, height: 34)
                        .background(AppTheme.elevatedBackground, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                }
                .buttonStyle(AppPressableStyle())
            }
        }
    }

    private func statusBlock(
        symbol: String,
        tint: Color,
        title: String,
        message: String,
        buttonTitle: String?,
        action: (() -> Void)?
    ) -> some View {
        VStack(spacing: 14) {
            AppRowIcon(systemName: symbol, tint: tint, symbolSize: 22, frameSize: 52)
            Text(title)
                .font(.headline.weight(.bold))
                .foregroundStyle(.white)
            Text(message)
                .font(.subheadline)
                .foregroundStyle(AppTheme.subduedText)
                .multilineTextAlignment(.center)
            if let buttonTitle, let action {
                Button(action: action) {
                    Text(buttonTitle)
                        .font(.subheadline.weight(.bold))
                        .foregroundStyle(AppTheme.pageBackground)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 13)
                        .background(AppTheme.goldGradient, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                }
                .buttonStyle(AppPressableStyle())
            }
        }
        .frame(maxWidth: .infinity)
    }
}

@MainActor
final class MenuAuthManager: ObservableObject {
    @Published var phase: SecurityGatePhase = .requiresKey(message: nil)
    @Published var licenseInfo: SecLicenseInfo?
    @Published private(set) var licenseExpiresAt: Date?
    @Published var isSubmitting: Bool = false
    @Published var isApplyingMenu: Bool = false
    @Published var isMenuActive: Bool = false
    @Published var maintenanceMessage: String?
    @Published var manifest: MenuV4Manifest?
    @Published var enabledModuleIDs: Set<String> = []

    static let menuPresetFileName = "PHUCVN EXE.v4"
    private static let v4ResourceName = "PHUCVN_EXE"
    private static let v4ResourceExtension = "v4"

    private var heartbeatTask: Task<Void, Never>?
    private var countdownTask: Task<Void, Never>?
    private var started = false
    private var isHeartbeatInFlight = false
    private var lastForegroundHeartbeatAt: Date = .distantPast

    var isUnlocked: Bool {
        if case .unlocked(let ticket) = phase {
            return manifest != nil && SecCoreBridge.shared.isMenuTicketValid(ticket)
        }
        return false
    }

    func formattedRemainingTime(language: AppLanguage, now: Date = Date()) -> String {
        if licenseInfo?.isPermanent == true {
            return language.text("gate.permanent_label")
        }
        let secs = GateTimeFormatter.clampedRemainingSeconds(until: licenseExpiresAt, now: now)
        return GateTimeFormatter.format(
            remainingSeconds: secs,
            isPermanent: false,
            language: language
        )
    }

    func setMenuActive(
        _ enabled: Bool,
        extraItems: [PatchLibraryItem] = [],
        patchStore: PatchProjectStore? = nil
    ) {
        guard !isApplyingMenu else { return }
        guard case .unlocked(let ticket) = phase,
              manifest != nil,
              maintenanceMessage == nil,
              SecCoreBridge.shared.isMenuTicketValid(ticket) else {
            lockAndWipe(message: nil)
            return
        }
        isApplyingMenu = true
        isMenuActive = enabled
        if enabled {
            enabledModuleIDs = Set(manifest?.modules.map(\.id) ?? [])
        } else {
            enabledModuleIDs = []
        }
        if let patchStore {
            for item in extraItems where !item.isLocked {
                let isApplied = patchStore.isApplied(item.id)
                if enabled && !isApplied {
                    patchStore.setEnabled(true, for: item)
                } else if !enabled && isApplied {
                    patchStore.setEnabled(false, for: item)
                }
            }
        }
        isApplyingMenu = false
    }

    func startIfNeeded() {
        guard !started else { return }
        started = true
        if let saved = KeychainLicenseVault.loadMenuKey(), !saved.isEmpty {
            isSubmitting = true
            Task { await performMenuActivation(key: saved, isAuto: true) }
        }
    }

    func retry() {
        if let saved = KeychainLicenseVault.loadMenuKey(), !saved.isEmpty {
            isSubmitting = true
            Task { await performMenuActivation(key: saved, isAuto: true) }
        } else {
            maintenanceMessage = nil
            phase = .requiresKey(message: nil)
        }
    }

    func handleForegroundReturn() {
        guard started else {
            startIfNeeded()
            return
        }
        guard case .unlocked(let ticket) = phase else { return }
        if !SecCoreBridge.shared.isMenuTicketValid(ticket) {
            lockAndWipe(message: nil)
            return
        }
        if !isHeartbeatInFlight, Date().timeIntervalSince(lastForegroundHeartbeatAt) >= 15 {
            lastForegroundHeartbeatAt = Date()
            Task { await performMenuHeartbeat() }
        }
    }

    func submitKey(_ rawKey: String) {
        let trimmed = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isSubmitting else { return }
        isSubmitting = true
        maintenanceMessage = nil
        Task { await performMenuActivation(key: trimmed, isAuto: false) }
    }

    func logout() {
        KeychainLicenseVault.clearMenuKey()
        lockAndWipe(message: nil)
    }

    private func performMenuActivation(key: String, isAuto: Bool) async {
        defer { isSubmitting = false }
        let resp = await Task.detached(priority: .userInitiated) {
            SecCoreBridge.shared.activateMenu(licenseKey: key)
        }.value

        applyMenuResponse(resp, submittedKey: key, isAuto: isAuto)
    }

    private func performMenuHeartbeat() async {
        guard !isHeartbeatInFlight else { return }
        guard case .unlocked(let ticket) = phase else { return }
        if !SecCoreBridge.shared.isMenuTicketValid(ticket) {
            lockAndWipe(message: nil)
            return
        }
        isHeartbeatInFlight = true
        lastForegroundHeartbeatAt = Date()
        defer { isHeartbeatInFlight = false }
        let resp = await Task.detached(priority: .utility) {
            SecCoreBridge.shared.heartbeatMenu()
        }.value
        lastForegroundHeartbeatAt = Date()
        if !resp.ok {
            if resp.status == "tampered" || resp.code == "TAMPER_DETECTED" || resp.code == "NO_SESSION" {
                lockAndWipe(message: resp.message.isEmpty ? nil : resp.message)
            }
            return
        }
        applyMenuResponse(resp, submittedKey: nil, isAuto: true)
    }

    private func applyMenuResponse(_ resp: SecAuthResponse, submittedKey: String?, isAuto: Bool) {
        if !resp.ok {
            if isAuto && resp.status != "network_error" && resp.status != "crypto_error" {
                KeychainLicenseVault.clearMenuKey()
            }
            lockAndWipe(message: resp.message.isEmpty ? nil : resp.message)
            return
        }
        guard SecCoreBridge.shared.verifyEnvelopeEd25519(response: resp) else {
            lockAndWipe(message: "Server signature verification failed.")
            return
        }
        SecCoreBridge.shared.applyServerSecurityBypass(resp.securityBypass)
        let menuBID = SecCoreBridge.bundleIDHex(forPresetFileName: Self.menuPresetFileName)
        if let menuStatus = resp.presetStatuses[menuBID], menuStatus.status == "maintenance" {
            maintenanceMessage = menuStatus.message.isEmpty
                ? "Menu PHUCVN EXE đang tạm bảo trì trên ServerKey."
                : menuStatus.message
            lockAndWipe(message: maintenanceMessage, preserveMaintenance: true)
            return
        }
        maintenanceMessage = nil

        let authorized = resp.status == "ok"
            && resp.serverOpen
            && !resp.forceUpdate
            && (resp.license?.valid == true)
            && !resp.ticket.isEmpty
            && SecCoreBridge.shared.isMenuTicketValid(resp.ticket)

        guard authorized, let decodedManifest = decryptBundledMenuManifest(ticket: resp.ticket) else {
            if isAuto {
                KeychainLicenseVault.clearMenuKey()
            }
            let fallbackMsg = resp.message.isEmpty
                ? "Không thể giải mã V4 container PHUCVN EXE trên RAM."
                : resp.message
            lockAndWipe(message: fallbackMsg)
            return
        }

        if let submittedKey, !submittedKey.isEmpty {
            KeychainLicenseVault.saveMenuKey(submittedKey)
        }
        if licenseInfo != resp.license {
            licenseInfo = resp.license
        }
        if resp.license?.isPermanent == true {
            licenseExpiresAt = nil
        } else {
            let secs = min(max(0, resp.license?.remainingSeconds ?? 0), Int64.max / 2)
            licenseExpiresAt = Date().addingTimeInterval(TimeInterval(secs))
        }
        if manifest != decodedManifest {
            manifest = decodedManifest
        }
        if isMenuActive {
            enabledModuleIDs = Set(decodedManifest.modules.map(\.id))
        }
        if case .unlocked(let prevTicket) = phase, prevTicket == resp.ticket {
            // Keep UI steady if ticket did not rotate.
        } else {
            phase = .unlocked(ticket: resp.ticket)
        }
        lastForegroundHeartbeatAt = Date()
        startTimers()
    }

    private func decryptBundledMenuManifest(ticket: String) -> MenuV4Manifest? {
        guard let v4URL = Bundle.main.url(
            forResource: Self.v4ResourceName,
            withExtension: Self.v4ResourceExtension
        ), let rawData = try? Data(contentsOf: v4URL), !rawData.isEmpty else {
            return nil
        }
        guard let securePT = SecCoreBridge.shared.decryptMenuV4InRAM(assetData: rawData, ticket: ticket) else {
            return nil
        }
        defer { securePT.wipe() }
        var jsonCopy = securePT.toDataCopy()
        defer { secureWipeData(&jsonCopy) }
        return try? JSONDecoder().decode(MenuV4Manifest.self, from: jsonCopy)
    }

    private func lockAndWipe(message: String?, preserveMaintenance: Bool = false) {
        heartbeatTask?.cancel()
        heartbeatTask = nil
        countdownTask?.cancel()
        countdownTask = nil
        SecCoreBridge.shared.wipeMenuSession()
        licenseInfo = nil
        licenseExpiresAt = nil
        manifest = nil
        isMenuActive = false
        isApplyingMenu = false
        enabledModuleIDs = []
        if !preserveMaintenance {
            maintenanceMessage = nil
        }
        phase = .requiresKey(message: message)
    }

    private func startTimers() {
        heartbeatTask?.cancel()
        heartbeatTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 45_000_000_000)
                guard !Task.isCancelled, let self else { break }
                await self.performMenuHeartbeat()
            }
        }
        countdownTask?.cancel()
        countdownTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                guard case .unlocked = self.phase else { break }
                if self.licenseInfo?.isPermanent == true {
                    try? await Task.sleep(nanoseconds: 60_000_000_000)
                    continue
                }
                guard let expiresAt = self.licenseExpiresAt else {
                    try? await Task.sleep(nanoseconds: 15_000_000_000)
                    continue
                }
                let remaining = expiresAt.timeIntervalSinceNow
                if remaining <= 0 {
                    KeychainLicenseVault.clearMenuKey()
                    self.lockAndWipe(message: nil)
                    break
                }
                let sleepSec = min(max(remaining, 1.0), 30.0)
                try? await Task.sleep(nanoseconds: UInt64(sleepSec * 1_000_000_000))
            }
        }
    }
}
