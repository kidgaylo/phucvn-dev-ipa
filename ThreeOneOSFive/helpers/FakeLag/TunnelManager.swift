import AudioToolbox
import AVFoundation
import Combine
import Darwin
import Foundation
import NetworkExtension
import UIKit

@MainActor
final class FakeLagController: ObservableObject {
    static let shared = FakeLagController()

    @Published var licenseKeyInput: String = ""
    @Published var hwid: String = ""
    @Published var isCheckingAuth: Bool = false
    @Published var isLicensed: Bool = false
    @Published var statusMessage: String = "Vui lòng nhập Key để sử dụng FAKELAG PC"
    @Published var statusColorHex: String = "#CBD5E1"
    @Published var downloadUrl: String = ""
    @Published var updateButtonTitle: String = "CẬP NHẬT PHIÊN BẢN MỚI"
    @Published var expiryText: String = "Hạn: Đang tải..."
    @Published var expiryIsError: Bool = false

    @Published var isTunnelConnected: Bool = false
    @Published var tunnelStatusText: String = "VPN Đệm Gói: CHƯA BẬT"
    @Published var diagSummary: String = ""
    @Published var isFreezeOn: Bool = false
    @Published var isTelekillOn: Bool = false
    @Published var isGhostOn: Bool = false

    @Published var volumeToggleEnabled: Bool = AppGroupConfig.volumeToggleEnabled
    @Published var volumePreset: VolumePreset = VolumePreset(rawValue: AppGroupConfig.volumePreset) ?? .freezeTele
    @Published var volumeUpAction: FakeLagButtonAction = AppGroupConfig.buttonAction(for: .volumeUp)
    @Published var volumeDownAction: FakeLagButtonAction = AppGroupConfig.buttonAction(for: .volumeDown)
    @Published var volumeDoubleUpAction: FakeLagButtonAction = AppGroupConfig.buttonAction(for: .doubleVolumeUp)
    @Published var volumeDoubleDownAction: FakeLagButtonAction = AppGroupConfig.buttonAction(for: .doubleVolumeDown)
    @Published var otaConfigVersion: Int = AppGroupConfig.engineConfig.configVersion
    @Published var lastVolumeTriggerText: String = "Sẵn sàng nhận phím Âm Lượng (+/- & nhấn đúp ++/--)"
    @Published var volumeDiagReport: String = ""
    @Published var lanRemoteEnabled: Bool = AppGroupConfig.lanRemoteEnabled
    @Published var lanRemoteURL: String = ""
    @Published var lastDiagSnapshot: [String: Any] = [:]

    private var currentLicense: Pkv1Result?
    private var activeKey: String = ""
    private var heartbeatFailures: Int = 0
    private var countdownTimer: Timer?
    private var heartbeatTimer: Timer?
    private var manager: NETunnelProviderManager?
    private var darwinObserverRegistered = false
    private var lastLoggedStatus: NEVPNStatus?
    private var isDiagInFlight = false
    private var appLicenseInfo: SecLicenseInfo?
    private var appLicenseExpiresAt: Date?

    init() {
        hwid = Pkv1Auth.getHwid()
        isLicensed = AppGroupConfig.isLicensed
        syncStatesFromAppGroup()
        registerDarwinObservers()
        setupVolumeController()
        if isLicensed {
            statusMessage = "Đang dùng chung Key bản quyền EVEREST TECH"
            statusColorHex = "#38EF7D"
            if volumeToggleEnabled {
                VolumeButtonController.shared.startMonitoring()
            }
        } else {
            statusMessage = "Vui lòng kích hoạt Key ở màn hình chính EVEREST TECH"
            statusColorHex = "#EAB308"
        }
        Task {
            await loadTunnelManager()
        }
    }

    func syncWithMainAppSession(
        isUnlocked: Bool,
        licenseInfo: SecLicenseInfo?,
        expiresAt: Date?
    ) {
        if isUnlocked {
            if p3105_rasp_inline_guard() != 0 {
                isLicensed = false
                AppGroupConfig.isLicensed = false
                AppGroupConfig.disableAllModes()
                VolumeButtonController.shared.stopMonitoring()
                FakeLagLanServer.shared.stop()
                lanRemoteURL = ""
                stopTunnel()
                statusMessage = "Phát hiện can thiệp bảo mật — đã khóa FakeLag!"
                statusColorHex = "#EF4444"
                return
            }
            appLicenseInfo = licenseInfo
            appLicenseExpiresAt = expiresAt
            isLicensed = true
            AppGroupConfig.isLicensed = true
            statusMessage = "Đang dùng chung Key bản quyền EVEREST TECH"
            statusColorHex = "#38EF7D"
            updateAppExpiryLabel()
            pushStateViaSession()
            if volumeToggleEnabled {
                VolumeButtonController.shared.startMonitoring()
            }
            refreshLanRemoteServerState()
        } else {
            isLicensed = false
            AppGroupConfig.isLicensed = false
            AppGroupConfig.disableAllModes()
            pushStateViaSession()
            VolumeButtonController.shared.stopMonitoring()
            FakeLagLanServer.shared.stop()
            lanRemoteURL = ""
            stopTunnel()
            statusMessage = "Vui lòng kích hoạt Key ở màn hình chính EVEREST TECH"
            statusColorHex = "#EAB308"
            expiryText = "Chưa mở khóa Key app"
            expiryIsError = true
        }
    }

    private func updateAppExpiryLabel() {
        expiryIsError = false
        if appLicenseInfo?.isPermanent == true {
            expiryText = "Dùng chung Key EVEREST TECH • Vĩnh viễn"
            return
        }
        if let exp = appLicenseExpiresAt {
            let remaining = Int64(exp.timeIntervalSinceNow)
            if remaining <= 0 {
                expiryText = "Hạn Key: ĐÃ HẾT HẠN"
                expiryIsError = true
                return
            }
            let days = remaining / 86400
            let hours = (remaining % 86400) / 3600
            let mins = (remaining % 3600) / 60
            let secs = remaining % 60
            if days > 0 {
                expiryText = String(format: "Chung Key App • Còn %d Ngày %02d Giờ %02d Phút", days, hours, mins)
            } else {
                expiryText = String(format: "Chung Key App • Còn %02d:%02d:%02d", hours, mins, secs)
            }
        } else {
            expiryText = "Đang dùng chung Key EVEREST TECH"
        }
    }

    deinit {
        if darwinObserverRegistered {
            let ptr = Unmanaged.passUnretained(self).toOpaque()
            DarwinNotifier.removeObserver(ptr)
        }
    }

    private func setupVolumeController() {
        VolumeButtonController.shared.isDoublePressEnabled = { [weak self] isUp in
            guard let self else { return false }
            return isUp
                ? (self.volumeDoubleUpAction != .none)
                : (self.volumeDoubleDownAction != .none)
        }
        VolumeButtonController.shared.onVolumeButtonEvent = { [weak self] isUp, isDouble in
            Task { @MainActor in
                self?.handleVolumeButtonEvent(isUp: isUp, isDouble: isDouble)
            }
        }
        VolumeButtonController.shared.onDiagUpdated = { [weak self] summary in
            Task { @MainActor in
                self?.volumeDiagReport = summary
            }
        }
    }

    private func registerDarwinObservers() {
        guard !darwinObserverRegistered else { return }
        darwinObserverRegistered = true
        let ptr = Unmanaged.passUnretained(self).toOpaque()

        let cb: CFNotificationCallback = { _, observer, _, _, _ in
            guard let observer = observer else { return }
            let ctrl = Unmanaged<FakeLagController>.fromOpaque(observer).takeUnretainedValue()
            Task { @MainActor in
                ctrl.syncStatesFromAppGroup()
            }
        }

        DarwinNotifier.observe(name: AppGroupConfig.stateChangedNotification, observer: ptr, callback: cb)
        DarwinNotifier.observe(name: AppGroupConfig.tunnelStatusNotification, observer: ptr, callback: cb)

        NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.refreshTunnelStatus()
            }
        }
    }

    func syncStatesFromAppGroup() {
        isFreezeOn = AppGroupConfig.isFreezeOn
        isTelekillOn = AppGroupConfig.isTelekillOn
        isGhostOn = AppGroupConfig.isGhostOn
        let cfg = AppGroupConfig.engineConfig
        otaConfigVersion = cfg.configVersion
        VolumeButtonController.shared.doublePressWindowSeconds = Double(cfg.doublePressWindowMs) / 1000.0
        refreshTunnelStatus()
    }

    private func initialPing() async {
        let res = await Pkv1Auth.callPkv1(op: "ping", licenseKey: "")
        if res.forceUpdate || res.code == "FORCE_UPDATE" || res.code == "PRODUCT_PAUSED" {
            applyAuthFeedback(res)
        } else if !res.downloadUrl.isEmpty && !res.latestVersion.isEmpty && res.latestVersion != Pkv1Auth.appVersion {
            downloadUrl = res.downloadUrl
            updateButtonTitle = "TẢI BẢN MỚI (\(res.latestVersion))"
        }
    }

    func login() async {
        let key = licenseKeyInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else {
            statusMessage = "Vui lòng nhập License Key!"
            statusColorHex = "#EF4444"
            return
        }
        guard !isCheckingAuth else { return }
        if p3105_rasp_inline_guard() != 0 {
            statusMessage = "Phát hiện can thiệp hệ thống / hook / dump. Đã chặn kích hoạt!";
            statusColorHex = "#EF4444";
            log("fakelag: blocked login due to runtime tamper guard");
            return
        }

        isCheckingAuth = true
        downloadUrl = ""
        statusMessage = "Đang mã hóa và kết nối ServerKey..."
        statusColorHex = "#EAB308"

        let res = await Pkv1Auth.callPkv1(op: "activate", licenseKey: key)
        isCheckingAuth = false

        if res.allowed {
            activeKey = key
            currentLicense = res
            heartbeatFailures = 0
            isLicensed = true
            AppGroupConfig.isLicensed = true
            pushStateViaSession()
            KeychainStore.saveLicenseKey(key)
            updateExpiryLabel()
            startTimers()
            if volumeToggleEnabled {
                VolumeButtonController.shared.startMonitoring()
            }
        } else {
            AppGroupConfig.isLicensed = false
            applyAuthFeedback(res)
        }
    }

    func logout() {
        KeychainStore.saveLicenseKey("")
        licenseKeyInput = ""
        lockAndReturn(
            Pkv1Result(
                allowed: false,
                valid: false,
                status: "logged_out",
                code: "LOGGED_OUT",
                message: "Đã đăng xuất. Vui lòng nhập Key mới."
            )
        )
    }

    private func lockAndReturn(_ res: Pkv1Result) {
        isLicensed = false
        currentLicense = nil
        AppGroupConfig.isLicensed = false
        AppGroupConfig.disableAllModes()
        pushStateViaSession()
        VolumeButtonController.shared.stopMonitoring()
        stopTunnel()
        stopTimers()
        applyAuthFeedback(res)
    }

    private func applyAuthFeedback(_ res: Pkv1Result) {
        if res.forceUpdate || res.code == "FORCE_UPDATE" {
            let ver = res.latestVersion.isEmpty ? "" : " (Bản mới: \(res.latestVersion))"
            statusMessage = "\(res.message)\(ver)"
            statusColorHex = "#EAB308"
            downloadUrl = res.downloadUrl
            updateButtonTitle = "CẬP NHẬT PHIÊN BẢN MỚI"
            return
        }
        if !res.downloadUrl.isEmpty {
            downloadUrl = res.downloadUrl
            updateButtonTitle = "TẢI PHIÊN BẢN MỚI"
        } else {
            downloadUrl = ""
        }

        switch res.code {
        case "KEY_PENDING_APPROVAL", "PRODUCT_PAUSED":
            statusColorHex = "#EAB308"
        case "LOGGED_OUT":
            statusColorHex = "#CBD5E1"
        default:
            statusColorHex = "#EF4444"
        }
        statusMessage = res.message
    }

    private func startTimers() {
        stopTimers()
        countdownTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.updateExpiryLabel()
            }
        }
        heartbeatTimer = Timer.scheduledTimer(withTimeInterval: 60.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                await self?.performHeartbeat()
            }
        }
    }

    private func stopTimers() {
        countdownTimer?.invalidate()
        countdownTimer = nil
        heartbeatTimer?.invalidate()
        heartbeatTimer = nil
    }

    private func performHeartbeat() async {
        guard isLicensed, !activeKey.isEmpty else { return }
        let res = await Pkv1Auth.callPkv1(op: "heartbeat", licenseKey: activeKey)
        if res.allowed {
            heartbeatFailures = 0
            currentLicense = res
            updateExpiryLabel()
        } else if res.networkError {
            heartbeatFailures += 1
            if heartbeatFailures >= 3 {
                lockAndReturn(
                    Pkv1Result(
                        allowed: false,
                        valid: false,
                        status: "network_error",
                        code: "HEARTBEAT_TIMEOUT",
                        message: "Mất kết nối xác thực bản quyền đến server!",
                        networkError: true
                    )
                )
            }
        } else {
            lockAndReturn(res)
        }
    }

    private func updateExpiryLabel() {
        guard let lic = currentLicense else { return }
        expiryIsError = false
        if lic.isPermanent {
            let dev = lic.maxDevices > 0 ? " (\(lic.usedDevices)/\(lic.maxDevices) TB)" : ""
            expiryText = "Hạn: Vĩnh viễn\(dev)"
            return
        }
        if lic.expiryTs > 0 {
            let remaining = lic.expiryTs - Int64(Date().timeIntervalSince1970)
            if remaining <= 0 {
                expiryText = "Hạn: ĐÃ HẾT HẠN"
                expiryIsError = true
                return
            }
            let days = remaining / 86400
            let hours = (remaining % 86400) / 3600
            let mins = (remaining % 3600) / 60
            let secs = remaining % 60
            if days > 0 {
                expiryText = String(format: "Hạn: %d Ngày %02d Giờ %02d Phút %02d Giây", days, hours, mins, secs)
            } else {
                expiryText = String(format: "Hạn: %02d Giờ %02d Phút %02d Giây", hours, mins, secs)
            }
        } else if !lic.durationLabel.isEmpty {
            expiryText = "Hạn: \(lic.durationLabel)"
        } else {
            expiryText = "Hạn: Đang hoạt động"
        }
    }

    // MARK: - VPN Management

    func loadTunnelManager() async {
        do {
            let expectedBundleId = AppGroupConfig.tunnelBundleId
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == expectedBundleId
            }) ?? managers.first {
                if let proto = existing.protocolConfiguration as? NETunnelProviderProtocol,
                   proto.providerBundleIdentifier != expectedBundleId || proto.serverAddress != "198.18.0.1" {
                    proto.providerBundleIdentifier = expectedBundleId
                    proto.serverAddress = "198.18.0.1"
                    existing.protocolConfiguration = proto
                    try await existing.saveToPreferences()
                    try await existing.loadFromPreferences()
                }
                manager = existing
            } else {
                let newManager = NETunnelProviderManager()
                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = expectedBundleId
                proto.serverAddress = "198.18.0.1"
                newManager.protocolConfiguration = proto
                newManager.localizedDescription = "FAKELAG PC"
                newManager.isEnabled = true
                try await newManager.saveToPreferences()
                try await newManager.loadFromPreferences()
                manager = newManager
            }
            let activeProto = manager?.protocolConfiguration as? NETunnelProviderProtocol
            log("fakelag: loaded VPN expectedExt=\(expectedBundleId) activeExt=\(activeProto?.providerBundleIdentifier ?? "nil") status=\(statusName(manager?.connection.status ?? .invalid))")
            refreshTunnelStatus(allowDiag: false)
        } catch {
            tunnelStatusText = "Lỗi VPN: \(error.localizedDescription)"
            log("fakelag: loadTunnelManager error=\(error)")
        }
    }

    func toggleTunnel() {
        Task {
            await loadTunnelManager()
            guard let mgr = manager else {
                log("fakelag: toggleTunnel aborted (manager nil)")
                return
            }
            if mgr.connection.status == .connected || mgr.connection.status == .connecting {
                log("fakelag: stopping VPN tunnel...")
                AppGroupConfig.disableAllModes()
                syncStatesFromAppGroup()
                mgr.connection.stopVPNTunnel()
            } else {
                if p3105_rasp_inline_guard() != 0 {
                    AppGroupConfig.disableAllModes()
                    AppGroupConfig.isLicensed = false
                    tunnelStatusText = "Phát hiện can thiệp / debug — đã chặn bật VPN!"
                    log("fakelag: blocked toggleTunnel due to runtime tamper guard")
                    logout()
                    return
                }
                do {
                    if !mgr.isEnabled {
                        mgr.isEnabled = true
                        try await mgr.saveToPreferences()
                        try await mgr.loadFromPreferences()
                    }
                    ExtDiagLog.clear()
                    let syncMode = ExtDiagLog.resolvedAppGroup().map { "AppGroup(\($0))" } ?? "AppID-IPC(\(AppGroupConfig.tunnelBundleId))"
                    log("fakelag: starting VPN tunnel (mode=\(syncMode))...")
                    try (mgr.connection as? NETunnelProviderSession)?.startVPNTunnel(options: [
                        "state": AppGroupConfig.encodedStatePayload() as NSObject
                    ])
                    pushStateViaSession()
                    scheduleDiagnosticChecks()
                } catch {
                    tunnelStatusText = "Không bật được VPN: \(error.localizedDescription)"
                    log("fakelag: startVPNTunnel error=\(error)")
                }
            }
            refreshTunnelStatus(allowDiag: false)
        }
    }

    func stopTunnel() {
        log("fakelag: stopTunnel requested")
        manager?.connection.stopVPNTunnel()
        refreshTunnelStatus(allowDiag: false)
    }

    func runTunnelDiagnosticCheck() {
        Task {
            await fetchTunnelDiagnostics(tag: "manual")
        }
    }

    private func scheduleDiagnosticChecks() {
        Task {
            try? await Task.sleep(nanoseconds: 2_500_000_000)
            await fetchTunnelDiagnostics(tag: "t+2.5s")
        }
    }

    private func fetchTunnelDiagnostics(tag: String) async {
        guard !isDiagInFlight else { return }
        isDiagInFlight = true
        defer { isDiagInFlight = false }

        if manager == nil {
            await loadTunnelManager()
        }
        guard let session = manager?.connection as? NETunnelProviderSession else {
            let msg = "fakelag[\(tag)]: no NETunnelProviderSession"
            diagSummary = msg
            log(msg)
            return
        }
        let stateStr = statusName(session.status)
        guard session.status == .connected || session.status == .connecting else {
            let msg = "fakelag[\(tag)]: status=\(stateStr) (chưa bật VPN)"
            diagSummary = msg
            log(msg)
            return
        }
        guard let req = try? JSONSerialization.data(withJSONObject: ["op": "diag"], options: []) else { return }
        do {
            let reply: Data? = try await withCheckedThrowingContinuation { cont in
                let onceLock = NSLock()
                var finished = false
                let finish: (Result<Data?, Error>) -> Void = { result in
                    onceLock.lock()
                    let shouldResume = !finished
                    finished = true
                    onceLock.unlock()
                    guard shouldResume else { return }
                    switch result {
                    case .success(let d): cont.resume(returning: d)
                    case .failure(let e): cont.resume(throwing: e)
                    }
                }
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 3.0) {
                    finish(.failure(NSError(domain: "FakeLagDiag", code: -1001, userInfo: [
                        NSLocalizedDescriptionKey: "Extension diag timeout (3s)"
                    ])))
                }
                do {
                    try session.sendProviderMessage(req) { data in
                        finish(.success(data))
                    }
                } catch {
                    finish(.failure(error))
                }
            }

            var resolvedJson: [String: Any]? = nil
            if let reply = reply,
               let parsed = (try? JSONSerialization.jsonObject(with: reply)) as? [String: Any] {
                resolvedJson = parsed
            }

            var httpErrText = ""
            if resolvedJson == nil {
                let (httpJson, httpErr) = await fetchLocalhostDiag()
                resolvedJson = httpJson
                httpErrText = httpErr
            }

            if let json = resolvedJson {
                lastDiagSnapshot = json
                let utunInit = json["utunFdInit"] as? Int ?? -1
                let utunNow = json["utunFdNow"] as? Int ?? -1
                let socksPort = json["socksPort"] as? Int ?? 0
                let hevRuns = json["hevRuns"] as? Int ?? 0
                let hevExit = json["hevExitCode"].map { String(describing: $0) } ?? "running"
                let upPkts = (json["upPkts"] as? Int) ?? 0
                let downPkts = (json["downPkts"] as? Int) ?? 0
                let tcpTotal = (json["tcpTotal"] as? Int) ?? 0
                let tcpReady = (json["tcpReady"] as? Int) ?? 0
                let tcpWait = (json["tcpWait"] as? Int) ?? 0
                let tcpFail = (json["tcpFail"] as? Int) ?? 0
                let dnsOut = (json["udpDnsOut"] as? Int) ?? 0
                let dnsIn = (json["udpDnsIn"] as? Int) ?? 0
                let udpOut = (json["udpOtherOut"] as? Int) ?? 0
                let udpIn = (json["udpOtherIn"] as? Int) ?? 0
                let udpWait = (json["udpWait"] as? Int) ?? 0
                let udpFail = (json["udpFail"] as? Int) ?? 0
                let lastTcp = (json["lastTcpErr"] as? String) ?? ""
                let lastUdp = (json["lastUdpErr"] as? String) ?? ""
                let netErr = (json["netErr"] as? String) ?? ""
                let ipv6 = (json["ipv6"] as? Bool) ?? false
                let mF = (json["modeFreeze"] as? Bool) == true ? 1 : 0
                let mT = (json["modeTele"] as? Bool) == true ? 1 : 0
                let mG = (json["modeGhost"] as? Bool) == true ? 1 : 0
                let hO = (json["heldOut"] as? Int) ?? 0
                let hI = (json["heldIn"] as? Int) ?? 0
                let cF = (json["capFreeze"] as? Int) ?? 0
                let cT = (json["capTele"] as? Int) ?? 0
                let cG = (json["capGhost"] as? Int) ?? 0
                let fl = (json["flushedOut"] as? Int) ?? 0
                let gp = (json["lastGamePort"] as? Int) ?? 0
                let gl = (json["lastGameLen"] as? Int) ?? 0
                let acc = (json["socksAccepts"] as? Int) ?? 0
                let accErr = (json["socksAcceptErrs"] as? Int) ?? 0
                let sFail = (json["socksFail"] as? Int) ?? 0

                var summary = "fakelag[\(tag)]: st=\(stateStr) utun=\(utunInit)/\(utunNow) port=\(socksPort) hev=\(hevRuns):\(hevExit) ipv6=\(ipv6) tun=\(upPkts)/\(downPkts) acc=\(acc)(e=\(accErr),hf=\(sFail)) tcp=\(tcpTotal)(ok=\(tcpReady),w=\(tcpWait),f=\(tcpFail)) dns=\(dnsOut)/\(dnsIn) udp=\(udpOut)/\(udpIn)(w=\(udpWait),f=\(udpFail)) m=F\(mF)/T\(mT)/G\(mG) q=\(hO)/\(hI) cap=\(cF)/\(cT)/\(cG) fl=\(fl) g=\(gp):\(gl)"
                if !netErr.isEmpty { summary += " netErr=\(netErr)" }
                if !lastTcp.isEmpty { summary += " tcpErr=\(lastTcp)" }
                if !lastUdp.isEmpty { summary += " udpErr=\(lastUdp)" }
                diagSummary = summary
                log(summary)
                if let notes = json["breadcrumbs"] as? [String] {
                    for note in notes.suffix(14) {
                        log("fakelag-note: \(note)")
                    }
                }
            } else {
                let rawInfo = reply.map { "len=\($0.count)" } ?? "nil"
                let extLines = ExtDiagLog.readLines()
                for line in extLines.suffix(10) {
                    log("fakelag-ext: \(line)")
                }
                let tailHint = extLines.last.map { " | \($0)" } ?? " (http=\(httpErrText))"
                let msg = "fakelag[\(tag)]: ipc=\(rawInfo) st=\(stateStr)\(tailHint)"
                diagSummary = msg
                log(msg)
            }
            if resolvedJson != nil {
                for line in ExtDiagLog.readLines().suffix(4) {
                    log("fakelag-ext: \(line)")
                }
            }
        } catch {
            let (httpJson, httpErr) = await fetchLocalhostDiag()
            if let json = httpJson {
                let utunNow = json["utunFdNow"] as? Int ?? -1
                let socksPort = json["socksPort"] as? Int ?? 0
                let upPkts = (json["upPkts"] as? Int) ?? 0
                let downPkts = (json["downPkts"] as? Int) ?? 0
                let msg = "fakelag[\(tag)-http]: utun=\(utunNow) port=\(socksPort) tun=\(upPkts)/\(downPkts)"
                diagSummary = msg
                log(msg)
            } else {
                let msg = "fakelag[\(tag)]: ipcErr=\(error.localizedDescription) http=\(httpErr)"
                diagSummary = msg
                log(msg)
            }
        }
    }

    private func fetchLocalhostDiag() async -> ([String: Any]?, String) {
        guard let url = URL(string: "http://127.0.0.1:49205/diag") else {
            return (nil, "badUrl")
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 1.5
        cfg.timeoutIntervalForResource = 1.5
        cfg.connectionProxyDictionary = [:]
        let session = URLSession(configuration: cfg)
        defer { session.finishTasksAndInvalidate() }
        do {
            let (data, _) = try await session.data(from: url)
            if let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
                return (json, "ok")
            }
            return (nil, "badJson(\(data.count))")
        } catch {
            return (nil, error.localizedDescription)
        }
    }

    private func statusName(_ s: NEVPNStatus) -> String {
        switch s {
        case .invalid: return "invalid"
        case .disconnected: return "disconnected"
        case .connecting: return "connecting"
        case .connected: return "connected"
        case .reasserting: return "reasserting"
        case .disconnecting: return "disconnecting"
        @unknown default: return "unknown(\(s.rawValue))"
        }
    }

    private func refreshTunnelStatus(allowDiag: Bool = true) {
        guard let status = manager?.connection.status else {
            isTunnelConnected = AppGroupConfig.isTunnelRunning
            tunnelStatusText = isTunnelConnected ? "VPN Đệm Gói: ĐANG CHẠY" : "VPN Đệm Gói: CHƯA BẬT"
            return
        }
        let didChange = (lastLoggedStatus != status)
        if didChange {
            lastLoggedStatus = status
            log("fakelag: statusChanged=\(statusName(status))")
        }
        switch status {
        case .connected:
            isTunnelConnected = true
            tunnelStatusText = "VPN Đệm Gói: ĐANG CHẠY"
            if didChange {
                pushStateViaSession()
                if allowDiag {
                    Task { await fetchTunnelDiagnostics(tag: "connected") }
                }
            }
        case .connecting, .reasserting:
            isTunnelConnected = false
            tunnelStatusText = "VPN Đệm Gói: ĐANG KẾT NỐI..."
        case .disconnecting:
            isTunnelConnected = false
            tunnelStatusText = "VPN Đệm Gói: ĐANG TẮT..."
        default:
            isTunnelConnected = false
            tunnelStatusText = "VPN Đệm Gói: CHƯA BẬT"
        }
    }

    // MARK: - Modes & Volume Button Controls

    func toggleFreeze() {
        guard ensureTunnelActiveOrStart() else { return }
        AppGroupConfig.isFreezeOn.toggle()
        syncStatesFromAppGroup()
        pushStateViaSession()
        FakeLagBeepPlayer.shared.play(isOn: AppGroupConfig.isFreezeOn)
    }

    func toggleTelekill() {
        guard ensureTunnelActiveOrStart() else { return }
        AppGroupConfig.isTelekillOn.toggle()
        syncStatesFromAppGroup()
        pushStateViaSession()
        FakeLagBeepPlayer.shared.play(isOn: AppGroupConfig.isTelekillOn)
    }

    func toggleGhost() {
        guard ensureTunnelActiveOrStart() else { return }
        AppGroupConfig.isGhostOn.toggle()
        syncStatesFromAppGroup()
        pushStateViaSession()
        FakeLagBeepPlayer.shared.play(isOn: AppGroupConfig.isGhostOn)
    }

    func disableAllModes() {
        AppGroupConfig.disableAllModes()
        syncStatesFromAppGroup()
        pushStateViaSession()
        FakeLagBeepPlayer.shared.play(isOn: false)
    }

    func setLanRemoteEnabled(_ enabled: Bool) {
        lanRemoteEnabled = enabled
        AppGroupConfig.lanRemoteEnabled = enabled
        refreshLanRemoteServerState()
    }

    func regenerateLanRemoteURL() {
        _ = AppGroupConfig.regenerateLanRemoteToken()
        refreshLanRemoteServerState()
    }

    func refreshLanRemoteServerState() {
        guard isLicensed, lanRemoteEnabled else {
            FakeLagLanServer.shared.stop()
            lanRemoteURL = ""
            return
        }
        if !FakeLagLanServer.shared.isRunning {
            FakeLagLanServer.shared.start()
        }
        lanRemoteURL = FakeLagLanServer.shared.currentShareURL()
    }

    func lanStateSnapshot() -> [String: Any] {
        var out: [String: Any] = [
            "licensed": isLicensed,
            "vpnConnected": isTunnelConnected,
            "vpnText": tunnelStatusText,
            "freeze": isFreezeOn,
            "telekill": isTelekillOn,
            "ghost": isGhostOn,
            "otaVersion": otaConfigVersion,
            "lastTrigger": lastVolumeTriggerText,
            "heldOut": (lastDiagSnapshot["heldOut"] as? Int) ?? 0,
            "capFreeze": (lastDiagSnapshot["capFreeze"] as? Int) ?? 0,
            "capTele": (lastDiagSnapshot["capTele"] as? Int) ?? 0,
            "capGhost": (lastDiagSnapshot["capGhost"] as? Int) ?? 0,
            "flushedOut": (lastDiagSnapshot["flushedOut"] as? Int) ?? 0,
            "lastGamePort": (lastDiagSnapshot["lastGamePort"] as? Int) ?? 0,
            "lastGameLen": (lastDiagSnapshot["lastGameLen"] as? Int) ?? 0
        ]
        out["diag"] = diagSummary
        return out
    }

    func lanStateJsonData() -> Data {
        (try? JSONSerialization.data(withJSONObject: lanStateSnapshot(), options: [])) ?? Data("{}".utf8)
    }

    func pushStateViaSession() {
        guard let session = manager?.connection as? NETunnelProviderSession,
              session.status == .connected || session.status == .connecting else {
            return
        }
        let payload = AppGroupConfig.encodedStatePayload()
        if !payload.isEmpty {
            try? session.sendProviderMessage(payload) { _ in }
        }
    }

    private func ensureTunnelActiveOrStart() -> Bool {
        if !isTunnelConnected {
            toggleTunnel()
        }
        return true
    }

    func setVolumeToggleEnabled(_ enabled: Bool) {
        volumeToggleEnabled = enabled
        AppGroupConfig.volumeToggleEnabled = enabled
        if enabled && isLicensed {
            VolumeButtonController.shared.startMonitoring()
            lastVolumeTriggerText = "Đang nghe phím Tăng (+) / Giảm (-) âm lượng"
        } else {
            VolumeButtonController.shared.stopMonitoring()
            lastVolumeTriggerText = "Đã tắt nghe phím âm lượng"
        }
        volumeDiagReport = VolumeButtonController.shared.buildDiagnosticSummary()
    }

    func runVolumeDiagnosticCheck() {
        if volumeToggleEnabled && isLicensed {
            VolumeButtonController.shared.startMonitoring()
        }
        volumeDiagReport = VolumeButtonController.shared.runDiagnosticCheck()
    }

    func setVolumeAction(_ action: FakeLagButtonAction, for slot: VolumeButtonSlot) {
        AppGroupConfig.setButtonAction(action, for: slot)
        switch slot {
        case .volumeUp: volumeUpAction = action
        case .volumeDown: volumeDownAction = action
        case .doubleVolumeUp: volumeDoubleUpAction = action
        case .doubleVolumeDown: volumeDoubleDownAction = action
        }
    }

    func resetDefaultButtonBindings() {
        AppGroupConfig.resetButtonActionsToDefaults()
        volumeUpAction = AppGroupConfig.buttonAction(for: .volumeUp)
        volumeDownAction = AppGroupConfig.buttonAction(for: .volumeDown)
        volumeDoubleUpAction = AppGroupConfig.buttonAction(for: .doubleVolumeUp)
        volumeDoubleDownAction = AppGroupConfig.buttonAction(for: .doubleVolumeDown)
        lastVolumeTriggerText = "Đã khôi phục mặc định: + Freeze | - Tele | ++ Ghost | -- Tắt hết"
    }

    func buttonAction(for slot: VolumeButtonSlot) -> FakeLagButtonAction {
        switch slot {
        case .volumeUp: return volumeUpAction
        case .volumeDown: return volumeDownAction
        case .doubleVolumeUp: return volumeDoubleUpAction
        case .doubleVolumeDown: return volumeDoubleDownAction
        }
    }

    func setVolumePreset(_ preset: VolumePreset) {
        volumePreset = preset
        AppGroupConfig.volumePreset = preset.rawValue
    }

    private func handleVolumeButtonEvent(isUp: Bool, isDouble: Bool) {
        guard isLicensed, volumeToggleEnabled else { return }
        let slot: VolumeButtonSlot = isDouble
            ? (isUp ? .doubleVolumeUp : .doubleVolumeDown)
            : (isUp ? .volumeUp : .volumeDown)
        let action = buttonAction(for: slot)
        let prefix = isDouble ? (isUp ? "Bấm đúp (++):" : "Bấm đúp (--):") : (isUp ? "Phím (+):" : "Phím (-):")
        executeButtonAction(action, triggerPrefix: prefix)
    }

    func executeButtonAction(_ action: FakeLagButtonAction, triggerPrefix: String) {
        switch action {
        case .none:
            lastVolumeTriggerText = "\(triggerPrefix) Chưa gán chức năng"
        case .freeze:
            toggleFreeze()
            lastVolumeTriggerText = "\(triggerPrefix) Freeze \(isFreezeOn ? "BẬT" : "TẮT")"
        case .telekill:
            toggleTelekill()
            lastVolumeTriggerText = "\(triggerPrefix) Telekill \(isTelekillOn ? "BẬT" : "TẮT")"
        case .ghost:
            toggleGhost()
            lastVolumeTriggerText = "\(triggerPrefix) Ghost \(isGhostOn ? "BẬT" : "TẮT")"
        case .disableAll:
            disableAllModes()
            lastVolumeTriggerText = "\(triggerPrefix) Đã tắt toàn bộ (Xả đam)"
        case .toggleVpn:
            toggleTunnel()
            lastVolumeTriggerText = "\(triggerPrefix) Đã chuyển trạng thái VPN"
        }
    }
}

enum FakeLagShortcutRouter {
    @discardableResult
    static func handleURL(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "threeoneosfive",
              url.host?.lowercased() == "fakelag" else {
            return false
        }
        guard AppGroupConfig.isLicensed else {
            return true
        }
        let actionSlug = url.pathComponents
            .dropFirst()
            .first?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased() ?? ""
        switch actionSlug {
        case "freeze":
            AppGroupConfig.isFreezeOn.toggle()
        case "telekill", "tele":
            AppGroupConfig.isTelekillOn.toggle()
        case "ghost":
            AppGroupConfig.isGhostOn.toggle()
        case "off", "disable", "disable_all":
            AppGroupConfig.disableAllModes()
        default:
            return true
        }
        Task { @MainActor in
            FakeLagController.shared.syncStatesFromAppGroup()
            FakeLagBeepPlayer.shared.play(isOn: actionSlug != "off" && actionSlug != "disable" && actionSlug != "disable_all")
        }
        pushStateToTunnelAsync()
        return true
    }

    private static func pushStateToTunnelAsync() {
        let payload = AppGroupConfig.encodedStatePayload()
        guard !payload.isEmpty else { return }
        Task {
            guard let managers = try? await NETunnelProviderManager.loadAllFromPreferences() else { return }
            let target = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == AppGroupConfig.tunnelBundleId
            }) ?? managers.first
            guard let session = target?.connection as? NETunnelProviderSession,
                  session.status == .connected || session.status == .connecting else { return }
            try? session.sendProviderMessage(payload) { _ in }
        }
    }
}

final class FakeLagBeepPlayer {
    static let shared = FakeLagBeepPlayer()

    private let onWav: Data
    private let offWav: Data
    private var activePlayer: AVAudioPlayer?
    private let lock = NSLock()

    private init() {
        onWav = Self.makeDoubleBeepWav(freq1: 1550, freq2: 2150)
        offWav = Self.makeDoubleBeepWav(freq1: 1700, freq2: 1050)
    }

    func play(isOn: Bool) {
        AudioServicesPlaySystemSound(isOn ? 1104 : 1105)
        let data = isOn ? onWav : offWav
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            do {
                let session = AVAudioSession.sharedInstance()
                try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
                try session.setActive(true)
                let player = try AVAudioPlayer(data: data)
                player.volume = 1.0
                player.prepareToPlay()
                player.play()
                self.lock.lock()
                self.activePlayer = player
                self.lock.unlock()
            } catch {
                AudioServicesPlaySystemSound(isOn ? 1054 : 1053)
            }
        }
    }

    private static func makeDoubleBeepWav(freq1: Double, freq2: Double) -> Data {
        let sampleRate = 44_100
        let tone1Samples = Int(Double(sampleRate) * 0.070)
        let gapSamples = Int(Double(sampleRate) * 0.045)
        let tone2Samples = Int(Double(sampleRate) * 0.095)
        let totalSamples = tone1Samples + gapSamples + tone2Samples
        let fadeSamples = Int(Double(sampleRate) * 0.004)
        let amplitude = 29_000.0

        var pcm = Data(capacity: 44 + totalSamples * 2)
        func appendLE<T: FixedWidthInteger>(_ value: T) {
            var le = value.littleEndian
            withUnsafeBytes(of: &le) { pcm.append(contentsOf: $0) }
        }
        let dataBytes = UInt32(totalSamples * 2)
        pcm.append(contentsOf: "RIFF".utf8)
        appendLE(UInt32(36) + dataBytes)
        pcm.append(contentsOf: "WAVE".utf8)
        pcm.append(contentsOf: "fmt ".utf8)
        appendLE(UInt32(16))
        appendLE(UInt16(1))
        appendLE(UInt16(1))
        appendLE(UInt32(sampleRate))
        appendLE(UInt32(sampleRate * 2))
        appendLE(UInt16(2))
        appendLE(UInt16(16))
        pcm.append(contentsOf: "data".utf8)
        appendLE(dataBytes)

        func writeTone(count: Int, freq: Double) {
            for i in 0..<count {
                let envIn = min(1.0, Double(i) / Double(max(1, fadeSamples)))
                let envOut = min(1.0, Double(count - 1 - i) / Double(max(1, fadeSamples)))
                let env = min(envIn, envOut)
                let t = Double(i) / Double(sampleRate)
                let wave = sin(2.0 * .pi * freq * t) + 0.25 * sin(4.0 * .pi * freq * t)
                let sample = Int16(max(-32767.0, min(32767.0, (wave / 1.25) * amplitude * env)))
                appendLE(sample)
            }
        }

        writeTone(count: tone1Samples, freq: freq1)
        for _ in 0..<gapSamples {
            appendLE(Int16(0))
        }
        writeTone(count: tone2Samples, freq: freq2)
        return pcm
    }
}

final class FakeLagLanServer {
    static let shared = FakeLagLanServer()

    private let lock = NSLock()
    private var listenFd: Int32 = -1
    private(set) var port: UInt16 = 0
    private(set) var isRunning = false
    private let queue = DispatchQueue(label: "com.phucvn.fakelag.lanhttp", attributes: .concurrent)

    private init() {}

    func start() {
        lock.lock()
        if isRunning && listenFd >= 0 {
            lock.unlock()
            return
        }
        lock.unlock()

        var boundFd: Int32 = -1
        var boundPort: UInt16 = 0
        for candidate in Array(UInt16(8765)...UInt16(8775)) + [UInt16(0)] {
            let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            if fd < 0 { continue }
            var yes: Int32 = 1
            Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
            Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))

            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = candidate.bigEndian
            addr.sin_addr = in_addr(s_addr: INADDR_ANY)

            let bRes = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if bRes == 0 && Darwin.listen(fd, 32) == 0 {
                var actual = sockaddr_in()
                var actualLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                _ = withUnsafeMutablePointer(to: &actual) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.getsockname(fd, $0, &actualLen)
                    }
                }
                boundFd = fd
                boundPort = UInt16(bigEndian: actual.sin_port)
                break
            }
            Darwin.close(fd)
        }
        guard boundFd >= 0 else { return }

        lock.lock()
        listenFd = boundFd
        port = boundPort
        isRunning = true
        lock.unlock()

        let acceptThread = Thread { [weak self] in
            self?.acceptLoop()
        }
        acceptThread.name = "com.phucvn.fakelag.lanAccept"
        acceptThread.start()
    }

    func stop() {
        lock.lock()
        isRunning = false
        let fd = listenFd
        listenFd = -1
        port = 0
        lock.unlock()
        if fd >= 0 {
            Darwin.close(fd)
        }
    }

    func currentShareURL() -> String {
        guard isRunning, port > 0 else { return "" }
        let ip = localWifiIPv4() ?? "127.0.0.1"
        let token = AppGroupConfig.lanRemoteToken
        return "http://\(ip):\(port)/?token=\(token)"
    }

    private func localWifiIPv4() -> String? {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard Darwin.getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return nil }
        defer { Darwin.freeifaddrs(first) }

        var fallback: String?
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let flags = Int32(cur.pointee.ifa_flags)
            let isUp = (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            if isUp && !isLoopback,
               let sa = cur.pointee.ifa_addr,
               sa.pointee.sa_family == UInt8(AF_INET) {
                let name = String(cString: cur.pointee.ifa_name)
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let rc = getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST)
                if rc == 0 {
                    let ip = String(cString: host)
                    if name == "en0" {
                        return ip
                    }
                    if name.hasPrefix("en"), fallback == nil {
                        fallback = ip
                    }
                }
            }
            ptr = cur.pointee.ifa_next
        }
        return fallback
    }

    private func acceptLoop() {
        while true {
            lock.lock()
            let active = isRunning
            let lfd = listenFd
            lock.unlock()
            guard active, lfd >= 0 else { break }

            var cAddr = sockaddr_in()
            var cLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let cfd = withUnsafeMutablePointer(to: &cAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.accept(lfd, $0, &cLen)
                }
            }
            if cfd < 0 {
                usleep(2000)
                continue
            }
            var yes: Int32 = 1
            Darwin.setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
            var tv = timeval(tv_sec: 2, tv_usec: 0)
            Darwin.setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            queue.async { [weak self] in
                self?.handleClient(cfd)
            }
        }
    }

    private func handleClient(_ cfd: Int32) {
        defer { Darwin.close(cfd) }
        var buf = [UInt8](repeating: 0, count: 4096)
        let n = buf.withUnsafeMutableBytes { ptr in
            Darwin.recv(cfd, ptr.baseAddress!, ptr.count, 0)
        }
        guard n > 0, let raw = String(bytes: buf[0..<n], encoding: .utf8) else { return }
        let firstLine = raw.split(separator: "\r\n", maxSplits: 1).first
            ?? raw.split(separator: "\n", maxSplits: 1).first
            ?? ""
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2 else { return }
        let method = String(parts[0]).uppercased()
        let target = String(parts[1])
        let comps = URLComponents(string: "http://localhost\(target)")
        let path = comps?.path ?? "/"
        let queryItems = comps?.queryItems ?? []
        let queryToken = queryItems.first(where: { $0.name == "token" })?.value ?? ""
        let act = queryItems.first(where: { $0.name == "act" })?.value ?? ""
        let expected = AppGroupConfig.lanRemoteToken

        guard !queryToken.isEmpty, queryToken == expected else {
            let denyHtml = "<!doctype html><meta charset=utf-8><body style='background:#0b0e14;color:#f87171;font-family:system-ui;padding:24px'><h2>Truy cập bị từ chối</h2><p>Hãy copy đúng đường link kèm ?token=... từ màn hình FAKELAG trên iPhone.</p></body>"
            sendHttp(cfd, status: "403 Forbidden", contentType: "text/html; charset=utf-8", body: Data(denyHtml.utf8))
            return
        }

        if path == "/api/state" {
            let jsonData = runMainJson { FakeLagController.shared.lanStateJsonData() }
            sendHttp(cfd, status: "200 OK", contentType: "application/json; charset=utf-8", body: jsonData)
            return
        }

        if path == "/api/action" && (method == "POST" || method == "GET") {
            let actCopy = act
            let jsonData = runMainJson {
                let ctrl = FakeLagController.shared
                guard ctrl.isLicensed else { return ctrl.lanStateJsonData() }
                switch actCopy {
                case "freeze":
                    ctrl.executeButtonAction(.freeze, triggerPrefix: "Web LAN:")
                case "telekill":
                    ctrl.executeButtonAction(.telekill, triggerPrefix: "Web LAN:")
                case "ghost":
                    ctrl.executeButtonAction(.ghost, triggerPrefix: "Web LAN:")
                case "disable_all":
                    ctrl.executeButtonAction(.disableAll, triggerPrefix: "Web LAN:")
                case "toggle_vpn":
                    ctrl.executeButtonAction(.toggleVpn, triggerPrefix: "Web LAN:")
                default:
                    break
                }
                return ctrl.lanStateJsonData()
            }
            sendHttp(cfd, status: "200 OK", contentType: "application/json; charset=utf-8", body: jsonData)
            return
        }

        let html = Self.buildRemoteHtml(token: expected)
        sendHttp(cfd, status: "200 OK", contentType: "text/html; charset=utf-8", body: Data(html.utf8))
    }

    private final class SendableDataBox: @unchecked Sendable {
        var value = Data("{}".utf8)
    }

    private func runMainJson(_ work: @escaping @MainActor @Sendable () -> Data) -> Data {
        let box = SendableDataBox()
        let sem = DispatchSemaphore(value: 0)
        Task { @MainActor in
            box.value = work()
            sem.signal()
        }
        sem.wait()
        return box.value
    }

    private func sendHttp(_ fd: Int32, status: String, contentType: String, body: Data) {
        let header = "HTTP/1.1 \(status)\r\nContent-Type: \(contentType)\r\nContent-Length: \(body.count)\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        _ = writeAll(fd, data: Data(header.utf8))
        _ = writeAll(fd, data: body)
    }

    private func writeAll(_ fd: Int32, data: Data) -> Bool {
        var offset = 0
        while offset < data.count {
            let sent = data.withUnsafeBytes { ptr in
                Darwin.send(fd, ptr.baseAddress!.advanced(by: offset), data.count - offset, 0)
            }
            if sent > 0 {
                offset += sent
            } else if sent < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                usleep(1000)
            } else {
                return false
            }
        }
        return true
    }

    private static func buildRemoteHtml(token: String) -> String {
        return """
        <!doctype html>
        <html lang="vi">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
        <title>FAKELAG LAN REMOTE • EVEREST TECH</title>
        <style>
        *{box-sizing:border-box}body{margin:0;background:#0b0e14;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;padding:16px}
        .wrap{max-width:460px;margin:0 auto;background:#141822;border:1px solid rgba(255,255,255,.12);border-radius:18px;padding:18px;box-shadow:0 20px 50px rgba(0,0,0,.45)}
        h1{margin:0 0 4px;font-size:18px;color:#38ef7d}
        .sub{font-size:12px;color:#94a3b8;margin-bottom:14px}
        .card{background:rgba(0,0,0,.35);border:1px solid rgba(255,255,255,.08);border-radius:12px;padding:12px;margin-bottom:12px;font-size:13px}
        .row{display:flex;justify-content:space-between;align-items:center;margin:4px 0}
        .badge{padding:3px 9px;border-radius:999px;font-weight:700;font-size:11px;background:#334155;color:#cbd5e1}
        .badge.on{background:#38ef7d;color:#052e16}
        .grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:10px}
        button{border:0;border-radius:12px;padding:14px 8px;font-weight:800;font-size:13px;cursor:pointer;background:#1e293b;color:#f8fafc;border:1px solid rgba(255,255,255,.12);transition:transform .08s}
        button:active{transform:scale(.97)}
        button.on{background:#38ef7d;color:#052e16;border-color:#38ef7d}
        .full{width:100%;margin-top:8px;padding:13px}
        .warn{background:#ea580c;color:#fff;border-color:#fb923c}
        .vpn.on{background:#dc2626;color:#fff;border-color:#f87171}
        .vpn.off{background:#2563eb;color:#fff;border-color:#60a5fa}
        .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:#94a3b8;word-break:break-all}
        </style>
        </head>
        <body>
        <div class="wrap">
          <h1>FAKELAG WI-FI REMOTE</h1>
          <div class="sub">Đồng bộ trực tiếp với nút cứng &amp; app trên iPhone (cùng Wi-Fi)</div>
          <div class="card">
            <div class="row"><span>VPN Đệm Gói</span><span id="vpnBadge" class="badge">...</span></div>
            <div class="row"><span>FREEZE</span><span id="bFreeze" class="badge">OFF</span></div>
            <div class="row"><span>TELEKILL</span><span id="bTele" class="badge">OFF</span></div>
            <div class="row"><span>GHOST</span><span id="bGhost" class="badge">OFF</span></div>
            <div class="row"><span>Cơ chế OTA</span><span id="otaVer" class="mono">-</span></div>
            <div id="lastTrig" class="mono" style="margin-top:6px;color:#38ef7d">Đang kết nối...</div>
            <div id="pktStats" class="mono" style="margin-top:4px"></div>
          </div>
          <div class="grid">
            <button id="btnFreeze" onclick="act('freeze')">FREEZE<br><small id="sFreeze">OFF</small></button>
            <button id="btnTele" onclick="act('telekill')">TELEKILL<br><small id="sTele">OFF</small></button>
            <button id="btnGhost" onclick="act('ghost')">GHOST<br><small id="sGhost">OFF</small></button>
          </div>
          <button class="full warn" onclick="act('disable_all')">TẮT TẤT CẢ (XẢ ĐAM)</button>
          <button id="btnVpn" class="full vpn off" onclick="act('toggle_vpn')">BẬT / TẮT VPN</button>
        </div>
        <script>
        const TK = \(String(reflecting: token));
        function render(d){
          if(!d) return;
          const setMode=(bId,btnId,sId,on)=>{
            const b=document.getElementById(bId),btn=document.getElementById(btnId),s=document.getElementById(sId);
            b.textContent=on?'BẬT':'TẮT'; b.className='badge'+(on?' on':'');
            btn.className=on?'on':''; s.textContent=on?'ON':'OFF';
          };
          setMode('bFreeze','btnFreeze','sFreeze',!!d.freeze);
          setMode('bTele','btnTele','sTele',!!d.telekill);
          setMode('bGhost','btnGhost','sGhost',!!d.ghost);
          const vb=document.getElementById('vpnBadge'), bv=document.getElementById('btnVpn');
          vb.textContent=d.vpnConnected?'ĐANG BẬT':'CHƯA BẬT';
          vb.className='badge'+(d.vpnConnected?' on':'');
          bv.textContent=d.vpnConnected?'TẮT VPN ĐỆM GÓI':'BẬT VPN ĐỆM GÓI';
          bv.className='full vpn '+(d.vpnConnected?'on':'off');
          document.getElementById('otaVer').textContent='v'+(d.otaVersion||1);
          document.getElementById('lastTrig').textContent=d.lastTrigger||'';
          document.getElementById('pktStats').textContent='Giữ='+(d.heldOut||0)+' | Bắt F/T/G='+(d.capFreeze||0)+'/'+(d.capTele||0)+'/'+(d.capGhost||0)+' | Xả='+(d.flushedOut||0)+' | Port='+(d.lastGamePort||0)+':'+(d.lastGameLen||0);
        }
        async function poll(){
          try{const r=await fetch('/api/state?token='+encodeURIComponent(TK));if(r.ok)render(await r.json());}catch(e){}
        }
        async function act(a){
          try{const r=await fetch('/api/action?token='+encodeURIComponent(TK)+'&act='+encodeURIComponent(a),{method:'POST'});if(r.ok)render(await r.json());}catch(e){}
        }
        poll(); setInterval(poll, 350);
        </script>
        </body>
        </html>
        """
    }
}
