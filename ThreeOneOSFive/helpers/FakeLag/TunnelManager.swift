import AudioToolbox
import Combine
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
        } else {
            isLicensed = false
            AppGroupConfig.isLicensed = false
            AppGroupConfig.disableAllModes()
            pushStateViaSession()
            VolumeButtonController.shared.stopMonitoring()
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
                    log("fakelag: starting VPN tunnel (grp=\(ExtDiagLog.resolvedAppGroup() ?? "none"))...")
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

                var summary = "fakelag[\(tag)]: st=\(stateStr) utun=\(utunInit)/\(utunNow) port=\(socksPort) hev=\(hevRuns):\(hevExit) ipv6=\(ipv6) tun=\(upPkts)/\(downPkts) tcp=\(tcpTotal)(ok=\(tcpReady),w=\(tcpWait),f=\(tcpFail)) dns=\(dnsOut)/\(dnsIn) udp=\(udpOut)/\(udpIn)(w=\(udpWait),f=\(udpFail))"
                if !netErr.isEmpty { summary += " netErr=\(netErr)" }
                if !lastTcp.isEmpty { summary += " tcpErr=\(lastTcp)" }
                if !lastUdp.isEmpty { summary += " udpErr=\(lastUdp)" }
                diagSummary = summary
                log(summary)
                if let notes = json["breadcrumbs"] as? [String] {
                    for note in notes.suffix(8) {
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
        AudioServicesPlaySystemSound(AppGroupConfig.isFreezeOn ? 1104 : 1105)
    }

    func toggleTelekill() {
        guard ensureTunnelActiveOrStart() else { return }
        AppGroupConfig.isTelekillOn.toggle()
        syncStatesFromAppGroup()
        pushStateViaSession()
        AudioServicesPlaySystemSound(AppGroupConfig.isTelekillOn ? 1104 : 1105)
    }

    func toggleGhost() {
        guard ensureTunnelActiveOrStart() else { return }
        AppGroupConfig.isGhostOn.toggle()
        syncStatesFromAppGroup()
        pushStateViaSession()
        AudioServicesPlaySystemSound(AppGroupConfig.isGhostOn ? 1104 : 1105)
    }

    func disableAllModes() {
        AppGroupConfig.disableAllModes()
        syncStatesFromAppGroup()
        pushStateViaSession()
        AudioServicesPlaySystemSound(1105)
    }

    private func pushStateViaSession() {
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
        pushStateToTunnelAsync()
        AudioServicesPlaySystemSound(1104)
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
