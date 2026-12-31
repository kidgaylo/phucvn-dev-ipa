import AVFoundation
import Foundation
import MediaPlayer
import UIKit

enum VolumePreset: String, CaseIterable, Identifiable {
    case freezeTele = "freeze_tele"
    case ghostTele = "ghost_tele"
    case freezeOnly = "freeze_only"
    case teleOnly = "tele_only"
    case ghostOnly = "ghost_only"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .freezeTele:
            return "+ Tăng: Freeze | - Giảm: Telekill"
        case .ghostTele:
            return "+ Tăng: Ghost | - Giảm: Telekill"
        case .freezeOnly:
            return "+ / - Đều bật/tắt Freeze"
        case .teleOnly:
            return "+ / - Đều bật/tắt Telekill"
        case .ghostOnly:
            return "+ / - Đều bật/tắt Ghost"
        }
    }
}

final class VolumeButtonController: NSObject {
    static let shared = VolumeButtonController()

    private static var kvoContext = 0

    private var audioPlayer: AVAudioPlayer?
    private var isKvoRegistered = false
    private var isSysNotifyRegistered = false
    private var pollTimer: DispatchSourceTimer?
    private weak var wiredSlider: UISlider?
    private var hiddenVolumeView: MPVolumeView?
    private var lastObservedVolume: Float = 0.5
    private var lastSliderObservedVolume: Float = 0.5
    private var lastSysObservedVolume: Float = 0.5
    private var lastPolledVolume: Float = 0.5
    private var lastDispatchedChannelAt: TimeInterval = 0
    private var programmaticTargetVolume: Float?
    private var programmaticIgnoreUntil: TimeInterval = 0
    private var isMonitoring = false
    private var pendingSinglePressItem: DispatchWorkItem?
    private var pendingSinglePressIsUp: Bool?
    private var lastSinglePressAt: TimeInterval = 0
    private var rawKvoCount: Int = 0
    private var rawSliderCount: Int = 0
    private var rawSysNotifyCount: Int = 0
    private var rawPollCount: Int = 0
    private var bgDrops: Int = 0
    private var aliveTicks: Int = 0
    private var lastKvoEventSummary: String = "chưa có"
    private var lastSessionError: String = ""
    private var lastPlayerPlayOk: Bool = false

    var doublePressWindowSeconds: TimeInterval = 0.28
    var isDoublePressEnabled: ((_ isUp: Bool) -> Bool)?
    var onVolumeDirectionDetected: ((_ isVolumeUp: Bool) -> Void)?
    var onVolumeButtonEvent: ((_ isVolumeUp: Bool, _ isDoublePress: Bool) -> Void)?
    var onDiagUpdated: ((_ summary: String) -> Void)?

    private override init() {
        super.init()
        let nc = NotificationCenter.default
        nc.addObserver(
            self,
            selector: #selector(handleInterruption(_:)),
            name: AVAudioSession.interruptionNotification,
            object: nil
        )
        nc.addObserver(
            self,
            selector: #selector(handleRouteOrMediaReset(_:)),
            name: AVAudioSession.routeChangeNotification,
            object: nil
        )
        nc.addObserver(
            self,
            selector: #selector(handleRouteOrMediaReset(_:)),
            name: AVAudioSession.mediaServicesWereResetNotification,
            object: nil
        )
        nc.addObserver(
            self,
            selector: #selector(handleRouteOrMediaReset(_:)),
            name: AVAudioSession.silenceSecondaryAudioHintNotification,
            object: nil
        )
        nc.addObserver(
            self,
            selector: #selector(handleAppBecameActive),
            name: UIApplication.didBecomeActiveNotification,
            object: nil
        )
    }

    deinit {
        if isKvoRegistered {
            AVAudioSession.sharedInstance().removeObserver(
                self,
                forKeyPath: "outputVolume",
                context: &Self.kvoContext
            )
            isKvoRegistered = false
        }
        if isSysNotifyRegistered {
            NotificationCenter.default.removeObserver(
                self,
                name: Notification.Name("AVSystemController_SystemVolumeDidChangeNotification"),
                object: nil
            )
            isSysNotifyRegistered = false
        }
    }

    func startMonitoring() {
        if isMonitoring {
            ensureAudioSessionAndPlayerAlive()
            attachHiddenVolumeView()
            return
        }
        isMonitoring = true

        ensureAudioSessionAndPlayerAlive()
        attachHiddenVolumeView()
        let cur = AVAudioSession.sharedInstance().outputVolume
        lastObservedVolume = cur
        lastSliderObservedVolume = cur
        lastSysObservedVolume = cur
        lastPolledVolume = cur
        clampNeutralIfEdge(current: cur)

        DispatchQueue.main.async {
            UIApplication.shared.beginReceivingRemoteControlEvents()
        }

        if !isKvoRegistered {
            AVAudioSession.sharedInstance().addObserver(
                self,
                forKeyPath: "outputVolume",
                options: [.old, .new],
                context: &Self.kvoContext
            )
            isKvoRegistered = true
        }
        if !isSysNotifyRegistered {
            NotificationCenter.default.addObserver(
                self,
                selector: #selector(handleSystemVolumeNotification(_:)),
                name: Notification.Name("AVSystemController_SystemVolumeDidChangeNotification"),
                object: nil
            )
            isSysNotifyRegistered = true
        }
        startPollTimer()
        log("vol: monitoring started (kvo+slider+sys+poll) vol=\(String(format: "%.2f", cur))")
    }

    private func startPollTimer() {
        pollTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + .milliseconds(150), repeating: .milliseconds(150))
        timer.setEventHandler { [weak self] in
            guard let self, self.isMonitoring else { return }
            self.aliveTicks += 1
            let cur = AVAudioSession.sharedInstance().outputVolume
            if abs(cur - self.lastPolledVolume) >= 0.004 {
                let oldVal = self.lastPolledVolume
                self.lastPolledVolume = cur
                self.rawPollCount += 1
                self.processVolumeDelta(source: "poll", newVal: cur, oldVal: oldVal, extra: "")
            }
            if (self.aliveTicks % 10) == 0 {
                if self.audioPlayer?.isPlaying != true {
                    self.bgDrops += 1
                    self.ensureAudioSessionAndPlayerAlive()
                }
                if self.hiddenVolumeView?.superview == nil {
                    self.attachHiddenVolumeView()
                }
            }
        }
        pollTimer = timer
        timer.resume()
    }

    override func observeValue(
        forKeyPath keyPath: String?,
        of object: Any?,
        change: [NSKeyValueChangeKey: Any]?,
        context: UnsafeMutableRawPointer?
    ) {
        guard context == &Self.kvoContext else {
            super.observeValue(forKeyPath: keyPath, of: object, change: change, context: context)
            return
        }
        let session = AVAudioSession.sharedInstance()
        let newVal = (change?[.newKey] as? NSNumber)?.floatValue ?? session.outputVolume
        let oldVal = (change?[.oldKey] as? NSNumber)?.floatValue ?? lastObservedVolume
        lastObservedVolume = newVal
        rawKvoCount += 1
        processVolumeDelta(source: "kvo", newVal: newVal, oldVal: oldVal, extra: "")
    }

    @objc private func handleSliderValueChanged(_ sender: UISlider) {
        let newVal = sender.value
        let oldVal = lastSliderObservedVolume
        lastSliderObservedVolume = newVal
        rawSliderCount += 1
        processVolumeDelta(source: "sld", newVal: newVal, oldVal: oldVal, extra: "")
    }

    @objc private func handleSystemVolumeNotification(_ notification: Notification) {
        let info = notification.userInfo
        let newVal = (info?["AVSystemController_AudioVolumeNotificationParameter"] as? NSNumber)?.floatValue
            ?? AVAudioSession.sharedInstance().outputVolume
        let cat = (info?["AVSystemController_AudioCategoryNotificationParameter"] as? String) ?? ""
        let reason = (info?["AVSystemController_AudioVolumeChangeReasonNotificationParameter"] as? String) ?? ""
        let oldVal = lastSysObservedVolume
        lastSysObservedVolume = newVal
        rawSysNotifyCount += 1
        if !reason.isEmpty && reason != "ExplicitVolumeChange" {
            lastKvoEventSummary = "sys skipped(\(reason))"
            return
        }
        processVolumeDelta(source: "sys", newVal: newVal, oldVal: oldVal, extra: cat.isEmpty ? "" : ":\(cat)")
    }

    private func processVolumeDelta(source: String, newVal: Float, oldVal: Float, extra: String) {
        guard isMonitoring else {
            lastKvoEventSummary = "\(source) ignored(mon=OFF)"
            return
        }
        let now = Date().timeIntervalSince1970
        if let target = programmaticTargetVolume,
           now < programmaticIgnoreUntil,
           abs(newVal - target) < 0.025 {
            programmaticTargetVolume = nil
            lastKvoEventSummary = String(format: "%@ %.2f->%.2f reset", source, oldVal, newVal)
            return
        }

        let diff = newVal - oldVal
        if abs(diff) < 0.001 {
            lastKvoEventSummary = String(format: "%@ %.2f->%.2f diff=0%@", source, oldVal, newVal, extra)
            log("vol: \(lastKvoEventSummary)")
            DispatchQueue.main.async {
                self.onDiagUpdated?(self.buildDiagnosticSummary())
            }
            return
        }

        if (now - lastDispatchedChannelAt) < 0.06 {
            // Same physical click already captured by another channel (kvo/sld/sys).
            return
        }
        lastDispatchedChannelAt = now

        let isUp = diff > 0
        lastKvoEventSummary = String(format: "%@ %.2f->%.2f (%@)%@", source, oldVal, newVal, isUp ? "+" : "-", extra)
        log("vol: \(lastKvoEventSummary)")
        DispatchQueue.main.async {
            self.dispatchVolumePress(isUp: isUp)
            self.clampNeutralIfEdge(current: newVal)
            self.onDiagUpdated?(self.buildDiagnosticSummary())
        }
    }

    private func ensureAudioSessionAndPlayerAlive() {
        do {
            let session = AVAudioSession.sharedInstance()
            if session.category != .playback || !session.categoryOptions.contains(.mixWithOthers) {
                try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            }
            try session.setActive(true)
            lastObservedVolume = session.outputVolume
            lastSessionError = ""
        } catch {
            lastSessionError = error.localizedDescription
            log("vol: AVAudioSession error: \(error.localizedDescription)")
        }
        ensureSilentPlayerRunning()
    }

    private func dispatchVolumePress(isUp: Bool) {
        let doubleEnabled = isDoublePressEnabled?(isUp) ?? false
        let now = Date().timeIntervalSince1970

        let delaySec = max(0.12, min(0.80, doublePressWindowSeconds))
        if let pending = pendingSinglePressItem,
           pendingSinglePressIsUp == isUp,
           (now - lastSinglePressAt) <= (delaySec + 0.02) {
            pending.cancel()
            pendingSinglePressItem = nil
            pendingSinglePressIsUp = nil
            lastSinglePressAt = 0
            onVolumeButtonEvent?(isUp, true)
            return
        }

        pendingSinglePressItem?.cancel()
        pendingSinglePressItem = nil
        pendingSinglePressIsUp = nil

        if !doubleEnabled {
            onVolumeButtonEvent?(isUp, false)
            onVolumeDirectionDetected?(isUp)
            return
        }

        lastSinglePressAt = now
        pendingSinglePressIsUp = isUp
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.pendingSinglePressItem = nil
            self.pendingSinglePressIsUp = nil
            self.onVolumeButtonEvent?(isUp, false)
            self.onVolumeDirectionDetected?(isUp)
        }
        pendingSinglePressItem = work
        DispatchQueue.main.asyncAfter(deadline: .now() + delaySec, execute: work)
    }

    func stopMonitoring() {
        isMonitoring = false
        pollTimer?.cancel()
        pollTimer = nil
        pendingSinglePressItem?.cancel()
        pendingSinglePressItem = nil
        pendingSinglePressIsUp = nil
        if isKvoRegistered {
            AVAudioSession.sharedInstance().removeObserver(
                self,
                forKeyPath: "outputVolume",
                context: &Self.kvoContext
            )
            isKvoRegistered = false
        }
        if isSysNotifyRegistered {
            NotificationCenter.default.removeObserver(
                self,
                name: Notification.Name("AVSystemController_SystemVolumeDidChangeNotification"),
                object: nil
            )
            isSysNotifyRegistered = false
        }
        DispatchQueue.main.async {
            UIApplication.shared.endReceivingRemoteControlEvents()
        }
        audioPlayer?.stop()
        audioPlayer = nil
    }

    func runDiagnosticCheck() -> String {
        if isMonitoring {
            ensureAudioSessionAndPlayerAlive()
            attachHiddenVolumeView()
            let cur = AVAudioSession.sharedInstance().outputVolume
            clampNeutralIfEdge(current: cur)
        }
        let report = buildDiagnosticSummary()
        log("vol-diag: \(report)")
        return report
    }

    func buildDiagnosticSummary() -> String {
        let session = AVAudioSession.sharedInstance()
        let volPct = Int(round(session.outputVolume * 100))
        let cat = session.category.rawValue.replacingOccurrences(of: "AVAudioSessionCategory", with: "")
        let playing = (audioPlayer?.isPlaying == true)
        let hasHudView = (hiddenVolumeView?.superview != nil)
        let slider = hiddenVolumeView.flatMap { findVolumeSlider(in: $0) }
        let sldPct = slider.map { "\(Int(round($0.value * 100)))%" } ?? "nil"
        let routeStr = session.currentRoute.outputs.map { "\($0.portType.rawValue):\($0.portName)" }.joined(separator: ",")
        let errPart = lastSessionError.isEmpty ? "" : " err=\(lastSessionError)"
        return "mon=\(isMonitoring ? "ON" : "OFF") cat=\(cat) route=[\(routeStr)] vol=\(volPct)%(sld=\(sldPct)) play=\(playing ? "OK" : (lastPlayerPlayOk ? "STOP" : "FAIL")) hud=\(hasHudView ? "OK" : "NO") kvo=\(rawKvoCount)/sld=\(rawSliderCount)/sys=\(rawSysNotifyCount)/poll=\(rawPollCount) alive=\(aliveTicks) drop=\(bgDrops) [\(lastKvoEventSummary)]\(errPart)"
    }

    private func clampNeutralIfEdge(current: Float) {
        if current <= 0.12 || current >= 0.88 {
            setSystemVolume(0.50)
        }
    }

    private func findVolumeSlider(in view: UIView) -> UISlider? {
        if let slider = view as? UISlider {
            return slider
        }
        for sub in view.subviews {
            if let found = findVolumeSlider(in: sub) {
                return found
            }
        }
        return nil
    }

    private func setSystemVolume(_ value: Float) {
        programmaticTargetVolume = value
        programmaticIgnoreUntil = Date().timeIntervalSince1970 + 0.35
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) { [weak self] in
            guard let self = self else { return }
            self.attachHiddenVolumeView()
            guard let view = self.hiddenVolumeView,
                  let slider = self.findVolumeSlider(in: view) else {
                return
            }
            slider.setValue(value, animated: false)
            slider.sendActions(for: .touchUpInside)
            self.lastObservedVolume = value
            self.lastSliderObservedVolume = value
            self.lastSysObservedVolume = value
            self.lastPolledVolume = value
        }
    }

    private func attachHiddenVolumeView() {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            if let existing = self.hiddenVolumeView, existing.superview != nil {
                return
            }
            guard let windowScene = UIApplication.shared.connectedScenes
                .compactMap({ $0 as? UIWindowScene })
                .first(where: { $0.activationState == .foregroundActive })
                ?? UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first,
                  let window = windowScene.windows.first(where: { $0.isKeyWindow }) ?? windowScene.windows.first else {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
                    guard let self, self.isMonitoring else { return }
                    self.attachHiddenVolumeView()
                }
                return
            }
            self.hiddenVolumeView?.removeFromSuperview()
            let volView = MPVolumeView(frame: CGRect(x: 8, y: 8, width: 120, height: 24))
            volView.alpha = 0.02
            volView.isUserInteractionEnabled = false
            window.addSubview(volView)
            volView.layoutIfNeeded()
            self.hiddenVolumeView = volView
            if let slider = self.findVolumeSlider(in: volView) {
                self.lastSliderObservedVolume = slider.value
                if self.wiredSlider !== slider {
                    slider.addTarget(self, action: #selector(self.handleSliderValueChanged(_:)), for: .valueChanged)
                    self.wiredSlider = slider
                }
            }
        }
    }

    private func ensureSilentPlayerRunning() {
        if let player = audioPlayer, player.isPlaying {
            lastPlayerPlayOk = true
            return
        }
        let wavData = makeSilentWavData(durationSeconds: 1, sampleRate: 8000)
        do {
            let player = try AVAudioPlayer(data: wavData)
            player.numberOfLoops = -1
            player.volume = 0.05
            player.prepareToPlay()
            lastPlayerPlayOk = player.play()
            audioPlayer = player
            if !lastPlayerPlayOk {
                lastSessionError = "player.play() returned false"
                log("vol: silent player.play() returned false")
            }
        } catch {
            lastPlayerPlayOk = false
            lastSessionError = error.localizedDescription
            log("vol: silent player error: \(error.localizedDescription)")
        }
    }

    @objc private func handleAppBecameActive() {
        guard isMonitoring else { return }
        ensureAudioSessionAndPlayerAlive()
        attachHiddenVolumeView()
        clampNeutralIfEdge(current: AVAudioSession.sharedInstance().outputVolume)
    }

    @objc private func handleRouteOrMediaReset(_ notification: Notification) {
        guard isMonitoring else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { [weak self] in
            guard let self, self.isMonitoring else { return }
            self.ensureAudioSessionAndPlayerAlive()
            self.lastObservedVolume = AVAudioSession.sharedInstance().outputVolume
        }
    }

    @objc private func handleInterruption(_ notification: Notification) {
        guard isMonitoring,
              let info = notification.userInfo,
              let typeValue = info[AVAudioSessionInterruptionTypeKey] as? UInt,
              let type = AVAudioSession.InterruptionType(rawValue: typeValue) else {
            return
        }
        if type == .began {
            log("vol: AVAudioSession interrupted (other app took audio/mic)")
        } else if type == .ended {
            log("vol: AVAudioSession interruption ended — resuming")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
                guard let self = self, self.isMonitoring else { return }
                self.ensureAudioSessionAndPlayerAlive()
            }
        }
    }

    private func makeSilentWavData(durationSeconds: Int, sampleRate: Int) -> Data {
        let numChannels: UInt16 = 1
        let bitsPerSample: UInt16 = 16
        let numSamples = durationSeconds * sampleRate
        let dataSize = UInt32(numSamples * Int(numChannels) * Int(bitsPerSample / 8))
        let byteRate = UInt32(sampleRate * Int(numChannels) * Int(bitsPerSample / 8))
        let blockAlign = UInt16(numChannels * (bitsPerSample / 8))

        var data = Data()
        func appendLE<T: FixedWidthInteger>(_ v: T) {
            var le = v.littleEndian
            withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
        }

        data.append(contentsOf: "RIFF".utf8)
        appendLE(UInt32(36) + dataSize)
        data.append(contentsOf: "WAVE".utf8)
        data.append(contentsOf: "fmt ".utf8)
        appendLE(UInt32(16))
        appendLE(UInt16(1))
        appendLE(numChannels)
        appendLE(UInt32(sampleRate))
        appendLE(byteRate)
        appendLE(blockAlign)
        appendLE(bitsPerSample)
        data.append(contentsOf: "data".utf8)
        appendLE(dataSize)
        for i in 0..<numSamples {
            let v = Int16(180.0 * sin(2.0 * .pi * 18.0 * Double(i) / Double(sampleRate)))
            appendLE(v)
        }
        return data
    }
}
