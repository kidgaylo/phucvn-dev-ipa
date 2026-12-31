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
    private var hiddenVolumeView: MPVolumeView?
    private var lastObservedVolume: Float = 0.5
    private var programmaticTargetVolume: Float?
    private var programmaticIgnoreUntil: TimeInterval = 0
    private var isMonitoring = false
    private var pendingSinglePressItem: DispatchWorkItem?
    private var pendingSinglePressIsUp: Bool?
    private var lastSinglePressAt: TimeInterval = 0
    private var rawKvoCount: Int = 0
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
        lastObservedVolume = AVAudioSession.sharedInstance().outputVolume
        clampNeutralIfEdge(current: lastObservedVolume)

        if !isKvoRegistered {
            AVAudioSession.sharedInstance().addObserver(
                self,
                forKeyPath: "outputVolume",
                options: [.old, .new],
                context: &Self.kvoContext
            )
            isKvoRegistered = true
        }
        log("vol: monitoring started (objc-kvo) vol=\(String(format: "%.2f", lastObservedVolume))")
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
        guard isMonitoring else {
            lastKvoEventSummary = "ignored(mon=OFF)"
            return
        }
        let session = AVAudioSession.sharedInstance()
        let newVal = (change?[.newKey] as? NSNumber)?.floatValue ?? session.outputVolume
        let oldVal = (change?[.oldKey] as? NSNumber)?.floatValue ?? lastObservedVolume
        lastObservedVolume = newVal
        rawKvoCount += 1
        let now = Date().timeIntervalSince1970

        if let target = programmaticTargetVolume,
           now < programmaticIgnoreUntil,
           abs(newVal - target) < 0.025 {
            programmaticTargetVolume = nil
            lastKvoEventSummary = String(format: "#%d %.2f->%.2f ignored(reset)", rawKvoCount, oldVal, newVal)
            return
        }

        let diff = newVal - oldVal
        if abs(diff) < 0.001 {
            lastKvoEventSummary = String(format: "#%d %.2f->%.2f ignored(diff=0)", rawKvoCount, oldVal, newVal)
            log("vol: kvo \(lastKvoEventSummary)")
            DispatchQueue.main.async {
                self.onDiagUpdated?(self.buildDiagnosticSummary())
            }
            return
        }

        let isUp = diff > 0
        lastKvoEventSummary = String(format: "#%d %.2f->%.2f (%@)", rawKvoCount, oldVal, newVal, isUp ? "+" : "-")
        log("vol: kvo \(lastKvoEventSummary)")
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
        let hasSlider = hiddenVolumeView.flatMap { findVolumeSlider(in: $0) } != nil
        let errPart = lastSessionError.isEmpty ? "" : " err=\(lastSessionError)"
        return "mon=\(isMonitoring ? "ON" : "OFF") kvoReg=\(isKvoRegistered ? 1 : 0) cat=\(cat) vol=\(volPct)% play=\(playing ? "OK" : (lastPlayerPlayOk ? "STOP" : "FAIL")) hud=\(hasHudView ? "OK" : "NO") slider=\(hasSlider ? "OK" : "NO") events=\(rawKvoCount)[\(lastKvoEventSummary)]\(errPart)"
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
            player.volume = 0.002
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
            let v = Int16(2.0 * sin(2.0 * .pi * 24.0 * Double(i) / Double(sampleRate)))
            appendLE(v)
        }
        return data
    }
}
