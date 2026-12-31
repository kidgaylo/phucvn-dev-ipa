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

    private var audioPlayer: AVAudioPlayer?
    private var volumeObservation: NSKeyValueObservation?
    private var hiddenVolumeView: MPVolumeView?
    private var lastObservedVolume: Float = 0.5
    private var ignoreNextDeltaUntil: TimeInterval = 0
    private var isMonitoring = false
    private var pendingSinglePressItem: DispatchWorkItem?
    private var pendingSinglePressIsUp: Bool?
    private var lastSinglePressAt: TimeInterval = 0

    var doublePressWindowSeconds: TimeInterval = 0.28
    var isDoublePressEnabled: ((_ isUp: Bool) -> Bool)?
    var onVolumeDirectionDetected: ((_ isVolumeUp: Bool) -> Void)?
    var onVolumeButtonEvent: ((_ isVolumeUp: Bool, _ isDoublePress: Bool) -> Void)?

    private override init() {
        super.init()
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleInterruption(_:)),
            name: AVAudioSession.interruptionNotification,
            object: nil
        )
    }

    func startMonitoring() {
        guard !isMonitoring else { return }
        isMonitoring = true

        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)
            lastObservedVolume = session.outputVolume
        } catch {
            NSLog("VolumeButtonController AVAudioSession error: \(error.localizedDescription)")
        }

        ensureSilentPlayerRunning()
        attachHiddenVolumeView()
        clampNeutralIfEdge(current: lastObservedVolume)

        volumeObservation?.invalidate()
        volumeObservation = AVAudioSession.sharedInstance().observe(\.outputVolume, options: [.old, .new]) { [weak self] session, change in
            guard let self = self, self.isMonitoring else { return }
            let now = Date().timeIntervalSince1970
            let newVal = change.newValue ?? session.outputVolume
            let oldVal = change.oldValue ?? self.lastObservedVolume
            self.lastObservedVolume = newVal

            if now < self.ignoreNextDeltaUntil {
                return
            }
            let diff = newVal - oldVal
            if abs(diff) < 0.001 {
                return
            }

            let isUp = diff > 0
            DispatchQueue.main.async {
                self.dispatchVolumePress(isUp: isUp)
                self.clampNeutralIfEdge(current: newVal)
            }
        }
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
        volumeObservation?.invalidate()
        volumeObservation = nil
        audioPlayer?.stop()
        audioPlayer = nil
    }

    private func clampNeutralIfEdge(current: Float) {
        if current <= 0.07 || current >= 0.93 {
            setSystemVolume(0.50)
        }
    }

    private func setSystemVolume(_ value: Float) {
        ignoreNextDeltaUntil = Date().timeIntervalSince1970 + 0.25
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) { [weak self] in
            guard let self = self, let view = self.hiddenVolumeView else { return }
            for sub in view.subviews {
                if let slider = sub as? UISlider {
                    slider.value = value
                    self.lastObservedVolume = value
                    break
                }
            }
        }
    }

    private func attachHiddenVolumeView() {
        guard hiddenVolumeView == nil else { return }
        DispatchQueue.main.async {
            guard let windowScene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
                  let window = windowScene.windows.first else {
                return
            }
            let volView = MPVolumeView(frame: CGRect(x: -2000, y: -2000, width: 1, height: 1))
            volView.alpha = 0.001
            volView.isUserInteractionEnabled = false
            window.addSubview(volView)
            self.hiddenVolumeView = volView
        }
    }

    private func ensureSilentPlayerRunning() {
        if let player = audioPlayer, player.isPlaying {
            return
        }
        let wavData = makeSilentWavData(durationSeconds: 1, sampleRate: 8000)
        do {
            let player = try AVAudioPlayer(data: wavData)
            player.numberOfLoops = -1
            player.volume = 0.0001
            player.prepareToPlay()
            player.play()
            audioPlayer = player
        } catch {
            NSLog("VolumeButtonController silent player error: \(error.localizedDescription)")
        }
    }

    @objc private func handleInterruption(_ notification: Notification) {
        guard isMonitoring,
              let info = notification.userInfo,
              let typeValue = info[AVAudioSessionInterruptionTypeKey] as? UInt,
              let type = AVAudioSession.InterruptionType(rawValue: typeValue) else {
            return
        }
        if type == .ended {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
                guard let self = self, self.isMonitoring else { return }
                do {
                    try AVAudioSession.sharedInstance().setActive(true)
                    self.audioPlayer?.play()
                } catch {
                }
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
        data.append(Data(count: Int(dataSize)))
        return data
    }
}
