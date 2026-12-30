import AVFoundation
import Combine
import Foundation

enum BackgroundAudioSourceKind: String {
    case bundled
    case extractedFromVideo
    case customAudioFile
}

/// Manages app background music playback, supporting toggle on/off, bundled pro_nhac.mp3,
/// imported MP3/audio files, and audio tracks extracted from user videos.
@MainActor
final class BackgroundMusicPlayer: ObservableObject {
    static let shared = BackgroundMusicPlayer()

    @Published private(set) var isMusicEnabled: Bool
    @Published private(set) var sourceKind: BackgroundAudioSourceKind
    @Published private(set) var customDisplayName: String?
    @Published private(set) var isProcessing = false
    @Published var errorMessage: String?

    private var player: AVAudioPlayer?
    private var hasConfiguredSession = false
    private var storedFilename: String?
    private var isSceneActive = true

    private enum DefaultsKey {
        static let enabled = "phucvn_bg_music_enabled"
        static let source = "phucvn_bg_music_source"
        static let filename = "phucvn_bg_music_filename"
        static let label = "phucvn_bg_music_label"
    }

    private nonisolated static var customDirectoryURL: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first?
            .appendingPathComponent("CustomTheme", isDirectory: true)
    }

    private init() {
        let defaults = UserDefaults.standard
        let savedEnabled = defaults.object(forKey: DefaultsKey.enabled) as? Bool ?? true
        let savedSource = BackgroundAudioSourceKind(
            rawValue: defaults.string(forKey: DefaultsKey.source) ?? ""
        ) ?? .bundled
        let savedFilename = defaults.string(forKey: DefaultsKey.filename)
        let savedLabel = defaults.string(forKey: DefaultsKey.label)

        if savedSource != .bundled,
           let savedFilename,
           let fileURL = Self.customDirectoryURL?.appendingPathComponent(savedFilename),
           FileManager.default.fileExists(atPath: fileURL.path) {
            self.sourceKind = savedSource
            self.storedFilename = savedFilename
            self.customDisplayName = savedLabel
        } else {
            self.sourceKind = .bundled
            self.storedFilename = nil
            self.customDisplayName = nil
        }
        self.isMusicEnabled = savedEnabled
    }

    var hasCustomAudio: Bool {
        sourceKind != .bundled && storedFilename != nil
    }

    func toggleMusic() {
        setMusicEnabled(!isMusicEnabled)
    }

    func setMusicEnabled(_ enabled: Bool) {
        isMusicEnabled = enabled
        UserDefaults.standard.set(enabled, forKey: DefaultsKey.enabled)
        if enabled {
            if isSceneActive {
                playIfNeeded()
            }
        } else {
            player?.pause()
            log("audio: background music muted by user")
        }
    }

    func playIfNeeded() {
        guard isMusicEnabled else {
            player?.pause()
            return
        }
        guard isSceneActive else { return }

        configureAudioSessionIfNeeded()
        if let player {
            if !player.isPlaying {
                player.play()
            }
            return
        }

        let targetURL: URL?
        let logName: String
        if let storedFilename,
           sourceKind != .bundled,
           let customURL = Self.customDirectoryURL?.appendingPathComponent(storedFilename),
           FileManager.default.fileExists(atPath: customURL.path) {
            targetURL = customURL
            logName = customDisplayName ?? storedFilename
        } else {
            targetURL = Bundle.main.url(forResource: "pro_nhac", withExtension: "mp3")
            logName = "pro_nhac.mp3"
        }

        guard let url = targetURL else {
            log("audio: \(logName) missing")
            return
        }

        do {
            let audioPlayer = try AVAudioPlayer(contentsOf: url)
            audioPlayer.numberOfLoops = -1
            audioPlayer.volume = 0.7
            audioPlayer.prepareToPlay()
            audioPlayer.play()
            self.player = audioPlayer
            log("audio: started \(logName) loop")
        } catch {
            log("audio: failed to start \(logName): \(error.localizedDescription)")
            if sourceKind != .bundled {
                resetToDefaultMusic()
            }
        }
    }

    func handleScenePhase(_ isActive: Bool) {
        isSceneActive = isActive
        if isActive {
            playIfNeeded()
        } else if let player, player.isPlaying {
            player.pause()
        }
    }

    func importAudioFile(from url: URL, securityScoped: Bool = true) {
        guard !isProcessing else { return }
        isProcessing = true
        errorMessage = nil

        Task.detached(priority: .userInitiated) {
            let accessed = securityScoped ? url.startAccessingSecurityScopedResource() : false
            defer {
                if accessed {
                    url.stopAccessingSecurityScopedResource()
                }
            }

            do {
                let ext = Self.sanitizedAudioExtension(from: url.pathExtension)
                let tempURL = FileManager.default.temporaryDirectory
                    .appendingPathComponent("audio-import-\(UUID().uuidString).\(ext)")
                defer { try? FileManager.default.removeItem(at: tempURL) }

                let data = try Data(contentsOf: url)
                try data.write(to: tempURL, options: [.atomic])

                // Verify AVAudioPlayer can decode the file before persisting it.
                _ = try AVAudioPlayer(contentsOf: tempURL)

                let filename = "custom_bg_audio.\(ext)"
                let label = url.lastPathComponent
                try await MainActor.run {
                    try self.installPreparedAudio(
                        fromTempURL: tempURL,
                        filename: filename,
                        source: .customAudioFile,
                        label: label
                    )
                }
            } catch {
                await MainActor.run {
                    self.isProcessing = false
                    self.errorMessage = "Không thể mở file nhạc này (\(error.localizedDescription)). Hãy thử tệp MP3 / M4A / WAV hợp lệ."
                }
            }
        }
    }

    func extractAudioFromVideo(
        at videoURL: URL,
        securityScoped: Bool = false,
        deleteSourceOnFinish: Bool = false,
        displayName: String? = nil
    ) {
        guard !isProcessing else { return }
        isProcessing = true
        errorMessage = nil

        Task.detached(priority: .userInitiated) {
            let accessed = securityScoped ? videoURL.startAccessingSecurityScopedResource() : false
            defer {
                if accessed {
                    videoURL.stopAccessingSecurityScopedResource()
                }
                if deleteSourceOnFinish {
                    try? FileManager.default.removeItem(at: videoURL)
                }
            }

            let tempOutURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("extracted-audio-\(UUID().uuidString).m4a")
            defer { try? FileManager.default.removeItem(at: tempOutURL) }

            do {
                try await Self.exportAudioTrack(from: videoURL, to: tempOutURL)
                _ = try AVAudioPlayer(contentsOf: tempOutURL)

                let label = (displayName?.isEmpty == false)
                    ? displayName
                    : (videoURL.deletingPathExtension().lastPathComponent.isEmpty ? nil : videoURL.lastPathComponent)

                try await MainActor.run {
                    try self.installPreparedAudio(
                        fromTempURL: tempOutURL,
                        filename: "custom_bg_audio.m4a",
                        source: .extractedFromVideo,
                        label: label
                    )
                }
            } catch {
                await MainActor.run {
                    self.isProcessing = false
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    func resetToDefaultMusic() {
        player?.stop()
        player = nil
        Self.removeExistingCustomAudioFiles()

        sourceKind = .bundled
        storedFilename = nil
        customDisplayName = nil
        errorMessage = nil

        let defaults = UserDefaults.standard
        defaults.set(BackgroundAudioSourceKind.bundled.rawValue, forKey: DefaultsKey.source)
        defaults.removeObject(forKey: DefaultsKey.filename)
        defaults.removeObject(forKey: DefaultsKey.label)

        if isMusicEnabled {
            playIfNeeded()
        }
    }

    private func installPreparedAudio(
        fromTempURL tempURL: URL,
        filename: String,
        source: BackgroundAudioSourceKind,
        label: String?
    ) throws {
        guard let dir = Self.customDirectoryURL else {
            throw NSError(
                domain: "BackgroundMusicPlayer",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Không tìm thấy thư mục lưu nhạc nền."]
            )
        }

        player?.stop()
        player = nil
        Self.removeExistingCustomAudioFiles()

        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let destURL = dir.appendingPathComponent(filename)
        if FileManager.default.fileExists(atPath: destURL.path) {
            try FileManager.default.removeItem(at: destURL)
        }
        try FileManager.default.moveItem(at: tempURL, to: destURL)

        storedFilename = filename
        sourceKind = source
        customDisplayName = label
        isMusicEnabled = true
        isProcessing = false
        errorMessage = nil

        let defaults = UserDefaults.standard
        defaults.set(true, forKey: DefaultsKey.enabled)
        defaults.set(source.rawValue, forKey: DefaultsKey.source)
        defaults.set(filename, forKey: DefaultsKey.filename)
        if let label {
            defaults.set(label, forKey: DefaultsKey.label)
        } else {
            defaults.removeObject(forKey: DefaultsKey.label)
        }

        playIfNeeded()
        log("audio: activated custom music (\(source.rawValue)): \(filename)")
    }

    private nonisolated static func removeExistingCustomAudioFiles() {
        guard let dir = customDirectoryURL,
              let entries = try? FileManager.default.contentsOfDirectory(
                at: dir,
                includingPropertiesForKeys: nil
              ) else {
            return
        }
        for entry in entries where entry.lastPathComponent.hasPrefix("custom_bg_audio.") {
            try? FileManager.default.removeItem(at: entry)
        }
    }

    private nonisolated static func sanitizedAudioExtension(from rawExt: String) -> String {
        let lower = rawExt.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let allowed = Set(["mp3", "m4a", "aac", "wav", "caf", "aiff", "aif", "flac"])
        return allowed.contains(lower) ? lower : "mp3"
    }

    private nonisolated static func exportAudioTrack(from videoURL: URL, to destinationURL: URL) async throws {
        let asset = AVURLAsset(url: videoURL)
        let audioTracks = try await asset.loadTracks(withMediaType: .audio)
        guard !audioTracks.isEmpty else {
            throw NSError(
                domain: "BackgroundMusicPlayer",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Video này không có rãnh âm thanh để tách nhạc."]
            )
        }

        guard let exportSession = AVAssetExportSession(asset: asset, presetName: AVAssetExportPresetAppleM4A) else {
            throw NSError(
                domain: "BackgroundMusicPlayer",
                code: 3,
                userInfo: [NSLocalizedDescriptionKey: "Không thể khởi tạo bộ tách âm thanh cho video này."]
            )
        }

        if FileManager.default.fileExists(atPath: destinationURL.path) {
            try? FileManager.default.removeItem(at: destinationURL)
        }
        exportSession.outputURL = destinationURL
        exportSession.outputFileType = .m4a
        exportSession.shouldOptimizeForNetworkUse = false

        final class ExportSessionBox: @unchecked Sendable {
            let session: AVAssetExportSession
            init(_ session: AVAssetExportSession) { self.session = session }
        }
        let box = ExportSessionBox(exportSession)

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            box.session.exportAsynchronously {
                switch box.session.status {
                case .completed:
                    continuation.resume()
                case .cancelled:
                    continuation.resume(throwing: NSError(
                        domain: "BackgroundMusicPlayer",
                        code: 4,
                        userInfo: [NSLocalizedDescriptionKey: "Quá trình tách nhạc đã bị hủy."]
                    ))
                default:
                    let msg = box.session.error?.localizedDescription ?? "Không thể tách âm thanh từ video này."
                    continuation.resume(throwing: NSError(
                        domain: "BackgroundMusicPlayer",
                        code: 5,
                        userInfo: [NSLocalizedDescriptionKey: msg]
                    ))
                }
            }
        }
    }

    private func configureAudioSessionIfNeeded() {
        guard !hasConfiguredSession else { return }
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)
            hasConfiguredSession = true
        } catch {
            log("audio: AVAudioSession error: \(error.localizedDescription)")
        }
    }
}
