import AVFoundation
import CoreImage
import CoreMedia
import Foundation
import QuartzCore
import SwiftUI
import UIKit
import VideoToolbox

/// Persists and publishes a customer-supplied background image or silent looping video
/// applied across app screens, plus poster artwork for mod cards.
@MainActor
final class CustomThemeImageStore: ObservableObject {
    static let shared = CustomThemeImageStore()

    @Published private(set) var customImage: UIImage?
    @Published private(set) var serverDefaultImage: UIImage?
    @Published private(set) var hasCustomVideo = false
    @Published private(set) var customVideoHasAudioTrack = false
    @Published private(set) var customVideoURL: URL?
    @Published private(set) var videoAudioPromptToken = 0
    @Published private(set) var isImporting = false
    @Published var errorMessage: String?

    private var avPlayer: AVPlayer?
    private var videoOutput: AVPlayerItemVideoOutput?
    private var endObserver: NSObjectProtocol?
    private var displayLink: CADisplayLink?
    private var videoOrientation: UIImage.Orientation = .up
    private var latestVideoFrame: UIImage?
    private var isSceneActive = true
    private let attachedVideoViews = NSHashTable<UIImageView>.weakObjects()

    private enum DefaultsKey {
        static let videoFilename = "phucvn_custom_theme_video_filename"
        static let videoHasAudio = "phucvn_custom_theme_video_has_audio"
        static let serverBgToken = "phucvn_server_default_bg_token"
    }

    private nonisolated static var customDirectoryURL: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first?
            .appendingPathComponent("CustomTheme", isDirectory: true)
    }

    private nonisolated static var imageStorageURL: URL? {
        customDirectoryURL?.appendingPathComponent("custom_theme_background.jpg")
    }

    private nonisolated static var serverImageStorageURL: URL? {
        customDirectoryURL?.appendingPathComponent("server_default_bg.jpg")
    }

    private var lastServerMetaCheckAt: Date = .distantPast
    private var isSyncingServerBg = false

    private nonisolated static let fallbackCIContext = CIContext(options: [.useSoftwareRenderer: false])

    private init() {
        loadFromDisk()
    }

    var hasCustomMedia: Bool {
        hasCustomVideo || customImage != nil
    }

    var effectiveDefaultImage: UIImage? {
        customImage ?? serverDefaultImage
    }

    func fetchServerDefaultThemeMeta(apiHost: String, force: Bool = false) {
        let now = Date()
        if !force && now.timeIntervalSince(lastServerMetaCheckAt) < 15 {
            return
        }
        lastServerMetaCheckAt = now
        let host = apiHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty,
              let metaURL = URL(string: "https://\(host)/app_theme.php?action=meta") else { return }

        Task.detached(priority: .utility) {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.timeoutIntervalForRequest = 8
            cfg.timeoutIntervalForResource = 12
            let session = URLSession(configuration: cfg)
            defer { session.finishTasksAndInvalidate() }
            do {
                let (data, response) = try await session.data(from: metaURL)
                guard let http = response as? HTTPURLResponse,
                      (200...299).contains(http.statusCode),
                      let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
                    return
                }
                let hasCustom = (dict["has_custom_bg"] as? Bool) ?? false
                let bgURL = (dict["bg_url"] as? String) ?? ""
                let bgSha = (dict["bg_sha256"] as? String) ?? ""
                await MainActor.run {
                    if hasCustom && !bgURL.isEmpty {
                        self.syncServerDefaultBackground(urlString: bgURL, sha256: bgSha)
                    } else {
                        self.clearServerDefaultBackground()
                    }
                }
            } catch {
                // Network error: keep existing cached serverDefaultImage untouched
            }
        }
    }

    func syncServerDefaultBackground(urlString: String?, sha256: String?) {
        let cleanURL = (urlString ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanSha = (sha256 ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !cleanURL.isEmpty,
              let url = URL(string: cleanURL),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http" else {
            return
        }

        let token = "\(cleanURL)|\(cleanSha)"
        let storedToken = UserDefaults.standard.string(forKey: DefaultsKey.serverBgToken) ?? ""
        if storedToken == token,
           let cachedURL = Self.serverImageStorageURL,
           FileManager.default.fileExists(atPath: cachedURL.path),
           serverDefaultImage != nil {
            return
        }
        guard !isSyncingServerBg else { return }
        isSyncingServerBg = true

        Task.detached(priority: .utility) {
            defer {
                Task { @MainActor in
                    self.isSyncingServerBg = false
                }
            }
            let cfg = URLSessionConfiguration.ephemeral
            cfg.timeoutIntervalForRequest = 12
            cfg.timeoutIntervalForResource = 25
            let session = URLSession(configuration: cfg)
            defer { session.finishTasksAndInvalidate() }
            do {
                let (rawData, response) = try await session.data(from: url)
                guard let http = response as? HTTPURLResponse,
                      (200...299).contains(http.statusCode),
                      !rawData.isEmpty,
                      rawData.count <= 16 * 1024 * 1024,
                      let decoded = UIImage(data: rawData) else {
                    return
                }
                let normalized = Self.downscaleAndNormalize(decoded, maxDimension: 1920)
                guard let jpegData = normalized.jpegData(compressionQuality: 0.90),
                      let targetURL = Self.serverImageStorageURL else {
                    return
                }
                try FileManager.default.createDirectory(
                    at: targetURL.deletingLastPathComponent(),
                    withIntermediateDirectories: true
                )
                try jpegData.write(to: targetURL, options: [.atomic])
                await MainActor.run {
                    UserDefaults.standard.set(token, forKey: DefaultsKey.serverBgToken)
                    self.serverDefaultImage = normalized
                    log("theme: synced default background from ServerKey")
                }
            } catch {
                // Keep existing cached image if download failed
            }
        }
    }

    func clearServerDefaultBackground() {
        UserDefaults.standard.removeObject(forKey: DefaultsKey.serverBgToken)
        if let url = Self.serverImageStorageURL {
            try? FileManager.default.removeItem(at: url)
        }
        if serverDefaultImage != nil {
            serverDefaultImage = nil
            log("theme: reverted ServerKey default background to built-in")
        }
    }

    func importImageData(_ data: Data) {
        guard !isImporting else { return }
        isImporting = true
        errorMessage = nil
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Self.processAndStoreImageData(data)
            DispatchQueue.main.async {
                self.isImporting = false
                switch result {
                case .success(let image):
                    self.clearStoredVideoOnly()
                    self.customImage = image
                case .failure(let error):
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    func importImageURL(_ url: URL, securityScoped: Bool = true) {
        guard !isImporting else { return }
        isImporting = true
        errorMessage = nil
        DispatchQueue.global(qos: .userInitiated).async {
            let accessed = securityScoped ? url.startAccessingSecurityScopedResource() : false
            defer {
                if accessed {
                    url.stopAccessingSecurityScopedResource()
                }
            }
            do {
                let data = try Data(contentsOf: url)
                let result = Self.processAndStoreImageData(data)
                DispatchQueue.main.async {
                    self.isImporting = false
                    switch result {
                    case .success(let image):
                        self.clearStoredVideoOnly()
                        self.customImage = image
                    case .failure(let error):
                        self.errorMessage = error.localizedDescription
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self.isImporting = false
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    func importVideoURL(
        _ url: URL,
        securityScoped: Bool = true,
        deleteSourceOnFinish: Bool = false
    ) {
        guard !isImporting else { return }
        isImporting = true
        errorMessage = nil

        Task.detached(priority: .userInitiated) {
            let accessed = securityScoped ? url.startAccessingSecurityScopedResource() : false
            defer {
                if accessed {
                    url.stopAccessingSecurityScopedResource()
                }
                if deleteSourceOnFinish {
                    try? FileManager.default.removeItem(at: url)
                }
            }

            let ext = Self.sanitizedVideoExtension(from: url.pathExtension)
            let tempCopyURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("video-import-\(UUID().uuidString).\(ext)")
            defer { try? FileManager.default.removeItem(at: tempCopyURL) }

            do {
                try FileManager.default.copyItem(at: url, to: tempCopyURL)
                let asset = AVURLAsset(url: tempCopyURL)
                let videoTracks = try await asset.loadTracks(withMediaType: .video)
                guard !videoTracks.isEmpty else {
                    throw NSError(
                        domain: "CustomThemeImageStore",
                        code: 10,
                        userInfo: [NSLocalizedDescriptionKey: "Tệp video không hợp lệ hoặc không có hình ảnh."]
                    )
                }

                let audioTracks = try await asset.loadTracks(withMediaType: .audio)
                let hasAudio = !audioTracks.isEmpty

                let generator = AVAssetImageGenerator(asset: asset)
                generator.appliesPreferredTrackTransform = true
                generator.maximumSize = CGSize(width: 1920, height: 1920)
                let sampleTimes = [CMTime(seconds: 0.25, preferredTimescale: 600), .zero]
                var cgPoster: CGImage?
                for t in sampleTimes {
                    if let cg = try? generator.copyCGImage(at: t, actualTime: nil) {
                        cgPoster = cg
                        break
                    }
                }
                guard let posterCG = cgPoster else {
                    throw NSError(
                        domain: "CustomThemeImageStore",
                        code: 11,
                        userInfo: [NSLocalizedDescriptionKey: "Không thể đọc khung hình từ video này."]
                    )
                }
                let rawPoster = UIImage(cgImage: posterCG)
                let poster = Self.downscaleAndNormalize(rawPoster, maxDimension: 1920)
                guard let posterData = poster.jpegData(compressionQuality: 0.90) else {
                    throw NSError(
                        domain: "CustomThemeImageStore",
                        code: 12,
                        userInfo: [NSLocalizedDescriptionKey: "Không thể lưu ảnh xem trước video."]
                    )
                }

                let targetFilename = "custom_theme_video.\(ext)"
                try await MainActor.run {
                    try self.installPreparedVideo(
                        fromTempURL: tempCopyURL,
                        filename: targetFilename,
                        poster: poster,
                        posterJPEGData: posterData,
                        hasAudio: hasAudio
                    )
                }
            } catch {
                await MainActor.run {
                    self.isImporting = false
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    func extractAudioFromCurrentBackgroundVideo() {
        guard let videoURL = customVideoURL else {
            errorMessage = "Hiện chưa có video nền nào để tách nhạc."
            return
        }
        BackgroundMusicPlayer.shared.extractAudioFromVideo(
            at: videoURL,
            securityScoped: false,
            deleteSourceOnFinish: false,
            displayName: nil
        )
    }

    func resetToDefault() {
        clearStoredVideoOnly()
        customImage = nil
        errorMessage = nil
        if let url = Self.imageStorageURL {
            try? FileManager.default.removeItem(at: url)
        }
    }

    func handleScenePhase(_ isActive: Bool) {
        isSceneActive = isActive
        guard hasCustomVideo else { return }
        if isActive {
            avPlayer?.play()
            updateDisplayLinkState()
        } else {
            avPlayer?.pause()
            displayLink?.isPaused = true
        }
    }

    func attachVideoHostView(_ imageView: UIImageView) {
        attachedVideoViews.add(imageView)
        if let frame = latestVideoFrame ?? customImage {
            imageView.image = frame
        }
        updateDisplayLinkState()
    }

    func detachVideoHostView(_ imageView: UIImageView) {
        attachedVideoViews.remove(imageView)
        updateDisplayLinkState()
    }

    private func installPreparedVideo(
        fromTempURL tempURL: URL,
        filename: String,
        poster: UIImage,
        posterJPEGData: Data,
        hasAudio: Bool
    ) throws {
        guard let dir = Self.customDirectoryURL,
              let posterURL = Self.imageStorageURL else {
            throw NSError(
                domain: "CustomThemeImageStore",
                code: 13,
                userInfo: [NSLocalizedDescriptionKey: "Không tìm thấy thư mục lưu giao diện."]
            )
        }

        stopVideoPlayback()
        Self.removeStoredVideoFiles()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        try posterJPEGData.write(to: posterURL, options: [.atomic])
        let destVideoURL = dir.appendingPathComponent(filename)
        if FileManager.default.fileExists(atPath: destVideoURL.path) {
            try FileManager.default.removeItem(at: destVideoURL)
        }
        try FileManager.default.moveItem(at: tempURL, to: destVideoURL)

        let defaults = UserDefaults.standard
        defaults.set(filename, forKey: DefaultsKey.videoFilename)
        defaults.set(hasAudio, forKey: DefaultsKey.videoHasAudio)

        customImage = poster
        latestVideoFrame = poster
        customVideoURL = destVideoURL
        customVideoHasAudioTrack = hasAudio
        hasCustomVideo = true
        isImporting = false
        errorMessage = nil

        startVideoPlayback(url: destVideoURL)
        if hasAudio {
            videoAudioPromptToken &+= 1
        }
        log("theme: installed custom video backdrop (\(filename), hasAudio=\(hasAudio))")
    }

    private func clearStoredVideoOnly() {
        stopVideoPlayback()
        Self.removeStoredVideoFiles()
        UserDefaults.standard.removeObject(forKey: DefaultsKey.videoFilename)
        UserDefaults.standard.removeObject(forKey: DefaultsKey.videoHasAudio)
        hasCustomVideo = false
        customVideoHasAudioTrack = false
        customVideoURL = nil
        latestVideoFrame = nil
    }

    private func loadFromDisk() {
        if let url = Self.imageStorageURL,
           let data = try? Data(contentsOf: url),
           let image = UIImage(data: data) {
            customImage = image
        }
        if let srvURL = Self.serverImageStorageURL,
           let srvData = try? Data(contentsOf: srvURL),
           let srvImage = UIImage(data: srvData) {
            serverDefaultImage = srvImage
        }

        let defaults = UserDefaults.standard
        if let videoFilename = defaults.string(forKey: DefaultsKey.videoFilename),
           let videoURL = Self.customDirectoryURL?.appendingPathComponent(videoFilename),
           FileManager.default.fileExists(atPath: videoURL.path) {
            customVideoURL = videoURL
            customVideoHasAudioTrack = defaults.bool(forKey: DefaultsKey.videoHasAudio)
            hasCustomVideo = true
            latestVideoFrame = customImage
            startVideoPlayback(url: videoURL)
        }
    }

    private func startVideoPlayback(url: URL) {
        stopVideoPlayback()

        let asset = AVURLAsset(url: url)
        Task {
            let track = try? await asset.loadTracks(withMediaType: .video).first
            let preferred: CGAffineTransform
            if #available(iOS 16.0, *), let track {
                preferred = (try? await track.load(.preferredTransform)) ?? track.preferredTransform
            } else {
                preferred = track?.preferredTransform ?? .identity
            }
            let orientation = Self.uiImageOrientation(from: preferred)
            await MainActor.run {
                guard self.customVideoURL == url else { return }
                self.videoOrientation = orientation
            }
        }

        let item = AVPlayerItem(asset: asset)
        item.preferredMaximumResolution = CGSize(width: 1920, height: 1920)
        let output = AVPlayerItemVideoOutput(pixelBufferAttributes: [
            kCVPixelBufferPixelFormatTypeKey as String: Int(kCVPixelFormatType_32BGRA)
        ])
        item.add(output)

        let player = AVPlayer(playerItem: item)
        player.isMuted = true
        player.actionAtItemEnd = .none
        player.allowsExternalPlayback = false
        player.audiovisualBackgroundPlaybackPolicy = .pauses

        endObserver = NotificationCenter.default.addObserver(
            forName: .AVPlayerItemDidPlayToEndTime,
            object: item,
            queue: .main
        ) { [weak player] _ in
            guard let player else { return }
            player.seek(to: .zero, toleranceBefore: .zero, toleranceAfter: .zero) { _ in
                Task { @MainActor in
                    guard CustomThemeImageStore.shared.isSceneActive else { return }
                    player.play()
                }
            }
        }

        self.videoOutput = output
        self.avPlayer = player

        if isSceneActive {
            player.play()
        }
        setupDisplayLinkIfNeeded()
        updateDisplayLinkState()
    }

    private func stopVideoPlayback() {
        if let endObserver {
            NotificationCenter.default.removeObserver(endObserver)
            self.endObserver = nil
        }
        displayLink?.invalidate()
        displayLink = nil
        avPlayer?.pause()
        avPlayer?.replaceCurrentItem(with: nil)
        avPlayer = nil
        videoOutput = nil
        latestVideoFrame = nil
    }

    private func setupDisplayLinkIfNeeded() {
        guard displayLink == nil else { return }
        let link = CADisplayLink(target: DisplayLinkProxy { [weak self] in
            Task { @MainActor in
                self?.pumpVideoFrame()
            }
        }, selector: #selector(DisplayLinkProxy.step))
        link.preferredFrameRateRange = CAFrameRateRange(minimum: 15, maximum: 30, preferred: 30)
        link.add(to: .main, forMode: .common)
        link.isPaused = true
        displayLink = link
    }

    private func updateDisplayLinkState() {
        let hasActiveHost = attachedVideoViews.allObjects.contains { $0.window != nil }
        displayLink?.isPaused = !(hasCustomVideo && isSceneActive && hasActiveHost && avPlayer != nil)
    }

    private func pumpVideoFrame() {
        guard hasCustomVideo, isSceneActive, let output = videoOutput else { return }
        let itemTime = output.itemTime(forHostTime: CACurrentMediaTime())
        guard itemTime.isValid, output.hasNewPixelBuffer(forItemTime: itemTime) else { return }
        guard let pixelBuffer = output.copyPixelBuffer(forItemTime: itemTime, itemTimeForDisplay: nil) else { return }

        var cgImage: CGImage?
        let vtStatus = VTCreateCGImageFromCVPixelBuffer(pixelBuffer, options: nil, imageOut: &cgImage)
        if vtStatus != noErr || cgImage == nil {
            let ci = CIImage(cvPixelBuffer: pixelBuffer)
            cgImage = Self.fallbackCIContext.createCGImage(ci, from: ci.extent)
        }
        guard let cgImage else { return }

        let frame = UIImage(cgImage: cgImage, scale: 1, orientation: videoOrientation)
        latestVideoFrame = frame

        for hostView in attachedVideoViews.allObjects where hostView.window != nil {
            hostView.image = frame
        }
    }

    private nonisolated static func removeStoredVideoFiles() {
        guard let dir = customDirectoryURL,
              let entries = try? FileManager.default.contentsOfDirectory(
                at: dir,
                includingPropertiesForKeys: nil
              ) else {
            return
        }
        for entry in entries where entry.lastPathComponent.hasPrefix("custom_theme_video.") {
            try? FileManager.default.removeItem(at: entry)
        }
    }

    private nonisolated static func sanitizedVideoExtension(from rawExt: String) -> String {
        let lower = rawExt.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let allowed = Set(["mp4", "mov", "m4v", "3gp"])
        return allowed.contains(lower) ? lower : "mp4"
    }

    private nonisolated static func uiImageOrientation(from transform: CGAffineTransform) -> UIImage.Orientation {
        let det = transform.a * transform.d - transform.b * transform.c
        let mirrored = det < 0
        let angle = atan2(transform.b, transform.a)
        let pi = Double.pi

        if abs(angle) < 0.25 {
            return mirrored ? .upMirrored : .up
        }
        if abs(angle - pi / 2) < 0.25 {
            return mirrored ? .rightMirrored : .right
        }
        if abs(angle + pi / 2) < 0.25 {
            return mirrored ? .leftMirrored : .left
        }
        if abs(abs(angle) - pi) < 0.25 {
            return mirrored ? .downMirrored : .down
        }
        return .up
    }

    private nonisolated static func processAndStoreImageData(_ rawData: Data) -> Result<UIImage, Error> {
        guard let decoded = UIImage(data: rawData) else {
            return .failure(NSError(
                domain: "CustomThemeImageStore",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Tệp ảnh không hợp lệ hoặc bị hỏng."]
            ))
        }

        let normalized = downscaleAndNormalize(decoded, maxDimension: 1920)
        guard let jpegData = normalized.jpegData(compressionQuality: 0.90),
              let targetURL = imageStorageURL else {
            return .failure(NSError(
                domain: "CustomThemeImageStore",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Không thể lưu ảnh giao diện."]
            ))
        }

        do {
            try FileManager.default.createDirectory(
                at: targetURL.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            try jpegData.write(to: targetURL, options: [.atomic])
            return .success(normalized)
        } catch {
            return .failure(error)
        }
    }

    private nonisolated static func downscaleAndNormalize(_ image: UIImage, maxDimension: CGFloat) -> UIImage {
        let size = image.size
        guard size.width > 0, size.height > 0 else { return image }
        let longest = max(size.width, size.height)
        let scale = longest > maxDimension ? (maxDimension / longest) : 1
        let targetSize = CGSize(
            width: max(1, floor(size.width * scale)),
            height: max(1, floor(size.height * scale))
        )
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        let renderer = UIGraphicsImageRenderer(size: targetSize, format: format)
        return renderer.image { _ in
            image.draw(in: CGRect(origin: .zero, size: targetSize))
        }
    }
}

private final class DisplayLinkProxy: NSObject {
    private let handler: () -> Void

    init(handler: @escaping () -> Void) {
        self.handler = handler
        super.init()
    }

    @objc func step() {
        handler()
    }
}

/// Lightweight UIImageView host fed by CustomThemeImageStore's single shared silent video decoder.
struct ThemeVideoBackdropView: UIViewRepresentable {
    func makeUIView(context: Context) -> ThemeVideoHostImageView {
        let view = ThemeVideoHostImageView()
        view.contentMode = .scaleAspectFill
        view.clipsToBounds = true
        view.backgroundColor = .clear
        view.setContentHuggingPriority(.defaultLow, for: .horizontal)
        view.setContentHuggingPriority(.defaultLow, for: .vertical)
        view.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        view.setContentCompressionResistancePriority(.defaultLow, for: .vertical)
        return view
    }

    func updateUIView(_ uiView: ThemeVideoHostImageView, context: Context) {}

    final class ThemeVideoHostImageView: UIImageView {
        override var intrinsicContentSize: CGSize {
            CGSize(width: UIView.noIntrinsicMetric, height: UIView.noIntrinsicMetric)
        }

        override func didMoveToWindow() {
            super.didMoveToWindow()
            let hasWindow = (window != nil)
            Task { @MainActor in
                if hasWindow {
                    CustomThemeImageStore.shared.attachVideoHostView(self)
                } else {
                    CustomThemeImageStore.shared.detachVideoHostView(self)
                }
            }
        }
    }
}
