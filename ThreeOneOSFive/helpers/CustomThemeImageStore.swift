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
    @Published private(set) var customAvatarImage: UIImage?
    @Published private(set) var customAppName: String?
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
        static let customAppName = "phucvn_custom_app_display_name"
    }

    private nonisolated static var customDirectoryURL: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first?
            .appendingPathComponent("CustomTheme", isDirectory: true)
    }

    private nonisolated static var imageStorageURL: URL? {
        customDirectoryURL?.appendingPathComponent("custom_theme_background.jpg")
    }

    private nonisolated static var avatarStorageURL: URL? {
        customDirectoryURL?.appendingPathComponent("custom_app_avatar.jpg")
    }

    private nonisolated static let fallbackCIContext = CIContext(options: [.useSoftwareRenderer: false])

    private init() {
        loadFromDisk()
    }

    var hasCustomMedia: Bool {
        hasCustomVideo || customImage != nil
    }

    var hasCustomBranding: Bool {
        customAvatarImage != nil || customAppName != nil
    }

    var displayAppName: String {
        if let name = customAppName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty {
            return name
        }
        return AppBrand.name
    }

    func importImageData(_ data: Data) {
        importImageData(data, targetURL: Self.imageStorageURL, maxDimension: 1920) { image in
            self.clearStoredVideoOnly()
            self.customImage = image
        }
    }

    func importImageURL(_ url: URL, securityScoped: Bool = true) {
        importImageURL(url, securityScoped: securityScoped, targetURL: Self.imageStorageURL, maxDimension: 1920) { image in
            self.clearStoredVideoOnly()
            self.customImage = image
        }
    }

    func importAvatarData(_ data: Data) {
        importImageData(data, targetURL: Self.avatarStorageURL, maxDimension: 512) { image in
            self.customAvatarImage = image
        }
    }

    func importAvatarURL(_ url: URL, securityScoped: Bool = true) {
        importImageURL(url, securityScoped: securityScoped, targetURL: Self.avatarStorageURL, maxDimension: 512) { image in
            self.customAvatarImage = image
        }
    }

    func setCustomAppName(_ rawName: String) {
        let trimmed = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        let limited = trimmed.count > 40 ? String(trimmed.prefix(40)) : trimmed
        if limited.isEmpty {
            customAppName = nil
            UserDefaults.standard.removeObject(forKey: DefaultsKey.customAppName)
        } else {
            customAppName = limited
            UserDefaults.standard.set(limited, forKey: DefaultsKey.customAppName)
        }
    }

    func resetBrandingToDefault() {
        customAvatarImage = nil
        customAppName = nil
        errorMessage = nil
        UserDefaults.standard.removeObject(forKey: DefaultsKey.customAppName)
        if let url = Self.avatarStorageURL {
            try? FileManager.default.removeItem(at: url)
        }
    }

    private func importImageData(
        _ data: Data,
        targetURL: URL?,
        maxDimension: CGFloat,
        onSuccess: @escaping @MainActor (UIImage) -> Void
    ) {
        guard !isImporting else { return }
        isImporting = true
        errorMessage = nil
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Self.processAndStoreImageData(data, targetURL: targetURL, maxDimension: maxDimension)
            DispatchQueue.main.async {
                self.isImporting = false
                switch result {
                case .success(let image):
                    onSuccess(image)
                case .failure(let error):
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    private func importImageURL(
        _ url: URL,
        securityScoped: Bool,
        targetURL: URL?,
        maxDimension: CGFloat,
        onSuccess: @escaping @MainActor (UIImage) -> Void
    ) {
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
                let result = Self.processAndStoreImageData(data, targetURL: targetURL, maxDimension: maxDimension)
                DispatchQueue.main.async {
                    self.isImporting = false
                    switch result {
                    case .success(let image):
                        onSuccess(image)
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
        if let avatarURL = Self.avatarStorageURL,
           let avatarData = try? Data(contentsOf: avatarURL),
           let avatar = UIImage(data: avatarData) {
            customAvatarImage = avatar
        }

        let defaults = UserDefaults.standard
        if let savedName = defaults.string(forKey: DefaultsKey.customAppName)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !savedName.isEmpty {
            customAppName = savedName
        }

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

    private nonisolated static func processAndStoreImageData(
        _ rawData: Data,
        targetURL: URL?,
        maxDimension: CGFloat
    ) -> Result<UIImage, Error> {
        guard let decoded = UIImage(data: rawData) else {
            return .failure(NSError(
                domain: "CustomThemeImageStore",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Tệp ảnh không hợp lệ hoặc bị hỏng."]
            ))
        }

        let normalized = downscaleAndNormalize(decoded, maxDimension: maxDimension)
        guard let jpegData = normalized.jpegData(compressionQuality: 0.90),
              let targetURL else {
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
