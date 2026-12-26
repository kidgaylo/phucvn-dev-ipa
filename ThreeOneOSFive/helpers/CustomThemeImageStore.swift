import Foundation
import SwiftUI
import UIKit

/// Persists and publishes a customer-supplied background image applied across app screens and mod cards.
@MainActor
final class CustomThemeImageStore: ObservableObject {
    static let shared = CustomThemeImageStore()

    @Published private(set) var customImage: UIImage?
    @Published private(set) var isImporting = false
    @Published var errorMessage: String?

    private nonisolated static var storageURL: URL? {
        guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return nil
        }
        return base
            .appendingPathComponent("CustomTheme", isDirectory: true)
            .appendingPathComponent("custom_theme_background.jpg")
    }

    private init() {
        loadFromDisk()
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
                    self.customImage = image
                case .failure(let error):
                    self.errorMessage = error.localizedDescription
                }
            }
        }
    }

    func importImageURL(_ url: URL) {
        guard !isImporting else { return }
        isImporting = true
        errorMessage = nil
        DispatchQueue.global(qos: .userInitiated).async {
            let accessed = url.startAccessingSecurityScopedResource()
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

    func resetToDefault() {
        customImage = nil
        errorMessage = nil
        if let url = Self.storageURL {
            try? FileManager.default.removeItem(at: url)
        }
    }

    private func loadFromDisk() {
        guard let url = Self.storageURL,
              let data = try? Data(contentsOf: url),
              let image = UIImage(data: data) else {
            return
        }
        customImage = image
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
              let targetURL = storageURL else {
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
