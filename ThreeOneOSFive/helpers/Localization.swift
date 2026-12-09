import Combine
import SwiftUI

enum AppLanguage: String, CaseIterable, Identifiable {
    case english = "en"
    case vietnamese = "vi"
    case korean = "ko"

    var id: String { rawValue }
    var locale: Locale { Locale(identifier: rawValue) }

    var badgeCode: String {
        switch self {
        case .english: return "EN"
        case .vietnamese: return "VI"
        case .korean: return "KO"
        }
    }

    var displayName: String {
        switch self {
        case .english: return "English"
        case .vietnamese: return "Tiếng Việt"
        case .korean: return "한국어"
        }
    }

    var nativeSubtitle: String {
        switch self {
        case .english: return "English interface"
        case .vietnamese: return "Giao diện Tiếng Việt"
        case .korean: return "Korean (한국어)"
        }
    }

    func text(_ key: String) -> String {
        localizedBundle.localizedString(forKey: key, value: key, table: nil)
    }

    func text(_ key: String, _ arguments: CVarArg...) -> String {
        String(format: text(key), locale: locale, arguments: arguments)
    }

    /// Translates preset / mod package display names (both bundled and newly uploaded/imported)
    /// into the currently selected UI language while stripping redundant game prefixes.
    func localizedModName(_ rawName: String) -> String {
        var name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        for prefix in ["FFVN • ", "FFTH • ", "FFMAX • ", "FFM • "] {
            if name.hasPrefix(prefix) {
                name = String(name.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
                break
            }
        }
        guard !name.isEmpty else { return rawName }
        if self == .vietnamese {
            return name
        }

        let replacements: [(String, String)]
        switch self {
        case .korean:
            replacements = [
                ("BẦU TRỜI ĐÊM & BẢNG PHUCVN", "밤하늘 & PHUCVN 전광판"),
                ("BẦU TRỜI ĐÊM & BẢNG", "밤하늘 & 전광판"),
                ("BẦU TRỜI & BẢNG", "밤하늘 & 전광판"),
                ("BAU TROI & BANG", "밤하늘 & 전광판"),
                ("BẦU TRỜI ĐÊM", "밤하늘"),
                ("BẦU TRỜI", "하늘"),
                ("BAU TROI", "하늘"),
                ("CÂN CHECK R8 ANTENA", "R8 밸런스 체크 안테나"),
                ("CAN CHECK R8 ANTENA", "R8 밸런스 체크 안테나"),
                ("CÂN CHECK R8", "R8 밸런스 체크"),
                ("CAN CHECK R8", "R8 밸런스 체크"),
                ("CÂN CHECK", "밸런스 체크"),
                ("CAN CHECK", "밸런스 체크"),
                ("ĐỊNH VỊ QUẦN ÁO CHAMS", "의상 참스 ESP"),
                ("DINH VI QUAN AO CHAMS", "의상 참스 ESP"),
                ("ĐỊNH VỊ SÚNG KEO", "총기 & 글루월 ESP"),
                ("DINHVI SUNG KEO", "총기 & 글루월 ESP"),
                ("DINH VI SUNG KEO", "총기 & 글루월 ESP"),
                ("ĐỊNH VỊ SÚNG", "총기 ESP"),
                ("DINHVI SUNG", "총기 ESP"),
                ("ĐỊNH VỊ QUẦN ÁO", "의상 ESP"),
                ("DINHVI QUAN AO", "의상 ESP"),
                ("DINH VI QUAN AO", "의상 ESP"),
                ("CHAMS NHÂN VẬT", "캐릭터 참스"),
                ("CHAMS NHAN VAT", "캐릭터 참스"),
                ("ĐỊNH VỊ", "위치 ESP"),
                ("DINHVI", "위치 ESP"),
                ("DINH VI", "위치 ESP"),
                ("AIM HEAD ANTENA", "에임 헤드 안테나"),
                ("AIM HEAD", "에임 헤드"),
                ("AIM NECK ANTENA", "에임 넥 안테나"),
                ("AIM NECK", "에임 넥"),
                ("AIM DRAG 85% ANTENA", "에임 드래그 85% 안테나"),
                ("AIM DRAG ANTENA", "에임 드래그 안테나"),
                ("AIM DRAG 85%", "에임 드래그 85%"),
                ("AIM DRAG", "에임 드래그"),
                ("DRAG 85%", "드래그 85%"),
                ("AIM BODY", "에임 바디"),
                ("ANTENA ESP", "안테나 ESP"),
                ("ANTENA", "안테나"),
                ("CHAMS", "참스"),
                ("MODSKIN ALOK", "모드스킨 알록"),
                ("MODSKIN", "모드스킨"),
                ("NHÂN VẬT", "캐릭터"),
                ("QUẦN ÁO", "의상"),
                ("SÚNG KEO", "총기 & 글루월"),
                ("SÚNG", "총기"),
                ("BẢNG", "전광판"),
                ("GÓI MOD", "모드 팩"),
                ("MẶC ĐỊNH", "기본"),
                ("FREE FIRE THƯỜNG", "프리파이어 일반"),
            ]
        case .english:
            replacements = [
                ("BẦU TRỜI ĐÊM & BẢNG PHUCVN", "NIGHT SKY & PHUCVN BILLBOARDS"),
                ("BẦU TRỜI ĐÊM & BẢNG", "NIGHT SKY & BILLBOARDS"),
                ("BẦU TRỜI & BẢNG", "NIGHT SKY & BILLBOARDS"),
                ("BAU TROI & BANG", "NIGHT SKY & BILLBOARDS"),
                ("BẦU TRỜI ĐÊM", "NIGHT SKY"),
                ("BẦU TRỜI", "SKY"),
                ("BAU TROI", "SKY"),
                ("CÂN CHECK R8 ANTENA", "BALANCE CHECK R8 ANTENNA"),
                ("CAN CHECK R8 ANTENA", "BALANCE CHECK R8 ANTENNA"),
                ("CÂN CHECK R8", "BALANCE CHECK R8"),
                ("CAN CHECK R8", "BALANCE CHECK R8"),
                ("CÂN CHECK", "BALANCE CHECK"),
                ("CAN CHECK", "BALANCE CHECK"),
                ("ĐỊNH VỊ QUẦN ÁO CHAMS", "OUTFIT CHAMS ESP"),
                ("DINH VI QUAN AO CHAMS", "OUTFIT CHAMS ESP"),
                ("ĐỊNH VỊ SÚNG KEO", "WEAPON & GLOO ESP"),
                ("DINHVI SUNG KEO", "WEAPON & GLOO ESP"),
                ("DINH VI SUNG KEO", "WEAPON & GLOO ESP"),
                ("ĐỊNH VỊ SÚNG", "WEAPON ESP"),
                ("DINHVI SUNG", "WEAPON ESP"),
                ("ĐỊNH VỊ QUẦN ÁO", "OUTFIT ESP"),
                ("DINHVI QUAN AO", "OUTFIT ESP"),
                ("DINH VI QUAN AO", "OUTFIT ESP"),
                ("CHAMS NHÂN VẬT", "CHARACTER CHAMS"),
                ("CHAMS NHAN VAT", "CHARACTER CHAMS"),
                ("ĐỊNH VỊ", "ESP LOCATOR"),
                ("DINHVI", "ESP LOCATOR"),
                ("DINH VI", "ESP LOCATOR"),
                ("ANTENA", "ANTENNA"),
                ("NHÂN VẬT", "CHARACTER"),
                ("QUẦN ÁO", "OUTFIT"),
                ("SÚNG KEO", "WEAPON & GLOO"),
                ("SÚNG", "WEAPON"),
                ("BẢNG", "BILLBOARD"),
                ("GÓI MOD", "MOD PACK"),
                ("MẶC ĐỊNH", "DEFAULT"),
                ("FREE FIRE THƯỜNG", "FREE FIRE GLOBAL"),
            ]
        case .vietnamese:
            return name
        }

        var result = name
        for (source, target) in replacements {
            result = result.replacingOccurrences(
                of: source,
                with: target,
                options: [.caseInsensitive]
            )
        }
        return result
    }

    private var localizedBundle: Bundle {
        guard let path = Bundle.main.path(forResource: rawValue, ofType: "lproj"),
              let bundle = Bundle(path: path) else {
            return .main
        }
        return bundle
    }
}

@MainActor
final class LanguageSettingsStore: ObservableObject {
    private static let languageStorageKey = "app.selectedLanguage"

    @Published var language: AppLanguage

    init(userDefaults: UserDefaults = .standard) {
        if let raw = userDefaults.string(forKey: Self.languageStorageKey),
           let stored = AppLanguage(rawValue: raw) {
            self.language = stored
        } else {
            self.language = .vietnamese
        }
    }

    func select(_ newLanguage: AppLanguage) {
        language = newLanguage
        UserDefaults.standard.set(newLanguage.rawValue, forKey: Self.languageStorageKey)
    }
}

private struct AppLanguageEnvironmentKey: EnvironmentKey {
    static let defaultValue = AppLanguage.vietnamese
}

extension EnvironmentValues {
    var appLanguage: AppLanguage {
        get { self[AppLanguageEnvironmentKey.self] }
        set { self[AppLanguageEnvironmentKey.self] = newValue }
    }
}

extension ExploitStatus {
    func displayText(language: AppLanguage) -> String {
        switch self {
        case .notStarted:
            return language.text("status.not_attempted")
        case .success(let method):
            let localizedMethod = method == "Simulator preview"
                ? language.text("method.simulator_preview")
                : method
            return language.text("status.ok_via", localizedMethod)
        case .failed(let method, let code):
            return language.text("status.failed_via", method, code)
        case .unsupported(let message):
            return language.text("status.unsupported_reason", message)
        }
    }
}
