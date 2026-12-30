import AppIntents
import Foundation

@available(iOS 16.0, *)
struct ToggleFreezeIntent: AppIntent {
    static var title: LocalizedStringResource = "Bật/Tắt Freeze (FAKELAG)"
    static var description = IntentDescription("Bật hoặc tắt chế độ Freeze mà không thoát game.")
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult & ProvidesDialog {
        guard AppGroupConfig.isLicensed else {
            return .result(dialog: "Vui lòng đăng nhập Key trong FAKELAG PC trước.")
        }
        let next = !AppGroupConfig.isFreezeOn
        AppGroupConfig.isFreezeOn = next
        return .result(dialog: IntentDialog(next ? "Freeze: BẬT" : "Freeze: TẮT"))
    }
}

@available(iOS 16.0, *)
struct ToggleTelekillIntent: AppIntent {
    static var title: LocalizedStringResource = "Bật/Tắt Telekill (FAKELAG)"
    static var description = IntentDescription("Bật hoặc tắt chế độ Telekill mà không thoát game.")
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult & ProvidesDialog {
        guard AppGroupConfig.isLicensed else {
            return .result(dialog: "Vui lòng đăng nhập Key trong FAKELAG PC trước.")
        }
        let next = !AppGroupConfig.isTelekillOn
        AppGroupConfig.isTelekillOn = next
        return .result(dialog: IntentDialog(next ? "Telekill: BẬT" : "Telekill: TẮT"))
    }
}

@available(iOS 16.0, *)
struct ToggleGhostIntent: AppIntent {
    static var title: LocalizedStringResource = "Bật/Tắt Ghost (FAKELAG)"
    static var description = IntentDescription("Bật hoặc tắt chế độ Ghost mà không thoát game.")
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult & ProvidesDialog {
        guard AppGroupConfig.isLicensed else {
            return .result(dialog: "Vui lòng đăng nhập Key trong FAKELAG PC trước.")
        }
        let next = !AppGroupConfig.isGhostOn
        AppGroupConfig.isGhostOn = next
        return .result(dialog: IntentDialog(next ? "Ghost: BẬT" : "Ghost: TẮT"))
    }
}

@available(iOS 16.0, *)
struct DisableAllModesIntent: AppIntent {
    static var title: LocalizedStringResource = "Tắt hết FakeLag (Xả Đam)"
    static var description = IntentDescription("Tắt đồng thời Freeze, Telekill, Ghost để xả gói ngay.")
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult & ProvidesDialog {
        AppGroupConfig.disableAllModes()
        return .result(dialog: "Đã tắt toàn bộ chế độ FakeLag.")
    }
}

@available(iOS 16.0, *)
struct FakeLagShortcutsProvider: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: ToggleFreezeIntent(),
            phrases: ["Bật tắt Freeze trong \(.applicationName)"],
            shortTitle: "Freeze",
            systemImageName: "snowflake"
        )
        AppShortcut(
            intent: ToggleTelekillIntent(),
            phrases: ["Bật tắt Telekill trong \(.applicationName)"],
            shortTitle: "Telekill",
            systemImageName: "bolt.fill"
        )
        AppShortcut(
            intent: ToggleGhostIntent(),
            phrases: ["Bật tắt Ghost trong \(.applicationName)"],
            shortTitle: "Ghost",
            systemImageName: "eye.slash.fill"
        )
        AppShortcut(
            intent: DisableAllModesIntent(),
            phrases: ["Tắt hết \(.applicationName)"],
            shortTitle: "Tắt hết FakeLag",
            systemImageName: "xmark.circle.fill"
        )
    }
}
