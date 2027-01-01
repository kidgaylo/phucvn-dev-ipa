import SwiftUI
import UIKit

struct FakeLagView: View {
    @EnvironmentObject private var keyAuthManager: KeyAuthManager
    @ObservedObject private var controller = FakeLagController.shared
    @Environment(\.openURL) private var openURL
    @State private var copiedHwid = false
    @State private var copiedShortcutId: String?
    @State private var copiedLanUrl = false
    @State private var isSyncingOta = false
    @State private var otaButtonStatus: String = ""

    private let accentGreen = Color(red: 56 / 255, green: 239 / 255, blue: 125 / 255)

    private var isAppUnlocked: Bool {
        if case .unlocked(let ticket) = keyAuthManager.phase {
            return SecCoreBridge.shared.isActiveTicketValid(ticket)
        }
        return false
    }

    var body: some View {
        ScrollView(showsIndicators: false) {
            VStack(spacing: 16) {
                headerView
                hwidPill

                if controller.isLicensed && isAppUnlocked {
                    dashboardSection
                } else {
                    sharedKeyLockedSection
                }
            }
            .padding(20)
            .background(
                RoundedRectangle(cornerRadius: 20, style: .continuous)
                    .fill(Color(red: 20 / 255, green: 22 / 255, blue: 28 / 255).opacity(0.88))
                    .overlay(
                        RoundedRectangle(cornerRadius: 20, style: .continuous)
                            .stroke(Color.white.opacity(0.14), lineWidth: 1)
                    )
            )
            .padding(.horizontal, 18)
            .padding(.top, 16)
            .padding(.bottom, 96)
        }
        .background { AppPageBackground() }
        .navigationTitle("FAKELAG")
        .navigationBarTitleDisplayMode(.inline)
        .appNavigationBarBackground(AppTheme.pageBackground.opacity(0.94))
        .onAppear {
            syncAppLicenseState()
        }
        .onChange(of: keyAuthManager.phase) { _ in
            syncAppLicenseState()
        }
        .onChange(of: keyAuthManager.licenseExpiresAt) { _ in
            syncAppLicenseState()
        }
    }

    private func syncAppLicenseState() {
        controller.syncWithMainAppSession(
            isUnlocked: isAppUnlocked,
            licenseInfo: keyAuthManager.licenseInfo,
            expiresAt: keyAuthManager.licenseExpiresAt
        )
    }

    private var headerView: some View {
        HStack(spacing: 12) {
            AppLogo(size: 44)

            VStack(alignment: .leading, spacing: 2) {
                Text("FAKELAG • EVEREST TECH")
                    .font(.system(size: 18, weight: .bold))
                    .foregroundColor(.white)
                Text("Dùng chung Key bản quyền EVEREST TECH • v\(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "2.0")")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundColor(Color(white: 0.68))
            }
            Spacer()
        }
    }

    private var hwidPill: some View {
        Button {
            UIPasteboard.general.string = controller.hwid
            copiedHwid = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                copiedHwid = false
            }
        } label: {
            HStack {
                Text(copiedHwid ? "Đã copy HWID!" : "HWID: \(controller.hwid)")
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .foregroundColor(copiedHwid ? accentGreen : Color(white: 0.80))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                Image(systemName: copiedHwid ? "checkmark" : "doc.on.doc")
                    .font(.system(size: 11))
                    .foregroundColor(accentGreen)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(Color.black.opacity(0.45))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
    }

    private var sharedKeyLockedSection: some View {
        VStack(spacing: 12) {
            Image(systemName: "key.fill")
                .font(.system(size: 28, weight: .bold))
                .foregroundColor(.yellow)

            Text("FakeLag sử dụng chung Key của ứng dụng EVEREST TECH")
                .font(.system(size: 14, weight: .bold))
                .foregroundColor(.white)
                .multilineTextAlignment(.center)

            Text("Không cần nhập Key riêng hay kết nối ServerKey khác. Hãy quay lại kích hoạt Key chính của app để mở khóa FakeLag.")
                .font(.system(size: 12))
                .foregroundColor(Color(white: 0.72))
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(16)
        .background(Color.black.opacity(0.42))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var dashboardSection: some View {
        VStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                Text(controller.expiryText)
                    .font(.system(size: 13, weight: .bold))
                    .foregroundColor(controller.expiryIsError ? .red : accentGreen)
                Text(controller.tunnelStatusText)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(controller.isTunnelConnected ? accentGreen : Color.yellow)
                HStack(spacing: 8) {
                    Text("Cơ chế FakeLag OTA: v\(controller.otaConfigVersion) • \(ExtDiagLog.resolvedAppGroup() != nil ? "App Group" : "App ID")")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(Color(white: 0.72))
                    Spacer()
                    Button {
                        guard !isSyncingOta else { return }
                        isSyncingOta = true
                        otaButtonStatus = ""
                        let prevVer = controller.otaConfigVersion
                        Task {
                            await keyAuthManager.refreshCatalogNow()
                            controller.syncStatesFromAppGroup()
                            controller.pushStateViaSession()
                            isSyncingOta = false
                            if controller.otaConfigVersion != prevVer || keyAuthManager.fakeLagOtaNotice != nil {
                                otaButtonStatus = "Đã nạp OTA v\(controller.otaConfigVersion)"
                            } else {
                                otaButtonStatus = "Đang ở bản mới nhất"
                            }
                            DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) {
                                otaButtonStatus = ""
                            }
                        }
                    } label: {
                        HStack(spacing: 4) {
                            if isSyncingOta {
                                ProgressView()
                                    .scaleEffect(0.65)
                                    .tint(.black)
                            }
                            Text(isSyncingOta ? "Đang tải..." : (otaButtonStatus.isEmpty ? "Load logic mới" : otaButtonStatus))
                                .font(.system(size: 10.5, weight: .bold))
                                .foregroundColor(.black)
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(accentGreen)
                        .clipShape(Capsule())
                    }
                }
                Text(activeModesSummary)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(hasAnyMode ? accentGreen : Color(white: 0.78))
                if !controller.diagSummary.isEmpty {
                    Text(controller.diagSummary)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(Color(white: 0.72))
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12)
            .background(Color.black.opacity(0.42))
            .clipShape(RoundedRectangle(cornerRadius: 10))

            Button {
                controller.toggleTunnel()
            } label: {
                Text(controller.isTunnelConnected ? "TẮT VPN ĐỆM GÓI" : "BẬT VPN ĐỆM GÓI")
                    .font(.system(size: 14, weight: .bold))
                    .foregroundColor(controller.isTunnelConnected ? .white : .black)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(controller.isTunnelConnected ? Color.red.opacity(0.85) : accentGreen)
                    .clipShape(RoundedRectangle(cornerRadius: 10))
            }

            Button {
                controller.runTunnelDiagnosticCheck()
            } label: {
                Text("KIỂM TRA KẾT NỐI VPN & GHI LOG")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundColor(accentGreen)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 9)
                    .background(Color.white.opacity(0.08))
                    .clipShape(RoundedRectangle(cornerRadius: 9))
            }

            HStack(spacing: 8) {
                modePill(title: "FREEZE", active: controller.isFreezeOn) {
                    controller.toggleFreeze()
                }
                modePill(title: "TELEKILL", active: controller.isTelekillOn) {
                    controller.toggleTelekill()
                }
                modePill(title: "GHOST", active: controller.isGhostOn) {
                    controller.toggleGhost()
                }
            }

            if hasAnyMode {
                Button {
                    controller.disableAllModes()
                } label: {
                    Text("TẮT TẤT CẢ (XẢ ĐAM)")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundColor(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(Color.orange.opacity(0.85))
                        .clipShape(RoundedRectangle(cornerRadius: 9))
                }
            }

            buttonMappingCard
            lanRemoteCard
            shortcutsSetupCard
        }
    }

    private var lanRemoteCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Toggle(isOn: Binding(
                get: { controller.lanRemoteEnabled },
                set: { controller.setLanRemoteEnabled($0) }
            )) {
                Text("Soi & Bật/Tắt Từ Máy Khác (Chung Wi-Fi)")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundColor(.white)
            }
            .tint(accentGreen)

            if controller.lanRemoteEnabled {
                if controller.lanRemoteURL.isEmpty {
                    Text("Đang lấy IP Wi-Fi nội bộ... Hãy đảm bảo iPhone đang kết nối Wi-Fi nhà.")
                        .font(.system(size: 11))
                        .foregroundColor(.yellow)
                } else {
                    Text(controller.lanRemoteURL)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(accentGreen)
                        .lineLimit(2)
                        .textSelection(.enabled)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.black.opacity(0.35))
                        .clipShape(RoundedRectangle(cornerRadius: 8))

                    HStack(spacing: 8) {
                        Button {
                            UIPasteboard.general.string = controller.lanRemoteURL
                            copiedLanUrl = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                                copiedLanUrl = false
                            }
                        } label: {
                            Label(copiedLanUrl ? "Đã Copy Link!" : "Copy Link Web", systemImage: copiedLanUrl ? "checkmark" : "doc.on.doc")
                                .font(.system(size: 11.5, weight: .bold))
                                .foregroundColor(.black)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 9)
                                .background(accentGreen)
                                .clipShape(RoundedRectangle(cornerRadius: 8))
                        }

                        Button {
                            controller.regenerateLanRemoteURL()
                        } label: {
                            Label("Đổi Link", systemImage: "arrow.clockwise")
                                .font(.system(size: 11.5, weight: .bold))
                                .foregroundColor(.white)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 9)
                                .background(Color.white.opacity(0.14))
                                .clipShape(RoundedRectangle(cornerRadius: 8))
                        }
                    }

                    Text("Dán link này vào trình duyệt trên máy khác cùng Wi-Fi để xem live iPhone đang bật gì (kể cả khi bấm nút Âm Lượng) và bật/tắt Freeze, Telekill, Ghost từ xa.")
                        .font(.system(size: 10.5))
                        .foregroundColor(Color(white: 0.65))
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(12)
        .background(Color.black.opacity(0.38))
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .onAppear {
            controller.refreshLanRemoteServerState()
        }
    }

    private var buttonMappingCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Toggle(isOn: Binding(
                get: { controller.volumeToggleEnabled },
                set: { controller.setVolumeToggleEnabled($0) }
            )) {
                Text("Set Nút Vật Lý (Âm Lượng + / - / Nhấn Đúp)")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundColor(.white)
            }
            .tint(accentGreen)

            if controller.volumeToggleEnabled {
                ForEach(VolumeButtonSlot.allCases) { slot in
                    HStack {
                        Text(slot.title)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(Color(white: 0.85))
                        Spacer()
                        Picker(slot.title, selection: Binding(
                            get: { controller.buttonAction(for: slot) },
                            set: { controller.setVolumeAction($0, for: slot) }
                        )) {
                            ForEach(FakeLagButtonAction.allCases) { act in
                                Text(act.title).tag(act)
                            }
                        }
                        .pickerStyle(.menu)
                        .tint(accentGreen)
                    }
                    .padding(.vertical, 2)
                }

                HStack {
                    Text(controller.lastVolumeTriggerText)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundColor(accentGreen)
                    Spacer()
                    Button("Mặc định") {
                        controller.resetDefaultButtonBindings()
                    }
                    .font(.system(size: 11, weight: .bold))
                    .foregroundColor(.yellow)
                }

                Button {
                    controller.runVolumeDiagnosticCheck()
                } label: {
                    Text("KIỂM TRA NÚT ÂM LƯỢNG & GHI LOG")
                        .font(.system(size: 11.5, weight: .bold))
                        .foregroundColor(accentGreen)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                        .background(Color.white.opacity(0.08))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }

                if !controller.volumeDiagReport.isEmpty {
                    Text(controller.volumeDiagReport)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(Color(white: 0.78))
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
            }

            Text("Gợi ý: Để 0ms độ trễ ở phím (+) và (-), hãy chọn 'Không gán' cho Nhấn đúp (++ / --). Nếu muốn gán đủ cả 3 Freeze + Telekill + Ghost + Xả đam trên nút vật lý, giữ nguyên 4 ô như mặc định.")
                .font(.system(size: 10.5))
                .foregroundColor(Color(white: 0.65))
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(12)
        .background(Color.black.opacity(0.38))
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    private var shortcutsSetupCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Thêm Phím Tắt iPhone (Không Thoát Game)")
                .font(.system(size: 13, weight: .bold))
                .foregroundColor(.white)

            Text("Trên iOS 16+: mở ứng dụng Phím Tắt (Shortcuts) hoặc Trợ năng -> Chạm mặt sau / Nút Action -> chọn ngay phím tắt của EVEREST TECH (Freeze / Telekill / Ghost / Tắt hết).")
                .font(.system(size: 11))
                .foregroundColor(Color(white: 0.72))
                .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 8) {
                Button {
                    if let url = URL(string: "shortcuts://") {
                        openURL(url)
                    }
                } label: {
                    Label("Mở Phím Tắt", systemImage: "square.grid.2x2.fill")
                        .font(.system(size: 11.5, weight: .bold))
                        .foregroundColor(.black)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 9)
                        .background(accentGreen)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }

                Button {
                    if let acc = URL(string: "App-Prefs:ACCESSIBILITY") {
                        openURL(acc)
                    } else if let settings = URL(string: UIApplication.openSettingsURLString) {
                        openURL(settings)
                    }
                } label: {
                    Label("Chạm Mặt Sau", systemImage: "hand.tap.fill")
                        .font(.system(size: 11.5, weight: .bold))
                        .foregroundColor(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 9)
                        .background(Color.white.opacity(0.14))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
            }

            Text("Hoặc copy URL Phím Tắt nhanh (dán vào 'Mở URL' trong Phím Tắt / AssistiveTouch):")
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundColor(Color(white: 0.65))

            VStack(spacing: 6) {
                shortcutUrlRow(id: "freeze", title: "Freeze", urlStr: "threeoneosfive://fakelag/freeze")
                shortcutUrlRow(id: "telekill", title: "Telekill", urlStr: "threeoneosfive://fakelag/telekill")
                shortcutUrlRow(id: "ghost", title: "Ghost", urlStr: "threeoneosfive://fakelag/ghost")
                shortcutUrlRow(id: "off", title: "Tắt hết (Xả đam)", urlStr: "threeoneosfive://fakelag/off")
            }
        }
        .padding(12)
        .background(Color.black.opacity(0.38))
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    private func shortcutUrlRow(id: String, title: String, urlStr: String) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.system(size: 11.5, weight: .bold))
                    .foregroundColor(.white)
                Text(urlStr)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(Color(white: 0.65))
            }
            Spacer()
            Button {
                UIPasteboard.general.string = urlStr
                copiedShortcutId = id
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                    if copiedShortcutId == id {
                        copiedShortcutId = nil
                    }
                }
            } label: {
                Text(copiedShortcutId == id ? "Đã Copy" : "Copy")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundColor(copiedShortcutId == id ? .black : accentGreen)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(copiedShortcutId == id ? accentGreen : Color.white.opacity(0.10))
                    .clipShape(RoundedRectangle(cornerRadius: 6))
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .background(Color.black.opacity(0.30))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private var hasAnyMode: Bool {
        controller.isFreezeOn || controller.isTelekillOn || controller.isGhostOn
    }

    private var activeModesSummary: String {
        var list: [String] = []
        if controller.isFreezeOn { list.append("Freeze") }
        if controller.isTelekillOn { list.append("Telekill") }
        if controller.isGhostOn { list.append("Ghost") }
        if list.isEmpty {
            return "Trạng thái: BÌNH THƯỜNG"
        }
        return "Đang bật: \(list.joined(separator: " + "))"
    }

    private func modePill(title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text("\(title)\n\(active ? "ON" : "OFF")")
                .font(.system(size: 12, weight: .bold))
                .multilineTextAlignment(.center)
                .foregroundColor(active ? .black : .white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 11)
                .background(active ? accentGreen : Color.white.opacity(0.10))
                .clipShape(RoundedRectangle(cornerRadius: 10))
                .overlay(
                    RoundedRectangle(cornerRadius: 10)
                        .stroke(active ? accentGreen : Color.white.opacity(0.16), lineWidth: 1)
                )
        }
    }
}
