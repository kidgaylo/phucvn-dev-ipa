import SwiftUI
import UIKit

struct FakeLagView: View {
    @StateObject private var controller = FakeLagController()
    @Environment(\.openURL) private var openURL
    @State private var copiedHwid = false

    private let accentGreen = Color(red: 56 / 255, green: 239 / 255, blue: 125 / 255)

    var body: some View {
        ScrollView(showsIndicators: false) {
            VStack(spacing: 16) {
                headerView
                hwidPill

                if controller.isLicensed {
                    dashboardSection
                } else {
                    loginSection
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
        .navigationTitle("FAKELAG PC")
        .navigationBarTitleDisplayMode(.inline)
        .appNavigationBarBackground(AppTheme.pageBackground.opacity(0.94))
    }

    private var headerView: some View {
        HStack(spacing: 12) {
            AppLogo(size: 44)

            VStack(alignment: .leading, spacing: 2) {
                Text("FAKELAG PC")
                    .font(.system(size: 19, weight: .bold))
                    .foregroundColor(.white)
                Text("iOS Edition • v\(Pkv1Auth.appVersion)")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(Color(white: 0.65))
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

    private var loginSection: some View {
        VStack(spacing: 12) {
            TextField("Nhập License Key của bạn...", text: $controller.licenseKeyInput)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled(true)
                .multilineTextAlignment(.center)
                .font(.system(size: 14, weight: .bold))
                .foregroundColor(.white)
                .padding(.vertical, 13)
                .padding(.horizontal, 12)
                .background(Color.black.opacity(0.45))
                .clipShape(RoundedRectangle(cornerRadius: 10))
                .overlay(
                    RoundedRectangle(cornerRadius: 10)
                        .stroke(Color.white.opacity(0.18), lineWidth: 1)
                )

            Button {
                Task { await controller.login() }
            } label: {
                Text(controller.isCheckingAuth ? "ĐANG XÁC THỰC..." : "ĐĂNG NHẬP")
                    .font(.system(size: 15, weight: .bold))
                    .foregroundColor(.black)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 13)
                    .background(accentGreen)
                    .clipShape(RoundedRectangle(cornerRadius: 10))
            }
            .disabled(controller.isCheckingAuth)

            if !controller.downloadUrl.isEmpty, let url = URL(string: controller.downloadUrl) {
                Button {
                    openURL(url)
                } label: {
                    Text(controller.updateButtonTitle)
                        .font(.system(size: 13, weight: .bold))
                        .foregroundColor(.black)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                        .background(Color.yellow)
                        .clipShape(RoundedRectangle(cornerRadius: 10))
                }
            }

            Text(controller.statusMessage)
                .font(.system(size: 12, weight: .bold))
                .foregroundColor(colorFromHex(controller.statusColorHex))
                .multilineTextAlignment(.center)
                .padding(.top, 4)
        }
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

            VStack(alignment: .leading, spacing: 8) {
                Toggle(isOn: Binding(
                    get: { controller.volumeToggleEnabled },
                    set: { controller.setVolumeToggleEnabled($0) }
                )) {
                    Text("Nút Tăng / Giảm Âm Lượng")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundColor(.white)
                }
                .tint(accentGreen)

                if controller.volumeToggleEnabled {
                    Picker("Chế độ phím âm lượng", selection: Binding(
                        get: { controller.volumePreset },
                        set: { controller.setVolumePreset($0) }
                    )) {
                        ForEach(VolumePreset.allCases) { preset in
                            Text(preset.title).tag(preset)
                        }
                    }
                    .pickerStyle(.menu)
                    .tint(accentGreen)

                    Text(controller.lastVolumeTriggerText)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundColor(accentGreen)
                }

                Text("Mẹo iOS ổn định nhất khi đang trong trận: vào Cài đặt iPhone -> Trợ năng -> Cảm ứng -> Chạm vào mặt sau (2/3 lần) hoặc Nút Action và chọn Phím tắt 'Freeze' / 'Telekill' / 'Ghost' của FAKELAG PC (không bị game ngắt âm thanh).")
                    .font(.system(size: 11))
                    .foregroundColor(Color(white: 0.68))
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(12)
            .background(Color.black.opacity(0.38))
            .clipShape(RoundedRectangle(cornerRadius: 10))

            Button {
                controller.logout()
            } label: {
                Text("ĐỔI KEY / ĐĂNG XUẤT")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(Color(white: 0.72))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
                    .background(Color.white.opacity(0.08))
                    .clipShape(RoundedRectangle(cornerRadius: 9))
            }
        }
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

    private func colorFromHex(_ hex: String) -> Color {
        switch hex.uppercased() {
        case "#38EF7D": return accentGreen
        case "#EAB308": return .yellow
        case "#EF4444": return .red
        default: return Color(white: 0.82)
        }
    }
}
