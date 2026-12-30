import PhotosUI
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Shared visual language for the EVEREST TECH interface.
/// Presentation-only components live here; file, patch and device services are untouched.
enum AppBrand {
    static let name = "EVEREST TECH"
    static let author = "EVEREST"
    static let artworkAsset = "BrandArtwork"
}

enum AppTheme {
    // Obsidian & Champagne Gold luxury palette with high-contrast warm platinum typography.
    static let accent = Color(red: 0.96, green: 0.95, blue: 0.93)
    static let accentSoft = Color(red: 0.80, green: 0.77, blue: 0.73)
    static let accentDeep = Color(red: 0.34, green: 0.30, blue: 0.24)
    static let gold = Color(red: 0.90, green: 0.76, blue: 0.48)
    static let goldSoft = Color(red: 0.97, green: 0.88, blue: 0.67)
    static let goldDeep = Color(red: 0.56, green: 0.43, blue: 0.22)
    static let pageBackground = Color(red: 0.020, green: 0.021, blue: 0.029)
    static let consoleBackground = Color(red: 0.052, green: 0.054, blue: 0.070)
    static let elevatedBackground = Color(red: 0.090, green: 0.093, blue: 0.116)
    static let subduedText = Color(red: 0.69, green: 0.70, blue: 0.76)
    static let hairline = Color.white.opacity(0.11)
    static let silverGlow = Color(red: 0.92, green: 0.82, blue: 0.62)
    static let info = Color(red: 0.53, green: 0.74, blue: 0.98)
    static let success = Color(red: 0.32, green: 0.84, blue: 0.63)
    static let warning = Color(red: 0.96, green: 0.74, blue: 0.38)
    static let danger = Color(red: 0.96, green: 0.42, blue: 0.45)

    static let goldGradient = LinearGradient(
        colors: [goldSoft, gold],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )

    static let pageInset: CGFloat = 18
    static let rowIconSize: CGFloat = 17
    static let rowIconFrame: CGFloat = 38
    static let fileRowIconSize: CGFloat = 17
    static let fileRowIconFrame: CGFloat = 36
    static let fileRowHeight: CGFloat = 64
    static let appIconSize: CGFloat = 38
    static let emptyIconSize: CGFloat = 30
    static let selectionIconSize: CGFloat = 19
    static let contentCardCornerRadius: CGFloat = 24
    static let contentCardInset: CGFloat = 18
    static let contentCardPadding: CGFloat = 16
}

struct AppCardBorder: View {
    var cornerRadius: CGFloat = AppTheme.contentCardCornerRadius
    var highlightGold: Bool = false

    var body: some View {
        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
            .strokeBorder(
                LinearGradient(
                    stops: [
                        .init(color: (highlightGold ? AppTheme.goldSoft : Color.white).opacity(highlightGold ? 0.55 : 0.32), location: 0),
                        .init(color: AppTheme.gold.opacity(highlightGold ? 0.28 : 0.14), location: 0.34),
                        .init(color: Color.white.opacity(0.06), location: 0.72),
                        .init(color: AppTheme.gold.opacity(highlightGold ? 0.22 : 0.10), location: 1)
                    ],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                ),
                lineWidth: highlightGold ? 1.15 : 0.9
            )
            .overlay {
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(Color.black.opacity(0.24), lineWidth: 1.5)
                    .padding(1)
            }
            .accessibilityHidden(true)
    }
}

/// A restrained specular layer that gives dark surfaces a glass-and-titanium finish.
/// It is static, so scrolling does not keep a full-screen animation alive.
struct StudioGlassHighlight: View {
    var cornerRadius: CGFloat = AppTheme.contentCardCornerRadius
    var intensity: Double = 1

    var body: some View {
        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
            .fill(
                LinearGradient(
                    stops: [
                        .init(color: Color.white.opacity(0.105 * intensity), location: 0),
                        .init(color: Color.white.opacity(0.035 * intensity), location: 0.24),
                        .init(color: Color.clear, location: 0.62),
                        .init(color: Color.black.opacity(0.12 * intensity), location: 1)
                    ],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
            )
            .overlay(alignment: .top) {
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(
                        LinearGradient(
                            colors: [Color.white.opacity(0.23 * intensity), .clear],
                            startPoint: .top,
                            endPoint: .bottom
                        ),
                        lineWidth: 0.7
                    )
            }
            .allowsHitTesting(false)
            .accessibilityHidden(true)
    }
}

struct AppRowIcon: View {
    let systemName: String
    var tint: Color = AppTheme.accent
    var symbolSize: CGFloat = AppTheme.rowIconSize
    var frameSize: CGFloat = AppTheme.rowIconFrame

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 13, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [tint.opacity(0.22), tint.opacity(0.07)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
            RoundedRectangle(cornerRadius: 13, style: .continuous)
                .strokeBorder(Color.white.opacity(0.16), lineWidth: 1)
            RoundedRectangle(cornerRadius: 13, style: .continuous)
                .fill(LinearGradient(colors: [Color.white.opacity(0.10), .clear], startPoint: .topLeading, endPoint: .bottomTrailing))
            Image(systemName: systemName)
                .font(.system(size: symbolSize, weight: .semibold))
                .foregroundStyle(tint)
        }
        .frame(width: frameSize, height: frameSize)
        .accessibilityHidden(true)
    }
}

struct AppLogo: View {
    @ObservedObject private var themeStore = CustomThemeImageStore.shared
    var size: CGFloat = 44

    var body: some View {
        Group {
            if let avatar = themeStore.customAvatarImage {
                Image(uiImage: avatar)
                    .resizable()
                    .scaledToFill()
            } else {
                Image(AppBrand.artworkAsset)
                    .resizable()
                    .scaledToFill()
            }
        }
            .frame(width: size, height: size)
            .clipShape(RoundedRectangle(cornerRadius: size * 0.28, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                    .strokeBorder(
                        LinearGradient(
                            colors: [AppTheme.goldSoft.opacity(0.85), Color.white.opacity(0.18), AppTheme.gold.opacity(0.32)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ),
                        lineWidth: 1.2
                    )
            }
            .overlay {
                RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                    .fill(LinearGradient(colors: [Color.white.opacity(0.12), .clear, Color.black.opacity(0.10)], startPoint: .topLeading, endPoint: .bottomTrailing))
            }
            .shadow(color: AppTheme.gold.opacity(0.24), radius: 18, y: 6)
            .shadow(color: .black.opacity(0.42), radius: 8, y: 4)
            .accessibilityHidden(true)
    }
}

struct StudioEyebrow: View {
    let text: String

    var body: some View {
        Text(text.uppercased())
            .font(.system(size: 10, weight: .bold, design: .rounded))
            .appTracking(1.6)
            .foregroundStyle(AppTheme.gold)
            .lineLimit(1)
    }
}

struct StudioSectionHeading: View {
    let title: String
    var detail: String? = nil

    var body: some View {
        HStack(alignment: .lastTextBaseline, spacing: 12) {
            Text(title)
                .font(.system(size: 19, weight: .bold, design: .rounded))
                .appTracking(-0.25)
                .foregroundStyle(.primary)
            Spacer(minLength: 4)
            if let detail, !detail.isEmpty {
                Text(detail)
                    .font(.system(size: 9, weight: .bold, design: .monospaced))
                    .appTracking(0.8)
                    .foregroundStyle(AppTheme.subduedText)
            }
        }
    }
}

struct StudioPanel<Content: View>: View {
    var padding: CGFloat = 17
    var cornerRadius: CGFloat = AppTheme.contentCardCornerRadius
    let content: Content

    init(
        padding: CGFloat = 17,
        cornerRadius: CGFloat = AppTheme.contentCardCornerRadius,
        @ViewBuilder content: () -> Content
    ) {
        self.padding = padding
        self.cornerRadius = cornerRadius
        self.content = content()
    }

    var body: some View {
        content
            .padding(padding)
            .background {
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [
                                AppTheme.elevatedBackground.opacity(0.98),
                                AppTheme.consoleBackground.opacity(0.98)
                            ],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                    .overlay {
                        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                            .fill(
                                LinearGradient(
                                    colors: [Color.white.opacity(0.035), .clear, Color.black.opacity(0.10)],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                )
                            )
                    }
                    .overlay { StudioGlassHighlight(cornerRadius: cornerRadius, intensity: 0.82) }
                    .overlay { AppCardBorder(cornerRadius: cornerRadius) }
                    .shadow(color: .black.opacity(0.18), radius: 8, y: 4)
            }
    }
}

struct AppPageBackground: View {
    @ObservedObject private var themeStore = CustomThemeImageStore.shared

    var body: some View {
        GeometryReader { proxy in
            ZStack {
                AppTheme.pageBackground

                Group {
                    if let customImage = themeStore.customImage {
                        Image(uiImage: customImage)
                            .resizable()
                            .scaledToFill()
                    } else {
                        Image("AppBuffaloBackground")
                            .resizable()
                            .scaledToFill()
                    }
                }
                .frame(width: proxy.size.width, height: proxy.size.height)
                .overlay {
                    if themeStore.hasCustomVideo {
                        ThemeVideoBackdropView()
                            .frame(width: proxy.size.width, height: proxy.size.height)
                    }
                }
                .clipped()
                .opacity(0.68)

                LinearGradient(
                    colors: [
                        Color.black.opacity(0.42),
                        Color.black.opacity(0.18),
                        Color.black.opacity(0.56)
                    ],
                    startPoint: .top,
                    endPoint: .bottom
                )
            }
            .frame(width: proxy.size.width, height: proxy.size.height)
        }
        .ignoresSafeArea()
        .accessibilityHidden(true)
    }
}

struct BrandIdentityPanel: View {
    @ObservedObject private var themeStore = CustomThemeImageStore.shared
    let version: String

    var body: some View {
        HStack(spacing: 14) {
            AppLogo(size: 58)
            VStack(alignment: .leading, spacing: 5) {
                Text(themeStore.displayAppName)
                    .font(.system(size: 17, weight: .heavy, design: .rounded))
                    .appTracking(-0.35)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
                Text(version)
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundStyle(AppTheme.subduedText)
            }
            Spacer(minLength: 0)
            Image(systemName: "sparkle")
                .font(.system(size: 17, weight: .medium))
                .foregroundStyle(AppTheme.accentSoft)
                .accessibilityHidden(true)
        }
        .padding(16)
        .background(
            LinearGradient(
                colors: [AppTheme.elevatedBackground, AppTheme.consoleBackground],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            ),
            in: RoundedRectangle(cornerRadius: 24, style: .continuous)
        )
        .overlay { StudioGlassHighlight(cornerRadius: 24, intensity: 0.8) }
        .overlay { AppCardBorder(cornerRadius: 24) }
        .shadow(color: .black.opacity(0.28), radius: 20, y: 8)
    }
}

struct AppStatusPill: View {
    let title: String
    var tint: Color = AppTheme.success
    var systemName: String = "checkmark.circle.fill"

    var body: some View {
        HStack(spacing: 7) {
            Image(systemName: systemName)
                .font(.system(size: 10, weight: .bold))
                .foregroundStyle(tint)
            Text(title)
                .font(.system(size: 9, weight: .bold, design: .rounded))
                .appTracking(0.75)
                .foregroundStyle(AppTheme.accent)
                .lineLimit(1)
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 8)
        .background(
            tint.opacity(0.10),
            in: Capsule()
        )
        .overlay { Capsule().strokeBorder(tint.opacity(0.28), lineWidth: 1) }
    }
}

struct AppRoundActionButton: View {
    let systemName: String
    let accessibilityTitle: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: systemName)
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(AppTheme.accent)
                .frame(width: 42, height: 42)
                .background(
                    LinearGradient(
                        colors: [AppTheme.elevatedBackground, AppTheme.consoleBackground],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    in: RoundedRectangle(cornerRadius: 15, style: .continuous)
                )
                .overlay {
                    RoundedRectangle(cornerRadius: 15, style: .continuous)
                        .strokeBorder(Color.white.opacity(0.16), lineWidth: 1)
                }
        }
        .buttonStyle(AppPressableStyle())
        .accessibilityLabel(accessibilityTitle)
    }
}


/// A single-use light pass for important cards. It never loops, keeping GPU use low.
struct StudioSheenModifier: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var progress: CGFloat = -1.25

    let cornerRadius: CGFloat
    let delay: Double

    func body(content: Content) -> some View {
        content
            .overlay {
                GeometryReader { proxy in
                    LinearGradient(
                        colors: [.clear, Color.white.opacity(0.21), Color.white.opacity(0.075), .clear],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                    .frame(width: max(58, proxy.size.width * 0.23))
                    .rotationEffect(.degrees(19))
                    .offset(x: progress * proxy.size.width * 1.35)
                }
                .clipShape(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
                .allowsHitTesting(false)
                .accessibilityHidden(true)
            }
            .onAppear {
                guard !reduceMotion else {
                    progress = 1.25
                    return
                }
                DispatchQueue.main.async {
                    withAnimation(.easeInOut(duration: 1.25).delay(delay)) {
                        progress = 1.25
                    }
                }
            }
    }
}

/// A restrained entrance treatment shared by dashboard sections.
struct AppEntranceModifier: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let isVisible: Bool
    let delay: Double

    func body(content: Content) -> some View {
        content
            .opacity(isVisible || reduceMotion ? 1 : 0)
            .scaleEffect(isVisible || reduceMotion ? 1 : 0.955)
            .offset(y: isVisible || reduceMotion ? 0 : 26)
            .animation(
                reduceMotion ? nil : .spring(response: 0.68, dampingFraction: 0.78).delay(delay),
                value: isVisible
            )
    }
}

extension View {
    func appEntrance(isVisible: Bool, delay: Double = 0) -> some View {
        modifier(AppEntranceModifier(isVisible: isVisible, delay: delay))
    }

    func studioSheen(cornerRadius: CGFloat = AppTheme.contentCardCornerRadius, delay: Double = 0) -> some View {
        modifier(StudioSheenModifier(cornerRadius: cornerRadius, delay: delay))
    }
}

/// Soft tactile feedback without the oversized bounce of the default spring.
struct AppPressableStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.968 : 1)
            .opacity(configuration.isPressed ? 0.86 : 1)
            .animation(
                reduceMotion ? nil : .spring(response: 0.22, dampingFraction: 0.78),
                value: configuration.isPressed
            )
    }
}

struct ProvisioningBundleIDNoticeCard: View {
    let language: AppLanguage
    @State private var copied = false

    private var info: ProvisioningBundleInfo {
        ProvisioningProfileInspector.inspect()
    }

    var body: some View {
        let details = info
        let osText = "\(AppInfo.osVersion) (\(AppInfo.osBuild))"
        let copyValue = details.copyableBundleID
        let allReady = details.foundProvision && details.hasSiriEntitlement && (details.matchesCurrentBundleID || details.isWildcard)

        StudioPanel {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    AppRowIcon(
                        systemName: allReady ? "checkmark.seal.fill" : "exclamationmark.triangle.fill",
                        tint: allReady ? AppTheme.success : AppTheme.warning,
                        symbolSize: 18,
                        frameSize: 42
                    )
                    VStack(alignment: .leading, spacing: 2) {
                        Text(language.text("provision.card_title"))
                            .font(.system(size: 14, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                        Text("iOS \(osText)")
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .foregroundStyle(AppTheme.goldSoft)
                    }
                    Spacer(minLength: 4)
                }

                Text(
                    details.foundProvision
                        ? language.text("provision.card_instruction", AppInfo.osVersion)
                        : language.text("provision.card_missing_provision", AppInfo.osVersion)
                )
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(AppTheme.subduedText)
                .fixedSize(horizontal: false, vertical: true)

                if details.foundProvision && !copyValue.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(language.text("provision.bundle_label"))
                                .font(.system(size: 9.5, weight: .bold, design: .rounded))
                                .appTracking(0.8)
                                .foregroundStyle(AppTheme.goldSoft)
                            Spacer()
                            if details.foundProvision {
                                Text(
                                    details.isWildcard
                                        ? language.text("provision.wildcard_tag")
                                        : (details.matchesCurrentBundleID
                                            ? language.text("provision.matched_tag")
                                            : language.text("provision.mismatch_tag"))
                                )
                                .font(.system(size: 9.5, weight: .bold, design: .rounded))
                                .foregroundStyle(
                                    details.matchesCurrentBundleID ? AppTheme.success : AppTheme.warning
                                )
                            }
                        }

                        HStack(spacing: 10) {
                            Text(copyValue)
                                .font(.system(size: 13, weight: .bold, design: .monospaced))
                                .foregroundStyle(.white)
                                .textSelection(.enabled)
                                .lineLimit(2)
                                .frame(maxWidth: .infinity, alignment: .leading)

                            Button {
                                UIPasteboard.general.string = copyValue
                                copied = true
                                DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) {
                                    copied = false
                                }
                            } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                                        .font(.system(size: 11, weight: .bold))
                                    Text(language.text(copied ? "provision.copied" : "provision.copy_button"))
                                        .font(.system(size: 11, weight: .heavy, design: .rounded))
                                }
                                .foregroundStyle(AppTheme.pageBackground)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 8)
                                .background(
                                    copied ? AnyShapeStyle(AppTheme.success) : AnyShapeStyle(AppTheme.goldGradient),
                                    in: Capsule()
                                )
                            }
                            .buttonStyle(AppPressableStyle())
                        }
                        .padding(11)
                        .background(AppTheme.pageBackground.opacity(0.86), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .overlay {
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .strokeBorder(AppTheme.gold.opacity(0.35), lineWidth: 1)
                        }
                    }
                }

                if details.foundProvision {
                    HStack(spacing: 8) {
                        AppStatusPill(
                            title: details.hasSiriEntitlement
                                ? language.text("provision.siri_ok")
                                : language.text("provision.siri_missing"),
                            tint: details.hasSiriEntitlement ? AppTheme.success : AppTheme.danger
                        )
                        if !details.matchesCurrentBundleID && !details.isWildcard && !details.currentBundleID.isEmpty {
                            Text(language.text("provision.current_bundle", details.currentBundleID))
                                .font(.system(size: 10, weight: .medium, design: .monospaced))
                                .foregroundStyle(AppTheme.subduedText)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }
                }
            }
        }
    }
}

// MARK: - iOS 15 Compatibility Helpers

struct AppNavigationStack<Content: View>: View {
    private let content: () -> Content

    init(@ViewBuilder content: @escaping () -> Content) {
        self.content = content
    }

    var body: some View {
        if #available(iOS 16.0, *) {
            NavigationStack {
                content()
            }
        } else {
            NavigationView {
                content()
            }
            .navigationViewStyle(.stack)
        }
    }
}

struct AppLabeledContent<Content: View>: View {
    private let title: String
    private let stringValue: String?
    private let customContent: (() -> Content)?

    init(_ title: String, @ViewBuilder content: @escaping () -> Content) {
        self.title = title
        self.stringValue = nil
        self.customContent = content
    }

    var body: some View {
        if #available(iOS 16.0, *) {
            if let stringValue {
                LabeledContent(title, value: stringValue)
            } else if let customContent {
                LabeledContent(title) {
                    customContent()
                }
            }
        } else {
            HStack(spacing: 12) {
                Text(title)
                Spacer(minLength: 8)
                if let stringValue {
                    Text(stringValue)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.trailing)
                } else if let customContent {
                    customContent()
                        .foregroundStyle(.secondary)
                }
            }
        }
    }
}

extension AppLabeledContent where Content == EmptyView {
    init(_ title: String, value: String) {
        self.title = title
        self.stringValue = value
        self.customContent = nil
    }
}

struct AppAdaptiveStack<Primary: View, Secondary: View>: View {
    private let primary: () -> Primary
    private let secondary: () -> Secondary

    init(
        @ViewBuilder primary: @escaping () -> Primary,
        @ViewBuilder secondary: @escaping () -> Secondary
    ) {
        self.primary = primary
        self.secondary = secondary
    }

    var body: some View {
        if #available(iOS 16.0, *) {
            ViewThatFits(in: .horizontal) {
                primary()
                secondary()
            }
        } else {
            primary()
        }
    }
}

struct AppActivityShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

struct AppShareURLItem: Identifiable {
    let id = UUID()
    let url: URL
}

extension View {
    @ViewBuilder
    func appTracking(_ tracking: CGFloat) -> some View {
        if #available(iOS 16.0, *) {
            self.tracking(tracking)
        } else {
            self
        }
    }

    @ViewBuilder
    func appFontWeight(_ weight: Font.Weight?) -> some View {
        if #available(iOS 16.0, *) {
            self.fontWeight(weight)
        } else {
            self
        }
    }

    @ViewBuilder
    func appNavigationBarBackground(_ style: some ShapeStyle) -> some View {
        if #available(iOS 16.0, *) {
            self.toolbarBackground(style, for: .navigationBar)
        } else {
            self
        }
    }

    @ViewBuilder
    func appNavigationBarHidden() -> some View {
        if #available(iOS 16.0, *) {
            self.toolbar(.hidden, for: .navigationBar)
        } else {
            self.navigationBarHidden(true)
        }
    }

    @ViewBuilder
    func appHiddenScrollBackground() -> some View {
        if #available(iOS 16.0, *) {
            self.scrollContentBackground(.hidden)
        } else {
            self
        }
    }

    @ViewBuilder
    func appScrollDismissesKeyboardInteractively() -> some View {
        if #available(iOS 16.0, *) {
            self.scrollDismissesKeyboard(.interactively)
        } else {
            self
        }
    }

    @ViewBuilder
    func appNumericContentTransition() -> some View {
        if #available(iOS 16.0, *) {
            self.contentTransition(.numericText())
        } else {
            self
        }
    }

    @ViewBuilder
    func appNavigationDestination<Destination: View>(
        isPresented: Binding<Bool>,
        @ViewBuilder destination: @escaping () -> Destination
    ) -> some View {
        if #available(iOS 16.0, *) {
            self.navigationDestination(isPresented: isPresented, destination: destination)
        } else {
                self.background(
                    NavigationLink(isActive: isPresented, destination: destination) {
                        EmptyView()
                    }
                    .hidden()
                )
        }
    }
}

// MARK: - Custom Appearance Picker

enum CustomThemePickerMode: String, Identifiable {
    case avatarPhotoLibrary
    case avatarFiles
    case photoLibraryMedia
    case filesMedia
    case audioExtractPhotoLibraryVideo
    case audioExtractFileVideo
    case audioFileImport

    var id: String { rawValue }
}

struct AppPhotoLibraryPicker: UIViewControllerRepresentable {
    var filter: PHPickerFilter = .any(of: [.images, .videos])
    let onImageData: (Data) -> Void
    var onVideoURL: ((URL) -> Void)? = nil
    let onCancel: () -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onImageData: onImageData, onVideoURL: onVideoURL, onCancel: onCancel)
    }

    func makeUIViewController(context: Context) -> PHPickerViewController {
        var config = PHPickerConfiguration()
        config.filter = filter
        config.selectionLimit = 1
        config.preferredAssetRepresentationMode = .current
        let controller = PHPickerViewController(configuration: config)
        controller.delegate = context.coordinator
        return controller
    }

    func updateUIViewController(_ uiViewController: PHPickerViewController, context: Context) {}

    final class Coordinator: NSObject, PHPickerViewControllerDelegate {
        let onImageData: (Data) -> Void
        let onVideoURL: ((URL) -> Void)?
        let onCancel: () -> Void

        init(
            onImageData: @escaping (Data) -> Void,
            onVideoURL: ((URL) -> Void)?,
            onCancel: @escaping () -> Void
        ) {
            self.onImageData = onImageData
            self.onVideoURL = onVideoURL
            self.onCancel = onCancel
        }

        func picker(_ picker: PHPickerViewController, didFinishPicking results: [PHPickerResult]) {
            guard let provider = results.first?.itemProvider else {
                onCancel()
                return
            }

            // Live Photos conform to both .image and .movie; handle .image first unless standalone video is selected.
            if provider.hasItemConformingToTypeIdentifier(UTType.image.identifier),
               onVideoURL == nil
                || !provider.hasItemConformingToTypeIdentifier(UTType.movie.identifier)
                || provider.hasItemConformingToTypeIdentifier(UTType.livePhoto.identifier) {
                loadImage(from: provider)
                return
            }

            if provider.hasItemConformingToTypeIdentifier(UTType.movie.identifier), let onVideoURL {
                provider.loadFileRepresentation(forTypeIdentifier: UTType.movie.identifier) { tempURL, _ in
                    guard let tempURL else {
                        DispatchQueue.main.async {
                            self.onCancel()
                        }
                        return
                    }
                    let rawExt = tempURL.pathExtension.isEmpty ? "mp4" : tempURL.pathExtension
                    let copiedURL = FileManager.default.temporaryDirectory
                        .appendingPathComponent("phpicker-video-\(UUID().uuidString).\(rawExt)")
                    do {
                        try FileManager.default.copyItem(at: tempURL, to: copiedURL)
                        DispatchQueue.main.async {
                            onVideoURL(copiedURL)
                        }
                    } catch {
                        DispatchQueue.main.async {
                            self.onCancel()
                        }
                    }
                }
                return
            }

            loadImage(from: provider)
        }

        private func loadImage(from provider: NSItemProvider) {
            if provider.hasItemConformingToTypeIdentifier(UTType.image.identifier) {
                provider.loadDataRepresentation(forTypeIdentifier: UTType.image.identifier) { data, _ in
                    if let data {
                        DispatchQueue.main.async {
                            self.onImageData(data)
                        }
                        return
                    }
                    self.loadUIImageFallback(from: provider)
                }
            } else {
                loadUIImageFallback(from: provider)
            }
        }

        private func loadUIImageFallback(from provider: NSItemProvider) {
            guard provider.canLoadObject(ofClass: UIImage.self) else {
                DispatchQueue.main.async {
                    self.onCancel()
                }
                return
            }
            provider.loadObject(ofClass: UIImage.self) { object, _ in
                if let image = object as? UIImage,
                   let data = image.jpegData(compressionQuality: 0.92) {
                    DispatchQueue.main.async {
                        self.onImageData(data)
                    }
                } else {
                    DispatchQueue.main.async {
                        self.onCancel()
                    }
                }
            }
        }
    }
}

struct BackgroundMusicTogglePill: View {
    @Environment(\.appLanguage) private var language
    @ObservedObject private var musicPlayer = BackgroundMusicPlayer.shared
    var compactSize: CGFloat = 40

    var body: some View {
        Button {
            musicPlayer.toggleMusic()
        } label: {
            Image(systemName: musicPlayer.isMusicEnabled ? "speaker.wave.2.fill" : "speaker.slash.fill")
                .font(.system(size: compactSize >= 42 ? 15.5 : 13.5, weight: .semibold))
                .foregroundStyle(musicPlayer.isMusicEnabled ? AppTheme.goldSoft : AppTheme.subduedText)
                .frame(width: compactSize, height: compactSize)
                .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: compactSize * 0.36, style: .continuous))
                .overlay {
                    RoundedRectangle(cornerRadius: compactSize * 0.36, style: .continuous)
                        .strokeBorder(
                            (musicPlayer.isMusicEnabled ? AppTheme.gold : Color.white).opacity(musicPlayer.isMusicEnabled ? 0.38 : 0.16),
                            lineWidth: 1
                        )
                }
        }
        .buttonStyle(AppPressableStyle())
        .accessibilityLabel(language.text("music.accessibility_toggle"))
    }
}

struct CustomThemeControlCard: View {
    let language: AppLanguage
    @ObservedObject private var themeStore = CustomThemeImageStore.shared
    @ObservedObject private var musicPlayer = BackgroundMusicPlayer.shared
    @State private var activePicker: CustomThemePickerMode?
    @State private var showExtractVideoAudioAlert = false
    @State private var appNameInput = ""
    @FocusState private var isAppNameFocused: Bool

    private var hasCustom: Bool { themeStore.hasCustomMedia }
    private var hasCustomBrand: Bool { themeStore.hasCustomBranding }

    private var statusKey: String {
        if themeStore.hasCustomVideo {
            return "theme.status_video"
        }
        return hasCustom ? "theme.status_custom" : "theme.status_default"
    }

    private var badgeKey: String {
        if themeStore.hasCustomVideo {
            return "theme.badge_video"
        }
        return hasCustom ? "theme.badge_custom" : "theme.badge_default"
    }

    private var audioSourceDescription: String {
        switch musicPlayer.sourceKind {
        case .bundled:
            return language.text("music.source_default")
        case .extractedFromVideo:
            if let name = musicPlayer.customDisplayName, !name.isEmpty {
                return "\(language.text("music.source_video")): \(name)"
            }
            return language.text("music.source_video")
        case .customAudioFile:
            if let name = musicPlayer.customDisplayName, !name.isEmpty {
                return name
            }
            return language.text("music.source_file")
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            // App Home Avatar & Name Section
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    AppLogo(size: 54)

                    VStack(alignment: .leading, spacing: 4) {
                        Text(language.text("brand.custom_title"))
                            .font(.system(size: 13.5, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                        Text(themeStore.displayAppName)
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundStyle(hasCustomBrand ? AppTheme.success : AppTheme.subduedText)
                            .lineLimit(1)
                    }

                    Spacer(minLength: 4)

                    AppStatusPill(
                        title: language.text(hasCustomBrand ? "brand.badge_custom" : "theme.badge_default"),
                        tint: hasCustomBrand ? AppTheme.success : AppTheme.goldSoft
                    )
                }

                HStack(spacing: 8) {
                    TextField(AppBrand.name, text: $appNameInput)
                        .font(.system(size: 13, weight: .semibold, design: .rounded))
                        .foregroundStyle(.white)
                        .submitLabel(.done)
                        .focused($isAppNameFocused)
                        .onSubmit {
                            themeStore.setCustomAppName(appNameInput)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 9.5)
                        .background(AppTheme.elevatedBackground, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                        .overlay {
                            RoundedRectangle(cornerRadius: 11, style: .continuous)
                                .strokeBorder(isAppNameFocused ? AppTheme.gold.opacity(0.65) : AppTheme.hairline, lineWidth: 1)
                        }

                    Button {
                        isAppNameFocused = false
                        themeStore.setCustomAppName(appNameInput)
                    } label: {
                        Text(language.text("brand.save_name"))
                            .font(.system(size: 12, weight: .bold, design: .rounded))
                            .foregroundStyle(AppTheme.pageBackground)
                            .padding(.horizontal, 13)
                            .padding(.vertical, 10)
                            .background(AppTheme.goldGradient, in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                    }
                    .buttonStyle(AppPressableStyle())
                }

                HStack(spacing: 8) {
                    Button {
                        isAppNameFocused = false
                        activePicker = .avatarPhotoLibrary
                    } label: {
                        Label(language.text("brand.pick_avatar"), systemImage: "person.crop.square.fill")
                            .font(.system(size: 12, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(AppTheme.elevatedBackground, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            .overlay {
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .strokeBorder(AppTheme.gold.opacity(0.35), lineWidth: 1)
                            }
                    }
                    .buttonStyle(AppPressableStyle())
                    .disabled(themeStore.isImporting)

                    Button {
                        isAppNameFocused = false
                        activePicker = .avatarFiles
                    } label: {
                        Label(language.text("theme.pick_file"), systemImage: "folder")
                            .font(.system(size: 12, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 10)
                            .background(AppTheme.elevatedBackground, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            .overlay {
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .strokeBorder(AppTheme.hairline, lineWidth: 1)
                            }
                    }
                    .buttonStyle(AppPressableStyle())
                    .disabled(themeStore.isImporting)
                }

                if hasCustomBrand {
                    Button(role: .destructive) {
                        isAppNameFocused = false
                        appNameInput = ""
                        themeStore.resetBrandingToDefault()
                    } label: {
                        Label(language.text("brand.reset_default"), systemImage: "arrow.counterclockwise")
                            .font(.system(size: 11.5, weight: .bold, design: .rounded))
                            .foregroundStyle(AppTheme.danger)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 9)
                            .background(AppTheme.danger.opacity(0.12), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                            .overlay {
                                RoundedRectangle(cornerRadius: 11, style: .continuous)
                                    .strokeBorder(AppTheme.danger.opacity(0.32), lineWidth: 0.9)
                            }
                    }
                    .buttonStyle(AppPressableStyle())
                }
            }

            Divider()
                .overlay(Color.white.opacity(0.10))

            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    ZStack(alignment: .bottomTrailing) {
                        if let custom = themeStore.customImage {
                            Image(uiImage: custom)
                                .resizable()
                                .scaledToFill()
                        } else {
                            Image("AppBuffaloBackground")
                                .resizable()
                                .scaledToFill()
                        }
                        if themeStore.hasCustomVideo {
                            Image(systemName: "video.fill")
                                .font(.system(size: 10, weight: .bold))
                                .foregroundStyle(.white)
                                .padding(4)
                                .background(Color.black.opacity(0.68), in: Circle())
                                .padding(3)
                        }
                    }
                    .frame(width: 54, height: 54)
                    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .overlay {
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .strokeBorder(AppTheme.gold.opacity(0.45), lineWidth: 1)
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text(language.text("theme.custom_title"))
                            .font(.system(size: 13.5, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                        Text(language.text(statusKey))
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(hasCustom ? AppTheme.success : AppTheme.subduedText)
                            .lineLimit(2)
                    }

                    Spacer(minLength: 4)

                    if themeStore.isImporting {
                        ProgressView()
                            .tint(AppTheme.gold)
                    } else {
                        AppStatusPill(
                            title: language.text(badgeKey),
                            tint: themeStore.hasCustomVideo ? AppTheme.info : (hasCustom ? AppTheme.success : AppTheme.goldSoft)
                        )
                    }
                }

                if let errorMessage = themeStore.errorMessage, !errorMessage.isEmpty {
                    Text(errorMessage)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(AppTheme.danger)
                }

                HStack(spacing: 8) {
                    Button {
                        activePicker = .photoLibraryMedia
                    } label: {
                        Label(language.text("theme.pick_media"), systemImage: "photo.on.rectangle.angled")
                            .font(.system(size: 12, weight: .bold, design: .rounded))
                            .foregroundStyle(AppTheme.pageBackground)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(AppTheme.goldGradient, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    }
                    .buttonStyle(AppPressableStyle())
                    .disabled(themeStore.isImporting)

                    Button {
                        activePicker = .filesMedia
                    } label: {
                        Label(language.text("theme.pick_file"), systemImage: "folder")
                            .font(.system(size: 12, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 10)
                            .background(AppTheme.elevatedBackground, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            .overlay {
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .strokeBorder(AppTheme.hairline, lineWidth: 1)
                            }
                    }
                    .buttonStyle(AppPressableStyle())
                    .disabled(themeStore.isImporting)
                }

                if hasCustom {
                    Button(role: .destructive) {
                        themeStore.resetToDefault()
                    } label: {
                        Label(language.text("theme.reset_default"), systemImage: "arrow.counterclockwise")
                            .font(.system(size: 11.5, weight: .bold, design: .rounded))
                            .foregroundStyle(AppTheme.danger)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 9)
                            .background(AppTheme.danger.opacity(0.12), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                            .overlay {
                                RoundedRectangle(cornerRadius: 11, style: .continuous)
                                    .strokeBorder(AppTheme.danger.opacity(0.32), lineWidth: 0.9)
                            }
                    }
                    .buttonStyle(AppPressableStyle())
                }
            }

            Divider()
                .overlay(Color.white.opacity(0.10))

            // Background Music Section
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    AppRowIcon(
                        systemName: musicPlayer.isMusicEnabled ? "music.note" : "speaker.slash.fill",
                        tint: musicPlayer.isMusicEnabled ? AppTheme.goldSoft : AppTheme.subduedText,
                        symbolSize: 16,
                        frameSize: 40
                    )

                    VStack(alignment: .leading, spacing: 3) {
                        Text(language.text("music.section_title"))
                            .font(.system(size: 13.5, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                        Text(audioSourceDescription)
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(musicPlayer.isMusicEnabled ? AppTheme.goldSoft : AppTheme.subduedText)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }

                    Spacer(minLength: 4)

                    if musicPlayer.isProcessing {
                        ProgressView()
                            .tint(AppTheme.gold)
                    } else {
                        Toggle("", isOn: Binding(
                            get: { musicPlayer.isMusicEnabled },
                            set: { musicPlayer.setMusicEnabled($0) }
                        ))
                        .labelsHidden()
                        .tint(AppTheme.success)
                        .accessibilityLabel(language.text("music.toggle_label"))
                    }
                }

                if musicPlayer.isProcessing {
                    Text(language.text("music.extracting"))
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(AppTheme.goldSoft)
                }

                if let audioError = musicPlayer.errorMessage, !audioError.isEmpty {
                    Text(audioError)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(AppTheme.danger)
                }

                HStack(spacing: 8) {
                    Menu {
                        if themeStore.hasCustomVideo && themeStore.customVideoHasAudioTrack {
                            Button {
                                themeStore.extractAudioFromCurrentBackgroundVideo()
                            } label: {
                                Label(language.text("music.extract_current_bg_video"), systemImage: "sparkles.tv")
                            }
                        }
                        Button {
                            activePicker = .audioExtractPhotoLibraryVideo
                        } label: {
                            Label(language.text("music.extract_pick_video_photos"), systemImage: "video.badge.plus")
                        }
                        Button {
                            activePicker = .audioExtractFileVideo
                        } label: {
                            Label(language.text("music.extract_pick_video_files"), systemImage: "film")
                        }
                    } label: {
                        Label(language.text("music.extract_video_menu"), systemImage: "waveform.and.magnifyingglass")
                            .font(.system(size: 11.5, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .padding(.horizontal, 8)
                            .background(AppTheme.info.opacity(0.20), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            .overlay {
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .strokeBorder(AppTheme.info.opacity(0.45), lineWidth: 1)
                            }
                    }
                    .disabled(musicPlayer.isProcessing)

                    Button {
                        activePicker = .audioFileImport
                    } label: {
                        Label(language.text("music.pick_mp3"), systemImage: "music.note.list")
                            .font(.system(size: 11.5, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .padding(.horizontal, 8)
                            .background(AppTheme.elevatedBackground, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            .overlay {
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .strokeBorder(AppTheme.hairline, lineWidth: 1)
                            }
                    }
                    .buttonStyle(AppPressableStyle())
                    .disabled(musicPlayer.isProcessing)
                }

                if musicPlayer.hasCustomAudio {
                    Button {
                        musicPlayer.resetToDefaultMusic()
                    } label: {
                        Label(language.text("music.reset_default"), systemImage: "arrow.uturn.backward")
                            .font(.system(size: 11.5, weight: .bold, design: .rounded))
                            .foregroundStyle(AppTheme.goldSoft)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 9)
                            .background(AppTheme.gold.opacity(0.12), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                            .overlay {
                                RoundedRectangle(cornerRadius: 11, style: .continuous)
                                    .strokeBorder(AppTheme.gold.opacity(0.32), lineWidth: 0.9)
                            }
                    }
                    .buttonStyle(AppPressableStyle())
                    .disabled(musicPlayer.isProcessing)
                }
            }
        }
        .onAppear {
            appNameInput = themeStore.customAppName ?? ""
        }
        .onChange(of: themeStore.customAppName) { newValue in
            let next = newValue ?? ""
            if appNameInput != next && !isAppNameFocused {
                appNameInput = next
            }
        }
        .onChange(of: themeStore.videoAudioPromptToken) { token in
            guard token > 0 else { return }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
                if activePicker == nil {
                    showExtractVideoAudioAlert = true
                }
            }
        }
        .alert(language.text("music.extract_prompt_title"), isPresented: $showExtractVideoAudioAlert) {
            Button(language.text("music.extract_prompt_confirm")) {
                themeStore.extractAudioFromCurrentBackgroundVideo()
            }
            Button(language.text("music.extract_prompt_keep"), role: .cancel) {}
        } message: {
            Text(language.text("music.extract_prompt_message"))
        }
        .sheet(item: $activePicker) { mode in
            switch mode {
            case .avatarPhotoLibrary:
                AppPhotoLibraryPicker(
                    filter: .images,
                    onImageData: { data in
                        activePicker = nil
                        themeStore.importAvatarData(data)
                    },
                    onVideoURL: nil,
                    onCancel: { activePicker = nil }
                )
                .ignoresSafeArea()
            case .avatarFiles:
                FileDocumentPicker(
                    allowedContentTypes: [.image],
                    copiesSelectedDocument: true,
                    allowsMultipleSelection: false,
                    onSelection: { result in
                        activePicker = nil
                        if case .success(let urls) = result, let first = urls.first {
                            themeStore.importAvatarURL(first, securityScoped: true)
                        }
                    },
                    onCancel: { activePicker = nil }
                )
                .ignoresSafeArea()
            case .photoLibraryMedia:
                AppPhotoLibraryPicker(
                    filter: .any(of: [.images, .videos]),
                    onImageData: { data in
                        activePicker = nil
                        themeStore.importImageData(data)
                    },
                    onVideoURL: { videoURL in
                        activePicker = nil
                        themeStore.importVideoURL(videoURL, securityScoped: false, deleteSourceOnFinish: true)
                    },
                    onCancel: { activePicker = nil }
                )
                .ignoresSafeArea()
            case .filesMedia:
                FileDocumentPicker(
                    allowedContentTypes: [.image, .movie, .mpeg4Movie, .quickTimeMovie],
                    copiesSelectedDocument: true,
                    allowsMultipleSelection: false,
                    onSelection: { result in
                        activePicker = nil
                        if case .success(let urls) = result, let first = urls.first {
                            if Self.isVideoFileURL(first) {
                                themeStore.importVideoURL(first, securityScoped: true, deleteSourceOnFinish: false)
                            } else {
                                themeStore.importImageURL(first, securityScoped: true)
                            }
                        }
                    },
                    onCancel: { activePicker = nil }
                )
                .ignoresSafeArea()
            case .audioExtractPhotoLibraryVideo:
                AppPhotoLibraryPicker(
                    filter: .videos,
                    onImageData: { _ in activePicker = nil },
                    onVideoURL: { videoURL in
                        activePicker = nil
                        musicPlayer.extractAudioFromVideo(
                            at: videoURL,
                            securityScoped: false,
                            deleteSourceOnFinish: true,
                            displayName: nil
                        )
                    },
                    onCancel: { activePicker = nil }
                )
                .ignoresSafeArea()
            case .audioExtractFileVideo:
                FileDocumentPicker(
                    allowedContentTypes: [.movie, .mpeg4Movie, .quickTimeMovie],
                    copiesSelectedDocument: true,
                    allowsMultipleSelection: false,
                    onSelection: { result in
                        activePicker = nil
                        if case .success(let urls) = result, let first = urls.first {
                            musicPlayer.extractAudioFromVideo(
                                at: first,
                                securityScoped: true,
                                deleteSourceOnFinish: false,
                                displayName: first.lastPathComponent
                            )
                        }
                    },
                    onCancel: { activePicker = nil }
                )
                .ignoresSafeArea()
            case .audioFileImport:
                FileDocumentPicker(
                    allowedContentTypes: [.mp3, .mpeg4Audio, .wav, .audio],
                    copiesSelectedDocument: true,
                    allowsMultipleSelection: false,
                    onSelection: { result in
                        activePicker = nil
                        if case .success(let urls) = result, let first = urls.first {
                            musicPlayer.importAudioFile(from: first, securityScoped: true)
                        }
                    },
                    onCancel: { activePicker = nil }
                )
                .ignoresSafeArea()
            }
        }
    }

    private static func isVideoFileURL(_ url: URL) -> Bool {
        let ext = url.pathExtension.lowercased()
        if ["mp4", "mov", "m4v", "3gp", "avi"].contains(ext) {
            return true
        }
        if let utType = UTType(filenameExtension: ext) {
            return utType.conforms(to: .movie) || utType.conforms(to: .video)
        }
        return false
    }
}

struct CustomThemePickerSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.appLanguage) private var language

    var body: some View {
        AppNavigationStack {
            ScrollView(showsIndicators: false) {
                VStack(alignment: .leading, spacing: 16) {
                    Text(language.text("theme.sheet_subtitle"))
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(AppTheme.subduedText)
                        .fixedSize(horizontal: false, vertical: true)

                    StudioPanel {
                        CustomThemeControlCard(language: language)
                    }
                }
                .padding(.horizontal, AppTheme.pageInset)
                .padding(.top, 16)
                .padding(.bottom, 28)
            }
            .background { AppPageBackground() }
            .navigationTitle(language.text("theme.custom_title"))
            .navigationBarTitleDisplayMode(.inline)
            .appNavigationBarBackground(AppTheme.pageBackground.opacity(0.94))
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button(language.text("common.done")) { dismiss() }
                        .font(.system(size: 13, weight: .semibold, design: .rounded))
                        .foregroundStyle(AppTheme.accent)
                }
            }
        }
    }
}
