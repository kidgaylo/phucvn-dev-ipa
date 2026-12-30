import SwiftUI

struct HomeDashboardView: View {
    @Environment(\.appLanguage) private var language
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @EnvironmentObject private var keyAuthManager: KeyAuthManager
    @EnvironmentObject private var patchStore: PatchProjectStore
    @State private var hasAppeared = true
    @State private var heroLightProgress: CGFloat = -1.15
    @State private var heroOrbitRotation: Double = -5
    @State private var heroAuraScale: CGFloat = 1
    @State private var entranceGeneration = 0
    @State private var showModSkinStudio = false
    @State private var showCustomThemeSheet = false

    let isActive: Bool
    let onSelectSection: (AppSection) -> Void
    let onOpenSettings: () -> Void
    let onOpenLogs: () -> Void

    private let columns = [
        GridItem(.flexible(), spacing: 12),
        GridItem(.flexible(), spacing: 12)
    ]

    var body: some View {
        AppNavigationStack {
            ScrollView(showsIndicators: false) {
                VStack(alignment: .leading, spacing: 18) {
                    heading.appEntrance(isVisible: hasAppeared, delay: 0.00)
                    heroPanel.appEntrance(isVisible: hasAppeared, delay: 0.04)
                    if ExploitSupportPolicy.requiresProvisioningBundleIDNotice(
                        major: AppInfo.versionTuple.major,
                        minor: AppInfo.versionTuple.minor,
                        patch: AppInfo.versionTuple.patch,
                        build: AppInfo.osBuild
                    ) {
                        ProvisioningBundleIDNoticeCard(language: language)
                            .appEntrance(isVisible: hasAppeared, delay: 0.06)
                    }
                    licenseOverview.appEntrance(isVisible: hasAppeared, delay: 0.08)
                    quickAccess.appEntrance(isVisible: hasAppeared, delay: 0.12)
                    deviceOverview.appEntrance(isVisible: hasAppeared, delay: 0.16)
                    footer.appEntrance(isVisible: hasAppeared, delay: 0.20)
                }
                .frame(maxWidth: 760)
                .frame(maxWidth: .infinity)
                .padding(.horizontal, AppTheme.pageInset)
                .padding(.top, 13)
                .padding(.bottom, 96)
            }
            .background { AppPageBackground() }
            .navigationTitle("")
            .navigationBarTitleDisplayMode(.inline)
            .appNavigationBarHidden()
            .onAppear {
                hasAppeared = true
                if isActive { playEntrySequence() }
            }
            .onChange(of: isActive) { active in
                if active {
                    hasAppeared = true
                    playEntrySequence()
                } else {
                    entranceGeneration += 1
                    heroLightProgress = -1.15
                }
            }
        }
    }

    private func playEntrySequence() {
        entranceGeneration += 1
        let sequence = entranceGeneration
        hasAppeared = true
        heroLightProgress = -1.15
        guard !reduceMotion else {
            heroOrbitRotation = -5
            heroAuraScale = 1
            return
        }
        DispatchQueue.main.async {
            guard sequence == entranceGeneration, isActive else { return }
            withAnimation(.easeInOut(duration: 1.25)) {
                heroLightProgress = 1.18
            }
            withAnimation(.spring(response: 0.75, dampingFraction: 0.82)) {
                heroOrbitRotation = 4
                heroAuraScale = 1.04
            }
        }
    }

    private var heading: some View {
        HStack(spacing: 12) {
            AppLogo(size: 48)

            VStack(alignment: .leading, spacing: 4) {
                Text(AppBrand.name)
                    .font(.system(size: 17, weight: .heavy, design: .rounded))
                    .appTracking(-0.45)
                    .foregroundStyle(.white)
                    .lineLimit(1)
                    .minimumScaleFactor(0.78)

                Text(language.text("home.control_center"))
                    .font(.system(size: 9, weight: .bold, design: .rounded))
                    .appTracking(1.65)
                    .foregroundStyle(AppTheme.subduedText)
            }

            Spacer(minLength: 0)

            BackgroundMusicTogglePill(compactSize: 44)

            Menu {
                Button(action: onOpenSettings) {
                    Label(language.text("settings.title"), systemImage: "gearshape")
                }
                Button(action: onOpenLogs) {
                    Label(language.text("accessibility.open_logs"), systemImage: "apple.terminal")
                }
            } label: {
                Image(systemName: "gearshape.fill")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(AppTheme.accent)
                    .frame(width: 44, height: 44)
                    .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                    .overlay {
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .strokeBorder(Color.white.opacity(0.17), lineWidth: 1)
                    }
            }
            .accessibilityLabel(language.text("home.menu_settings_logs"))
        }
        .padding(.top, 4)
    }

    private var heroPanel: some View {
        let activeCount = patchStore.activeProjectIDs.count
        return ZStack(alignment: .topTrailing) {
            RoundedRectangle(cornerRadius: 26, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [
                            Color(red: 0.14, green: 0.13, blue: 0.15),
                            Color(red: 0.072, green: 0.073, blue: 0.092),
                            Color(red: 0.040, green: 0.042, blue: 0.056)
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )

            GeometryReader { proxy in
                ZStack {
                    Circle()
                        .fill(
                            RadialGradient(
                                colors: [AppTheme.gold.opacity(0.22), AppTheme.goldDeep.opacity(0.05), .clear],
                                center: .center,
                                startRadius: 6,
                                endRadius: 110
                            )
                        )
                        .frame(width: 220, height: 220)
                        .scaleEffect(heroAuraScale)
                    Circle()
                        .stroke(AppTheme.goldSoft.opacity(0.16), lineWidth: 1)
                        .frame(width: 170, height: 170)
                    Circle()
                        .stroke(Color.white.opacity(0.06), lineWidth: 1)
                        .frame(width: 225, height: 225)
                }
                .offset(x: proxy.size.width - 102, y: -48)
                .rotationEffect(.degrees(heroOrbitRotation))
                .clipped()
            }
            .accessibilityHidden(true)

            heroLightSweep

            VStack(alignment: .leading, spacing: 15) {
                HStack {
                    StudioEyebrow(text: language.text("home.eyebrow"))
                    Spacer()
                    Text(AppBrand.author)
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .appTracking(1.1)
                        .foregroundStyle(AppTheme.goldSoft)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(AppTheme.gold.opacity(0.12), in: Capsule())
                        .overlay {
                            Capsule().strokeBorder(AppTheme.gold.opacity(0.32), lineWidth: 0.8)
                        }
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text(language.text("home.hero_title"))
                        .font(.system(size: dynamicTypeSize.isAccessibilitySize ? 24 : 26, weight: .bold, design: .rounded))
                        .appTracking(-0.6)
                        .foregroundStyle(
                            LinearGradient(
                                colors: [Color.white, AppTheme.goldSoft, Color.white.opacity(0.86)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                        .fixedSize(horizontal: false, vertical: true)

                    Text(language.text("home.hero_subtitle"))
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(Color.white.opacity(0.70))
                        .lineSpacing(2.5)
                        .fixedSize(horizontal: false, vertical: true)
                }

                HStack(spacing: 8) {
                    AppStatusPill(title: language.text("home.system_ready"), tint: AppTheme.success)
                    if activeCount > 0 {
                        AppStatusPill(
                            title: language.text("home.active_mods_pill", Int64(activeCount)),
                            tint: AppTheme.gold,
                            systemName: "bolt.fill"
                        )
                    }
                }

                Button {
                    onSelectSection(.installed)
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "square.stack.3d.up.fill")
                            .font(.system(size: 13, weight: .bold))
                        Text(language.text("home.open_mods_cta"))
                            .font(.system(size: 14, weight: .bold, design: .rounded))
                        Spacer(minLength: 0)
                        Image(systemName: "arrow.right")
                            .font(.system(size: 13, weight: .bold))
                    }
                    .foregroundStyle(AppTheme.pageBackground)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
                    .background(AppTheme.goldGradient, in: RoundedRectangle(cornerRadius: 15, style: .continuous))
                    .shadow(color: AppTheme.gold.opacity(0.24), radius: 12, y: 4)
                }
                .buttonStyle(AppPressableStyle())
            }
            .padding(19)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .clipShape(RoundedRectangle(cornerRadius: 26, style: .continuous))
        .overlay { StudioGlassHighlight(cornerRadius: 26, intensity: 0.95) }
        .overlay { AppCardBorder(cornerRadius: 26, highlightGold: true) }
        .shadow(color: .black.opacity(0.42), radius: 22, y: 10)
        .shadow(color: AppTheme.gold.opacity(0.08), radius: 14, y: -2)
    }

    private var heroLightSweep: some View {
        GeometryReader { proxy in
            LinearGradient(
                colors: [.clear, Color.white.opacity(0.18), Color.white.opacity(0.08), .clear],
                startPoint: .top,
                endPoint: .bottom
            )
            .frame(width: max(110, proxy.size.width * 0.42))
            .rotationEffect(.degrees(20))
            .offset(x: heroLightProgress * proxy.size.width * 1.25)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }

    @ViewBuilder
    private var licenseOverview: some View {
        if let license = keyAuthManager.licenseInfo {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 15, style: .continuous)
                            .fill(AppTheme.gold.opacity(0.14))
                        RoundedRectangle(cornerRadius: 15, style: .continuous)
                            .strokeBorder(AppTheme.gold.opacity(0.32), lineWidth: 1)
                        Image(systemName: "key.fill")
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundStyle(AppTheme.goldSoft)
                    }
                    .frame(width: 44, height: 44)

                    VStack(alignment: .leading, spacing: 3) {
                        Text(language.text("gate.license_section"))
                            .font(.system(size: 9, weight: .bold, design: .rounded))
                            .appTracking(1.1)
                            .foregroundStyle(AppTheme.subduedText)
                        Text(license.keyMasked.isEmpty ? "—" : license.keyMasked)
                            .font(.system(size: 13, weight: .bold, design: .monospaced))
                            .foregroundStyle(.white)
                            .lineLimit(1)
                            .minimumScaleFactor(0.75)
                    }

                    Spacer(minLength: 8)

                    Button {
                        keyAuthManager.logout()
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "rectangle.portrait.and.arrow.right")
                                .font(.system(size: 11, weight: .bold))
                            Text(language.text("gate.switch_key_short"))
                                .font(.system(size: 11, weight: .bold, design: .rounded))
                        }
                        .foregroundStyle(AppTheme.danger)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(AppTheme.danger.opacity(0.12), in: Capsule())
                        .overlay {
                            Capsule().strokeBorder(AppTheme.danger.opacity(0.25), lineWidth: 1)
                        }
                    }
                    .buttonStyle(AppPressableStyle())
                }

                Divider()
                    .background(Color.white.opacity(0.08))

                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(language.text("gate.remaining_time_label"))
                            .font(.system(size: 9, weight: .bold, design: .rounded))
                            .foregroundStyle(AppTheme.subduedText)
                        LiveLicenseCountdownText(
                            expiresAt: keyAuthManager.licenseExpiresAt,
                            isPermanent: license.isPermanent,
                            language: language
                        )
                        .font(.system(size: 13, weight: .bold, design: .monospaced))
                        .foregroundStyle(AppTheme.success)
                        .monospacedDigit()
                    }

                    Spacer(minLength: 8)

                    VStack(alignment: .trailing, spacing: 2) {
                        Text(language.text("gate.license_expiry_label"))
                            .font(.system(size: 9, weight: .bold, design: .rounded))
                            .foregroundStyle(AppTheme.subduedText)
                        Text(license.isPermanent ? language.text("gate.permanent_label") : (license.expiry.isEmpty ? "—" : license.expiry))
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .foregroundStyle(Color.white.opacity(0.84))
                            .lineLimit(1)
                    }
                }

                if license.maxDevices > 0 {
                    HStack {
                        Text(language.text("gate.devices_label"))
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(AppTheme.subduedText)
                        Spacer()
                        Text("\(license.usedDevices)/\(license.maxDevices)")
                            .font(.system(size: 11, weight: .bold, design: .monospaced))
                            .foregroundStyle(AppTheme.accentSoft)
                    }
                }
            }
            .padding(14)
            .background(
                LinearGradient(
                    colors: [AppTheme.elevatedBackground, AppTheme.consoleBackground],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                ),
                in: RoundedRectangle(cornerRadius: 23, style: .continuous)
            )
            .overlay { StudioGlassHighlight(cornerRadius: 23, intensity: 0.75) }
            .overlay { AppCardBorder(cornerRadius: 23) }
        }
    }

    private var deviceOverview: some View {
        Button(action: onOpenSettings) {
            HStack(spacing: 13) {
                ZStack {
                    RoundedRectangle(cornerRadius: 17, style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [Color.white.opacity(0.13), Color.white.opacity(0.035)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                    RoundedRectangle(cornerRadius: 17, style: .continuous)
                        .strokeBorder(Color.white.opacity(0.16), lineWidth: 1)
                    Image(systemName: "iphone.gen3")
                        .font(.system(size: 23, weight: .light))
                        .foregroundStyle(AppTheme.accent)
                }
                .frame(width: 54, height: 58)

                VStack(alignment: .leading, spacing: 4) {
                    Text(language.text("home.current_device"))
                        .font(.system(size: 8, weight: .bold, design: .rounded))
                        .appTracking(1.25)
                        .foregroundStyle(AppTheme.subduedText)
                    Text(AppInfo.hardwareDisplayName)
                        .font(.system(size: 15, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                    Text("iOS \(AppInfo.osVersion) · \(AppInfo.osBuild)")
                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                        .foregroundStyle(AppTheme.subduedText)
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                }

                Spacer(minLength: 6)

                Image(systemName: "chevron.right")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundStyle(AppTheme.accentSoft)
            }
            .padding(13)
            .background(
                LinearGradient(
                    colors: [AppTheme.elevatedBackground, AppTheme.consoleBackground],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                ),
                in: RoundedRectangle(cornerRadius: 23, style: .continuous)
            )
            .overlay { StudioGlassHighlight(cornerRadius: 23, intensity: 0.8) }
            .overlay { AppCardBorder(cornerRadius: 23) }
        }
        .buttonStyle(AppPressableStyle())
        .accessibilityLabel(language.text("home.device_accessibility"))
    }

    private var quickAccess: some View {
        VStack(alignment: .leading, spacing: 13) {
            StudioSectionHeading(
                title: language.text("home.main_tools"),
                detail: language.text("home.tools_count")
            )

            LazyVGrid(columns: columns, spacing: 12) {
                Button {
                    onSelectSection(.installed)
                } label: {
                    HomeToolCard(
                        symbol: "square.stack.3d.up.fill",
                        title: language.text("home.tool_projects"),
                        detail: language.text("home.tool_projects_detail"),
                        tint: AppTheme.accent,
                        isVisible: hasAppeared,
                        entranceDelay: 0.22,
                        sheenDelay: 0.08
                    )
                }
                .buttonStyle(AppPressableStyle())

                Button {
                    showModSkinStudio = true
                } label: {
                    HomeToolCard(
                        symbol: keyAuthManager.canUseModSkin3D ? "wand.and.stars" : "lock.fill",
                        title: language.text("modskin.studio.title"),
                        detail: keyAuthManager.canUseModSkin3D
                            ? language.text("modskin.studio.subtitle")
                            : language.text("modskin.studio.locked_badge"),
                        tint: keyAuthManager.canUseModSkin3D ? AppTheme.gold : AppTheme.subduedText,
                        isVisible: hasAppeared,
                        entranceDelay: 0.25,
                        sheenDelay: 0.12
                    )
                }
                .buttonStyle(AppPressableStyle())
                .fullScreenCover(isPresented: $showModSkinStudio) {
                    ModSkinStudioView(initialGameCategory: .ffvn)
                        .environmentObject(patchStore)
                        .environmentObject(keyAuthManager)
                        .environment(\.appLanguage, language)
                }

                Button {
                    onSelectSection(.files)
                } label: {
                    HomeToolCard(
                        symbol: "folder.fill",
                        title: language.text("home.tool_files"),
                        detail: language.text("home.tool_files_detail"),
                        tint: AppTheme.info,
                        isVisible: hasAppeared,
                        entranceDelay: 0.29,
                        sheenDelay: 0.16
                    )
                }
                .buttonStyle(AppPressableStyle())

                NavigationLink {
                    CleanerView()
                } label: {
                    HomeToolCard(
                        symbol: "sparkles",
                        title: language.text("home.tool_cleaner"),
                        detail: language.text("home.tool_cleaner_detail"),
                        tint: AppTheme.success,
                        isVisible: hasAppeared,
                        entranceDelay: 0.36,
                        sheenDelay: 0.24
                    )
                }
                .buttonStyle(AppPressableStyle())

                if WallpaperFeatureSupportPolicy.isSupported(major: AppInfo.versionTuple.major) {
                    NavigationLink {
                        WallpaperLabView(
                            onOpenSettings: onOpenSettings,
                            onOpenLogs: onOpenLogs
                        )
                    } label: {
                        HomeToolCard(
                            symbol: "photo.on.rectangle.angled",
                            title: language.text("home.tool_wallpapers"),
                            detail: language.text("home.tool_wallpapers_detail"),
                            tint: AppTheme.accentSoft,
                            isVisible: hasAppeared,
                            entranceDelay: 0.43,
                            sheenDelay: 0.32
                        )
                    }
                    .buttonStyle(AppPressableStyle())
                } else {
                    Button(action: onOpenSettings) {
                        HomeToolCard(
                            symbol: "iphone.gen3",
                            title: language.text("home.tool_device_info"),
                            detail: language.text("home.tool_device_info_detail"),
                            tint: AppTheme.accentSoft,
                            isVisible: hasAppeared,
                            entranceDelay: 0.43,
                            sheenDelay: 0.32
                        )
                    }
                    .buttonStyle(AppPressableStyle())
                }

                NavigationLink {
                    FakeLagView()
                } label: {
                    HomeToolCard(
                        symbol: "bolt.shield.fill",
                        title: language.text("fakelag.home_card_title"),
                        detail: language.text("fakelag.home_card_detail"),
                        tint: AppTheme.success,
                        isVisible: hasAppeared,
                        entranceDelay: 0.48,
                        sheenDelay: 0.39
                    )
                }
                .buttonStyle(AppPressableStyle())

                Button {
                    showCustomThemeSheet = true
                } label: {
                    HomeToolCard(
                        symbol: "photo.fill.on.rectangle.fill",
                        title: language.text("theme.home_card_title"),
                        detail: language.text("theme.home_card_detail"),
                        tint: AppTheme.gold,
                        isVisible: hasAppeared,
                        entranceDelay: 0.46,
                        sheenDelay: 0.36
                    )
                }
                .buttonStyle(AppPressableStyle())
                .sheet(isPresented: $showCustomThemeSheet) {
                    CustomThemePickerSheet()
                        .environment(\.appLanguage, language)
                }
            }
        }
    }

    private var footer: some View {
        HStack(spacing: 8) {
            Capsule()
                .fill(AppTheme.accentSoft.opacity(0.45))
                .frame(width: 20, height: 2)
            Text("\(AppBrand.name) · \(AppBrand.author)")
                .font(.system(size: 9, weight: .bold, design: .rounded))
                .appTracking(1.6)
                .foregroundStyle(AppTheme.subduedText.opacity(0.7))
            Capsule()
                .fill(AppTheme.accentSoft.opacity(0.45))
                .frame(width: 20, height: 2)
        }
        .frame(maxWidth: .infinity)
        .padding(.top, 2)
    }
}

private struct HomeToolCard: View {
    let symbol: String
    let title: String
    let detail: String
    let tint: Color
    var isVisible: Bool = true
    var entranceDelay: Double = 0
    var sheenDelay: Double = 0

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top) {
                HomeToolSymbol(symbolName: symbol, tint: tint)
                Spacer(minLength: 0)
                Image(systemName: "arrow.up.right")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundStyle(AppTheme.subduedText)
                    .frame(width: 27, height: 27)
                    .background(Color.white.opacity(0.055), in: Circle())
            }

            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.system(size: 14, weight: .bold, design: .rounded))
                    .appTracking(-0.15)
                    .foregroundStyle(.white)
                    .lineLimit(1)
                    .minimumScaleFactor(0.84)
                Text(detail)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(AppTheme.subduedText)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, minHeight: 118, alignment: .leading)
        .padding(14)
        .background {
            RoundedRectangle(cornerRadius: 22, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [AppTheme.elevatedBackground, AppTheme.consoleBackground],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
                .overlay { StudioGlassHighlight(cornerRadius: 22, intensity: 0.9) }
                .overlay { AppCardBorder(cornerRadius: 22) }
                .drawingGroup()
                .shadow(color: .black.opacity(0.22), radius: 8, y: 4)
        }
        .appEntrance(isVisible: isVisible, delay: entranceDelay)
    }
}

private struct HomeToolSymbol: View {
    let symbolName: String
    let tint: Color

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
                .strokeBorder(Color.white.opacity(0.18), lineWidth: 1)
            RoundedRectangle(cornerRadius: 13, style: .continuous)
                .fill(LinearGradient(colors: [Color.white.opacity(0.12), .clear], startPoint: .topLeading, endPoint: .bottomTrailing))
            Image(systemName: symbolName)
                .font(.system(size: 19, weight: .semibold))
                .foregroundStyle(tint)
                .shadow(color: tint.opacity(0.34), radius: 7, y: 1)
        }
        .frame(width: 43, height: 43)
        .shadow(color: tint.opacity(0.10), radius: 9, y: 3)
    }
}
