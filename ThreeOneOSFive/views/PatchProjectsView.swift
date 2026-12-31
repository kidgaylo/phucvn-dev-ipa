import CryptoKit
import SwiftUI
import UIKit
import UniformTypeIdentifiers

private enum PatchPackagePickerPolicy {
    static let packageType = UTType(filenameExtension: "3105") ?? .data
    static let allowedContentTypes: [UTType] = [packageType, .data]
    static let copiesSelectedDocument = true
}

private enum WallpaperPackagePickerPolicy {
    static let packageType = UTType(filenameExtension: "tendies") ?? .data
    static let allowedContentTypes: [UTType] = [packageType, .data]
}

struct PatchProjectsView: View {
    @Environment(\.appLanguage) private var language
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @EnvironmentObject private var draftCoordinator: PatchDraftCoordinator
    @EnvironmentObject private var store: PatchProjectStore
    @EnvironmentObject private var keyAuthManager: KeyAuthManager
    @ObservedObject private var themeStore = CustomThemeImageStore.shared
    @Namespace private var gameCategoryNamespace
    @Namespace private var categoryNamespace
    @State private var showCreate = false
    @State private var showImporter = false
    @State private var showWallpaperImporter = false
    @State private var showModSkinStudio = false
    @State private var showCleaner = false
    @State private var wallpaperPackages: [WallpaperStagedPackage] = []
    @State private var activeAlert: PatchProjectsAlert?
    @State private var isImportingWallpapers = false
    @State private var showSimulatedWallpaperDetail = false
    @State private var simulatedWallpaperDetailGate = OneShotPresentationGate()
    @State private var selectedGameCategory: PatchGameCategory = .ffvn
    @State private var selectedCategory: PatchLibraryCategory = .aim
    @State private var searchText = ""
    @State private var showActiveOnly = false
    @State private var isSyncingServer = false
    let onOpenSettings: () -> Void
    let onOpenLogs: () -> Void

    private var allProjectItems: [PatchLibraryItem] { store.items }

    private var gameProjectItems: [PatchLibraryItem] {
        allProjectItems.filter { $0.gameCategory == selectedGameCategory }
    }

    private var activeGameProjectCount: Int {
        gameProjectItems.filter { store.isApplied($0.id) }.count
    }

    private var trimmedSearchQuery: String {
        searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var isQuickFilterActive: Bool {
        !trimmedSearchQuery.isEmpty || showActiveOnly
    }

    private var quickFilteredItems: [PatchLibraryItem] {
        let query = trimmedSearchQuery
        return gameProjectItems.filter { item in
            if showActiveOnly && !store.isApplied(item.id) {
                return false
            }
            if !query.isEmpty {
                let localizedName = item.displayName(fallback: "", language: language)
                let rawName = item.displayName(fallback: "")
                let file = item.packageURL.deletingPathExtension().lastPathComponent
                return localizedName.localizedCaseInsensitiveContains(query)
                    || rawName.localizedCaseInsensitiveContains(query)
                    || file.localizedCaseInsensitiveContains(query)
            }
            return true
        }
    }

    private func projectItems(for category: PatchLibraryCategory) -> [PatchLibraryItem] {
        gameProjectItems.filter { $0.category == category }
    }

    private var uncategorizedProjectItems: [PatchLibraryItem] {
        gameProjectItems.filter { $0.category == nil }
    }

    private var visibleFeatureCategories: [PatchLibraryCategory] {
        PatchLibraryCategory.allCases
    }

    private var activeGameHeaderCount: Int {
        let loaded = gameProjectItems.count
        let catalog = BundledPatchCatalog.bundledCount(for: selectedGameCategory)
        let baseCount = store.isLoadingGameCategory(selectedGameCategory) ? max(loaded, catalog) : loaded
        return baseCount + wallpaperPackages.count
    }

    private var allWallpaperPackages: [WallpaperStagedPackage] { wallpaperPackages }

    private var hasLocalContent: Bool {
        !store.items.isEmpty || !wallpaperPackages.isEmpty
    }

    init(
        onOpenSettings: @escaping () -> Void = {},
        onOpenLogs: @escaping () -> Void = {}
    ) {
        self.onOpenSettings = onOpenSettings
        self.onOpenLogs = onOpenLogs
#if targetEnvironment(simulator)
        _showCreate = State(
            initialValue: ProcessInfo.processInfo.arguments.contains("--simulate-patch-editor")
        )
#endif
    }

    var body: some View {
        AppNavigationStack {
            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    AppLogo(size: 46)
                    VStack(alignment: .leading, spacing: 3) {
                        StudioEyebrow(text: language.text("projects.eyebrow"))
                        Text(language.text("projects.title"))
                            .font(.system(size: 24, weight: .bold, design: .rounded))
                            .appTracking(-0.45)
                            .foregroundStyle(.white)
                        Text(language.text("projects.subtitle"))
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(AppTheme.subduedText)
                    }
                    Spacer(minLength: 4)
                    BackgroundMusicTogglePill(compactSize: 36)
                    if activeGameProjectCount > 0 {
                        Button {
                            withAnimation(reduceMotion ? nil : .spring(response: 0.26, dampingFraction: 0.82)) {
                                showActiveOnly.toggle()
                            }
                        } label: {
                            HStack(spacing: 5) {
                                Circle()
                                    .fill(AppTheme.success)
                                    .frame(width: 7, height: 7)
                                Text(language.text("projects.active_count_short", Int64(activeGameProjectCount)))
                                    .font(.system(size: 11, weight: .bold, design: .rounded))
                            }
                            .foregroundStyle(showActiveOnly ? AppTheme.pageBackground : AppTheme.success)
                            .padding(.horizontal, 11)
                            .padding(.vertical, 7)
                            .background(
                                showActiveOnly ? AppTheme.success : AppTheme.success.opacity(0.14),
                                in: Capsule()
                            )
                            .overlay {
                                Capsule().strokeBorder(AppTheme.success.opacity(0.45), lineWidth: 1)
                            }
                        }
                        .buttonStyle(AppPressableStyle())
                    } else {
                        Text(String(format: "%02d", activeGameHeaderCount))
                            .font(.system(size: 12, weight: .bold, design: .monospaced))
                            .foregroundStyle(AppTheme.goldSoft)
                            .padding(.horizontal, 11)
                            .padding(.vertical, 7)
                            .background(AppTheme.gold.opacity(0.12), in: Capsule())
                            .overlay { Capsule().strokeBorder(AppTheme.gold.opacity(0.28), lineWidth: 1) }
                    }
                }
                .padding(.horizontal, AppTheme.pageInset)
                .padding(.top, 12)
                .padding(.bottom, 8)

                gameCategoryFilterBar

                if !gameProjectItems.isEmpty {
                    searchAndQuickFilterBar

                    if !isQuickFilterActive {
                        categoryFilterBar
                            .padding(.bottom, 4)
                    }
                }

                ScrollView(showsIndicators: false) {
                    VStack(alignment: .leading, spacing: 18) {
                        if (!hasLocalContent && (store.isBusy || isImportingWallpapers))
                            || (gameProjectItems.isEmpty && store.isLoadingGameCategory(selectedGameCategory)) {
                            loadingState
                        } else if gameProjectItems.isEmpty && allWallpaperPackages.isEmpty {
                            emptyState
                        } else {
                            if !gameProjectItems.isEmpty {
                                if isQuickFilterActive {
                                    let matches = quickFilteredItems
                                    if matches.isEmpty {
                                        VStack(spacing: 10) {
                                            Image(systemName: showActiveOnly ? "power.circle" : "magnifyingglass")
                                                .font(.system(size: 28, weight: .light))
                                                .foregroundStyle(AppTheme.gold)
                                            Text(language.text("projects.empty_search_title"))
                                                .font(.system(size: 15, weight: .bold, design: .rounded))
                                                .foregroundStyle(.white)
                                            Text(language.text("projects.empty_search_message"))
                                                .font(.system(size: 12, weight: .medium))
                                                .foregroundStyle(AppTheme.subduedText)
                                                .multilineTextAlignment(.center)
                                        }
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 44)
                                    } else {
                                        VStack(alignment: .leading, spacing: 12) {
                                            categorySectionHeader(
                                                title: showActiveOnly
                                                    ? language.text("projects.active_only")
                                                    : language.text("projects.search_results"),
                                                systemImage: showActiveOnly ? "bolt.circle.fill" : "magnifyingglass",
                                                count: matches.count
                                            )
                                            LazyVStack(spacing: 10) {
                                                ForEach(matches) { item in
                                                    itemCard(item)
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    if selectedCategory == .modskin {
                                        modSkinStudioBanner
                                    }
                                    let sectionItems = projectItems(for: selectedCategory)
                                    VStack(alignment: .leading, spacing: 12) {
                                        categorySectionHeader(
                                            title: selectedCategory.title,
                                            systemImage: selectedCategory.systemImage,
                                            count: sectionItems.count
                                        )
                                        LazyVStack(spacing: 10) {
                                            ForEach(sectionItems) { item in
                                                itemCard(item)
                                            }
                                        }
                                    }

                                    if !uncategorizedProjectItems.isEmpty {
                                        VStack(alignment: .leading, spacing: 12) {
                                            categorySectionHeader(
                                                title: language.text("projects.other_section"),
                                                systemImage: "shippingbox.fill",
                                                count: uncategorizedProjectItems.count
                                            )
                                            LazyVStack(spacing: 10) {
                                                ForEach(uncategorizedProjectItems) { item in
                                                    itemCard(item)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if !allWallpaperPackages.isEmpty {
                                VStack(alignment: .leading, spacing: 12) {
                                    StudioSectionHeading(
                                        title: language.text("tab.wallpapers"),
                                        detail: "\(allWallpaperPackages.count)"
                                    )
                                    LazyVStack(spacing: 10) {
                                        ForEach(allWallpaperPackages) { package in
                                            NavigationLink {
                                                InstalledWallpaperPackageDetailView(
                                                    package: package,
                                                    onApplied: reloadWallpaperPackages
                                                )
                                            } label: {
                                                wallpaperCard(package)
                                            }
                                            .buttonStyle(AppPressableStyle())
                                            .contextMenu {
                                                Button(role: .destructive) {
                                                    activeAlert = .wallpaperDelete(package)
                                                } label: {
                                                    Label(
                                                        language.text("common.delete"),
                                                        systemImage: "trash"
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        originalFilesSection

                        VStack(alignment: .leading, spacing: 12) {
                            StudioSectionHeading(title: language.text("repository.utilities"))
                            cleanerCard
                        }
                    }
                    .frame(maxWidth: 760)
                    .frame(maxWidth: .infinity)
                    .padding(.horizontal, AppTheme.pageInset)
                    .padding(.top, 8)
                    .padding(.bottom, 96)
                }
                .refreshable {
                    await keyAuthManager.refreshCatalogNow()
                }
            }
            .background { AppPageBackground() }
            .navigationTitle("")
            .navigationBarTitleDisplayMode(.inline)
            .appNavigationBarBackground(AppTheme.pageBackground.opacity(0.94))
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        guard !isSyncingServer else { return }
                        isSyncingServer = true
                        Task {
                            await keyAuthManager.refreshCatalogNow()
                            await MainActor.run {
                                isSyncingServer = false
                            }
                        }
                    } label: {
                        if isSyncingServer {
                            ProgressView()
                                .controlSize(.small)
                                .tint(AppTheme.gold)
                        } else {
                            Image(systemName: "arrow.clockwise")
                                .foregroundStyle(AppTheme.goldSoft)
                        }
                    }
                    .disabled(isSyncingServer)
                    .accessibilityLabel(language.text("projects.sync_server"))
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Menu {
                        Button {
                            showModSkinStudio = true
                        } label: {
                            Label(
                                language.text("modskin.studio.open_button"),
                                systemImage: keyAuthManager.canUseModSkin3D ? "wand.and.stars" : "lock.fill"
                            )
                        }
                        Button {
                            showCreate = true
                        } label: {
                            Label(language.text("patch.new"), systemImage: "doc.badge.plus")
                        }
                        Button {
                            showImporter = true
                        } label: {
                            Label(language.text("patch.import"), systemImage: "square.and.arrow.down")
                        }
                        Button {
                            showWallpaperImporter = true
                        } label: {
                            Label(
                                language.text("wallpaper.import"),
                                systemImage: "photo.badge.plus"
                            )
                        }
                    } label: {
                        if store.isBusy || isImportingWallpapers {
                            ProgressView()
                        } else {
                            Image(systemName: "plus")
                        }
                    }
                    .disabled(store.isBusy || isImportingWallpapers)
                    .accessibilityLabel(language.text("patch.add"))
                }
                AppUtilityToolbar(
                    language: language,
                    onOpenSettings: onOpenSettings,
                    onOpenLogs: onOpenLogs
                )
            }
            .sheet(isPresented: $showImporter) {
                FileDocumentPicker(
                    allowedContentTypes: PatchPackagePickerPolicy.allowedContentTypes,
                    copiesSelectedDocument: PatchPackagePickerPolicy.copiesSelectedDocument,
                    allowsMultipleSelection: false,
                    onSelection: { result in
                        showImporter = false
                        if case .success(let urls) = result, let url = urls.first {
                            store.importPackage(at: url)
                        }
                    },
                    onCancel: {
                        showImporter = false
                    }
                )
                .ignoresSafeArea()
            }
            .fullScreenCover(isPresented: $showModSkinStudio) {
                ModSkinStudioView(initialGameCategory: selectedGameCategory)
                    .environmentObject(store)
                    .environmentObject(keyAuthManager)
                    .environment(\.appLanguage, language)
            }
            .sheet(isPresented: $showCreate) {
                PatchProjectEditorView(
                    existingProject: nil,
                    passwordIsProtected: false
                ) { project, password in
                    store.create(project: project, password: password)
                }
            }
            .sheet(isPresented: $showCleaner) {
                CleanerView()
            }
            .sheet(item: $draftCoordinator.request) { request in
                PatchProjectEditorView(
                    existingProject: nil,
                    passwordIsProtected: false,
                    initialDraft: request.draft
                ) { project, password in
                    store.create(project: project, password: password)
                    draftCoordinator.clear()
                }
            }
            .sheet(isPresented: $showWallpaperImporter) {
                FileDocumentPicker(
                    allowedContentTypes: WallpaperPackagePickerPolicy.allowedContentTypes,
                    copiesSelectedDocument: true,
                    allowsMultipleSelection: true,
                    onSelection: { result in
                        showWallpaperImporter = false
                        if case .success(let urls) = result, !urls.isEmpty {
                            importWallpaperPackages(urls)
                        }
                    },
                    onCancel: {
                        showWallpaperImporter = false
                    }
                )
                .ignoresSafeArea()
            }
            .alert(item: $activeAlert) { alert in
                switch alert {
                case .maintenance(let feedback), .wallpaperFeedback(let feedback):
                    return Alert(
                        title: Text(language.text(feedback.titleKey)),
                        message: Text(feedback.message),
                        dismissButton: .default(Text(language.text("common.ok")))
                    )
                case .wallpaperDelete(let package):
                    return Alert(
                        title: Text(language.text("wallpaper.delete_title")),
                        message: Text(language.text(
                            "wallpaper.delete_message",
                            package.displayName
                        )),
                        primaryButton: .destructive(
                            Text(language.text("common.delete"))
                        ) {
                            deleteWallpaperPackage(package)
                        },
                        secondaryButton: .cancel(Text(language.text("common.cancel")))
                    )
                }
            }
            .onAppear {
                reloadWallpaperPackages()
                consumeExternalImport()
#if targetEnvironment(simulator)
                if ProcessInfo.processInfo.arguments.contains(
                    "--simulate-wallpaper-detail"
                ), !wallpaperPackages.isEmpty,
                   simulatedWallpaperDetailGate.claim() {
                    DispatchQueue.main.async {
                        showSimulatedWallpaperDetail = true
                    }
                }
#endif
            }
            .appNavigationDestination(isPresented: $showSimulatedWallpaperDetail) {
                if let package = wallpaperPackages.first {
                    InstalledWallpaperPackageDetailView(
                        package: package,
                        onApplied: reloadWallpaperPackages
                    )
                }
            }
            .onChange(of: draftCoordinator.importRequest?.id) { _ in
                consumeExternalImport()
            }
        }
    }

    private func consumeExternalImport() {
        guard let request = draftCoordinator.importRequest else { return }
        draftCoordinator.clearImport()
        store.importPackage(from: request.source)
    }

    private func wallpaperCard(_ package: WallpaperStagedPackage) -> some View {
        HStack(spacing: 13) {
            AppRowIcon(
                systemName: wallpaperSymbol,
                tint: AppTheme.accentSoft,
                symbolSize: 18,
                frameSize: 44
            )
            VStack(alignment: .leading, spacing: 4) {
                Text(package.displayName)
                    .font(.system(size: 14.5, weight: .bold, design: .rounded))
                    .foregroundStyle(.white)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                Text(language.text(
                    "wallpaper.package_summary",
                    Int64(package.payload.descriptors.count),
                    ByteCountFormatter.string(
                        fromByteCount: package.payload.totalBytes,
                        countStyle: .file
                    )
                ))
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(AppTheme.subduedText)
                .lineLimit(1)
            }
            Spacer(minLength: 8)
            Image(systemName: "arrow.up.right")
                .font(.system(size: 11, weight: .bold))
                .foregroundStyle(AppTheme.subduedText)
                .frame(width: 28, height: 28)
                .background(Color.white.opacity(0.06), in: Circle())
        }
        .frame(maxWidth: .infinity, minHeight: 70, alignment: .leading)
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background {
            ZStack {
                LinearGradient(
                    colors: [Color(red: 0.055, green: 0.055, blue: 0.068), Color(red: 0.03, green: 0.03, blue: 0.038)],
                    startPoint: .leading,
                    endPoint: .trailing
                )

                GeometryReader { proxy in
                    Group {
                        if let bgImage = themeStore.effectiveBackgroundImage {
                            Image(uiImage: bgImage)
                                .resizable()
                                .scaledToFill()
                        } else {
                            Image("ModButtonBuffaloBanner")
                                .resizable()
                                .scaledToFill()
                        }
                    }
                    .frame(width: proxy.size.width, height: proxy.size.height)
                    .clipped()
                    .opacity(0.75)
                }

                LinearGradient(
                    stops: [
                        .init(color: Color(red: 0.05, green: 0.05, blue: 0.06).opacity(0.95), location: 0.0),
                        .init(color: Color(red: 0.05, green: 0.05, blue: 0.06).opacity(0.76), location: 0.40),
                        .init(color: .clear, location: 0.80),
                        .init(color: Color.black.opacity(0.32), location: 1.0)
                    ],
                    startPoint: .leading,
                    endPoint: .trailing
                )
            }
            .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
        }
        .overlay { StudioGlassHighlight(cornerRadius: 18, intensity: 0.9) }
        .overlay { AppCardBorder(cornerRadius: 18) }
        .shadow(color: .black.opacity(0.18), radius: 6, y: 3)
    }

    private var cleanerCard: some View {
        Button {
            showCleaner = true
        } label: {
            HStack(spacing: 13) {
                AppRowIcon(
                    systemName: "sparkles",
                    tint: AppTheme.success,
                    symbolSize: 19,
                    frameSize: 44
                )
                VStack(alignment: .leading, spacing: 4) {
                    Text(language.text("tab.cleaner"))
                        .font(.system(size: 14, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)
                    Text(language.text("repository.cleaner_subtitle"))
                        .font(.system(size: 10, weight: .medium))
                        .foregroundStyle(AppTheme.subduedText)
                        .lineLimit(2)
                }
                Spacer(minLength: 6)
                Image(systemName: "arrow.up.right")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundStyle(AppTheme.accent)
                    .frame(width: 30, height: 30)
                    .background(Color.white.opacity(0.07), in: Circle())
            }
            .padding(15)
            .background(
                LinearGradient(
                    colors: [AppTheme.elevatedBackground, AppTheme.consoleBackground],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                ),
                in: RoundedRectangle(cornerRadius: 22, style: .continuous)
            )
            .overlay { StudioGlassHighlight(cornerRadius: 22, intensity: 0.8) }
            .overlay { AppCardBorder(cornerRadius: 22) }
            .shadow(color: .black.opacity(0.18), radius: 6, y: 3)
        }
        .buttonStyle(AppPressableStyle())
    }

    private var originalFilesSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 10) {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.uturn.backward.circle.fill")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundStyle(AppTheme.accentSoft)
                    Text("\(language.text("original.section_title")) · \(selectedGameCategory.title)")
                        .font(.system(size: 17, weight: .bold, design: .rounded))
                        .appTracking(-0.2)
                        .foregroundStyle(.white)
                }
                Spacer(minLength: 6)
                Button {
                    store.applyAllOriginalFiles(for: selectedGameCategory)
                } label: {
                    HStack(spacing: 5) {
                        if store.isApplyingAnyOriginalFile {
                            ProgressView()
                                .controlSize(.mini)
                                .tint(AppTheme.pageBackground)
                        }
                        Text(language.text("original.apply_all"))
                            .font(.system(size: 11, weight: .bold, design: .rounded))
                    }
                    .foregroundStyle(AppTheme.pageBackground)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 6)
                    .background(AppTheme.accent, in: Capsule())
                }
                .buttonStyle(AppPressableStyle())
                .disabled(store.isApplyingAnyOriginalFile)
            }

            VStack(spacing: 10) {
                ForEach(BundledOriginalFile.files(for: selectedGameCategory)) { file in
                    originalFileCard(file)
                }
            }
        }
    }

    private func originalFileCard(_ file: BundledOriginalFile) -> some View {
        let isApplying = store.isApplyingOriginalFile(file.id)
        let sizeText = ByteCountFormatter.string(fromByteCount: file.byteCount, countStyle: .file)

        return HStack(spacing: 12) {
            AppRowIcon(
                systemName: "doc.fill",
                tint: AppTheme.accentSoft,
                symbolSize: 17,
                frameSize: 40
            )

            VStack(alignment: .leading, spacing: 3) {
                Text(file.filename)
                    .font(.system(size: 12, weight: .bold, design: .monospaced))
                    .foregroundStyle(.white)
                    .lineLimit(2)
                    .minimumScaleFactor(0.8)
                    .multilineTextAlignment(.leading)

                Text("\(file.bundleID) · \(sizeText)")
                    .font(.system(size: 10, weight: .medium))
                    .foregroundStyle(AppTheme.subduedText)
                    .lineLimit(1)
            }

            Spacer(minLength: 6)

            Button {
                store.applyOriginalFile(file)
            } label: {
                Group {
                    if isApplying {
                        ProgressView()
                            .controlSize(.small)
                            .tint(.white)
                    } else {
                        Text(language.text("original.apply_button"))
                            .font(.system(size: 11, weight: .bold, design: .rounded))
                            .foregroundStyle(.white)
                    }
                }
                .frame(minWidth: 66, minHeight: 32)
                .padding(.horizontal, 10)
                .background(
                    AppTheme.info.opacity(0.22),
                    in: Capsule()
                )
                .overlay {
                    Capsule()
                        .strokeBorder(AppTheme.info.opacity(0.45), lineWidth: 1)
                }
            }
            .buttonStyle(AppPressableStyle())
            .disabled(store.isApplyingAnyOriginalFile)
        }
        .padding(13)
        .background {
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [AppTheme.elevatedBackground, AppTheme.consoleBackground],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
                .overlay { StudioGlassHighlight(cornerRadius: 20, intensity: 0.8) }
                .overlay { AppCardBorder(cornerRadius: 20) }
                .shadow(color: .black.opacity(0.14), radius: 4, y: 2)
        }
    }

    private var wallpaperSymbol: String {
        if #available(iOS 18.0, *) {
            return "photo.on.rectangle.angled.fill"
        }
        return "photo.fill.on.rectangle.fill"
    }

    private func reloadWallpaperPackages() {
        DispatchQueue.global(qos: .userInitiated).async {
            let loaded = WallpaperPackageStore.packages()
            DispatchQueue.main.async {
                wallpaperPackages = loaded
            }
        }
    }

    private func deleteWallpaperPackage(_ package: WallpaperStagedPackage) {
        do {
            try WallpaperPackageStore.delete(package)
            reloadWallpaperPackages()
        } catch {
            activeAlert = .wallpaperFeedback(WallpaperImportFeedback(
                titleKey: "wallpaper.operation_failed",
                message: wallpaperErrorMessage(error)
            ))
        }
    }

    private func importWallpaperPackages(_ urls: [URL]) {
        guard !isImportingWallpapers else { return }
        isImportingWallpapers = true
        DispatchQueue.global(qos: .userInitiated).async {
            var imported = 0
            var failures: [String] = []
            for url in urls {
                do {
                    _ = try WallpaperPackageStore.importPackage(from: url)
                    imported += 1
                    log("wallpaper: staged \(url.lastPathComponent)")
                } catch {
                    failures.append(
                        "\(url.lastPathComponent): \(wallpaperErrorMessage(error))"
                    )
                    log("wallpaper: import rejected \(url.lastPathComponent)")
                }
            }
            DispatchQueue.main.async {
                isImportingWallpapers = false
                reloadWallpaperPackages()
                activeAlert = .wallpaperFeedback(WallpaperImportFeedback(
                    titleKey: failures.isEmpty
                        ? "wallpaper.import_done_title"
                        : "wallpaper.import_result_title",
                    message: failures.isEmpty
                        ? language.text(
                            "wallpaper.import_done_message",
                            Int64(imported)
                        )
                        : failures.joined(separator: "\n")
                ))
            }
        }
    }

    private func wallpaperErrorMessage(_ error: Error) -> String {
        if let wallpaperError = error as? WallpaperLabError {
            return language.text(wallpaperError.localizationKey)
        }
        return language.text("wallpaper.error.unknown")
    }

    private var searchAndQuickFilterBar: some View {
        HStack(spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(AppTheme.gold.opacity(0.8))
                TextField(language.text("projects.search_placeholder"), text: $searchText)
                    .font(.system(size: 13, weight: .medium, design: .rounded))
                    .foregroundStyle(.white)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                if !searchText.isEmpty {
                    Button {
                        searchText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 14))
                            .foregroundStyle(AppTheme.subduedText)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(AppTheme.consoleBackground.opacity(0.92), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(trimmedSearchQuery.isEmpty ? AppTheme.hairline : AppTheme.gold.opacity(0.45), lineWidth: 1)
            }

            Button {
                withAnimation(reduceMotion ? nil : .spring(response: 0.26, dampingFraction: 0.84)) {
                    showActiveOnly.toggle()
                }
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: showActiveOnly ? "checkmark.circle.fill" : "power")
                        .font(.system(size: 11, weight: .bold))
                    Text(language.text("projects.active_only"))
                        .font(.system(size: 11.5, weight: .bold, design: .rounded))
                        .lineLimit(1)
                }
                .foregroundStyle(showActiveOnly ? AppTheme.pageBackground : AppTheme.accentSoft)
                .padding(.horizontal, 12)
                .padding(.vertical, 9.5)
                .background(
                    showActiveOnly
                        ? AnyShapeStyle(AppTheme.success)
                        : AnyShapeStyle(AppTheme.consoleBackground.opacity(0.92)),
                    in: RoundedRectangle(cornerRadius: 14, style: .continuous)
                )
                .overlay {
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .strokeBorder(showActiveOnly ? AppTheme.success : AppTheme.hairline, lineWidth: 1)
                }
            }
            .buttonStyle(AppPressableStyle())
        }
        .padding(.horizontal, AppTheme.pageInset)
        .padding(.vertical, 4)
    }

    private var gameCategoryFilterBar: some View {
        HStack(spacing: 6) {
            ForEach(PatchGameCategory.allCases) { gameCategory in
                let loadedCount = allProjectItems.filter { $0.gameCategory == gameCategory }.count
                let displayCount = store.loadedGameCategories.contains(gameCategory)
                    ? loadedCount
                    : max(loadedCount, BundledPatchCatalog.bundledCount(for: gameCategory))
                gameCategoryChip(
                    category: gameCategory,
                    count: displayCount,
                    isLoading: store.isLoadingGameCategory(gameCategory),
                    isSelected: selectedGameCategory == gameCategory
                ) {
                    selectGameCategory(gameCategory)
                }
            }
        }
        .padding(5)
        .background(AppTheme.consoleBackground.opacity(0.94), in: RoundedRectangle(cornerRadius: 17, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 17, style: .continuous)
                .strokeBorder(AppTheme.gold.opacity(0.22), lineWidth: 1)
        }
        .padding(.horizontal, AppTheme.pageInset)
        .padding(.bottom, 4)
    }

    private func gameCategoryChip(
        category: PatchGameCategory,
        count: Int,
        isLoading: Bool,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            VStack(spacing: 2) {
                HStack(spacing: 4) {
                    if isLoading {
                        ProgressView()
                            .controlSize(.mini)
                            .tint(isSelected ? AppTheme.pageBackground : AppTheme.goldSoft)
                    } else {
                        Image(systemName: category.systemImage)
                            .font(.system(size: 11, weight: .bold))
                    }
                    Text(category.title)
                        .font(.system(size: 12, weight: .heavy, design: .rounded))
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                }
                Text(language.text("projects.pack_count_chip", Int64(count)))
                    .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                    .opacity(isSelected ? 0.80 : 0.68)
                    .lineLimit(1)
            }
            .foregroundStyle(isSelected ? AppTheme.pageBackground : AppTheme.goldSoft)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 6)
            .padding(.vertical, 8.5)
            .background {
                if isSelected {
                    RoundedRectangle(cornerRadius: 13, style: .continuous)
                        .fill(AppTheme.goldGradient)
                        .matchedGeometryEffect(id: "patch-game-category-pill", in: gameCategoryNamespace)
                        .shadow(color: AppTheme.gold.opacity(0.25), radius: 8, y: 2)
                }
            }
            .contentShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
        }
        .buttonStyle(AppPressableStyle())
    }

    private var modSkinStudioBanner: some View {
        let isAllowed = keyAuthManager.canUseModSkin3D
        return Button {
            showModSkinStudio = true
        } label: {
            HStack(spacing: 14) {
                AppRowIcon(
                    systemName: isAllowed ? "wand.and.stars" : "lock.fill",
                    tint: isAllowed ? AppTheme.gold : AppTheme.subduedText,
                    symbolSize: 20,
                    frameSize: 48
                )
                VStack(alignment: .leading, spacing: 3) {
                    Text(language.text("modskin.studio.banner_title"))
                        .font(.system(size: 15, weight: .heavy, design: .rounded))
                        .foregroundStyle(.white)
                    Text(isAllowed
                        ? language.text("modskin.studio.banner_detail")
                        : language.text("modskin.studio.locked_badge")
                    )
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(AppTheme.subduedText)
                    .lineLimit(2)
                }
                Spacer(minLength: 6)
                Text(language.text(isAllowed ? "modskin.studio.open_short" : "modskin.studio.locked_short"))
                    .font(.system(size: 11, weight: .heavy, design: .rounded))
                    .foregroundStyle(isAllowed ? AppTheme.pageBackground : AppTheme.subduedText)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(
                        isAllowed ? AnyShapeStyle(AppTheme.goldGradient) : AnyShapeStyle(Color.white.opacity(0.08)),
                        in: Capsule()
                    )
            }
            .padding(14)
            .background(
                LinearGradient(
                    colors: [
                        (isAllowed ? AppTheme.gold : AppTheme.subduedText).opacity(0.14),
                        AppTheme.consoleBackground
                    ],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                ),
                in: RoundedRectangle(cornerRadius: 20, style: .continuous)
            )
            .overlay { StudioGlassHighlight(cornerRadius: 20, intensity: 0.9) }
            .overlay { AppCardBorder(cornerRadius: 20, highlightGold: isAllowed) }
        }
        .buttonStyle(AppPressableStyle())
    }

    private func selectGameCategory(_ gameCategory: PatchGameCategory) {
        if selectedGameCategory != gameCategory {
            selectedGameCategory = gameCategory
        }
        store.loadBundledCategory(gameCategory)
    }

    private var categoryFilterBar: some View {
        HStack(spacing: 6) {
            ForEach(visibleFeatureCategories) { category in
                let chipCount = projectItems(for: category).count
                categoryChip(
                    category: category,
                    count: chipCount,
                    isSelected: selectedCategory == category
                ) {
                    guard selectedCategory != category else { return }
                    selectedCategory = category
                }
            }
        }
        .padding(5)
        .background(AppTheme.consoleBackground.opacity(0.9), in: RoundedRectangle(cornerRadius: 17, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 17, style: .continuous)
                .strokeBorder(AppTheme.hairline, lineWidth: 1)
        }
        .padding(.horizontal, AppTheme.pageInset)
        .padding(.vertical, 6)
    }

    private func categoryChip(
        category: PatchLibraryCategory,
        count: Int,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            VStack(spacing: 2) {
                HStack(spacing: 4) {
                    Image(systemName: category.systemImage)
                        .font(.system(size: 10, weight: .bold))
                    Text(category.title)
                        .font(.system(size: 11, weight: .bold, design: .rounded))
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                }
                Text(language.text("projects.pack_count_chip", Int64(count)))
                    .font(.system(size: 9, weight: .semibold, design: .monospaced))
                    .opacity(isSelected ? 0.78 : 0.68)
                    .lineLimit(1)
            }
            .foregroundStyle(isSelected ? .white : AppTheme.subduedText)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, 5)
            .padding(.vertical, 8)
            .background {
                if isSelected {
                    RoundedRectangle(cornerRadius: 13, style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [AppTheme.gold.opacity(0.24), AppTheme.goldDeep.opacity(0.14)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                        .matchedGeometryEffect(id: "patch-category-pill", in: categoryNamespace)
                        .overlay {
                            RoundedRectangle(cornerRadius: 13, style: .continuous)
                                .strokeBorder(AppTheme.goldSoft.opacity(0.45), lineWidth: 0.9)
                        }
                }
            }
            .contentShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
        }
        .buttonStyle(AppPressableStyle())
    }

    private func categorySectionHeader(
        title: String,
        systemImage: String,
        count: Int
    ) -> some View {
        HStack(spacing: 8) {
            Image(systemName: systemImage)
                .font(.system(size: 12, weight: .bold))
                .foregroundStyle(AppTheme.accentSoft)
            Text(title)
                .font(.system(size: 17, weight: .bold, design: .rounded))
                .appTracking(-0.2)
                .foregroundStyle(.white)
            Spacer(minLength: 4)
            Text(language.text("projects.pack_count_header", Int64(count)))
                .font(.system(size: 9, weight: .bold, design: .monospaced))
                .appTracking(0.8)
                .foregroundStyle(AppTheme.subduedText)
        }
    }

    private func maintenanceInfo(for item: PatchLibraryItem) -> (isMaintenance: Bool, isRisk: Bool, message: String) {
        PresetMaintenancePolicy.info(
            for: item,
            statuses: keyAuthManager.presetStatuses,
            language: language
        )
    }

    @ViewBuilder
    private func itemCard(_ item: PatchLibraryItem) -> some View {
        let maint = maintenanceInfo(for: item)
        let isMaintenance = maint.isMaintenance
        let isRisk = maint.isRisk
        let maintenanceMsg = maint.message
        let logMode = PresetLogModePolicy.mode(
            for: item,
            statuses: keyAuthManager.presetStatuses
        )
        if item.isLocked {
            Button { store.requestUnlock(for: item) } label: {
                PatchProjectRowInfo(
                    item: item,
                    isApplied: false,
                    isMaintenance: isMaintenance,
                    isRisk: isRisk,
                    logMode: logMode,
                    language: language
                )
                .frame(maxWidth: .infinity, minHeight: 50, alignment: .leading)
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .background {
                    PatchProjectCardBackground(
                        isApplied: false,
                        isMaintenance: isMaintenance,
                        isRisk: isRisk,
                        isRemoteServerPack: PatchProjectLibrary.isRemoteServerPreset(for: item),
                        customImage: themeStore.effectiveBackgroundImage
                    )
                }
            }
            .buttonStyle(AppPressableStyle())
            .contextMenu {
                Button(role: .destructive) {
                    store.delete(item)
                } label: {
                    Label(language.text("common.delete"), systemImage: "trash")
                }
            }
        } else {
            let isApplied = store.isApplied(item.id)
            HStack(spacing: 10) {
                NavigationLink {
                    PatchProjectDetailView(store: store, projectID: item.id)
                } label: {
                    PatchProjectRowInfo(
                        item: item,
                        isApplied: isApplied,
                        isMaintenance: isMaintenance,
                        isRisk: isRisk,
                        logMode: logMode,
                        language: language
                    )
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                }
                .buttonStyle(AppPressableStyle())

                PatchPowerSwitch(
                    isOn: isApplied,
                    isLoading: store.isToggling(item.id),
                    isMaintenance: isMaintenance,
                    isRisk: isRisk,
                    accessibilityLabel: language.text(
                        isApplied
                            ? "projects.toggle_disable_hint"
                            : "projects.toggle_enable_hint"
                    )
                ) { enabled in
                    if isMaintenance && enabled {
                        UINotificationFeedbackGenerator().notificationOccurred(.error)
                        activeAlert = .maintenance(WallpaperImportFeedback(
                            titleKey: "menu.maintenance_badge",
                            message: maintenanceMsg
                        ))
                    } else {
                        store.setEnabled(enabled, for: item)
                    }
                }
            }
            .frame(maxWidth: .infinity, minHeight: 74, alignment: .leading)
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .background {
                PatchProjectCardBackground(
                    isApplied: isApplied,
                    isMaintenance: isMaintenance,
                    isRisk: isRisk,
                    isRemoteServerPack: PatchProjectLibrary.isRemoteServerPreset(for: item),
                    customImage: themeStore.effectiveBackgroundImage
                )
            }
            .contextMenu {
                if !item.isRemoteOnDemand && !PatchProjectLibrary.isRemoteServerPreset(for: item) {
                    Button(role: .destructive) {
                        store.delete(item)
                    } label: {
                        Label(language.text("common.delete"), systemImage: "trash")
                    }
                }
            }
        }
    }

    private var emptyState: some View {
        VStack(spacing: 12) {
            Image(systemName: "shippingbox")
                .font(.system(size: AppTheme.emptyIconSize, weight: .light))
                .foregroundStyle(AppTheme.accent)
            Text(language.text("installed.empty_title"))
                .font(.headline)
            Text(language.text("installed.empty_message"))
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button(language.text("patch.new")) { showCreate = true }
                .buttonStyle(.bordered)
                .controlSize(.large)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 64)
    }

    private var loadingState: some View {
        VStack(spacing: 12) {
            ProgressView()
            Text(language.text("installed.loading"))
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 64)
    }


}

private enum PresetMaintenancePolicy {
    static func info(
        for item: PatchLibraryItem?,
        statuses: [String: SecPresetStatus],
        language: AppLanguage
    ) -> (isMaintenance: Bool, isRisk: Bool, message: String) {
        guard let item else {
            return (false, false, language.text("menu.maintenance_blocked"))
        }
        let bid = PatchProjectLibrary.serverBundleID(for: item)
            ?? SecCoreBridge.bundleIDHex(forPresetFileName: item.packageURL.lastPathComponent)
        let status = statuses[bid]
        let isMaint = (status?.status == "maintenance")
        let isRisk = (status?.status == "risk")
        let rawMsg = status?.message.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let isDefaultVietnameseMaint = rawMsg.hasPrefix("File mod này đang được bảo trì")
        let isDefaultVietnameseRisk = rawMsg.hasPrefix("File mod này đang có cảnh báo rủi ro")
        let fallbackKey = isRisk ? "menu.risk_notice" : "menu.maintenance_blocked"
        let isDefaultVi = isDefaultVietnameseMaint || isDefaultVietnameseRisk
        let msg = (!rawMsg.isEmpty && (language == .vietnamese || !isDefaultVi))
            ? rawMsg
            : language.text(fallbackKey)
        return (isMaint, isRisk, msg)
    }
}

private enum PatchProjectsAlert: Identifiable {
    case maintenance(WallpaperImportFeedback)
    case wallpaperFeedback(WallpaperImportFeedback)
    case wallpaperDelete(WallpaperStagedPackage)

    var id: String {
        switch self {
        case .maintenance(let f): return "maint-\(f.id)"
        case .wallpaperFeedback(let f): return "wp-\(f.id)"
        case .wallpaperDelete(let p): return "del-\(p.id)"
        }
    }
}

private struct WallpaperImportFeedback: Identifiable {
    let id = UUID()
    let titleKey: String
    let message: String
}

private enum PresetLogModePolicy {
    static func mode(
        for item: PatchLibraryItem?,
        statuses: [String: SecPresetStatus]
    ) -> String {
        guard let item else { return "" }
        let bid = PatchProjectLibrary.serverBundleID(for: item)
            ?? SecCoreBridge.bundleIDHex(forPresetFileName: item.packageURL.lastPathComponent)
        let raw = statuses[bid]?.logMode
            ?? item.remoteMetadata?.logMode
            ?? PatchProjectLibrary.serverOverride(for: item)?.logMode
            ?? ""
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed == "log_thang" || trimmed == "log_40" {
            return trimmed
        }
        return ""
    }
}

private struct PresetLogModeBadge: View {
    let mode: String
    let language: AppLanguage

    private var config: (labelKey: String, icon: String, tint: Color)? {
        switch mode {
        case "log_thang":
            return ("preset.log_mode.thang", "bolt.fill", AppTheme.info)
        case "log_40":
            return ("preset.log_mode.40", "chart.bar.fill", Color(red: 0.74, green: 0.50, blue: 0.98))
        default:
            return nil
        }
    }

    var body: some View {
        if let cfg = config {
            HStack(spacing: 3) {
                Image(systemName: cfg.icon)
                    .font(.system(size: 7.5, weight: .bold))
                Text(language.text(cfg.labelKey))
                    .font(.system(size: 8.5, weight: .heavy, design: .monospaced))
                    .appTracking(0.5)
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
            }
            .foregroundStyle(cfg.tint)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(cfg.tint.opacity(0.18), in: Capsule())
            .overlay { Capsule().strokeBorder(cfg.tint.opacity(0.45), lineWidth: 0.7) }
        }
    }
}

private struct PatchProjectRowInfo: View {
    let item: PatchLibraryItem
    let isApplied: Bool
    let isMaintenance: Bool
    var isRisk: Bool = false
    var logMode: String = ""
    let language: AppLanguage

    private var iconTint: Color {
        if isMaintenance { return AppTheme.warning }
        if isApplied { return AppTheme.success }
        if isRisk { return AppTheme.warning }
        switch item.category {
        case .aim: return AppTheme.gold
        case .esp: return AppTheme.info
        case .modskin: return AppTheme.goldSoft
        case nil: return AppTheme.accent
        }
    }

    private var isRemoteServerPack: Bool {
        PatchProjectLibrary.isRemoteServerPreset(for: item)
    }

    private var subtitleText: String {
        if isMaintenance {
            return language.text("menu.maintenance_badge")
        }
        if isApplied {
            if isRisk {
                return language.text("projects.active_risk_with_author", item.displayAuthor ?? AppBrand.author)
            }
            return language.text("projects.active_with_author", item.displayAuthor ?? AppBrand.author)
        }
        if item.isLocked {
            return language.text("patch.tap_to_unlock")
        }
        if item.isRemoteOnDemand {
            let author = item.displayAuthor ?? AppBrand.author
            if let bytes = item.remoteMetadata?.sizeBytes, bytes > 0 {
                let formatted = ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
                return "\(author) · \(formatted)"
            }
            return "\(author) · Server"
        }
        if item.project?.isPrivate == true, !item.isAuthorCopy {
            return language.text("patch.private_received")
        }
        let count = (item.project?.rules.count ?? 0) + (item.project?.directories.count ?? 0)
        let author = item.displayAuthor ?? AppBrand.author
        return "\(author) · \(language.text("projects.files_count_short", Int64(count)))"
    }

    var body: some View {
        HStack(spacing: 13) {
            ZStack(alignment: .bottomTrailing) {
                Image("ModButtonIcon")
                    .resizable()
                    .scaledToFill()
                    .frame(width: 46, height: 46)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay {
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(iconTint.opacity(isApplied ? 0.85 : 0.45), lineWidth: 1)
                    }
                    .shadow(color: iconTint.opacity(0.20), radius: 5, y: 2)

                if item.isLocked {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundStyle(.white)
                        .frame(width: 18, height: 18)
                        .background(AppTheme.pageBackground.opacity(0.92), in: Circle())
                        .overlay { Circle().strokeBorder(AppTheme.gold.opacity(0.65), lineWidth: 0.8) }
                        .offset(x: 3, y: 3)
                }
            }

            VStack(alignment: .leading, spacing: 5) {
                Text(item.displayName(fallback: language.text("patch.locked_project"), language: language))
                    .font(.system(size: 15, weight: .bold, design: .rounded))
                    .appTracking(-0.15)
                    .foregroundStyle(.white)
                    .lineLimit(1)
                    .minimumScaleFactor(0.84)
                    .multilineTextAlignment(.leading)

                if isRemoteServerPack || isRisk || !logMode.isEmpty {
                    HStack(spacing: 4) {
                        if isRemoteServerPack {
                            Text("SERVER")
                                .font(.system(size: 8.5, weight: .heavy, design: .monospaced))
                                .appTracking(0.8)
                                .foregroundStyle(AppTheme.goldSoft)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(AppTheme.gold.opacity(0.16), in: Capsule())
                                .overlay { Capsule().strokeBorder(AppTheme.gold.opacity(0.35), lineWidth: 0.7) }
                        }
                        if !logMode.isEmpty {
                            PresetLogModeBadge(mode: logMode, language: language)
                        }
                        if isRisk && !isMaintenance {
                            HStack(spacing: 3) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .font(.system(size: 8, weight: .bold))
                                Text(language.text("menu.risk_badge"))
                                    .font(.system(size: 8.5, weight: .heavy, design: .monospaced))
                                    .appTracking(0.6)
                                    .lineLimit(1)
                                    .minimumScaleFactor(0.75)
                            }
                            .foregroundStyle(AppTheme.warning)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(AppTheme.warning.opacity(0.18), in: Capsule())
                            .overlay { Capsule().strokeBorder(AppTheme.warning.opacity(0.5), lineWidth: 0.7) }
                        }
                    }
                }

                HStack(spacing: 5) {
                    if isMaintenance {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 10.5, weight: .bold))
                            .foregroundStyle(AppTheme.danger)
                    } else if isApplied {
                        Image(systemName: isRisk ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                            .font(.system(size: 11, weight: .bold))
                            .foregroundStyle(isRisk ? AppTheme.warning : AppTheme.success)
                    } else {
                        Circle()
                            .fill(AppTheme.subduedText.opacity(0.7))
                            .frame(width: 5, height: 5)
                    }
                    Text(subtitleText)
                        .font(.system(size: 11, weight: (isApplied || isMaintenance) ? .bold : .medium))
                        .foregroundStyle(isMaintenance ? AppTheme.warning : (isApplied ? (isRisk ? AppTheme.warning : AppTheme.success) : AppTheme.subduedText))
                        .lineLimit(1)
                        .minimumScaleFactor(0.82)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct PatchProjectCardBackground: View {
    let isApplied: Bool
    let isMaintenance: Bool
    let isRisk: Bool
    let isRemoteServerPack: Bool
    let customImage: UIImage?

    var body: some View {
        ZStack {
            LinearGradient(
                colors: isApplied && !isMaintenance
                    ? [Color(red: 0.055, green: 0.135, blue: 0.105), Color(red: 0.03, green: 0.04, blue: 0.04)]
                    : [Color(red: 0.055, green: 0.055, blue: 0.068), Color(red: 0.03, green: 0.03, blue: 0.038)],
                startPoint: .leading,
                endPoint: .trailing
            )

            GeometryReader { proxy in
                Group {
                    if let customImage {
                        Image(uiImage: customImage)
                            .resizable()
                            .scaledToFill()
                    } else {
                        Image("ModButtonBuffaloBanner")
                            .resizable()
                            .scaledToFill()
                    }
                }
                .frame(width: proxy.size.width, height: proxy.size.height)
                .clipped()
                .opacity(isApplied && !isMaintenance ? 0.62 : 0.82)
            }

            LinearGradient(
                stops: [
                    .init(color: (isApplied && !isMaintenance ? Color(red: 0.045, green: 0.13, blue: 0.095) : Color(red: 0.05, green: 0.05, blue: 0.06)).opacity(0.95), location: 0.0),
                    .init(color: (isApplied && !isMaintenance ? Color(red: 0.045, green: 0.12, blue: 0.09) : Color(red: 0.05, green: 0.05, blue: 0.06)).opacity(0.75), location: 0.38),
                    .init(color: .clear, location: 0.78),
                    .init(color: Color.black.opacity(0.32), location: 1.0)
                ],
                startPoint: .leading,
                endPoint: .trailing
            )
        }
        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay { StudioGlassHighlight(cornerRadius: 18, intensity: 0.72) }
        .overlay {
            if isMaintenance {
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(AppTheme.warning.opacity(0.45), lineWidth: 1.15)
            } else if isApplied {
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder((isRisk ? AppTheme.warning : AppTheme.success).opacity(0.55), lineWidth: 1.25)
            } else if isRisk {
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(AppTheme.warning.opacity(0.42), lineWidth: 1.0)
            } else {
                AppCardBorder(cornerRadius: 18, highlightGold: isRemoteServerPack)
            }
        }
        .shadow(color: isApplied && !isMaintenance ? (isRisk ? AppTheme.warning : AppTheme.success).opacity(0.14) : .black.opacity(0.24), radius: 10, y: 4)
        .allowsHitTesting(false)
    }
}

struct PatchUnlockView: View {
    @Environment(\.appLanguage) private var language
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var store: PatchProjectStore
    let request: PatchPasswordRequest
    @State private var password = ""

    var body: some View {
        AppNavigationStack {
            Form {
                Section {
                    SecureField(language.text("patch.password"), text: $password)
                        .textContentType(.password)
                        .submitLabel(.done)
                        .onSubmit(unlock)
                        .onChange(of: password) { _ in
                            store.clearUnlockError()
                        }
                    if let errorKey = store.unlockErrorKey {
                        Text(language.text(errorKey))
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                } footer: {
                    if let origin = request.origin {
                        Text(language.text(
                            "patch.password_repo_contact",
                            origin.repositoryName
                        ))
                    } else {
                        Text(language.text("patch.password_once_message"))
                    }
                }
            }
            .navigationTitle(language.text("patch.unlock"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(language.text("common.cancel")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(language.text("patch.unlock"), action: unlock)
                        .disabled(password.isEmpty || store.isBusy)
                }
            }
        }
    }

    private func unlock() {
        guard !password.isEmpty else { return }
        store.unlock(password: password)
    }
}

private struct PatchStorePresentationModifier: ViewModifier {
    @Environment(\.appLanguage) private var language
    @ObservedObject var store: PatchProjectStore

    private var forceRestorePresented: Binding<Bool> {
        Binding(
            get: { store.pendingForceRestore != nil },
            set: { presented in
                if !presented {
                    store.cancelForceRestore()
                }
            }
        )
    }

    func body(content: Content) -> some View {
        content
            .sheet(item: $store.passwordRequest, onDismiss: store.cancelUnlock) { request in
                PatchUnlockView(store: store, request: request)
            }
            .alert(item: $store.alert) { alert in
                Alert(
                    title: Text(language.text(alert.titleKey)),
                    message: Text(alert.message(language: language)),
                    dismissButton: .default(Text(language.text("common.ok")))
                )
            }
            .confirmationDialog(
                language.text("patch.restore_changed_title"),
                isPresented: forceRestorePresented,
                titleVisibility: .visible
            ) {
                Button(language.text("patch.restore_changed_action"), role: .destructive) {
                    store.confirmForceRestore()
                }
                Button(language.text("common.cancel"), role: .cancel) {
                    store.cancelForceRestore()
                }
            } message: {
                if let pending = store.pendingForceRestore {
                    Text(pending.message(language: language))
                }
            }
    }
}

extension View {
    func patchStorePresentation(_ store: PatchProjectStore) -> some View {
        modifier(PatchStorePresentationModifier(store: store))
    }
}

private struct PatchProjectDetailView: View {
    @Environment(\.appLanguage) private var language
    @EnvironmentObject private var keyAuthManager: KeyAuthManager
    @ObservedObject var store: PatchProjectStore
    let projectID: UUID
    @State private var showEditor = false
    @State private var editingRule: PatchRule?
    @State private var showApplyConfirmation = false
    @State private var showRestoreConfirmation = false
    @State private var showChangedRestoreConfirmation = false
    @State private var showResetConfirmation = false
    @State private var restoreChangedPaths: [String] = []
    @State private var isWorking = false
    @State private var actionAlert: PatchStoreAlert?
    @State private var shareRequest: PatchShareRequest?

    private var item: PatchLibraryItem? {
        store.items.first(where: { $0.id == projectID })
    }

    private var receipt: PatchTransactionReceipt? {
        DevicePatchService.latestReceipt(projectID: projectID)
    }

    private var isApplied: Bool {
        store.isApplied(projectID) || receipt != nil
    }

    private var maintenanceInfo: (isMaintenance: Bool, isRisk: Bool, message: String) {
        PresetMaintenancePolicy.info(
            for: item,
            statuses: keyAuthManager.presetStatuses,
            language: language
        )
    }

    private var isBusyAny: Bool {
        isWorking || store.isToggling(projectID)
    }

    private var isWorkspaceProject: Bool {
        item?.isWorkspaceSchema ?? false
    }

    var body: some View {
        List {
            if let item, item.project != nil || item.isRemoteOnDemand {
                let project = item.project
                let maint = maintenanceInfo
                if maint.isMaintenance {
                    Section {
                        HStack(spacing: 12) {
                            AppRowIcon(
                                systemName: "xmark.octagon.fill",
                                tint: AppTheme.danger,
                                symbolSize: 18,
                                frameSize: 40
                            )
                            VStack(alignment: .leading, spacing: 3) {
                                Text(language.text("menu.maintenance_badge"))
                                    .font(.subheadline.weight(.heavy))
                                    .foregroundStyle(AppTheme.warning)
                                Text(maint.message)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                } else if maint.isRisk {
                    Section {
                        HStack(spacing: 12) {
                            AppRowIcon(
                                systemName: "exclamationmark.triangle.fill",
                                tint: AppTheme.warning,
                                symbolSize: 18,
                                frameSize: 40
                            )
                            VStack(alignment: .leading, spacing: 3) {
                                Text(language.text("menu.risk_badge"))
                                    .font(.subheadline.weight(.heavy))
                                    .foregroundStyle(AppTheme.warning)
                                Text(maint.message)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                Section(language.text("projects.quick_toggle_section")) {
                    HStack(spacing: 12) {
                        AppRowIcon(
                            systemName: maint.isMaintenance
                                ? "xmark.circle.fill"
                                : (maint.isRisk && isApplied
                                    ? "exclamationmark.triangle.fill"
                                    : (isApplied ? "checkmark.circle.fill" : "power.circle")),
                            tint: maint.isMaintenance
                                ? AppTheme.danger
                                : (maint.isRisk && isApplied
                                    ? AppTheme.warning
                                    : (isApplied ? AppTheme.success : AppTheme.accentSoft)),
                            symbolSize: 18,
                            frameSize: 40
                        )
                        VStack(alignment: .leading, spacing: 3) {
                            Text(language.text(isApplied ? "projects.toggle_on_title" : "projects.toggle_off_title"))
                                .font(.subheadline.weight(.bold))
                                .foregroundStyle(.primary)
                            Text(maint.isMaintenance || maint.isRisk ? maint.message : language.text("projects.toggle_subtitle"))
                                .font(.caption)
                                .foregroundStyle(maint.isMaintenance || maint.isRisk ? AppTheme.warning : .secondary)
                        }
                        Spacer(minLength: 8)
                        PatchPowerSwitch(
                            isOn: isApplied,
                            isLoading: store.isToggling(item.id),
                            isMaintenance: maint.isMaintenance,
                            isRisk: maint.isRisk,
                            accessibilityLabel: language.text(
                                isApplied
                                    ? "projects.toggle_disable_hint"
                                    : "projects.toggle_enable_hint"
                            )
                        ) { enabled in
                            if maint.isMaintenance && enabled {
                                UINotificationFeedbackGenerator().notificationOccurred(.error)
                                actionAlert = PatchStoreAlert(
                                    titleKey: "menu.maintenance_badge",
                                    rawMessage: maint.message
                                )
                            } else {
                                store.setEnabled(enabled, for: item)
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }

                if item.category == .modskin, item.canInspectContents, let project {
                    ModSkinPreviewSection(
                        title: item.displayName(fallback: project.name, language: language),
                        project: project,
                        isApplied: isApplied
                    )
                }

                Section(language.text("patch.information")) {
                    let itemLogMode = PresetLogModePolicy.mode(
                        for: item,
                        statuses: keyAuthManager.presetStatuses
                    )
                    if !itemLogMode.isEmpty {
                        patchInfoRow(label: language.text("preset.log_mode.label")) {
                            PresetLogModeBadge(mode: itemLogMode, language: language)
                        }
                    }
                    if let author = item.displayAuthor {
                        patchInfoRow(
                            label: language.text("patch.author"),
                            value: author
                        )
                    }
                    let isPrivatePack = project?.isPrivate ?? true
                    patchInfoRow(label: language.text("patch.privacy")) {
                        Label(
                            language.text(isPrivatePack
                                ? "patch.private"
                                : "patch.public"),
                            systemImage: isPrivatePack
                                ? "eye.slash.fill"
                                : "eye"
                        )
                        .foregroundStyle(isPrivatePack ? AppTheme.accent : Color.secondary)
                    }
                    if item.isRemoteOnDemand,
                       let bytes = item.remoteMetadata?.sizeBytes,
                       bytes > 0 {
                        patchInfoRow(
                            label: language.text("patch.files"),
                            value: ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
                        )
                    }
                    if let origin = item.origin {
                        patchInfoRow(
                            label: language.text("repository.source"),
                            value: origin.repositoryName
                        )
                    }
                }

                if item.isRemoteOnDemand || ((project?.isPrivate == true) && !item.canInspectContents) {
                    Section {
                        VStack(spacing: 10) {
                            Image(systemName: "lock.shield.fill")
                                .font(.system(size: 30, weight: .medium))
                                .foregroundStyle(AppTheme.accent)
                            Text(language.text("patch.private_hidden_title"))
                                .font(.headline)
                            Text(language.text("patch.private_hidden_message"))
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 20)
                    }
                } else if isWorkspaceProject, let project {
                    Section {
                        ForEach(project.allBundleIdentifiers, id: \.self) { bundleID in
                            Label {
                                Text(bundleID)
                                    .font(.subheadline.monospaced())
                            } icon: {
                                Image(systemName: "app.dashed")
                                    .foregroundStyle(AppTheme.accent)
                            }
                        }
                        AppLabeledContent(language.text("patch.files")) {
                            Text("\(project.rules.count)")
                        }
                        AppLabeledContent(language.text("patch.folders")) {
                            Text("\(project.directories.count)")
                        }
                        if let workspaceURL = item.workspaceURL {
                            NavigationLink {
                                FileBrowserView(
                                    containerPath: workspaceURL.path,
                                    title: project.name,
                                    bundleID: nil
                                )
                            } label: {
                                Label(
                                    language.text("patch.open_workspace"),
                                    systemImage: "folder"
                                )
                            }
                        }
                    } header: {
                        Text(language.text("patch.workspace"))
                    } footer: {
                        Text(language.text("patch.workspace_detail_footer"))
                    }
                } else if let project {
                    Section {
                        ForEach(project.rules) { rule in
                            Button {
                                editingRule = rule
                            } label: {
                                HStack(spacing: 10) {
                                    ruleSummary(rule)
                                    Spacer(minLength: 8)
                                    Image(systemName: "chevron.right")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.tertiary)
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityHint(language.text("patch.edit_rule_hint"))
                        }
                    } header: {
                        Text(language.text("patch.rules"))
                    } footer: {
                        Text(language.text("patch.legacy_footer"))
                    }
                }

                Section(language.text("patch.password")) {
                    HStack(spacing: 12) {
                        Image(systemName: item.summary.isPasswordProtected ? "lock.fill" : "lock.open")
                            .foregroundStyle(AppTheme.accent)
                            .frame(width: 24)
                        Text(language.text(item.summary.isPasswordProtected
                            ? "patch.password_locked"
                            : "patch.no_password"))
                            .font(.subheadline)
                    }
                }

                Section {
                    Button {
                        if maint.isMaintenance {
                            UINotificationFeedbackGenerator().notificationOccurred(.error)
                            actionAlert = PatchStoreAlert(
                                titleKey: "menu.maintenance_badge",
                                rawMessage: maint.message
                            )
                        } else {
                            showApplyConfirmation = true
                        }
                    } label: {
                        actionLabel(
                            "patch.apply",
                            systemImage: maint.isMaintenance ? "xmark.shield.fill" : "checkmark.shield.fill"
                        )
                    }
                    .disabled(isBusyAny || receipt != nil)

                    if receipt != nil {
                        if project != nil && !item.isRemoteOnDemand {
                            Button {
                                showResetConfirmation = true
                            } label: {
                                actionLabel("patch.reset", systemImage: "arrow.counterclockwise.circle")
                            }
                            .disabled(isBusyAny)
                        }

                        Button(role: .destructive) {
                            showRestoreConfirmation = true
                        } label: {
                            actionLabel("patch.restore", systemImage: "arrow.uturn.backward.circle")
                        }
                        .disabled(isBusyAny)
                    }

                    if !item.isRemoteOnDemand && !PatchProjectLibrary.isRemoteServerPreset(for: item) {
                        Button(action: prepareExport) {
                            actionLabel("patch.export", systemImage: "square.and.arrow.up")
                        }
                        .disabled(isBusyAny)
                    }
                } footer: {
                    Text(language.text("patch.apply_footer"))
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(item?.displayName(fallback: language.text("patch.title"), language: language) ?? language.text("patch.title"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                if isBusyAny {
                    ProgressView()
                } else if !isWorkspaceProject, item?.canInspectContents == true {
                    Button(language.text("patch.edit")) { showEditor = true }
                        .disabled(item?.project == nil)
                }
            }
        }
        .sheet(isPresented: $showEditor) {
            if let item, let project = item.project {
                PatchProjectEditorView(
                    existingProject: project,
                    passwordIsProtected: item.summary.isPasswordProtected
                ) { updatedProject, _ in
                    store.update(project: updatedProject)
                }
            }
        }
        .sheet(item: $editingRule) { rule in
            PatchRuleEditorView(rule: rule) { updatedRule in
                updateRule(updatedRule)
            }
        }
        .confirmationDialog(
            language.text("patch.apply_confirm_title"),
            isPresented: $showApplyConfirmation,
            titleVisibility: .visible
        ) {
            Button(language.text("patch.apply")) { apply() }
            Button(language.text("common.cancel"), role: .cancel) {}
        } message: {
            Text(language.text("patch.apply_confirm_message"))
        }
        .confirmationDialog(
            language.text("patch.restore_confirm_title"),
            isPresented: $showRestoreConfirmation,
            titleVisibility: .visible
        ) {
            Button(language.text("patch.restore"), role: .destructive) { prepareRestore() }
            Button(language.text("common.cancel"), role: .cancel) {}
        } message: {
            Text(language.text("patch.restore_confirm_message"))
        }
        .confirmationDialog(
            language.text("patch.restore_changed_title"),
            isPresented: $showChangedRestoreConfirmation,
            titleVisibility: .visible
        ) {
            Button(language.text("patch.restore_changed_action"), role: .destructive) {
                restore(allowChangedTargets: true)
            }
            Button(language.text("common.cancel"), role: .cancel) {}
        } message: {
            Text(changedRestoreMessage)
        }
        .confirmationDialog(
            language.text("patch.reset_confirm_title"),
            isPresented: $showResetConfirmation,
            titleVisibility: .visible
        ) {
            Button(language.text("patch.reset"), role: .destructive) { resetToAppliedState() }
            Button(language.text("common.cancel"), role: .cancel) {}
        } message: {
            Text(language.text("patch.reset_confirm_message"))
        }
        .alert(item: $actionAlert) { alert in
            Alert(
                title: Text(language.text(alert.titleKey)),
                message: Text(alert.message(language: language)),
                dismissButton: .default(Text(language.text("common.ok")))
            )
        }
        .sheet(item: $shareRequest) { request in
            PatchActivityView(items: [request.url])
                .ignoresSafeArea()
        }
    }

    private func actionLabel(_ key: String, systemImage: String) -> some View {
        Label(language.text(key), systemImage: systemImage)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func patchInfoRow(
        label: String,
        value: String
    ) -> some View {
        patchInfoRow(label: label) {
            Text(value)
                .foregroundStyle(.primary)
        }
    }

    private func patchInfoRow<Content: View>(
        label: String,
        @ViewBuilder value: () -> Content
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .foregroundStyle(.secondary)
            Spacer(minLength: 16)
            value()
                .multilineTextAlignment(.trailing)
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.subheadline)
        .padding(.vertical, 5)
    }

    private func ruleSummary(_ rule: PatchRule) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(rule.bundleID)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.primary)
            Text(rule.relativePath)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(2)
            Label(rule.replacementFilename, systemImage: "arrow.triangle.2.circlepath")
                .font(.caption)
                .foregroundStyle(AppTheme.accent)
        }
        .padding(.vertical, 3)
    }

    private func updateRule(_ updatedRule: PatchRule) {
        guard var project = item?.project,
              let index = project.rules.firstIndex(where: { $0.id == updatedRule.id }) else {
            return
        }
        project.rules[index] = updatedRule
        project.updatedAt = Date()
        do {
            try PatchPackageCodec.validate(project)
            store.update(project: project)
        } catch let error as PatchPackageError {
            actionAlert = PatchStoreAlert(
                titleKey: "common.failed",
                messageKey: error.localizationKey,
                messageArgument: error.localizationArgument
            )
        } catch {
            actionAlert = PatchStoreAlert(
                titleKey: "common.failed",
                messageKey: "patch.error.invalid_project"
            )
        }
    }

    private func apply() {
        let maint = maintenanceInfo
        if maint.isMaintenance {
            UINotificationFeedbackGenerator().notificationOccurred(.error)
            actionAlert = PatchStoreAlert(
                titleKey: "menu.maintenance_badge",
                rawMessage: maint.message
            )
            return
        }
        guard let item, item.project != nil || item.isRemoteOnDemand else { return }
        let isRemoteOnDemand = item.isRemoteOnDemand
        let isRemoteLocal = PatchProjectLibrary.isRemoteServerPreset(for: item)
        let remoteBundleID = item.remoteMetadata?.serverBundleID
            ?? PatchProjectLibrary.serverBundleID(for: item)
        isWorking = true
        Task.detached(priority: .userInitiated) {
            do {
                let leaseCheck = try PatchProjectStore.verifyAuthorizationForApply(scope: "create_aim")
                let isWorkspace = !isRemoteOnDemand && item.isWorkspaceSchema && item.canInspectContents
                let project: PatchProject
                if isRemoteOnDemand {
                    let liveStatus = try PatchProjectStore.resolveAndConsumeRemoteDownloadStatus(
                        bundleID: remoteBundleID,
                        initialStatuses: leaseCheck.presetStatuses,
                        cachedMeta: item.remoteMetadata
                    )
                    project = try PatchProjectLibrary.downloadAndPrepareRemoteProject(
                        for: item,
                        liveStatus: liveStatus,
                        download: { dlPath, sha in
                            SecCoreBridge.shared.downloadRemotePresetResult(
                                path: dlPath,
                                expectedSHA256: sha
                            )
                        }
                    )
                } else if isWorkspace {
                    project = try PatchProjectLibrary.synchronizeWorkspace(item: item)
                } else if let baseProject = item.project {
                    project = baseProject
                } else {
                    throw PatchPackageError.invalidProject
                }
                _ = try DevicePatchService.apply(
                    project: project,
                    skipAppliedCopy: isRemoteOnDemand || isRemoteLocal
                )
                await MainActor.run {
                    store.markProjectApplied(project.id, needsReload: isWorkspace)
                    isWorking = false
                    actionAlert = PatchStoreAlert(titleKey: "common.done", messageKey: "patch.applied_message")
                }
            } catch let error as PatchPackageError {
                if case .serverAuthorizationDenied = error {
                    PatchProjectStore.invalidateVerifiedAuthorization()
                }
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: privateErrorKey(for: error),
                        messageArgument: privateErrorArgument(for: error)
                    )
                }
            } catch {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(titleKey: "common.failed", messageKey: "patch.error.apply")
                }
            }
        }
    }

    private func prepareExport() {
        guard let item else { return }
        isWorking = true
        Task.detached(priority: .userInitiated) {
            do {
                if item.isWorkspaceSchema, item.canInspectContents {
                    _ = try PatchProjectLibrary.synchronizeWorkspace(item: item)
                }
                await MainActor.run {
                    store.reload()
                    isWorking = false
                    shareRequest = PatchShareRequest(url: item.packageURL)
                }
            } catch let error as PatchPackageError {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: privateErrorKey(for: error),
                        messageArgument: privateErrorArgument(for: error)
                    )
                }
            } catch {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: "patch.error.invalid_project"
                    )
                }
            }
        }
    }

    private var changedRestoreMessage: String {
        guard item?.project?.isPrivate != true || item?.isAuthorCopy == true else {
            return language.text(
                "patch.restore_changed_private_message",
                Int64(restoreChangedPaths.count)
            )
        }
        var visiblePaths = restoreChangedPaths.prefix(5).joined(separator: "\n")
        if restoreChangedPaths.count > 5 {
            visiblePaths += "\n…"
        }
        return language.text(
            "patch.restore_changed_message",
            Int64(restoreChangedPaths.count),
            visiblePaths
        )
    }

    private func prepareRestore() {
        guard let receipt else { return }
        isWorking = true
        Task.detached(priority: .userInitiated) {
            do {
                let inspection = try DevicePatchService.inspectRestore(receipt: receipt)
                if inspection.changedTargets.isEmpty {
                    try DevicePatchService.restore(receipt: receipt)
                    await MainActor.run {
                        store.refreshActivationStates()
                        isWorking = false
                        actionAlert = PatchStoreAlert(
                            titleKey: "common.done",
                            messageKey: "patch.restored_message"
                        )
                    }
                } else {
                    await MainActor.run {
                        isWorking = false
                        restoreChangedPaths = inspection.changedTargets.map(\.displayPath)
                        showChangedRestoreConfirmation = true
                    }
                }
            } catch let error as PatchPackageError {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: privateErrorKey(for: error),
                        messageArgument: privateErrorArgument(for: error)
                    )
                }
            } catch {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: "patch.error.restore"
                    )
                }
            }
        }
    }

    private func restore(allowChangedTargets: Bool) {
        guard let receipt else { return }
        isWorking = true
        Task.detached(priority: .userInitiated) {
            do {
                try DevicePatchService.restore(
                    receipt: receipt,
                    allowChangedTargets: allowChangedTargets
                )
                await MainActor.run {
                    store.refreshActivationStates()
                    isWorking = false
                    actionAlert = PatchStoreAlert(titleKey: "common.done", messageKey: "patch.restored_message")
                }
            } catch let error as PatchPackageError {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: privateErrorKey(for: error),
                        messageArgument: privateErrorArgument(for: error)
                    )
                }
            } catch {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(titleKey: "common.failed", messageKey: "patch.error.restore")
                }
            }
        }
    }

    private func resetToAppliedState() {
        guard let receipt, let project = item?.project else { return }
        isWorking = true
        Task.detached(priority: .userInitiated) {
            do {
                try DevicePatchService.resetToAppliedState(
                    receipt: receipt,
                    project: project
                )
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.done",
                        messageKey: "patch.reset_message"
                    )
                }
            } catch let error as PatchPackageError {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: privateErrorKey(for: error),
                        messageArgument: privateErrorArgument(for: error)
                    )
                }
            } catch {
                await MainActor.run {
                    isWorking = false
                    actionAlert = PatchStoreAlert(
                        titleKey: "common.failed",
                        messageKey: "patch.error.reset"
                    )
                }
            }
        }
    }

    private func privateErrorKey(for error: PatchPackageError) -> String {
        switch error {
        case .serverAuthorizationDenied,
             .remoteImportFailed,
             .missingAppGroupEntitlement,
             .missingSiriEntitlement:
            return error.localizationKey
        default:
            break
        }
        guard item?.project?.isPrivate == true,
              item?.isAuthorCopy == false else {
            return error.localizationKey
        }
        return "patch.error.private_operation"
    }

    private func privateErrorArgument(for error: PatchPackageError) -> String? {
        switch error {
        case .serverAuthorizationDenied,
             .remoteImportFailed,
             .missingAppGroupEntitlement,
             .missingSiriEntitlement:
            return error.localizationArgument
        default:
            break
        }
        guard item?.project?.isPrivate == true,
              item?.isAuthorCopy == false else {
            return error.localizationArgument
        }
        return nil
    }
}

private struct ModSkinInspectionSummary {
    let targetGameLabel: String
    let characterSlotLabel: String
    let totalBytesText: String
    let skinSignature: String
    let previewImages: [UIImage]
}

private enum ModSkinInspector {
    static func summarize(project: PatchProject, language: AppLanguage) -> ModSkinInspectionSummary {
        let bundles = project.allBundleIdentifiers
        let targetGameLabel: String
        if bundles.contains("com.garena.ffvn") {
            targetGameLabel = "Free Fire VN (com.garena.ffvn)"
        } else {
            targetGameLabel = bundles.joined(separator: ", ")
        }

        let joinedNames = project.rules
            .map { $0.relativePath + " " + $0.replacementFilename }
            .joined(separator: " ")
            .lowercased()
        let characterSlotLabel: String
        if joinedNames.contains("character_alok") {
            characterSlotLabel = language.text("modskin.slot_alok")
        } else if joinedNames.contains("avatar") {
            characterSlotLabel = language.text("modskin.slot_avatar")
        } else {
            characterSlotLabel = language.text("modskin.slot_generic")
        }

        let totalBytes = project.rules.reduce(Int64(0)) { $0 + Int64($1.replacementData.count) }
        let totalBytesText = ByteCountFormatter.string(fromByteCount: totalBytes, countStyle: .file)

        var hasher = SHA256()
        for rule in project.rules {
            hasher.update(data: rule.replacementData)
        }
        let digest = hasher.finalize()
        let skinSignature = digest.prefix(4).map { String(format: "%02X", $0) }.joined()

        let previewImages = project.rules.compactMap { UIImage(data: $0.replacementData) }

        return ModSkinInspectionSummary(
            targetGameLabel: targetGameLabel,
            characterSlotLabel: characterSlotLabel,
            totalBytesText: totalBytesText,
            skinSignature: skinSignature,
            previewImages: previewImages
        )
    }

    static func assetFormatLabel(for data: Data, language: AppLanguage) -> String {
        if data.starts(with: Data("UnityFS".utf8)) {
            let headerChunk = data.prefix(64)
            let rawText = String(decoding: headerChunk, as: UTF8.self)
            let parts = rawText.split(separator: "\0").map(String.init)
            let engine = parts.dropFirst(2).first ?? "Unity"
            return language.text("modskin.format_unity", engine)
        }
        if UIImage(data: data) != nil {
            return language.text("modskin.format_image")
        }
        let sizeText = ByteCountFormatter.string(fromByteCount: Int64(data.count), countStyle: .file)
        return language.text("modskin.format_binary", sizeText)
    }

    static func assetShortDescription(for rule: PatchRule, language: AppLanguage) -> String {
        let lower = rule.replacementFilename.lowercased()
        if lower.contains("character_alok") {
            return language.text("modskin.asset_alok")
        }
        if lower.contains("optionalab_avatar") {
            return language.text("modskin.asset_avatar")
        }
        return rule.replacementFilename
    }

    static func extractedStrings(from data: Data, limit: Int = 24) -> [String] {
        var results: [String] = []
        var seen = Set<String>()
        var current: [UInt8] = []
        let scanSlice = data.prefix(4096)

        func flush() {
            if current.count >= 4 {
                let s = String(bytes: current, encoding: .ascii) ?? ""
                if !s.isEmpty, seen.insert(s).inserted {
                    results.append(s)
                }
            }
            current.removeAll(keepingCapacity: true)
        }

        for byte in scanSlice {
            if (byte >= 48 && byte <= 57)
                || (byte >= 65 && byte <= 90)
                || (byte >= 97 && byte <= 122)
                || byte == 95 || byte == 46 || byte == 45 || byte == 47 {
                current.append(byte)
            } else {
                flush()
                if results.count >= limit { break }
            }
        }
        flush()
        return Array(results.prefix(limit))
    }

    static func hexPreview(from data: Data, byteLimit: Int = 256) -> String {
        let slice = data.prefix(byteLimit)
        var lines: [String] = []
        var offset = 0
        while offset < slice.count {
            let end = min(offset + 16, slice.count)
            let row = slice[offset..<end]
            let hex = row.map { String(format: "%02X", $0) }.joined(separator: " ")
                .padding(toLength: 47, withPad: " ", startingAt: 0)
            let ascii = row.map { (32...126).contains($0) ? String(UnicodeScalar($0)) : "." }.joined()
            lines.append(String(format: "%04X  ", offset) + hex + "  " + ascii)
            offset += 16
        }
        return lines.joined(separator: "\n")
    }
}

private struct ModSkinPreviewSection: View {
    @Environment(\.appLanguage) private var language
    let title: String
    let project: PatchProject
    let isApplied: Bool

    private var summary: ModSkinInspectionSummary {
        ModSkinInspector.summarize(project: project, language: language)
    }

    var body: some View {
        let info = summary
        Section {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    AppRowIcon(
                        systemName: "tshirt.fill",
                        tint: AppTheme.success,
                        symbolSize: 19,
                        frameSize: 44
                    )
                    VStack(alignment: .leading, spacing: 3) {
                        Text(title)
                            .font(.headline.weight(.bold))
                            .foregroundStyle(.white)
                        Text(info.characterSlotLabel)
                            .font(.caption.weight(.medium))
                            .foregroundStyle(AppTheme.accentSoft)
                    }
                    Spacer(minLength: 4)
                    Text("#\(info.skinSignature)")
                        .font(.caption2.monospaced().weight(.bold))
                        .foregroundStyle(AppTheme.success)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .background(AppTheme.success.opacity(0.14), in: Capsule())
                }

                if !info.previewImages.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 10) {
                            ForEach(Array(info.previewImages.enumerated()), id: \.offset) { _, image in
                                Image(uiImage: image)
                                    .resizable()
                                    .scaledToFill()
                                    .frame(width: 112, height: 112)
                                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                            }
                        }
                    }
                }

                VStack(spacing: 10) {
                    if info.previewImages.isEmpty {
                        ModSkin3DStageView(project: project, isApplied: isApplied)
                    }

                    VStack(spacing: 6) {
                        modSkinMetaRow(label: language.text("modskin.target_game"), value: info.targetGameLabel)
                        modSkinMetaRow(
                            label: language.text("modskin.asset_count"),
                            value: "\(language.text("projects.files_count_short", Int64(project.rules.count))) · \(info.totalBytesText)"
                        )
                        modSkinMetaRow(label: language.text("modskin.skin_code"), value: info.skinSignature)
                    }
                    .padding(10)
                    .background(AppTheme.elevatedBackground, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
            }
            .padding(.vertical, 4)
        } header: {
            Text(language.text("modskin.section_title"))
        }
    }

    private func modSkinMetaRow(label: String, value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.white)
                .multilineTextAlignment(.trailing)
        }
    }
}

private struct ModSkinRuleInspectorSheet: View {
    @Environment(\.appLanguage) private var language
    @Environment(\.dismiss) private var dismiss
    let rule: PatchRule

    private var sha256Full: String {
        SHA256.hash(data: rule.replacementData)
            .map { String(format: "%02x", $0) }
            .joined()
    }

    private var extractedStrings: [String] {
        ModSkinInspector.extractedStrings(from: rule.replacementData)
    }

    var body: some View {
        AppNavigationStack {
            List {
                if let image = UIImage(data: rule.replacementData) {
                    Section(language.text("modskin.preview_images")) {
                        Image(uiImage: image)
                            .resizable()
                            .scaledToFit()
                            .frame(maxWidth: .infinity, maxHeight: 260)
                            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    }
                }

                Section(language.text("modskin.asset_info")) {
                    AppLabeledContent(language.text("modskin.asset_type"), value: ModSkinInspector.assetShortDescription(for: rule, language: language))
                    AppLabeledContent(language.text("modskin.asset_format"), value: ModSkinInspector.assetFormatLabel(for: rule.replacementData, language: language))
                    AppLabeledContent(
                        language.text("modskin.asset_size"),
                        value: ByteCountFormatter.string(
                            fromByteCount: Int64(rule.replacementData.count),
                            countStyle: .file
                        )
                    )
                    VStack(alignment: .leading, spacing: 4) {
                        Text(language.text("modskin.target_path"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text("\(rule.bundleID)/\(rule.relativePath)")
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        Text("SHA-256")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(sha256Full)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                    }
                }

                if !extractedStrings.isEmpty {
                    Section(language.text("modskin.header_strings")) {
                        Text(extractedStrings.joined(separator: "  ·  "))
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    }
                }

                Section(language.text("modskin.hex_preview")) {
                    ScrollView(.horizontal, showsIndicators: false) {
                        Text(ModSkinInspector.hexPreview(from: rule.replacementData))
                            .font(.system(size: 10, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            }
            .navigationTitle(rule.replacementFilename)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button(language.text("common.close")) { dismiss() }
                }
            }
        }
    }
}

private struct PatchPowerSwitch: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let isOn: Bool
    let isLoading: Bool
    var isMaintenance: Bool = false
    var isRisk: Bool = false
    let accessibilityLabel: String
    let onToggle: (Bool) -> Void

    @State private var maintenanceRejected = false

    private var trackGradient: LinearGradient {
        if isMaintenance && !isOn {
            return LinearGradient(
                colors: [
                    AppTheme.danger.opacity(maintenanceRejected ? 0.45 : 0.24),
                    AppTheme.warning.opacity(maintenanceRejected ? 0.35 : 0.16)
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        }
        if isOn {
            let tint = isRisk ? AppTheme.warning : AppTheme.success
            return LinearGradient(
                colors: [tint, tint.opacity(0.82)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        }
        if isRisk {
            return LinearGradient(
                colors: [AppTheme.warning.opacity(0.22), AppTheme.warning.opacity(0.10)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        }
        return LinearGradient(
            colors: [Color.white.opacity(0.14), Color.white.opacity(0.08)],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }

    private var borderColor: Color {
        if isMaintenance && !isOn {
            return AppTheme.danger.opacity(maintenanceRejected ? 0.85 : 0.55)
        }
        if isRisk {
            return AppTheme.warning.opacity(isOn ? 0.75 : 0.52)
        }
        return isOn ? Color.white.opacity(0.35) : AppTheme.gold.opacity(0.35)
    }

    var body: some View {
        Button {
            guard !isLoading else { return }
            if isMaintenance && !isOn {
                withAnimation(.easeInOut(duration: 0.14)) {
                    maintenanceRejected = true
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.45) {
                    withAnimation(.easeOut(duration: 0.2)) {
                        maintenanceRejected = false
                    }
                }
            }
            onToggle(!isOn)
        } label: {
            ZStack {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(
                        isOn || (isMaintenance && !isOn) || isRisk
                            ? trackGradient
                            : LinearGradient(
                                colors: [Color(red: 0.08, green: 0.08, blue: 0.10), Color(red: 0.04, green: 0.04, blue: 0.05)],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                    )
                    .overlay {
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(borderColor, lineWidth: 1)
                    }

                if isLoading {
                    ProgressView()
                        .controlSize(.small)
                        .tint(.white)
                } else {
                    HStack(spacing: 0) {
                        if isOn { Spacer(minLength: 0) }
                        ZStack {
                            RoundedRectangle(cornerRadius: 9, style: .continuous)
                                .fill(isOn ? Color.white : Color(red: 0.14, green: 0.14, blue: 0.17))
                                .frame(width: 26, height: 24)
                                .overlay {
                                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                                        .strokeBorder(
                                            isOn ? Color.clear : Color.white.opacity(0.14),
                                            lineWidth: 0.8
                                        )
                                }
                                .shadow(color: .black.opacity(0.32), radius: 3, y: 1)

                            if isMaintenance && !isOn {
                                Image(systemName: "xmark")
                                    .font(.system(size: 11, weight: .black))
                                    .foregroundStyle(AppTheme.danger)
                            } else if isOn {
                                Image(systemName: "checkmark")
                                    .font(.system(size: 11, weight: .black))
                                    .foregroundStyle(isRisk ? AppTheme.warning : AppTheme.success)
                            } else {
                                Image(systemName: "sparkle")
                                    .font(.system(size: 10, weight: .bold))
                                    .foregroundStyle(AppTheme.goldSoft)
                            }
                        }
                        if !isOn {
                            Spacer(minLength: 0)
                            RoundedRectangle(cornerRadius: 1, style: .continuous)
                                .fill(Color.white.opacity(0.65))
                                .frame(width: 9, height: 2)
                                .padding(.trailing, 7)
                        }
                    }
                    .padding(.horizontal, 3)
                }
            }
            .frame(width: 56, height: 32)
            .scaleEffect(maintenanceRejected ? 1.07 : 1.0)
            .padding(6)
            .contentShape(Rectangle())
            .animation(
                reduceMotion ? nil : .spring(response: 0.28, dampingFraction: 0.78),
                value: isOn
            )
        }
        .buttonStyle(.plain)
        .disabled(isLoading)
        .accessibilityLabel(accessibilityLabel)
        .accessibilityValue(isMaintenance && !isOn ? "maintenance" : (isOn ? "1" : "0"))
    }
}

private struct PatchShareRequest: Identifiable {
    let id = UUID()
    let url: URL
}

private struct PatchActivityView: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(
        _ uiViewController: UIActivityViewController,
        context: Context
    ) {}
}
