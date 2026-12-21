import SwiftUI
import WebKit

private enum ModSkinStudioMode: String, CaseIterable, Identifiable {
    case webStudio
    case nativePicker

    var id: String { rawValue }
}

struct ModSkinStudioView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.appLanguage) private var language
    @EnvironmentObject private var store: PatchProjectStore
    @EnvironmentObject private var keyAuthManager: KeyAuthManager

    let initialGameCategory: PatchGameCategory

    @State private var mode: ModSkinStudioMode = .webStudio
    @State private var selectedVersionID: String
    @State private var webReloadToken = UUID()
    @State private var isWebLoading = true
    @State private var statusBanner: ModSkinStatusBanner?
    @State private var isProcessingPackage = false
    @State private var isRefreshingPermission = false

    // Native JSON API state
    @State private var manifest: ModSkinManifest = ModSkinManifest(
        versions: ModSkinVersionOption.iosDefaults,
        slots: ModSkinSlotOption.defaults
    )
    @State private var isLoadingManifest = false
    @State private var activeSlotID: String = "top"
    @State private var selections: [String: String] = [
        "hair": "hair-default",
        "top": "top-default",
        "bottom": "bottom-default",
        "shoes": "shoes-default",
        "mask": "mask-default",
        "face": "face-default",
        "action": "action-default"
    ]
    @State private var selectedNames: [String: String] = [:]
    @State private var searchQuery: String = ""
    @State private var catalogItems: [ModSkinCatalogItem] = []
    @State private var isLoadingCatalog = false
    @State private var hasMoreCatalog = false
    @State private var catalogError: String?
    @State private var searchTask: Task<Void, Never>?

    init(initialGameCategory: PatchGameCategory = .ffvn) {
        self.initialGameCategory = initialGameCategory
        _selectedVersionID = State(initialValue: ModSkinVersionOption.versionID(for: initialGameCategory))
    }

    private var customizedCount: Int {
        manifest.slots.filter { slot in
            let current = selections[slot.id] ?? slot.defaultItemID
            return current != slot.defaultItemID
        }.count
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if !keyAuthManager.canUseModSkin3D {
                    lockedModSkinView
                } else {
                    topBar
                    if let banner = statusBanner {
                        bannerView(banner)
                            .padding(.horizontal, AppTheme.pageInset)
                            .padding(.bottom, 8)
                    }
                    if mode == .webStudio {
                        webStudioContent
                    } else {
                        nativeStudioContent
                    }
                }
            }
            .background { AppPageBackground() }
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(language.text("common.close")) {
                        dismiss()
                    }
                    .foregroundStyle(AppTheme.goldSoft)
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    if !keyAuthManager.canUseModSkin3D {
                        Button {
                            Task {
                                isRefreshingPermission = true
                                defer { isRefreshingPermission = false }
                                await keyAuthManager.refreshCatalogNow()
                            }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                                .foregroundStyle(AppTheme.goldSoft)
                        }
                        .disabled(isRefreshingPermission)
                    } else if mode == .webStudio {
                        Button {
                            webReloadToken = UUID()
                        } label: {
                            Image(systemName: "arrow.clockwise")
                                .foregroundStyle(AppTheme.goldSoft)
                        }
                        .disabled(isProcessingPackage)
                    } else {
                        Button {
                            resetSelections()
                        } label: {
                            Image(systemName: "arrow.counterclockwise")
                                .foregroundStyle(AppTheme.goldSoft)
                        }
                        .disabled(isProcessingPackage)
                    }
                }
            }
            .task {
                if keyAuthManager.canUseModSkin3D {
                    await loadManifestIfNeeded()
                }
            }
            .onChange(of: keyAuthManager.canUseModSkin3D) { allowed in
                if allowed {
                    Task { await loadManifestIfNeeded() }
                }
            }
            .onChange(of: mode) { newMode in
                if newMode == .nativePicker && catalogItems.isEmpty {
                    Task { await reloadCatalog(reset: true) }
                }
            }
            .onChange(of: activeSlotID) { _ in
                if mode == .nativePicker {
                    Task { await reloadCatalog(reset: true) }
                }
            }
            .onChange(of: selectedVersionID) { _ in
                if mode == .nativePicker {
                    Task { await reloadCatalog(reset: true) }
                } else {
                    webReloadToken = UUID()
                }
            }
        }
        .tint(AppTheme.gold)
    }

    private var lockedModSkinView: some View {
        VStack(spacing: 18) {
            Spacer()
            AppRowIcon(
                systemName: "lock.shield.fill",
                tint: AppTheme.warning,
                symbolSize: 28,
                frameSize: 64
            )
            VStack(spacing: 8) {
                Text(language.text("modskin.studio.locked_title"))
                    .font(.system(size: 20, weight: .bold, design: .rounded))
                    .foregroundStyle(.white)
                    .multilineTextAlignment(.center)
                Text(language.text("modskin.studio.locked_detail"))
                    .font(.system(size: 13.5, weight: .medium))
                    .foregroundStyle(AppTheme.subduedText)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 12)
            }
            if let masked = keyAuthManager.licenseInfo?.keyMasked, !masked.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "key.fill")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(AppTheme.goldSoft)
                    Text(masked)
                        .font(.system(size: 12.5, weight: .bold, design: .monospaced))
                        .foregroundStyle(.white)
                    Text("·")
                        .foregroundStyle(AppTheme.subduedText)
                    Text(keyAuthManager.formattedRemainingTime(language: language))
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(AppTheme.goldSoft)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(AppTheme.consoleBackground, in: Capsule())
                .overlay {
                    Capsule().strokeBorder(AppTheme.hairline, lineWidth: 1)
                }
            }
            Button {
                Task {
                    isRefreshingPermission = true
                    defer { isRefreshingPermission = false }
                    await keyAuthManager.refreshCatalogNow()
                }
            } label: {
                HStack(spacing: 8) {
                    if isRefreshingPermission {
                        ProgressView()
                            .controlSize(.small)
                            .tint(AppTheme.pageBackground)
                    } else {
                        Image(systemName: "arrow.clockwise.circle.fill")
                    }
                    Text(language.text("modskin.studio.refresh_permission"))
                }
                .font(.system(size: 14, weight: .heavy, design: .rounded))
                .foregroundStyle(AppTheme.pageBackground)
                .padding(.horizontal, 22)
                .padding(.vertical, 12)
                .background(AppTheme.goldGradient, in: Capsule())
            }
            .buttonStyle(AppPressableStyle())
            .disabled(isRefreshingPermission)
            Spacer()
        }
        .padding(.horizontal, AppTheme.pageInset)
    }

    private var topBar: some View {
        VStack(spacing: 10) {
            HStack(spacing: 10) {
                AppRowIcon(systemName: "sparkles", tint: AppTheme.gold, symbolSize: 16, frameSize: 38)
                VStack(alignment: .leading, spacing: 2) {
                    Text(language.text("modskin.studio.title"))
                        .font(.system(size: 18, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)
                    Text(language.text("modskin.studio.subtitle"))
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(AppTheme.subduedText)
                }
                Spacer()
                if isProcessingPackage || (mode == .webStudio && isWebLoading) {
                    ProgressView()
                        .controlSize(.small)
                        .tint(AppTheme.gold)
                }
            }

            HStack(spacing: 6) {
                modeChip(.webStudio, title: language.text("modskin.studio.mode_web"), icon: "cube.transparent.fill")
                modeChip(.nativePicker, title: language.text("modskin.studio.mode_native"), icon: "square.grid.2x2.fill")
            }
            .padding(4)
            .background(AppTheme.consoleBackground.opacity(0.92), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(AppTheme.hairline, lineWidth: 1)
            }
        }
        .padding(.horizontal, AppTheme.pageInset)
        .padding(.top, 6)
        .padding(.bottom, 10)
    }

    private func modeChip(_ target: ModSkinStudioMode, title: String, icon: String) -> some View {
        let selected = mode == target
        return Button {
            mode = target
        } label: {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.system(size: 11, weight: .bold))
                Text(title)
                    .font(.system(size: 12, weight: .bold, design: .rounded))
                    .lineLimit(1)
            }
            .foregroundStyle(selected ? AppTheme.pageBackground : AppTheme.subduedText)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
            .background {
                if selected {
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .fill(AppTheme.goldGradient)
                }
            }
        }
        .buttonStyle(AppPressableStyle())
    }

    private func bannerView(_ banner: ModSkinStatusBanner) -> some View {
        let tint: Color = banner.isError ? AppTheme.danger : (banner.isSuccess ? AppTheme.success : AppTheme.goldSoft)
        return HStack(spacing: 10) {
            if banner.isLoading {
                ProgressView()
                    .controlSize(.small)
                    .tint(tint)
            } else {
                Image(systemName: banner.isError ? "exclamationmark.triangle.fill" : (banner.isSuccess ? "checkmark.circle.fill" : "sparkles"))
                    .foregroundStyle(tint)
            }
            Text(banner.message)
                .font(.system(size: 12, weight: .semibold, design: .rounded))
                .foregroundStyle(.white)
                .lineLimit(3)
                .frame(maxWidth: .infinity, alignment: .leading)
            if !banner.isLoading {
                Button {
                    statusBanner = nil
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 11, weight: .bold))
                        .foregroundStyle(AppTheme.subduedText)
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(tint.opacity(0.38), lineWidth: 1)
        }
    }

    private var webStudioContent: some View {
        ZStack {
            ModSkinWebView(
                url: ModSkinStudioService.studioURL(version: selectedVersionID),
                reloadToken: webReloadToken,
                onLoadingChange: { isWebLoading = $0 },
                onBridgePayload: { payload in
                    Task { await handleBridgePayload(payload) }
                },
                onImportSchemeURL: { remoteURL in
                    Task { await downloadAndApply(remoteURL: remoteURL, preferredFilename: nil) }
                }
            )
            .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(AppTheme.hairline, lineWidth: 1)
            }
            .padding(.horizontal, 8)
            .padding(.bottom, 8)
        }
    }

    private var nativeStudioContent: some View {
        VStack(spacing: 0) {
            versionBar
                .padding(.horizontal, AppTheme.pageInset)
                .padding(.bottom, 8)

            slotBar
                .padding(.bottom, 8)

            searchBar
                .padding(.horizontal, AppTheme.pageInset)
                .padding(.bottom, 8)

            ScrollView(showsIndicators: false) {
                if let catalogError {
                    VStack(spacing: 10) {
                        Image(systemName: "wifi.exclamationmark")
                            .font(.system(size: 28, weight: .light))
                            .foregroundStyle(AppTheme.warning)
                        Text(catalogError)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(AppTheme.subduedText)
                            .multilineTextAlignment(.center)
                        Button(language.text("common.retry")) {
                            Task { await reloadCatalog(reset: true) }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 48)
                    .padding(.horizontal, AppTheme.pageInset)
                } else if isLoadingCatalog && catalogItems.isEmpty {
                    VStack(spacing: 12) {
                        ProgressView().tint(AppTheme.gold)
                        Text(language.text("modskin.studio.loading_catalog"))
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(AppTheme.subduedText)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 52)
                } else {
                    LazyVGrid(
                        columns: [
                            GridItem(.flexible(), spacing: 10),
                            GridItem(.flexible(), spacing: 10),
                            GridItem(.flexible(), spacing: 10)
                        ],
                        spacing: 10
                    ) {
                        ForEach(catalogItems) { item in
                            catalogCard(item)
                        }
                    }
                    .padding(.horizontal, AppTheme.pageInset)
                    .padding(.top, 4)

                    if hasMoreCatalog {
                        Button {
                            Task { await reloadCatalog(reset: false) }
                        } label: {
                            HStack(spacing: 6) {
                                if isLoadingCatalog {
                                    ProgressView().controlSize(.small).tint(AppTheme.gold)
                                }
                                Text(language.text("modskin.studio.load_more"))
                                    .font(.system(size: 12, weight: .bold, design: .rounded))
                            }
                            .foregroundStyle(AppTheme.goldSoft)
                            .padding(.horizontal, 18)
                            .padding(.vertical, 10)
                            .background(AppTheme.consoleBackground, in: Capsule())
                            .overlay { Capsule().strokeBorder(AppTheme.gold.opacity(0.35), lineWidth: 1) }
                        }
                        .buttonStyle(AppPressableStyle())
                        .padding(.vertical, 14)
                        .disabled(isLoadingCatalog)
                    }
                }
            }

            bottomExportBar
        }
    }

    private var versionBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(manifest.versions) { ver in
                    let active = selectedVersionID == ver.id
                    Button {
                        selectedVersionID = ver.id
                    } label: {
                        Text(ver.label)
                            .font(.system(size: 11.5, weight: .bold, design: .rounded))
                            .foregroundStyle(active ? AppTheme.pageBackground : AppTheme.goldSoft)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            .background(
                                active ? AnyShapeStyle(AppTheme.goldGradient) : AnyShapeStyle(AppTheme.consoleBackground),
                                in: Capsule()
                            )
                            .overlay {
                                Capsule().strokeBorder(AppTheme.gold.opacity(active ? 0.6 : 0.25), lineWidth: 1)
                            }
                    }
                    .buttonStyle(AppPressableStyle())
                }
            }
        }
    }

    private var slotBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(manifest.slots) { slot in
                    let active = activeSlotID == slot.id
                    let selectedID = selections[slot.id] ?? slot.defaultItemID
                    let isCustomized = selectedID != slot.defaultItemID
                    Button {
                        activeSlotID = slot.id
                    } label: {
                        HStack(spacing: 5) {
                            if isCustomized {
                                Circle()
                                    .fill(AppTheme.success)
                                    .frame(width: 6, height: 6)
                            }
                            Text(slot.label)
                                .font(.system(size: 12, weight: .bold, design: .rounded))
                        }
                        .foregroundStyle(active ? .white : AppTheme.subduedText)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(
                            active
                                ? AnyShapeStyle(AppTheme.gold.opacity(0.24))
                                : AnyShapeStyle(AppTheme.consoleBackground.opacity(0.9)),
                            in: Capsule()
                        )
                        .overlay {
                            Capsule().strokeBorder(
                                active ? AppTheme.goldSoft.opacity(0.55) : AppTheme.hairline,
                                lineWidth: 1
                            )
                        }
                    }
                    .buttonStyle(AppPressableStyle())
                }
            }
            .padding(.horizontal, AppTheme.pageInset)
        }
    }

    private var searchBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(AppTheme.subduedText)
            TextField(language.text("modskin.studio.search_placeholder"), text: $searchQuery)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(.white)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .onChange(of: searchQuery) { _ in
                    searchTask?.cancel()
                    searchTask = Task {
                        try? await Task.sleep(nanoseconds: 280_000_000)
                        guard !Task.isCancelled else { return }
                        await reloadCatalog(reset: true)
                    }
                }
            if !searchQuery.isEmpty {
                Button {
                    searchQuery = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 13))
                        .foregroundStyle(AppTheme.subduedText)
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(AppTheme.consoleBackground, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(AppTheme.hairline, lineWidth: 1)
        }
    }

    private func catalogCard(_ item: ModSkinCatalogItem) -> some View {
        let isSelected = (selections[item.slot] ?? "\(item.slot)-default") == item.id
        return Button {
            selections[item.slot] = item.id
            selectedNames[item.slot] = item.name
        } label: {
            VStack(spacing: 6) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(Color.white.opacity(0.04))
                    if let rawURL = item.iconUrl, let imgURL = URL(string: rawURL) {
                        AsyncImage(url: imgURL) { phase in
                            switch phase {
                            case .success(let image):
                                image
                                    .resizable()
                                    .scaledToFit()
                                    .padding(6)
                            case .failure:
                                Image(systemName: "tshirt.fill")
                                    .font(.system(size: 22))
                                    .foregroundStyle(AppTheme.goldSoft.opacity(0.6))
                            default:
                                ProgressView().controlSize(.mini)
                            }
                        }
                    } else {
                        Image(systemName: item.isDefault ? "person.crop.circle" : "sparkles")
                            .font(.system(size: 22))
                            .foregroundStyle(AppTheme.goldSoft.opacity(0.75))
                    }
                }
                .frame(height: 68)

                Text(item.name)
                    .font(.system(size: 10.5, weight: .bold, design: .rounded))
                    .foregroundStyle(.white)
                    .lineLimit(2)
                    .minimumScaleFactor(0.8)
                    .multilineTextAlignment(.center)
                    .frame(height: 28, alignment: .top)
            }
            .padding(8)
            .frame(maxWidth: .infinity)
            .background(
                isSelected ? AppTheme.gold.opacity(0.16) : AppTheme.elevatedBackground,
                in: RoundedRectangle(cornerRadius: 15, style: .continuous)
            )
            .overlay {
                RoundedRectangle(cornerRadius: 15, style: .continuous)
                    .strokeBorder(isSelected ? AppTheme.goldSoft : AppTheme.hairline, lineWidth: isSelected ? 1.4 : 0.9)
            }
        }
        .buttonStyle(AppPressableStyle())
    }

    private var bottomExportBar: some View {
        VStack(spacing: 8) {
            HStack {
                Text(language.text("modskin.studio.selected_slots", Int64(customizedCount)))
                    .font(.system(size: 11.5, weight: .semibold, design: .rounded))
                    .foregroundStyle(AppTheme.subduedText)
                Spacer()
                Text(selectedVersionID.uppercased())
                    .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                    .foregroundStyle(AppTheme.goldSoft)
            }

            Button {
                Task { await exportAndApplyFromNative() }
            } label: {
                HStack(spacing: 8) {
                    if isProcessingPackage {
                        ProgressView()
                            .controlSize(.small)
                            .tint(AppTheme.pageBackground)
                    } else {
                        Image(systemName: "wand.and.stars")
                            .font(.system(size: 14, weight: .bold))
                    }
                    Text(isProcessingPackage
                         ? language.text("modskin.studio.applying")
                         : language.text("modskin.studio.create_and_apply"))
                        .font(.system(size: 14, weight: .heavy, design: .rounded))
                }
                .foregroundStyle(AppTheme.pageBackground)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 13)
                .background(AppTheme.goldGradient, in: RoundedRectangle(cornerRadius: 15, style: .continuous))
                .shadow(color: AppTheme.gold.opacity(0.28), radius: 10, y: 3)
            }
            .buttonStyle(AppPressableStyle())
            .disabled(isProcessingPackage)
        }
        .padding(.horizontal, AppTheme.pageInset)
        .padding(.top, 10)
        .padding(.bottom, 12)
        .background(AppTheme.consoleBackground.opacity(0.96))
        .overlay(alignment: .top) { Divider().opacity(0.25) }
    }

    private func resetSelections() {
        for slot in manifest.slots {
            selections[slot.id] = slot.defaultItemID
        }
        selectedNames.removeAll()
        statusBanner = nil
    }

    private func loadManifestIfNeeded() async {
        guard !isLoadingManifest else { return }
        isLoadingManifest = true
        defer { isLoadingManifest = false }
        if let fetched = try? await ModSkinStudioService.fetchManifest() {
            manifest = fetched
            for slot in fetched.slots where selections[slot.id] == nil {
                selections[slot.id] = slot.defaultItemID
            }
            if !fetched.versions.contains(where: { $0.id == selectedVersionID }),
               let firstIOS = fetched.versions.first {
                selectedVersionID = firstIOS.id
            }
        }
    }

    private func reloadCatalog(reset: Bool) async {
        guard !isLoadingCatalog else { return }
        isLoadingCatalog = true
        catalogError = nil
        let offset = reset ? 0 : catalogItems.count
        defer { isLoadingCatalog = false }

        do {
            let page = try await ModSkinStudioService.fetchCatalog(
                slot: activeSlotID,
                version: selectedVersionID,
                query: searchQuery.trimmingCharacters(in: .whitespacesAndNewlines),
                offset: offset,
                limit: 60
            )
            if reset {
                catalogItems = page.items
            } else {
                var seen = Set(catalogItems.map(\.id))
                let fresh = page.items.filter { seen.insert($0.id).inserted }
                catalogItems.append(contentsOf: fresh)
            }
            hasMoreCatalog = page.hasMore
        } catch {
            if reset {
                catalogError = error.localizedDescription
            }
        }
    }

    private func exportAndApplyFromNative() async {
        guard keyAuthManager.canUseModSkin3D else { return }
        guard !isProcessingPackage else { return }
        isProcessingPackage = true
        statusBanner = ModSkinStatusBanner(
            message: language.text("modskin.studio.exporting"),
            isLoading: true,
            isSuccess: false,
            isError: false
        )
        defer { isProcessingPackage = false }

        do {
            let exported = try await ModSkinStudioService.exportModSkin(
                version: selectedVersionID,
                selections: selections
            )
            let urlString = exported.download3105Url ?? exported.downloadUrl
            guard let rawURL = urlString, let url = URL(string: rawURL) else {
                throw ModSkinStudioError.missingDownloadURL
            }
            statusBanner = ModSkinStatusBanner(
                message: language.text("modskin.studio.downloading"),
                isLoading: true,
                isSuccess: false,
                isError: false
            )
            let downloaded = try await ModSkinStudioService.downloadPackageToTempAndRead(
                from: url,
                preferredFilename: exported.filename
            )
            try await applyPackageData(downloaded.data, filename: downloaded.filename)
        } catch {
            statusBanner = ModSkinStatusBanner(
                message: error.localizedDescription,
                isLoading: false,
                isSuccess: false,
                isError: true
            )
        }
    }

    private func handleBridgePayload(_ payload: ModSkinBridgePayload) async {
        guard keyAuthManager.canUseModSkin3D else { return }
        guard !payload.aimIncluded else {
            statusBanner = ModSkinStatusBanner(
                message: ModSkinStudioError.containsDisallowedContent.localizedDescription ?? "Invalid",
                isLoading: false,
                isSuccess: false,
                isError: true
            )
            return
        }
        guard !isProcessingPackage else { return }
        isProcessingPackage = true
        defer { isProcessingPackage = false }

        statusBanner = ModSkinStatusBanner(
            message: language.text("modskin.studio.applying"),
            isLoading: true,
            isSuccess: false,
            isError: false
        )

        do {
            if let b64 = payload.base643105,
               let decoded = ModSkinStudioService.decodeBase64Package(b64),
               !decoded.isEmpty {
                try await applyPackageData(decoded, filename: payload.filename3105)
                return
            }

            if let rawDownload = payload.download3105Url,
               let url = URL(string: rawDownload) {
                let downloaded = try await ModSkinStudioService.downloadPackageToTempAndRead(
                    from: url,
                    preferredFilename: payload.filename3105
                )
                try await applyPackageData(downloaded.data, filename: downloaded.filename)
                return
            }

            if let rawScheme = payload.applySchemeUrl,
               let schemeURL = URL(string: rawScheme),
               let remoteURL = ModSkinStudioService.extractImportDownloadURL(from: schemeURL) {
                let downloaded = try await ModSkinStudioService.downloadPackageToTempAndRead(
                    from: remoteURL,
                    preferredFilename: payload.filename3105
                )
                try await applyPackageData(downloaded.data, filename: downloaded.filename)
                return
            }

            throw ModSkinStudioError.missingDownloadURL
        } catch {
            statusBanner = ModSkinStatusBanner(
                message: error.localizedDescription,
                isLoading: false,
                isSuccess: false,
                isError: true
            )
        }
    }

    private func downloadAndApply(remoteURL: URL, preferredFilename: String?) async {
        guard keyAuthManager.canUseModSkin3D else { return }
        guard !isProcessingPackage else { return }
        isProcessingPackage = true
        defer { isProcessingPackage = false }

        statusBanner = ModSkinStatusBanner(
            message: language.text("modskin.studio.downloading"),
            isLoading: true,
            isSuccess: false,
            isError: false
        )
        do {
            let downloaded = try await ModSkinStudioService.downloadPackageToTempAndRead(
                from: remoteURL,
                preferredFilename: preferredFilename
            )
            try await applyPackageData(downloaded.data, filename: downloaded.filename)
        } catch {
            statusBanner = ModSkinStatusBanner(
                message: error.localizedDescription,
                isLoading: false,
                isSuccess: false,
                isError: true
            )
        }
    }

    private func applyPackageData(_ data: Data, filename: String) async throws {
        statusBanner = ModSkinStatusBanner(
            message: language.text("modskin.studio.applying"),
            isLoading: true,
            isSuccess: false,
            isError: false
        )
        let result = await store.importAndApplyModSkinPackage(
            data: data,
            preferredFilename: filename,
            autoApply: true
        )
        switch result {
        case .success(let appliedName):
            statusBanner = ModSkinStatusBanner(
                message: language.text("modskin.studio.applied_success", appliedName),
                isLoading: false,
                isSuccess: true,
                isError: false
            )
        case .failure(let err):
            let message = err.localizationArgument.map { language.text(err.localizationKey, $0) }
                ?? language.text(err.localizationKey)
            statusBanner = ModSkinStatusBanner(
                message: message,
                isLoading: false,
                isSuccess: false,
                isError: true
            )
        }
    }
}

private struct ModSkinStatusBanner: Equatable {
    let message: String
    let isLoading: Bool
    let isSuccess: Bool
    let isError: Bool
}

private struct ModSkinWebView: UIViewRepresentable {
    let url: URL
    let reloadToken: UUID
    let onLoadingChange: (Bool) -> Void
    let onBridgePayload: (ModSkinBridgePayload) -> Void
    let onImportSchemeURL: (URL) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(
            onLoadingChange: onLoadingChange,
            onBridgePayload: onBridgePayload,
            onImportSchemeURL: onImportSchemeURL
        )
    }

    func makeUIView(context: Context) -> WKWebView {
        let contentController = WKUserContentController()
        let weakProxy = WeakScriptHandler(delegate: context.coordinator)
        contentController.add(weakProxy, name: "phucvnModskin")
        contentController.add(weakProxy, name: "modskinExport")

        let config = WKWebViewConfiguration()
        config.userContentController = contentController
        config.allowsInlineMediaPlayback = true

        let webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = context.coordinator
        webView.uiDelegate = context.coordinator
        webView.isOpaque = false
        webView.backgroundColor = .clear
        webView.scrollView.backgroundColor = .clear
        context.coordinator.lastLoadedURL = url
        context.coordinator.lastReloadToken = reloadToken
        webView.load(URLRequest(url: url))
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        context.coordinator.onLoadingChange = onLoadingChange
        context.coordinator.onBridgePayload = onBridgePayload
        context.coordinator.onImportSchemeURL = onImportSchemeURL

        if context.coordinator.lastLoadedURL != url || context.coordinator.lastReloadToken != reloadToken {
            context.coordinator.lastLoadedURL = url
            context.coordinator.lastReloadToken = reloadToken
            webView.load(URLRequest(url: url))
        }
    }

    static func dismantleUIView(_ uiView: WKWebView, coordinator: Coordinator) {
        uiView.configuration.userContentController.removeScriptMessageHandler(forName: "phucvnModskin")
        uiView.configuration.userContentController.removeScriptMessageHandler(forName: "modskinExport")
    }

    private final class WeakScriptHandler: NSObject, WKScriptMessageHandler {
        weak var delegate: WKScriptMessageHandler?
        init(delegate: WKScriptMessageHandler) { self.delegate = delegate }
        func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
            delegate?.userContentController(userContentController, didReceive: message)
        }
    }

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler {
        var onLoadingChange: (Bool) -> Void
        var onBridgePayload: (ModSkinBridgePayload) -> Void
        var onImportSchemeURL: (URL) -> Void
        var lastLoadedURL: URL?
        var lastReloadToken: UUID?

        init(
            onLoadingChange: @escaping (Bool) -> Void,
            onBridgePayload: @escaping (ModSkinBridgePayload) -> Void,
            onImportSchemeURL: @escaping (URL) -> Void
        ) {
            self.onLoadingChange = onLoadingChange
            self.onBridgePayload = onBridgePayload
            self.onImportSchemeURL = onImportSchemeURL
        }

        func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
            guard message.name == "phucvnModskin" || message.name == "modskinExport",
                  let payload = ModSkinBridgePayload(rawObject: message.body) else {
                return
            }
            onBridgePayload(payload)
        }

        func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
            onLoadingChange(true)
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            onLoadingChange(false)
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            onLoadingChange(false)
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            onLoadingChange(false)
        }

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction,
            decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
        ) {
            guard let url = navigationAction.request.url else {
                decisionHandler(.allow)
                return
            }
            if let remoteImport = ModSkinStudioService.extractImportDownloadURL(from: url) {
                decisionHandler(.cancel)
                onImportSchemeURL(remoteImport)
                return
            }
            if ModSkinStudioService.isAllowedRemoteURL(url),
               url.path.lowercased().contains("/api/modskin.php"),
               let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
               comps.queryItems?.contains(where: { $0.name == "action" && $0.value == "download" }) == true {
                decisionHandler(.cancel)
                onImportSchemeURL(url)
                return
            }
            if url.scheme?.lowercased() == "https" {
                decisionHandler(.allow)
                return
            }
            decisionHandler(.cancel)
        }

        func webView(
            _ webView: WKWebView,
            createWebViewWith configuration: WKWebViewConfiguration,
            for navigationAction: WKNavigationAction,
            windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
            if navigationAction.targetFrame == nil, let url = navigationAction.request.url {
                if let remoteImport = ModSkinStudioService.extractImportDownloadURL(from: url) {
                    onImportSchemeURL(remoteImport)
                } else if ModSkinStudioService.isAllowedRemoteURL(url) {
                    webView.load(navigationAction.request)
                }
            }
            return nil
        }
    }
}
