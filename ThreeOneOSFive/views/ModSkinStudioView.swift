import SwiftUI
import UIKit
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
    @State private var authorizedStudioURL: URL?
    @State private var isAuthorizingStudio = false
    @State private var studioAuthError: String?
    @State private var completionAlert: ModSkinCompletionAlert?
    @State private var shareExportItem: ModSkinShareItem?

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
        AppNavigationStack {
            configuredNavigationBody
        }
        .tint(AppTheme.gold)
    }

    private var configuredNavigationBody: some View {
        studioLifecycleBody
            .alert(item: $completionAlert) { alertItem in
                Alert(
                    title: Text(alertItem.title),
                    message: Text(alertItem.message),
                    dismissButton: .default(Text(language.text("common.ok")))
                )
            }
            .sheet(item: $shareExportItem) { item in
                ModSkinActivityShareSheet(activityItems: [item.url])
            }
    }

    private var studioLifecycleBody: some View {
        mainStudioStack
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
                    trailingToolbarButton
                }
            }
            .task {
                if keyAuthManager.canUseModSkin3D {
                    await verifyAndAuthorizeStudio()
                    await loadManifestIfNeeded()
                }
            }
            .onChange(of: keyAuthManager.canUseModSkin3D) { allowed in
                if allowed {
                    Task {
                        await verifyAndAuthorizeStudio()
                        await loadManifestIfNeeded()
                    }
                } else {
                    authorizedStudioURL = nil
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
                    Task { await verifyAndAuthorizeStudio() }
                }
            }
    }

    @ViewBuilder
    private var mainStudioStack: some View {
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
    }

    @ViewBuilder
    private var trailingToolbarButton: some View {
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
                Task { await verifyAndAuthorizeStudio() }
            } label: {
                Image(systemName: "arrow.clockwise")
                    .foregroundStyle(AppTheme.goldSoft)
            }
            .disabled(isProcessingPackage || isAuthorizingStudio)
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
            if let studioURL = authorizedStudioURL {
                ModSkinWebView(
                    url: studioURL,
                    reloadToken: webReloadToken,
                    onLoadingChange: { isWebLoading = $0 },
                    onBridgePayload: { payload in
                        Task { await handleBridgePayload(payload) }
                    },
                    onSaveFilePayload: { payload in
                        Task { await handleSaveFilePayload(payload) }
                    },
                    onImportSchemeURL: { remoteURL in
                        Task { await downloadAndApply(remoteURL: remoteURL, preferredFilename: nil) }
                    },
                    onDownloadedFileURL: { localURL, suggestedName in
                        Task { await handleDownloadedTempFile(at: localURL, suggestedFilename: suggestedName) }
                    }
                )
                .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                .overlay {
                    RoundedRectangle(cornerRadius: 18, style: .continuous)
                        .strokeBorder(AppTheme.hairline, lineWidth: 1)
                }
                .padding(.horizontal, 8)
                .padding(.bottom, 8)
            } else if let studioAuthError {
                VStack(spacing: 14) {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 32, weight: .semibold))
                        .foregroundStyle(AppTheme.danger)
                    Text(studioAuthError)
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(.white)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 20)
                    Button {
                        Task {
                            await keyAuthManager.refreshCatalogNow()
                            await verifyAndAuthorizeStudio()
                        }
                    } label: {
                        Text(language.text("common.retry"))
                            .font(.system(size: 13.5, weight: .bold, design: .rounded))
                            .foregroundStyle(AppTheme.pageBackground)
                            .padding(.horizontal, 20)
                            .padding(.vertical, 10)
                            .background(AppTheme.goldGradient, in: Capsule())
                    }
                    .buttonStyle(AppPressableStyle())
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                VStack(spacing: 12) {
                    ProgressView().tint(AppTheme.gold)
                    Text(language.text("modskin.studio.verifying_key"))
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(AppTheme.subduedText)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private func verifyAndAuthorizeStudio() async {
        guard !isAuthorizingStudio else { return }
        isAuthorizingStudio = true
        studioAuthError = nil
        defer { isAuthorizingStudio = false }
        do {
            let url = try await ModSkinStudioService.authorizeAndResolveStudioURL(
                version: selectedVersionID
            )
            authorizedStudioURL = url
            webReloadToken = UUID()
        } catch {
            authorizedStudioURL = nil
            studioAuthError = error.localizedDescription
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
                        HStack(spacing: 6) {
                            if isCustomized {
                                Circle()
                                    .fill(AppTheme.success)
                                    .frame(width: 6, height: 6)
                            }
                            if let rawIcon = slot.iconUrl, let iconURL = URL(string: rawIcon) {
                                AsyncImage(url: iconURL) { phase in
                                    if case .success(let image) = phase {
                                        image
                                            .resizable()
                                            .scaledToFit()
                                            .frame(width: 14, height: 14)
                                    } else {
                                        Image(systemName: slot.sfSymbol)
                                            .font(.system(size: 11, weight: .semibold))
                                    }
                                }
                            } else {
                                Image(systemName: slot.sfSymbol)
                                    .font(.system(size: 11, weight: .semibold))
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
        let activeSlot = manifest.slots.first(where: { $0.id == item.slot })
        return Button {
            selections[item.slot] = item.id
            selectedNames[item.slot] = item.name
        } label: {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .fill(isSelected ? AppTheme.gold.opacity(0.22) : Color.white.opacity(0.05))
                    if let rawURL = item.iconUrl, let imgURL = URL(string: rawURL) {
                        AsyncImage(url: imgURL) { phase in
                            switch phase {
                            case .success(let image):
                                image
                                    .resizable()
                                    .scaledToFit()
                                    .padding(4)
                            default:
                                slotIconFallback(isDefault: item.isDefault, slot: activeSlot)
                            }
                        }
                    } else if !item.isDefault,
                              let slotIcon = activeSlot?.iconUrl,
                              let slotURL = URL(string: slotIcon) {
                        AsyncImage(url: slotURL) { phase in
                            if case .success(let image) = phase {
                                image
                                    .resizable()
                                    .scaledToFit()
                                    .padding(7)
                            } else {
                                slotIconFallback(isDefault: false, slot: activeSlot)
                            }
                        }
                    } else {
                        slotIconFallback(isDefault: item.isDefault, slot: activeSlot)
                    }
                }
                .frame(width: 42, height: 42)

                VStack(alignment: .leading, spacing: 2) {
                    Text(item.name)
                        .font(.system(size: 12, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)
                        .lineLimit(2)
                        .minimumScaleFactor(0.85)
                        .multilineTextAlignment(.leading)

                    Text(item.isDefault ? "Mặc định" : "#\(item.index)")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(isSelected ? AppTheme.goldSoft : AppTheme.subduedText)
                }

                Spacer(minLength: 4)

                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(isSelected ? AppTheme.goldSoft : AppTheme.subduedText.opacity(0.35))
            }
            .padding(10)
            .frame(maxWidth: .infinity, minHeight: 64, alignment: .leading)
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

    private func slotIconFallback(isDefault: Bool, slot: ModSkinSlotOption?) -> some View {
        Image(systemName: isDefault ? "person.crop.circle" : (slot?.sfSymbol ?? "tshirt.fill"))
            .font(.system(size: 18, weight: .semibold))
            .foregroundStyle(AppTheme.goldSoft.opacity(0.85))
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
            statusBanner = ModSkinStatusBanner(
                message: language.text("modskin.studio.downloading"),
                isLoading: true,
                isSuccess: false,
                isError: false
            )
            let downloaded: (data: Data, filename: String)
            if !exported.id.isEmpty {
                downloaded = try await ModSkinStudioService.downloadPackageFromEncryptedRelay(
                    id: exported.id,
                    preferredFilename: exported.filename
                )
            } else if let rawURL = exported.download3105Url ?? exported.downloadUrl,
                      let url = URL(string: rawURL) {
                downloaded = try await ModSkinStudioService.downloadPackageToTempAndRead(
                    from: url,
                    preferredFilename: exported.filename
                )
            } else {
                throw ModSkinStudioError.missingDownloadURL
            }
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
                message: ModSkinStudioError.containsDisallowedContent.localizedDescription,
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
            try await ModSkinStudioService.verifyLiveModSkinAuthorization()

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
            completionAlert = ModSkinCompletionAlert(
                title: language.text("common.failed"),
                message: error.localizedDescription
            )
        }
    }

    private func handleSaveFilePayload(_ payload: ModSkinSaveFilePayload) async {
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
            try await ModSkinStudioService.verifyLiveModSkinAuthorization()

            guard let data = ModSkinStudioService.decodeBase64Package(payload.base64Data),
                  !data.isEmpty else {
                throw ModSkinStudioError.emptyPackageData
            }
            if payload.filename.lowercased().hasSuffix(".3105") {
                try await applyPackageData(data, filename: payload.filename)
            } else {
                let fileURL = try ModSkinStudioService.saveTempFile(
                    data: data,
                    filename: payload.filename
                )
                statusBanner = ModSkinStatusBanner(
                    message: language.text("modskin.studio.file_saved_message", payload.filename),
                    isLoading: false,
                    isSuccess: true,
                    isError: false
                )
                shareExportItem = ModSkinShareItem(url: fileURL)
            }
        } catch {
            statusBanner = ModSkinStatusBanner(
                message: error.localizedDescription,
                isLoading: false,
                isSuccess: false,
                isError: true
            )
            completionAlert = ModSkinCompletionAlert(
                title: language.text("common.failed"),
                message: error.localizedDescription
            )
        }
    }

    private func handleDownloadedTempFile(at tempURL: URL, suggestedFilename: String) async {
        guard keyAuthManager.canUseModSkin3D else {
            try? FileManager.default.removeItem(at: tempURL)
            return
        }
        guard !isProcessingPackage else {
            try? FileManager.default.removeItem(at: tempURL)
            return
        }
        isProcessingPackage = true
        defer { isProcessingPackage = false }

        do {
            try await ModSkinStudioService.verifyLiveModSkinAuthorization()

            let data = try Data(contentsOf: tempURL)
            try? FileManager.default.removeItem(at: tempURL)
            guard !data.isEmpty else {
                throw ModSkinStudioError.emptyPackageData
            }
            let finalName = suggestedFilename.isEmpty ? tempURL.lastPathComponent : suggestedFilename
            if finalName.lowercased().hasSuffix(".3105") {
                try await applyPackageData(data, filename: finalName)
            } else {
                let savedURL = try ModSkinStudioService.saveTempFile(data: data, filename: finalName)
                statusBanner = ModSkinStatusBanner(
                    message: language.text("modskin.studio.file_saved_message", finalName),
                    isLoading: false,
                    isSuccess: true,
                    isError: false
                )
                shareExportItem = ModSkinShareItem(url: savedURL)
            }
        } catch {
            statusBanner = ModSkinStatusBanner(
                message: error.localizedDescription,
                isLoading: false,
                isSuccess: false,
                isError: true
            )
            completionAlert = ModSkinCompletionAlert(
                title: language.text("common.failed"),
                message: error.localizedDescription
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
            completionAlert = ModSkinCompletionAlert(
                title: language.text("common.failed"),
                message: error.localizedDescription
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
            autoApply: true,
            skipLiveAuthCheck: true
        )
        switch result {
        case .success(let appliedName):
            let msg = language.text("modskin.studio.applied_success", appliedName)
            statusBanner = ModSkinStatusBanner(
                message: msg,
                isLoading: false,
                isSuccess: true,
                isError: false
            )
            completionAlert = ModSkinCompletionAlert(
                title: language.text("modskin.studio.alert_success_title"),
                message: msg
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
            completionAlert = ModSkinCompletionAlert(
                title: language.text("common.failed"),
                message: message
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

private struct ModSkinCompletionAlert: Identifiable {
    let id = UUID()
    let title: String
    let message: String
}

private struct ModSkinShareItem: Identifiable {
    let id = UUID()
    let url: URL
}

private struct ModSkinActivityShareSheet: UIViewControllerRepresentable {
    let activityItems: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: activityItems, applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

private struct ModSkinWebView: UIViewRepresentable {
    let url: URL
    let reloadToken: UUID
    let onLoadingChange: (Bool) -> Void
    let onBridgePayload: (ModSkinBridgePayload) -> Void
    let onSaveFilePayload: (ModSkinSaveFilePayload) -> Void
    let onImportSchemeURL: (URL) -> Void
    let onDownloadedFileURL: (URL, String) -> Void

    private static let safeBridgeHelperJS = """
    (function() {
      function bytesToBase64Safe(u8) {
        var CHUNK = 16384;
        var parts = [];
        for (var i = 0; i < u8.length; i += CHUNK) {
          var sub = u8.subarray(i, Math.min(i + CHUNK, u8.length));
          parts.push(String.fromCharCode.apply(null, sub));
        }
        return btoa(parts.join(''));
      }
      function sendToNative(name, b64) {
        if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.saveFile) {
          window.webkit.messageHandlers.saveFile.postMessage({ name: String(name || 'ModSkin_PhucVN.3105'), b64: String(b64 || '') });
          return true;
        }
        return false;
      }
      window.triggerDownloadBlob = function(fileBytes, fileName) {
        if (!fileBytes) return;
        var finalName = String(fileName || 'ModSkin_PhucVN.3105');
        if (typeof Blob !== 'undefined' && fileBytes instanceof Blob) {
          var reader = new FileReader();
          reader.onload = function() {
            var res = String(reader.result || '');
            var idx = res.indexOf('base64,');
            sendToNative(finalName, idx >= 0 ? res.slice(idx + 7) : res);
          };
          reader.readAsDataURL(fileBytes);
          return;
        }
        var u8 = (fileBytes instanceof Uint8Array) ? fileBytes : new Uint8Array(fileBytes);
        sendToNative(finalName, bytesToBase64Safe(u8));
      };
      if (!window.__threeOneOSFiveDownloadHookInstalled) {
        window.__threeOneOSFiveDownloadHookInstalled = true;
        document.addEventListener('click', function(ev) {
          var anchor = ev.target && ev.target.closest ? ev.target.closest('a[href]') : null;
          if (!anchor) return;
          var href = anchor.getAttribute('href') || '';
          var dlName = anchor.getAttribute('download') || 'ModSkin_PhucVN.3105';
          if (href.indexOf('data:') === 0 && href.indexOf('base64,') >= 0) {
            ev.preventDefault();
            sendToNative(dlName, href.split('base64,')[1]);
          } else if (href.indexOf('blob:') === 0 && typeof fetch === 'function') {
            ev.preventDefault();
            fetch(href).then(function(r) { return r.arrayBuffer(); }).then(function(buf) {
              sendToNative(dlName, bytesToBase64Safe(new Uint8Array(buf)));
            }).catch(function() {});
          }
        }, true);
      }
    })();
    """

    func makeCoordinator() -> Coordinator {
        Coordinator(
            onLoadingChange: onLoadingChange,
            onBridgePayload: onBridgePayload,
            onSaveFilePayload: onSaveFilePayload,
            onImportSchemeURL: onImportSchemeURL,
            onDownloadedFileURL: onDownloadedFileURL
        )
    }

    func makeUIView(context: Context) -> WKWebView {
        let contentController = WKUserContentController()
        let weakProxy = WeakScriptHandler(delegate: context.coordinator)
        contentController.add(weakProxy, name: "phucvnModskin")
        contentController.add(weakProxy, name: "modskinExport")
        contentController.add(weakProxy, name: "saveFile")
        contentController.addUserScript(WKUserScript(
            source: Self.safeBridgeHelperJS,
            injectionTime: .atDocumentEnd,
            forMainFrameOnly: false
        ))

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
        context.coordinator.onSaveFilePayload = onSaveFilePayload
        context.coordinator.onImportSchemeURL = onImportSchemeURL
        context.coordinator.onDownloadedFileURL = onDownloadedFileURL

        if context.coordinator.lastLoadedURL != url || context.coordinator.lastReloadToken != reloadToken {
            context.coordinator.lastLoadedURL = url
            context.coordinator.lastReloadToken = reloadToken
            webView.load(URLRequest(url: url))
        }
    }

    static func dismantleUIView(_ uiView: WKWebView, coordinator: Coordinator) {
        uiView.configuration.userContentController.removeScriptMessageHandler(forName: "phucvnModskin")
        uiView.configuration.userContentController.removeScriptMessageHandler(forName: "modskinExport")
        uiView.configuration.userContentController.removeScriptMessageHandler(forName: "saveFile")
    }

    private final class WeakScriptHandler: NSObject, WKScriptMessageHandler {
        weak var delegate: WKScriptMessageHandler?
        init(delegate: WKScriptMessageHandler) { self.delegate = delegate }
        func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
            delegate?.userContentController(userContentController, didReceive: message)
        }
    }

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler, WKDownloadDelegate {
        var onLoadingChange: (Bool) -> Void
        var onBridgePayload: (ModSkinBridgePayload) -> Void
        var onSaveFilePayload: (ModSkinSaveFilePayload) -> Void
        var onImportSchemeURL: (URL) -> Void
        var onDownloadedFileURL: (URL, String) -> Void
        var lastLoadedURL: URL?
        var lastReloadToken: UUID?
        private var downloadDestinations: [ObjectIdentifier: (url: URL, filename: String)] = [:]

        init(
            onLoadingChange: @escaping (Bool) -> Void,
            onBridgePayload: @escaping (ModSkinBridgePayload) -> Void,
            onSaveFilePayload: @escaping (ModSkinSaveFilePayload) -> Void,
            onImportSchemeURL: @escaping (URL) -> Void,
            onDownloadedFileURL: @escaping (URL, String) -> Void
        ) {
            self.onLoadingChange = onLoadingChange
            self.onBridgePayload = onBridgePayload
            self.onSaveFilePayload = onSaveFilePayload
            self.onImportSchemeURL = onImportSchemeURL
            self.onDownloadedFileURL = onDownloadedFileURL
        }

        func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
            if message.name == "saveFile" {
                if let payload = ModSkinSaveFilePayload(rawObject: message.body) {
                    onSaveFilePayload(payload)
                }
                return
            }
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
            webView.evaluateJavaScript(ModSkinWebView.safeBridgeHelperJS, completionHandler: nil)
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
            if url.scheme?.lowercased() == "data",
               let payload = ModSkinSaveFilePayload(rawObject: [
                "name": "ModSkin_PhucVN.3105",
                "b64": url.absoluteString
               ]) {
                decisionHandler(.cancel)
                onSaveFilePayload(payload)
                return
            }
            if navigationAction.shouldPerformDownload {
                decisionHandler(.download)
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
            decidePolicyFor navigationResponse: WKNavigationResponse,
            decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void
        ) {
            if !navigationResponse.canShowMIMEType {
                decisionHandler(.download)
                return
            }
            decisionHandler(.allow)
        }

        func webView(
            _ webView: WKWebView,
            navigationAction: WKNavigationAction,
            didBecome download: WKDownload
        ) {
            download.delegate = self
        }

        func webView(
            _ webView: WKWebView,
            navigationResponse: WKNavigationResponse,
            didBecome download: WKDownload
        ) {
            download.delegate = self
        }

        func download(
            _ download: WKDownload,
            decideDestinationUsing response: URLResponse,
            suggestedFilename: String,
            completionHandler: @escaping (URL?) -> Void
        ) {
            let dir = FileManager.default.temporaryDirectory
                .appendingPathComponent("modskin-wkdownload", isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let safeName = suggestedFilename.isEmpty ? "ModSkin_PhucVN.3105" : suggestedFilename
            let destURL = dir.appendingPathComponent("\(UUID().uuidString)-\(safeName)")
            downloadDestinations[ObjectIdentifier(download)] = (destURL, safeName)
            completionHandler(destURL)
        }

        func downloadDidFinish(_ download: WKDownload) {
            guard let info = downloadDestinations.removeValue(forKey: ObjectIdentifier(download)) else { return }
            onDownloadedFileURL(info.url, info.filename)
        }

        func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
            if let info = downloadDestinations.removeValue(forKey: ObjectIdentifier(download)) {
                try? FileManager.default.removeItem(at: info.url)
            }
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

        func webView(
            _ webView: WKWebView,
            runJavaScriptAlertPanelWithMessage message: String,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping () -> Void
        ) {
            guard let presenter = Self.topPresenter(from: webView) else {
                completionHandler()
                return
            }
            let alert = UIAlertController(title: "Mod Skin 3D", message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler() })
            presenter.present(alert, animated: true)
        }

        func webView(
            _ webView: WKWebView,
            runJavaScriptConfirmPanelWithMessage message: String,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping (Bool) -> Void
        ) {
            guard let presenter = Self.topPresenter(from: webView) else {
                completionHandler(false)
                return
            }
            let alert = UIAlertController(title: "Mod Skin 3D", message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "Hủy", style: .cancel) { _ in completionHandler(false) })
            alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler(true) })
            presenter.present(alert, animated: true)
        }

        private static func topPresenter(from view: UIView) -> UIViewController? {
            var root = view.window?.rootViewController
            while let presented = root?.presentedViewController {
                root = presented
            }
            return root
        }
    }
}
