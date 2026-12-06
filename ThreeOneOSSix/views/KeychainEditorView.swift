import SwiftUI
import Security
import UIKit

struct KeychainEditorView: View {
    @Environment(\.appLanguage) private var language
    @State private var selectedClass: KeychainItemClass? = nil
    @State private var items: [KeychainItemRecord] = []
    @State private var searchText = ""
    @State private var isLoading = false
    @State private var errorMessage: String?

    @State private var showAddSheet = false

    // Test mode: raw keychain-2.db (delete-only)
    @State private var testMode = false
    @State private var dbPath = KeychainDBService.defaultPath
    @State private var dbTables: [String] = []
    @State private var selectedTable: String = "genp"
    @State private var dbRows: [KeychainDBRow] = []
    @State private var dbLoading = false
    @State private var dbError: String?
    @State private var backups: [URL] = []
    @State private var didAutoBackupThisSession = false
    @State private var backupStatus: String?
    @State private var pendingRestoreURL: URL?

    var body: some View {
        List {
            modeSection

            if testMode {
                dbSection
            } else {
                filterSection
                if isLoading {
                    Section {
                        HStack(spacing: 10) {
                            ProgressView()
                            Text(language.text("keychain.loading"))
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                            .font(.footnote)
                    }
                }
                itemsSection
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(language.text("keychain.title"))
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $searchText, prompt: testMode ? language.text("keychain.db.search") : language.text("keychain.search"))
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                if !testMode {
                    Button {
                        showAddSheet = true
                    } label: {
                        Image(systemName: "plus")
                    }
                }
                Button {
                    if testMode { reloadDB() } else { reload() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .disabled(isLoading || dbLoading)
            }
        }
        .sheet(isPresented: $showAddSheet) {
            NavigationStack {
                KeychainAddItemView { service, account, label, value, accessGroup in
                    try KeychainEditorService.addGenericPassword(
                        service: service,
                        account: account,
                        label: label,
                        passwordData: Data(value.utf8),
                        accessGroup: accessGroup.isEmpty ? nil : accessGroup
                    )
                    reload()
                }
            }
        }
        .onAppear {
            if items.isEmpty { reload() }
        }
        .onChange(of: testMode) { enabled in
            if enabled && dbRows.isEmpty { reloadDB() }
        }
        .confirmationDialog(
            language.text("keychain.db.restore_confirm_title"),
            isPresented: Binding(
                get: { pendingRestoreURL != nil },
                set: { if !$0 { pendingRestoreURL = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button(language.text("keychain.db.restore"), role: .destructive) {
                if let url = pendingRestoreURL {
                    pendingRestoreURL = nil
                    restoreBackup(url)
                }
            }
            Button(language.text("common.cancel"), role: .cancel) {
                pendingRestoreURL = nil
            }
        } message: {
            Text(language.text("keychain.db.restore_confirm_message"))
        }
    }

    private var modeSection: some View {
        Section {
            Toggle(language.text("keychain.test_mode"), isOn: $testMode)
        } footer: {
            Text(testMode ? language.text("keychain.test_mode_footer") : language.text("keychain.footer"))
        }
    }

    private var filterSection: some View {
        Section {
            Picker(language.text("keychain.filter"), selection: $selectedClass) {
                Text(language.text("keychain.class.all")).tag(KeychainItemClass?.none)
                ForEach(KeychainItemClass.allCases) { cls in
                    Text(language.text(cls.titleKey)).tag(KeychainItemClass?.some(cls))
                }
            }
            .onChange(of: selectedClass) { _ in reload() }

            LabeledContent(language.text("keychain.count")) {
                Text("\(filteredItems.count)")
                    .font(.footnote.monospaced())
                    .foregroundStyle(.secondary)
            }
        } header: {
            Label(language.text("keychain.section.browse"), systemImage: "key.viewfinder")
        }
    }

    private var itemsSection: some View {
        Section {
            if filteredItems.isEmpty && !isLoading {
                Text(language.text("keychain.empty"))
                    .foregroundStyle(.secondary)
                    .font(.footnote)
            } else {
                ForEach(filteredItems) { item in
                    NavigationLink {
                        KeychainItemDetailView(item: item, onSaved: reload)
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: item.itemClass.systemImage)
                                .foregroundStyle(AppTheme.accent)
                                .frame(width: 22)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.displayTitle)
                                    .lineLimit(1)
                                Text(item.displaySubtitle)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Text(language.text(item.itemClass.titleKey))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                }
                .onDelete(perform: deleteItems)
            }
        } header: {
            Text(language.text("keychain.section.items"))
        }
    }

    private var dbSection: some View {
        Group {
            Section {
                LabeledContent(language.text("keychain.db.path")) {
                    Text(dbPath)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .multilineTextAlignment(.trailing)
                }

                if !dbTables.isEmpty {
                    Picker(language.text("keychain.db.table"), selection: $selectedTable) {
                        ForEach(dbTables, id: \.self) { table in
                            Text(table).tag(table)
                        }
                    }
                    .onChange(of: selectedTable) { _ in loadDBRows() }
                }

                LabeledContent(language.text("keychain.count")) {
                    Text("\(filteredDBRows.count)")
                        .font(.footnote.monospaced())
                        .foregroundStyle(.secondary)
                }
            } header: {
                Label(language.text("keychain.db.section"), systemImage: "externaldrive.fill")
            } footer: {
                Text(language.text("keychain.db.warning"))
                    .foregroundStyle(.orange)
            }

            Section {
                Button {
                    createBackup()
                } label: {
                    Label(language.text("keychain.db.backup_now"), systemImage: "externaldrive.badge.plus")
                }
                if let backupStatus {
                    Text(backupStatus)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text(language.text("keychain.db.backups"))
            } footer: {
                Text(language.text("keychain.db.backup_footer"))
            }

            if !backups.isEmpty {
                Section {
                    ForEach(backups, id: \.self) { url in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(url.lastPathComponent)
                                    .font(.footnote.monospaced())
                                    .lineLimit(1)
                                Text(url.path)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Button(language.text("keychain.db.restore")) {
                                pendingRestoreURL = url
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                } header: {
                    Text(language.text("keychain.db.backup_list"))
                }
            }

            if dbLoading {
                Section {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text(language.text("keychain.loading"))
                            .foregroundStyle(.secondary)
                    }
                }
            }

            if let dbError {
                Section {
                    Label(dbError, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .font(.footnote)
                }
            }

            Section {
                if filteredDBRows.isEmpty && !dbLoading {
                    Text(language.text("keychain.db.empty"))
                        .foregroundStyle(.secondary)
                        .font(.footnote)
                } else {
                    ForEach(filteredDBRows) { row in
                        NavigationLink {
                            KeychainDBRowDetailView(row: row, dbPath: dbPath, onDeleted: loadDBRows)
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text("rowid \(row.rowID)")
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Text(row.table)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                Text(row.summary)
                                    .lineLimit(1)
                            }
                        }
                    }
                    .onDelete(perform: deleteDBRows)
                }
            } header: {
                Text(language.text("keychain.db.rows"))
            }
        }
    }

    private var filteredItems: [KeychainItemRecord] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return items }
        return items.filter { item in
            item.displayTitle.localizedCaseInsensitiveContains(q)
                || item.displaySubtitle.localizedCaseInsensitiveContains(q)
                || item.accessGroup.localizedCaseInsensitiveContains(q)
                || item.comment.localizedCaseInsensitiveContains(q)
                || (item.dataAsUTF8?.localizedCaseInsensitiveContains(q) ?? false)
        }
    }

    private var filteredDBRows: [KeychainDBRow] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return dbRows }
        return dbRows.filter { row in
            if String(row.rowID).contains(q) { return true }
            if row.summary.localizedCaseInsensitiveContains(q) { return true }
            return row.details.contains { $0.key.localizedCaseInsensitiveContains(q) || $0.value.localizedCaseInsensitiveContains(q) }
        }
    }

    private func reload() {
        isLoading = true
        errorMessage = nil
        let cls = selectedClass
        DispatchQueue.global(qos: .userInitiated).async {
            let result: [KeychainItemRecord]
            if let cls {
                result = KeychainEditorService.fetch(class: cls)
            } else {
                result = KeychainEditorService.fetchAll()
            }
            DispatchQueue.main.async {
                self.items = result
                self.isLoading = false
            }
        }
    }

    private func deleteItems(at offsets: IndexSet) {
        let targets = offsets.map { filteredItems[$0] }
        for item in targets {
            do {
                try KeychainEditorService.delete(item)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
        reload()
    }

    private func reloadDB() {
        dbLoading = true
        dbError = nil
        dbPath = KeychainDBService.resolvePath()
        let path = dbPath
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let tables = try KeychainDBService.listTables(at: path)
                let chosen = tables.contains(selectedTable) ? selectedTable : (tables.first ?? selectedTable)
                let rows = tables.isEmpty ? [] : try KeychainDBService.fetchRows(at: path, table: chosen)
                let backupList = KeychainDBService.listBackups()
                DispatchQueue.main.async {
                    self.dbTables = tables
                    self.selectedTable = chosen
                    self.dbRows = rows
                    self.backups = backupList
                    self.dbLoading = false
                }
            } catch {
                DispatchQueue.main.async {
                    self.dbError = self.displayError(error)
                    self.dbLoading = false
                    self.backups = KeychainDBService.listBackups()
                }
            }
        }
    }

    private func refreshBackups() {
        backups = KeychainDBService.listBackups()
    }

    /// GrantFailure carries a localization key plus a diagnostic summary
    /// (same pattern as FileBrowserView) — translate it instead of showing
    /// the raw key from `localizedDescription`.
    private func displayError(_ error: Error) -> String {
        if let failure = error as? GrantFailure {
            return "\(language.text(failure.errorDescription ?? "")) — \(failure.diagnosticSummary)"
        }
        return error.localizedDescription
    }

    private func createBackup() {
        let path = dbPath
        dbError = nil
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let url = try KeychainDBService.backupDatabase(at: path)
                DispatchQueue.main.async {
                    self.backupStatus = url.lastPathComponent
                    self.refreshBackups()
                }
            } catch {
                DispatchQueue.main.async {
                    self.dbError = self.displayError(error)
                }
            }
        }
    }

    private func ensureBackupBeforeDelete(completion: @escaping (Bool) -> Void) {
        if didAutoBackupThisSession {
            completion(true)
            return
        }
        let path = dbPath
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let url = try KeychainDBService.backupDatabase(at: path)
                DispatchQueue.main.async {
                    self.didAutoBackupThisSession = true
                    self.backupStatus = url.lastPathComponent
                    self.refreshBackups()
                    completion(true)
                }
            } catch {
                DispatchQueue.main.async {
                    self.dbError = self.displayError(error)
                    completion(false)
                }
            }
        }
    }

    private func restoreBackup(_ url: URL) {
        let path = dbPath
        dbError = nil
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                try KeychainDBService.restoreBackup(url, to: path)
                DispatchQueue.main.async {
                    self.backupStatus = "\(self.language.text("keychain.db.restored")): \(url.lastPathComponent)"
                    self.loadDBRows()
                }
            } catch {
                DispatchQueue.main.async {
                    self.dbError = self.displayError(error)
                }
            }
        }
    }

    private func loadDBRows() {
        dbLoading = true
        dbError = nil
        let path = dbPath
        let table = selectedTable
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let rows = try KeychainDBService.fetchRows(at: path, table: table)
                DispatchQueue.main.async {
                    self.dbRows = rows
                    self.dbLoading = false
                }
            } catch {
                DispatchQueue.main.async {
                    self.dbError = self.displayError(error)
                    self.dbLoading = false
                }
            }
        }
    }

    private func deleteDBRows(at offsets: IndexSet) {
        let targets = offsets.map { filteredDBRows[$0] }
        ensureBackupBeforeDelete { ok in
            guard ok else { return }
            let path = dbPath
            DispatchQueue.global(qos: .userInitiated).async {
                var firstError: String?
                for row in targets {
                    do {
                        try KeychainDBService.deleteRow(at: path, table: row.table, rowID: row.rowID)
                    } catch {
                        if firstError == nil { firstError = self.displayError(error) }
                    }
                }
                DispatchQueue.main.async {
                    if let firstError { self.dbError = firstError }
                    self.loadDBRows()
                }
            }
        }
    }
}

private struct KeychainDBRowDetailView: View {
    @Environment(\.appLanguage) private var language
    @Environment(\.dismiss) private var dismiss
    let row: KeychainDBRow
    let dbPath: String
    let onDeleted: () -> Void

    @State private var errorMessage: String?
    @State private var showDeleteConfirm = false

    var body: some View {
        List {
            Section {
                LabeledContent("rowid") {
                    Text(String(row.rowID))
                        .font(.footnote.monospaced())
                        .textSelection(.enabled)
                }
                LabeledContent(language.text("keychain.db.table")) {
                    Text(row.table)
                        .font(.footnote.monospaced())
                        .textSelection(.enabled)
                }
            } header: {
                Text(language.text("keychain.section.attributes"))
            }

            Section {
                if row.details.isEmpty {
                    Text(language.text("keychain.db.empty"))
                        .foregroundStyle(.secondary)
                        .font(.footnote)
                } else {
                    ForEach(row.details, id: \.key) { item in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(item.key)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(item.value)
                                .font(.footnote.monospaced())
                                .textSelection(.enabled)
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                Text(language.text("keychain.db.columns"))
            } footer: {
                Text(language.text("keychain.db.encrypted_note"))
            }

            if let errorMessage {
                Section {
                    Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .font(.footnote)
                }
            }

            Section {
                Button(role: .destructive) {
                    showDeleteConfirm = true
                } label: {
                    Label(language.text("keychain.delete"), systemImage: "trash")
                }
            } footer: {
                Text(language.text("keychain.db.delete_footer"))
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("rowid \(row.rowID)")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(
            language.text("keychain.delete_confirm_title"),
            isPresented: $showDeleteConfirm,
            titleVisibility: .visible
        ) {
            Button(language.text("keychain.delete"), role: .destructive) {
                deleteRow()
            }
            Button(language.text("common.cancel"), role: .cancel) {}
        } message: {
            Text(language.text("keychain.db.delete_confirm_message"))
        }
    }

    private func deleteRow() {
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                // Auto-backup before destructive delete.
                _ = try? KeychainDBService.backupDatabase(at: dbPath)
                try KeychainDBService.deleteRow(at: dbPath, table: row.table, rowID: row.rowID)
                DispatchQueue.main.async {
                    onDeleted()
                    dismiss()
                }
            } catch {
                DispatchQueue.main.async {
                    self.errorMessage = self.displayError(error)
                }
            }
        }
    }

    private func displayError(_ error: Error) -> String {
        if let failure = error as? GrantFailure {
            return "\(language.text(failure.errorDescription ?? "")) — \(failure.diagnosticSummary)"
        }
        return error.localizedDescription
    }
}

private struct KeychainItemDetailView: View {
    @Environment(\.appLanguage) private var language
    @Environment(\.dismiss) private var dismiss
    let item: KeychainItemRecord
    let onSaved: () -> Void

    @State private var showHex = false
    @State private var editedValue: String = ""
    @State private var editedLabel: String = ""
    @State private var isEditing = false
    @State private var errorMessage: String?
    @State private var showDeleteConfirm = false

    var body: some View {
        List {
            Section {
                detailRow("keychain.field.class", value: language.text(item.itemClass.titleKey))
                detailRow("keychain.field.label", value: item.label)
                detailRow("keychain.field.service", value: item.service)
                detailRow("keychain.field.account", value: item.account)
                detailRow("keychain.field.access_group", value: item.accessGroup)
                if !item.comment.isEmpty {
                    detailRow("keychain.field.comment", value: item.comment)
                }
                if let created = item.creationDate {
                    detailRow("keychain.field.created", value: format(created))
                }
                if let modified = item.modificationDate {
                    detailRow("keychain.field.modified", value: format(modified))
                }
            } header: {
                Text(language.text("keychain.section.attributes"))
            }

            Section {
                if let data = item.data, !data.isEmpty {
                    Picker(language.text("keychain.data_format"), selection: $showHex) {
                        Text("UTF-8").tag(false)
                        Text(language.text("keychain.hex")).tag(true)
                    }
                    .pickerStyle(.segmented)

                    if showHex {
                        Text(item.dataAsHex)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    } else {
                        Text(item.dataAsUTF8 ?? language.text("keychain.data_not_utf8"))
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    }

                    Button {
                        let text = showHex ? item.dataAsHex : (item.dataAsUTF8 ?? item.dataAsHex)
                        UIPasteboard.general.string = text
                    } label: {
                        Label(language.text("keychain.copy_value"), systemImage: "doc.on.doc")
                    }
                } else {
                    Text(language.text("keychain.no_data"))
                        .foregroundStyle(.secondary)
                        .font(.footnote)
                }
            } header: {
                Text(language.text("keychain.section.value"))
            }

            if item.itemClass == .genericPassword || item.itemClass == .internetPassword {
                Section {
                    if isEditing {
                        TextField(language.text("keychain.field.label"), text: $editedLabel)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField(language.text("keychain.field.value"), text: $editedValue, axis: .vertical)
                            .font(.footnote.monospaced())
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Button {
                            saveEdit()
                        } label: {
                            Label(language.text("keychain.save"), systemImage: "checkmark.circle")
                        }
                        Button(role: .cancel) {
                            isEditing = false
                        } label: {
                            Text(language.text("common.cancel"))
                        }
                    } else {
                        Button {
                            editedValue = item.dataAsUTF8 ?? ""
                            editedLabel = item.label
                            isEditing = true
                        } label: {
                            Label(language.text("keychain.edit_value"), systemImage: "pencil")
                        }
                    }
                } header: {
                    Text(language.text("keychain.section.edit"))
                } footer: {
                    Text(language.text("keychain.edit_footer"))
                }
            }

            if let errorMessage {
                Section {
                    Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .font(.footnote)
                }
            }

            Section {
                Button(role: .destructive) {
                    showDeleteConfirm = true
                } label: {
                    Label(language.text("keychain.delete"), systemImage: "trash")
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(item.displayTitle)
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(
            language.text("keychain.delete_confirm_title"),
            isPresented: $showDeleteConfirm,
            titleVisibility: .visible
        ) {
            Button(language.text("keychain.delete"), role: .destructive) {
                deleteItem()
            }
            Button(language.text("common.cancel"), role: .cancel) {}
        } message: {
            Text(language.text("keychain.delete_confirm_message"))
        }
    }

    private func detailRow(_ key: String, value: String) -> some View {
        LabeledContent(language.text(key)) {
            Text(value.isEmpty ? "-" : value)
                .font(.footnote.monospaced())
                .foregroundStyle(value.isEmpty ? Color.secondary : Color.primary)
                .textSelection(.enabled)
                .multilineTextAlignment(.trailing)
        }
    }

    private func format(_ date: Date) -> String {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .medium
        return f.string(from: date)
    }

    private func saveEdit() {
        do {
            let data = Data(editedValue.utf8)
            try KeychainEditorService.updateGenericPassword(item, newData: data, newLabel: editedLabel)
            errorMessage = nil
            isEditing = false
            onSaved()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func deleteItem() {
        do {
            try KeychainEditorService.delete(item)
            onSaved()
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

private struct KeychainAddItemView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.appLanguage) private var language

    let onSave: (_ service: String, _ account: String, _ label: String, _ value: String, _ accessGroup: String) throws -> Void

    @State private var service = ""
    @State private var account = ""
    @State private var label = ""
    @State private var value = ""
    @State private var accessGroup = ""
    @State private var errorMessage: String?

    var body: some View {
        Form {
            Section {
                TextField(language.text("keychain.field.service"), text: $service)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField(language.text("keychain.field.account"), text: $account)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField(language.text("keychain.field.label"), text: $label)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            } header: {
                Text(language.text("keychain.section.attributes"))
            }

            Section {
                TextField(language.text("keychain.field.value"), text: $value, axis: .vertical)
                    .font(.footnote.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            } header: {
                Text(language.text("keychain.section.value"))
            }

            Section {
                TextField(language.text("keychain.field.access_group_optional"), text: $accessGroup)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            } header: {
                Text(language.text("keychain.field.access_group"))
            } footer: {
                Text(language.text("keychain.add_footer"))
            }

            if let errorMessage {
                Section {
                    Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .font(.footnote)
                }
            }
        }
        .navigationTitle(language.text("keychain.add_title"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button(language.text("common.cancel")) { dismiss() }
            }
            ToolbarItem(placement: .confirmationAction) {
                Button(language.text("keychain.save")) { save() }
                    .disabled(service.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
    }

    private func save() {
        let trimmedService = service.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedService.isEmpty else { return }
        do {
            try onSave(trimmedService, account, label, value, accessGroup.trimmingCharacters(in: .whitespacesAndNewlines))
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
