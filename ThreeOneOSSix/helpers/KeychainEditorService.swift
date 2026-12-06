import Foundation
import Security
import Darwin

struct KeychainItemRecord: Identifiable, Hashable {
    let id: String
    let itemClass: KeychainItemClass
    let label: String
    let service: String
    let account: String
    let accessGroup: String
    let creationDate: Date?
    let modificationDate: Date?
    let comment: String
    let data: Data?
    let rawAttributes: [String: String]

    var displayTitle: String {
        if !label.isEmpty { return label }
        if !service.isEmpty { return service }
        if !account.isEmpty { return account }
        return "(unnamed)"
    }

    var displaySubtitle: String {
        if !account.isEmpty { return account }
        if !service.isEmpty { return service }
        return accessGroup
    }

    var dataAsUTF8: String? {
        guard let data, !data.isEmpty else { return nil }
        return String(data: data, encoding: .utf8)
    }

    var dataAsHex: String {
        guard let data, !data.isEmpty else { return "" }
        return data.map { String(format: "%02x", $0) }.joined()
    }
}

enum KeychainItemClass: String, CaseIterable, Identifiable {
    case genericPassword
    case internetPassword
    case certificate
    case key
    case identity

    var id: String { rawValue }

    var secClass: CFString {
        switch self {
        case .genericPassword: return kSecClassGenericPassword
        case .internetPassword: return kSecClassInternetPassword
        case .certificate: return kSecClassCertificate
        case .key: return kSecClassKey
        case .identity: return kSecClassIdentity
        }
    }

    var titleKey: String {
        switch self {
        case .genericPassword: return "keychain.class.generic"
        case .internetPassword: return "keychain.class.internet"
        case .certificate: return "keychain.class.certificate"
        case .key: return "keychain.class.key"
        case .identity: return "keychain.class.identity"
        }
    }

    var systemImage: String {
        switch self {
        case .genericPassword: return "key.fill"
        case .internetPassword: return "globe"
        case .certificate: return "checkmark.seal.fill"
        case .key: return "key.horizontal.fill"
        case .identity: return "person.badge.key.fill"
        }
    }
}

enum KeychainEditorError: LocalizedError {
    case operationFailed(OSStatus)
    case invalidData

    var errorDescription: String? {
        switch self {
        case .operationFailed(let status):
            if let message = SecCopyErrorMessageString(status, nil) as String? {
                return "\(message) (\(status))"
            }
            return "OSStatus \(status)"
        case .invalidData:
            return "Invalid data"
        }
    }
}

enum KeychainEditorService {
    static func fetchAll(classes: [KeychainItemClass] = KeychainItemClass.allCases) -> [KeychainItemRecord] {
        var results: [KeychainItemRecord] = []
        for cls in classes {
            results.append(contentsOf: fetch(class: cls))
        }
        return results.sorted { lhs, rhs in
            let l = lhs.displayTitle.localizedCaseInsensitiveCompare(rhs.displayTitle)
            if l != .orderedSame { return l == .orderedAscending }
            return lhs.displaySubtitle.localizedCaseInsensitiveCompare(rhs.displaySubtitle) == .orderedAscending
        }
    }

    static func fetch(class itemClass: KeychainItemClass) -> [KeychainItemRecord] {
        let query: [String: Any] = [
            kSecClass as String: itemClass.secClass,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
            kSecReturnData as String: true,
            kSecReturnRef as String: false,
        ]

        var output: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &output)
        guard status == errSecSuccess else { return [] }

        let dicts = (output as? [[String: Any]]) ?? []
        return dicts.enumerated().map { index, dict in
            record(from: dict, itemClass: itemClass, index: index)
        }
    }

    static func delete(_ item: KeychainItemRecord) throws {
        let query = baseQuery(for: item)
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainEditorError.operationFailed(status)
        }
    }

    static func addGenericPassword(service: String, account: String, label: String, passwordData: Data, accessGroup: String?) throws {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrLabel as String: label.isEmpty ? service : label,
            kSecValueData as String: passwordData,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock,
        ]
        if let accessGroup, !accessGroup.isEmpty {
            query[kSecAttrAccessGroup as String] = accessGroup
        }

        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let search: [String: Any] = {
                var q: [String: Any] = [
                    kSecClass as String: kSecClassGenericPassword,
                    kSecAttrService as String: service,
                    kSecAttrAccount as String: account,
                ]
                if let accessGroup, !accessGroup.isEmpty {
                    q[kSecAttrAccessGroup as String] = accessGroup
                }
                return q
            }()
            let attrs: [String: Any] = [
                kSecValueData as String: passwordData,
                kSecAttrLabel as String: label.isEmpty ? service : label,
            ]
            let updateStatus = SecItemUpdate(search as CFDictionary, attrs as CFDictionary)
            guard updateStatus == errSecSuccess else {
                throw KeychainEditorError.operationFailed(updateStatus)
            }
            return
        }
        guard status == errSecSuccess else {
            throw KeychainEditorError.operationFailed(status)
        }
    }

    static func updateGenericPassword(_ item: KeychainItemRecord, newData: Data, newLabel: String? = nil) throws {
        guard item.itemClass == .genericPassword || item.itemClass == .internetPassword else {
            throw KeychainEditorError.operationFailed(errSecUnimplemented)
        }
        let query = baseQuery(for: item)
        var attrs: [String: Any] = [kSecValueData as String: newData]
        if let newLabel { attrs[kSecAttrLabel as String] = newLabel }
        let status = SecItemUpdate(query as CFDictionary, attrs as CFDictionary)
        guard status == errSecSuccess else {
            throw KeychainEditorError.operationFailed(status)
        }
    }

    private static func baseQuery(for item: KeychainItemRecord) -> [String: Any] {
        var query: [String: Any] = [kSecClass as String: item.itemClass.secClass]
        if !item.service.isEmpty {
            query[kSecAttrService as String] = item.service
        }
        if !item.account.isEmpty {
            query[kSecAttrAccount as String] = item.account
        }
        if !item.label.isEmpty {
            query[kSecAttrLabel as String] = item.label
        }
        if !item.accessGroup.isEmpty {
            query[kSecAttrAccessGroup as String] = item.accessGroup
        }
        return query
    }

    private static func record(from dict: [String: Any], itemClass: KeychainItemClass, index: Int) -> KeychainItemRecord {
        let label = stringValue(dict[kSecAttrLabel as String]) ?? ""
        let service = stringValue(dict[kSecAttrService as String])
            ?? stringValue(dict[kSecAttrServer as String])
            ?? ""
        let account = stringValue(dict[kSecAttrAccount as String]) ?? ""
        let accessGroup = stringValue(dict[kSecAttrAccessGroup as String]) ?? ""
        let comment = stringValue(dict[kSecAttrComment as String]) ?? ""
        let creation = dict[kSecAttrCreationDate as String] as? Date
        let modification = dict[kSecAttrModificationDate as String] as? Date
        let data = dict[kSecValueData as String] as? Data

        let identity = [itemClass.rawValue, service, account, label, accessGroup, String(index)].joined(separator: "|")
        let id = String(identity.hashValue)

        var raw: [String: String] = [:]
        let knownKeys: [(CFString, String)] = [
            (kSecAttrLabel, "label"),
            (kSecAttrService, "service"),
            (kSecAttrServer, "server"),
            (kSecAttrAccount, "account"),
            (kSecAttrAccessGroup, "accessGroup"),
            (kSecAttrComment, "comment"),
            (kSecAttrDescription, "description"),
            (kSecAttrSynchronizable, "synchronizable"),
            (kSecAttrIsInvisible, "isInvisible"),
            (kSecAttrIsPermanent, "isPermanent"),
            (kSecAttrProtocol, "protocol"),
            (kSecAttrAuthenticationType, "authenticationType"),
        ]
        for (k, name) in knownKeys {
            if let v = dict[k as String] {
                raw[name] = describe(v)
            }
        }
        if let creation { raw["creationDate"] = ISO8601DateFormatter().string(from: creation) }
        if let modification { raw["modificationDate"] = ISO8601DateFormatter().string(from: modification) }
        if let data { raw["dataLength"] = "\(data.count) bytes" }

        return KeychainItemRecord(
            id: id,
            itemClass: itemClass,
            label: label,
            service: service,
            account: account,
            accessGroup: accessGroup,
            creationDate: creation,
            modificationDate: modification,
            comment: comment,
            data: data,
            rawAttributes: raw
        )
    }

    private static func stringValue(_ value: Any?) -> String? {
        if let s = value as? String { return s }
        if let d = value as? Data, let s = String(data: d, encoding: .utf8) { return s }
        return nil
    }

    private static func describe(_ value: Any) -> String {
        if let s = value as? String { return s }
        if let n = value as? NSNumber { return n.stringValue }
        if let d = value as? Date { return ISO8601DateFormatter().string(from: d) }
        if let d = value as? Data {
            if let s = String(data: d, encoding: .utf8), !s.isEmpty { return s }
            return "\(d.count) bytes"
        }
        return String(describing: value)
    }
}

// MARK: - Raw keychain-2.db test mode (delete-only)

struct KeychainDBRow: Identifiable, Hashable {
    let rowID: Int64
    let table: String
    let summary: String
    let details: [(key: String, value: String)]

    var id: String { "\(table):\(rowID)" }

    static func == (lhs: KeychainDBRow, rhs: KeychainDBRow) -> Bool {
        lhs.id == rhs.id
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }
}

enum KeychainDBError: LocalizedError {
    case unavailable
    case openFailed(String)
    case queryFailed(String)
    case deleteFailed(String)
    case invalidTable
    case backupMissing

    var errorDescription: String? {
        switch self {
        case .unavailable: return "SQLite is unavailable."
        case .openFailed(let d): return "Could not open keychain DB: \(d)"
        case .queryFailed(let d): return "Query failed: \(d)"
        case .deleteFailed(let d): return "Delete failed: \(d)"
        case .invalidTable: return "Invalid table name."
        case .backupMissing: return "Backup does not contain a keychain database file."
        }
    }
}

enum KeychainDBService {
    static let defaultPath = "/var/Keychains/keychain-2.db"
    static let fallbackPath = "/private/var/Keychains/keychain-2.db"

    static func resolvePath() -> String {
        if FileManager.default.fileExists(atPath: defaultPath) { return defaultPath }
        if FileManager.default.fileExists(atPath: fallbackPath) { return fallbackPath }
        return defaultPath
    }

    static func backupDirectory() -> URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        return docs.appendingPathComponent("KeychainDBBackups", isDirectory: true)
    }

    static func listBackups() -> [URL] {
        let fm = FileManager.default
        let dir = backupDirectory()
        let urls = (try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.creationDateKey], options: [.skipsHiddenFiles])) ?? []
        // Skip empty folders left by failed backup attempts (the destination
        // is created before the copy): a real backup contains a .db file.
        return urls.filter { url in
            guard url.hasDirectoryPath else { return false }
            let contents = (try? fm.contentsOfDirectory(atPath: url.path)) ?? []
            return contents.contains { $0.hasSuffix(".db") }
        }.sorted { $0.lastPathComponent > $1.lastPathComponent }
    }

    @discardableResult
    static func backupDatabase(at path: String) throws -> URL {
        let fm = FileManager.default
        let root = backupDirectory()
        try fm.createDirectory(at: root, withIntermediateDirectories: true)

        let stamp = ISO8601DateFormatter().string(from: Date()).replacingOccurrences(of: ":", with: "-")
        let destDir = root.appendingPathComponent(stamp, isDirectory: true)
        try fm.createDirectory(at: destDir, withIntermediateDirectories: true)

        let names = [ (path as NSString).lastPathComponent,
                      (path as NSString).lastPathComponent + "-wal",
                      (path as NSString).lastPathComponent + "-shm" ]
        let srcDir = (path as NSString).deletingLastPathComponent

        do {
            try withGranted(path: path, writable: false) {
                for name in names {
                    let src = URL(fileURLWithPath: srcDir).appendingPathComponent(name)
                    guard fm.fileExists(atPath: src.path) else { continue }
                    let dst = destDir.appendingPathComponent(name)
                    if fm.fileExists(atPath: dst.path) { try? fm.removeItem(at: dst) }
                    try fm.copyItem(at: src, to: dst)
                }
            }
        } catch {
            // Don't leave an empty/half backup folder behind on failure.
            try? fm.removeItem(at: destDir)
            throw error
        }

        // Write a small metadata file.
        let meta = ["sourcePath": path, "createdAt": stamp]
        if let data = try? JSONSerialization.data(withJSONObject: meta, options: [.prettyPrinted]) {
            try? data.write(to: destDir.appendingPathComponent("backup.json"))
        }
        return destDir
    }

    static func restoreBackup(_ backupURL: URL, to path: String) throws {
        let fm = FileManager.default
        let srcDir = backupURL
        let destDir = (path as NSString).deletingLastPathComponent
        let base = (path as NSString).lastPathComponent
        let names = [base, base + "-wal", base + "-shm"]

        guard fm.fileExists(atPath: srcDir.appendingPathComponent(base).path) else {
            throw KeychainDBError.backupMissing
        }

        try withGranted(path: path, writable: true) {
            for name in names {
                let src = srcDir.appendingPathComponent(name)
                let dst = URL(fileURLWithPath: destDir).appendingPathComponent(name)
                if fm.fileExists(atPath: src.path) {
                    // Replace destination
                    let tmp = dst.appendingPathExtension("restoretmp")
                    if fm.fileExists(atPath: tmp.path) { try? fm.removeItem(at: tmp) }
                    try fm.copyItem(at: src, to: tmp)
                    if fm.fileExists(atPath: dst.path) {
                        try fm.removeItem(at: dst)
                    }
                    try fm.moveItem(at: tmp, to: dst)
                } else {
                    // If backup doesn't contain wal/shm, remove stale ones at destination.
                    if name != base, fm.fileExists(atPath: dst.path) {
                        try? fm.removeItem(at: dst)
                    }
                }
            }
        }
    }

    static func listTables(at path: String) throws -> [String] {
        try withGranted(path: path, writable: false) {
            let db = try SQLiteDBHandle.open(path: path, readOnly: true)
            defer { db.close() }
            let rows = try db.query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            return rows.compactMap { $0["name"] }
        }
    }

    static func fetchRows(at path: String, table: String, limit: Int = 500) throws -> [KeychainDBRow] {
        guard isSafeIdentifier(table) else { throw KeychainDBError.invalidTable }
        return try withGranted(path: path, writable: false) {
            let db = try SQLiteDBHandle.open(path: path, readOnly: true)
            defer { db.close() }
            let rows = try db.query("SELECT rowid, * FROM \"\(table)\" ORDER BY rowid DESC LIMIT \(limit)")
            return rows.compactMap { dict in
                guard let rowidStr = dict["rowid"], let rowid = Int64(rowidStr) else { return nil }
                let details = dict
                    .filter { $0.key != "rowid" }
                    .sorted { $0.key < $1.key }
                    .map { (key: $0.key, value: $0.value) }
                let summary = makeSummary(table: table, dict: dict)
                return KeychainDBRow(rowID: rowid, table: table, summary: summary, details: details)
            }
        }
    }

    static func deleteRow(at path: String, table: String, rowID: Int64) throws {
        guard isSafeIdentifier(table) else { throw KeychainDBError.invalidTable }
        try withGranted(path: path, writable: true) {
            let db = try SQLiteDBHandle.open(path: path, readOnly: false)
            defer { db.close() }
            try db.exec("DELETE FROM \"\(table)\" WHERE rowid = \(rowID)")
        }
    }

    private static func withGranted<T>(path: String, writable: Bool, _ body: () throws -> T) throws -> T {
        let directory = (path as NSString).deletingLastPathComponent
        switch SandboxAccess.backend {
        case .kernel:
            return try body()
        case .badQuery, .worseQuery, .unsupported:
            // Test mode uses bad_query exclusively, on every backend: it
            // asks containermanagerd for a token with a ../ traversal
            // part-domain to the exact target path — the only grant shape
            // that can cover non-container paths like /var/Keychains. The
            // worse_query Caches-swap query returns no token for such paths
            // (grant=-6: result present, copy_sandbox_token NULL), so there
            // is deliberately no worse_query fallback here. Several
            // bad_query variants are tried (directory/file, /var and
            // /private/var spellings, group-flag token, App-Group class-7
            // query); every handle code is recorded and surfaced if all fail.
            // A handle alone is not proof of coverage, so a permission
            // error from the body releases the token and moves on.
            let privateDir = directory.hasPrefix("/private") ? directory : "/private" + directory
            let privateFile = path.hasPrefix("/private") ? path : "/private" + path
            var attempts: [(label: String, target: String, group: String?, isGroup: Bool)] = [
                (label: "dir", target: directory, group: nil, isGroup: false),
                (label: "file", target: path, group: nil, isGroup: false),
                (label: "privdir", target: privateDir, group: nil, isGroup: false),
                (label: "privfile", target: privateFile, group: nil, isGroup: false),
                (label: "dir-group", target: directory, group: nil, isGroup: true),
                (label: "var", target: "/var", group: nil, isGroup: false),
            ]
            if let group = SandboxAccess.appGroup {
                attempts.append((label: "dir-gid", target: directory, group: group, isGroup: false))
                attempts.append((label: "file-gid", target: path, group: group, isGroup: true))
            }
            // Control probe (recorded only, body never runs under it): a
            // container path bad_query grants routinely. control>=0 with
            // every Keychains variant at -3 proves the refusal is
            // target-specific; control=-3 proves bad_query is fully patched
            // on this OS build.
            attempts.append((label: "control-appdata", target: ContainerStore.appDataRoot, group: nil, isGroup: false))
            var attemptLog: [String] = []
            for attempt in attempts {
                var pathC = attempt.target.utf8CString.map { Int8($0) }
                let handle: Int64
                if let group = attempt.group {
                    var groupC = group.utf8CString.map { Int8($0) }
                    handle = bad_query(&pathC, true, &groupC, attempt.isGroup)
                } else {
                    handle = bad_query(&pathC, true, nil, attempt.isGroup)
                }
                attemptLog.append("\(attempt.label)=\(handle)")
                if attempt.label.hasPrefix("control") {
                    if handle >= 0 { bad_query_release(handle) }
                    continue
                }
                guard handle >= 0 else { continue }
                do {
                    let result = try body()
                    bad_query_release(handle)
                    return result
                } catch {
                    bad_query_release(handle)
                    attemptLog.append("\(attempt.label)-denied")
                    guard GrantRetry.isPermissionDenied(error) else { throw error }
                }
            }
            if SandboxAccess.backend == .unsupported {
                return try body()
            }
            throw KeychainDBError.openFailed(
                "bad_query[\(attemptLog.joined(separator: " "))] path=\(path) backend=\(SandboxAccess.backend.displayName)"
            )
        }
    }

    private static func isSafeIdentifier(_ name: String) -> Bool {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
        return !name.isEmpty && name.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    private static func makeSummary(table: String, dict: [String: String]) -> String {
        let preferred = ["svce", "acct", "agrp", "labl", "desc", "srvr", "path", "comment"]
        for key in preferred {
            if let v = dict[key], !v.isEmpty, v != "(blob)", v != "(null)" {
                return "\(key)=\(v)"
            }
        }
        if let agrp = dict["agrp"], !agrp.isEmpty { return "agrp=\(agrp)" }
        return "rowid=\(dict["rowid"] ?? "?")"
    }
}

private final class SQLiteDBHandle {
    private static let ok: Int32 = 0
    private static let row: Int32 = 100
    private static let done: Int32 = 101
    private static let openReadOnly: Int32 = 0x0000_0001
    private static let openReadWrite: Int32 = 0x0000_0002

    typealias OpenFn = @convention(c) (UnsafePointer<CChar>?, UnsafeMutablePointer<OpaquePointer?>?, Int32, UnsafePointer<CChar>?) -> Int32
    typealias CloseFn = @convention(c) (OpaquePointer?) -> Int32
    typealias PrepareFn = @convention(c) (OpaquePointer?, UnsafePointer<CChar>?, Int32, UnsafeMutablePointer<OpaquePointer?>?, UnsafeMutablePointer<UnsafePointer<CChar>?>?) -> Int32
    typealias StepFn = @convention(c) (OpaquePointer?) -> Int32
    typealias FinalizeFn = @convention(c) (OpaquePointer?) -> Int32
    typealias ColumnCountFn = @convention(c) (OpaquePointer?) -> Int32
    typealias ColumnNameFn = @convention(c) (OpaquePointer?, Int32) -> UnsafePointer<CChar>?
    typealias ColumnTypeFn = @convention(c) (OpaquePointer?, Int32) -> Int32
    typealias ColumnTextFn = @convention(c) (OpaquePointer?, Int32) -> UnsafePointer<UInt8>?
    typealias ColumnBlobFn = @convention(c) (OpaquePointer?, Int32) -> UnsafeRawPointer?
    typealias ColumnBytesFn = @convention(c) (OpaquePointer?, Int32) -> Int32
    typealias ExecFn = @convention(c) (OpaquePointer?, UnsafePointer<CChar>?, (@convention(c) (UnsafeMutableRawPointer?, Int32, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?) -> Int32)?, UnsafeMutableRawPointer?, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?) -> Int32
    typealias ErrMsgFn = @convention(c) (OpaquePointer?) -> UnsafePointer<CChar>?
    typealias FreeFn = @convention(c) (UnsafeMutableRawPointer?) -> Void

    struct API {
        let open: OpenFn
        let close: CloseFn
        let prepare: PrepareFn
        let step: StepFn
        let finalize: FinalizeFn
        let columnCount: ColumnCountFn
        let columnName: ColumnNameFn
        let columnType: ColumnTypeFn
        let columnText: ColumnTextFn
        let columnBlob: ColumnBlobFn
        let columnBytes: ColumnBytesFn
        let exec: ExecFn
        let errmsg: ErrMsgFn
        let free: FreeFn
    }

    private let api: API
    private let db: OpaquePointer

    private init(api: API, db: OpaquePointer) {
        self.api = api
        self.db = db
    }

    static func open(path: String, readOnly: Bool) throws -> SQLiteDBHandle {
        guard let api = loadAPI() else { throw KeychainDBError.unavailable }
        var db: OpaquePointer?
        let flags = readOnly ? openReadOnly : openReadWrite
        let rc = api.open(path, &db, flags, nil)
        guard rc == ok, let db else {
            let msg = db.flatMap { api.errmsg($0) }.map { String(cString: $0) } ?? "open failed (\(rc))"
            if let db { _ = api.close(db) }
            throw KeychainDBError.openFailed(msg)
        }
        return SQLiteDBHandle(api: api, db: db)
    }

    func close() {
        _ = api.close(db)
    }

    private func lastErrorMessage() -> String {
        api.errmsg(db).map { String(cString: $0) } ?? "unknown SQLite error"
    }

    func query(_ sql: String) throws -> [[String: String]] {
        var stmt: OpaquePointer?
        let rc = api.prepare(db, sql, -1, &stmt, nil)
        guard rc == Self.ok, let stmt else {
            throw KeychainDBError.queryFailed(lastErrorMessage())
        }
        defer { _ = api.finalize(stmt) }

        let colCount = api.columnCount(stmt)
        var rows: [[String: String]] = []
        while api.step(stmt) == Self.row {
            var row: [String: String] = [:]
            for i in 0..<colCount {
                let name = api.columnName(stmt, i).map { String(cString: $0) } ?? "column\(i)"
                row[name] = readColumn(stmt: stmt, index: i)
            }
            rows.append(row)
        }
        return rows
    }

    func exec(_ sql: String) throws {
        var err: UnsafeMutablePointer<CChar>?
        let rc = api.exec(db, sql, nil, nil, &err)
        guard rc == Self.ok else {
            let msg = err.map { String(cString: $0) } ?? lastErrorMessage()
            if let err { api.free(UnsafeMutableRawPointer(err)) }
            throw KeychainDBError.deleteFailed(msg)
        }
    }

    private func readColumn(stmt: OpaquePointer, index: Int32) -> String {
        let type = api.columnType(stmt, index)
        switch type {
        case 1, 2: // integer/float
            if let c = api.columnText(stmt, index) { return String(cString: c) }
            return ""
        case 3: // text
            if let c = api.columnText(stmt, index) { return String(cString: c) }
            return ""
        case 4: // blob
            let n = Int(api.columnBytes(stmt, index))
            guard n > 0, let p = api.columnBlob(stmt, index) else { return "(blob)" }
            let data = Data(bytes: p, count: n)
            // show small blobs as hex, large as summary
            if n <= 32 { return data.map { String(format: "%02x", $0) }.joined() }
            return "(blob \(n) bytes)"
        case 5: // null
            return "(null)"
        default:
            return ""
        }
    }

    private static func loadAPI() -> API? {
        guard let lib = dlopen("/usr/lib/libsqlite3.dylib", RTLD_NOW) else { return nil }
        func sym<T>(_ name: String, as: T.Type) -> T? {
            guard let p = dlsym(lib, name) else { return nil }
            return unsafeBitCast(p, to: T.self)
        }
        guard
            let open = sym("sqlite3_open_v2", as: OpenFn.self),
            let close = sym("sqlite3_close", as: CloseFn.self),
            let prepare = sym("sqlite3_prepare_v2", as: PrepareFn.self),
            let step = sym("sqlite3_step", as: StepFn.self),
            let finalize = sym("sqlite3_finalize", as: FinalizeFn.self),
            let columnCount = sym("sqlite3_column_count", as: ColumnCountFn.self),
            let columnName = sym("sqlite3_column_name", as: ColumnNameFn.self),
            let columnType = sym("sqlite3_column_type", as: ColumnTypeFn.self),
            let columnText = sym("sqlite3_column_text", as: ColumnTextFn.self),
            let columnBlob = sym("sqlite3_column_blob", as: ColumnBlobFn.self),
            let columnBytes = sym("sqlite3_column_bytes", as: ColumnBytesFn.self),
            let exec = sym("sqlite3_exec", as: ExecFn.self),
            let errmsg = sym("sqlite3_errmsg", as: ErrMsgFn.self),
            let free = sym("sqlite3_free", as: FreeFn.self)
        else { return nil }
        return API(open: open, close: close, prepare: prepare, step: step, finalize: finalize,
                   columnCount: columnCount, columnName: columnName, columnType: columnType,
                   columnText: columnText, columnBlob: columnBlob, columnBytes: columnBytes,
                   exec: exec, errmsg: errmsg, free: free)
    }
}
