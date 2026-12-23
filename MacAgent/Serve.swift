import Foundation
import RexBoingKit
import zlib

// Background mode (PROTOCOL.md, "Background history"): `serve` samples on
// its own, keeps HistoryRings, saves them to the install directory, and
// answers on a Unix socket in a directory only this user can enter. `stream`
// asks it for the history message to send after its hello.

enum Background {
    static let defaultInterval = 2.0
    /// How often the process table is read, as the Go agent does (and
    /// PROTOCOL.md says): every table goes into the quarter hour's usage, so
    /// each one measuring fifteen seconds covers the hour at a third of the
    /// scans the sampler's own six-second default would take.
    static let processEvery: TimeInterval = 15
    static let saveEvery: TimeInterval = 60 * 60
    /// A retention longer than a week makes a larger file, written less often.
    static let saveLongEvery: TimeInterval = 3 * 60 * 60
    static let longSaveAfter = 7
    static let maxLine = 1 << 20
    /// Bounds the answer to an export request: local only, everything kept.
    static let maxExport = 512 << 20
    static let maxRequest = 4 << 10
    static let maxClients = 8

    static var historyFile: String { Manage.installDir + "/history.json" }
    static var settingsFile: String { Manage.installDir + "/history-settings.json" }

    private struct Settings: Codable { var keepDays: Int }

    /// The retention setting: the default without a file.
    static var keepDays: Int {
        guard let data = FileManager.default.contents(atPath: settingsFile),
              let settings = try? JSONDecoder().decode(Settings.self, from: data) else { return HistoryRings.defaultKeepDays }
        return HistoryRings.retention(days: settings.keepDays).days
    }

    /// Saves the retention setting through a temporary file; the default
    /// is no file at all.
    static func saveKeepDays(_ days: Int) -> Bool {
        let days = HistoryRings.retention(days: days).days
        guard days != HistoryRings.defaultKeepDays else {
            return unlink(settingsFile) == 0 || errno == ENOENT
        }
        guard let data = try? JSONEncoder().encode(Settings(keepDays: days)) else { return false }
        return writeAtomically(data + [0x0A], to: settingsFile)
    }

    /// Writes through a temporary file, so a crash or a power cut leaves the
    /// old file or the new one, never half of one. Mode 0600.
    static func writeAtomically(_ data: Data, to path: String) -> Bool {
        let temp = path + ".\(getpid()).tmp"
        guard FileManager.default.createFile(atPath: temp, contents: data, attributes: [.posixPermissions: 0o600]) else { return false }
        let fd = open(temp, O_RDONLY)
        if fd >= 0 { fsync(fd); close(fd) }
        guard rename(temp, path) == 0 else {
            unlink(temp)
            return false
        }
        return true
    }

    /// Reads `historyFile`, transparently gunzipping files written with gzip
    /// while still accepting legacy uncompressed JSON.
    static func loadHistoryFile() -> Data? {
        guard let raw = FileManager.default.contents(atPath: historyFile) else { return nil }
        return gunzipIfNeeded(raw)
    }

    static func gzip(_ data: Data) -> Data? {
        guard !data.isEmpty else { return nil }
        var stream = z_stream()
        guard deflateInit2_(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, MAX_WBITS + 16, 8, Z_DEFAULT_STRATEGY,
                            ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else { return nil }
        defer { deflateEnd(&stream) }
        var out = Data()
        out.reserveCapacity(max(256, data.count / 4))
        var chunk = [UInt8](repeating: 0, count: 65536)
        let ok: Bool = data.withUnsafeBytes { input in
            guard let base = input.bindMemory(to: Bytef.self).baseAddress else { return false }
            stream.next_in = UnsafeMutablePointer(mutating: base)
            stream.avail_in = uInt(data.count)
            while true {
                let status: Int32 = chunk.withUnsafeMutableBufferPointer { buf in
                    stream.next_out = buf.baseAddress
                    stream.avail_out = uInt(buf.count)
                    let rc = deflate(&stream, Z_FINISH)
                    let produced = buf.count - Int(stream.avail_out)
                    if produced > 0 { out.append(buf.baseAddress!, count: produced) }
                    return rc
                }
                if status == Z_STREAM_END { return true }
                if status != Z_OK { return false }
            }
        }
        return ok ? out : nil
    }

    static func gunzipIfNeeded(_ data: Data) -> Data? {
        guard data.count >= 2, data[data.startIndex] == 0x1F, data[data.startIndex + 1] == 0x8B else { return data }
        var stream = z_stream()
        guard inflateInit2_(&stream, MAX_WBITS + 16, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else { return nil }
        defer { inflateEnd(&stream) }
        var out = Data()
        var chunk = [UInt8](repeating: 0, count: 65536)
        let ok: Bool = data.withUnsafeBytes { input in
            guard let base = input.bindMemory(to: Bytef.self).baseAddress else { return false }
            stream.next_in = UnsafeMutablePointer(mutating: base)
            stream.avail_in = uInt(data.count)
            while true {
                let status: Int32 = chunk.withUnsafeMutableBufferPointer { buf in
                    stream.next_out = buf.baseAddress
                    stream.avail_out = uInt(buf.count)
                    let rc = inflate(&stream, Z_NO_FLUSH)
                    let produced = buf.count - Int(stream.avail_out)
                    if produced > 0 { out.append(buf.baseAddress!, count: produced) }
                    return rc
                }
                if out.count > maxExport { return false }
                if status == Z_STREAM_END { return true }
                if status != Z_OK { return false }
            }
        }
        return ok ? out : nil
    }

    /// <install dir>/run/serve.sock, or, when a long home directory makes
    /// that too long for a socket address, a directory in this user's own
    /// temporary directory.
    static var socketPath: String {
        let path = Manage.installDir + "/run/serve.sock"
        if path.utf8.count <= 100 { return path }
        return (NSTemporaryDirectory() as NSString).appendingPathComponent("rex-boing-remote-\(getuid())/serve.sock")
    }

    static var runDirectory: String { (socketPath as NSString).deletingLastPathComponent }

    /// Removes the socket directory a long home directory made serve keep
    /// in this user's temporary directory, once no serve holds its lock.
    /// The usual one, in the install directory, goes with the agent.
    static func removeTemporaryRunDirectory() {
        let run = runDirectory
        guard run != Manage.installDir + "/run", privateDirectory(run, create: false) else { return }
        let lockPath = run + "/serve.lock"
        let lock = open(lockPath, O_RDWR)
        if lock >= 0 {
            defer { close(lock) }
            // Held: a serve still runs there.
            guard flock(lock, LOCK_EX | LOCK_NB) == 0 else { return }
            unlink(lockPath)
        }
        unlink(socketPath)
        rmdir(run)
    }

    /// Makes sure `path` is a real directory owned by this user that no one
    /// else can enter, creating it if asked.
    static func privateDirectory(_ path: String, create: Bool) -> Bool {
        if create {
            try? FileManager.default.createDirectory(
                atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            mkdir(path, 0o700)
        }
        var info = stat()
        guard lstat(path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR, info.st_uid == getuid() else { return false }
        if info.st_mode & 0o077 != 0 {
            guard create, chmod(path, 0o700) == 0 else { return false }
        }
        return true
    }

    // MARK: - Client

    /// Sends one request to this user's running serve and returns its
    /// one-line answer, or nil when none answers within `timeout`.
    static func ask(_ want: String, timeout: TimeInterval) -> Data? {
        ask(request: #"{"want":"\#(want)"}"#, limit: maxLine, timeout: timeout)
    }

    static func ask(request: String, limit: Int, timeout: TimeInterval) -> Data? {
        guard privateDirectory(runDirectory, create: false) else { return nil }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        setTimeouts(fd, timeout)
        guard connect(fd, path: socketPath) else { return nil }
        guard writeAll(fd, Data(request.utf8 + [0x0A])) else { return nil }
        guard var line = readLine(fd, limit: limit) else { return nil }
        if line.last == 0x0A { line.removeLast() }
        return line
    }

    /// The running serve's history message, checked to be one JSON object
    /// of type history, or nil.
    static func history(timeout: TimeInterval = 2) -> Data? {
        guard let data = ask("history", timeout: timeout), !data.contains(0x0A) else { return nil }
        struct Head: Decodable { var type: String? }
        guard (try? JSONDecoder().decode(Head.self, from: data))?.type == "history" else { return nil }
        return data
    }

    struct Status: Codable {
        var type = "status"
        var pid: Int32
        var version: String
        var started: Int64
        var interval: Double
        var keepDays: Int?
        var oldest: Int64?
        var endpoint: String
    }

    static func status(timeout: TimeInterval = 2) -> Status? {
        guard let data = ask("status", timeout: timeout) else { return nil }
        return try? JSONDecoder().decode(Status.self, from: data)
    }

    /// Everything the running serve keeps, or nil when none answers.
    static func export(timeout: TimeInterval = 10) -> Data? {
        guard let data = ask(request: #"{"want":"export"}"#, limit: maxExport, timeout: timeout) else { return nil }
        struct Head: Decodable { var type: String? }
        guard (try? JSONDecoder().decode(Head.self, from: data))?.type == "history" else { return nil }
        return data
    }

    /// Tells the running serve to keep `days` from now on; its status, or
    /// nil when none answers. The caller saves the setting.
    static func retain(days: Int, timeout: TimeInterval = 10) -> Status? {
        guard let data = ask(request: #"{"want":"retention","days":\#(days)}"#, limit: maxLine, timeout: timeout) else { return nil }
        return try? JSONDecoder().decode(Status.self, from: data)
    }

    /// Asks the running serve to save and exit; true once it has stopped.
    /// That is when it lets go of its lock: it stops answering well before,
    /// while it still writes a long history out.
    @discardableResult
    static func stop(wait: TimeInterval = 15) -> Bool {
        guard ask("stop", timeout: 2) != nil else { return false }
        let deadline = Date().addingTimeInterval(wait)
        while Date() < deadline {
            if !isServing { return true }
            usleep(100_000)
        }
        return false
    }

    /// Whether a serve of this user's holds the lock.
    static var isServing: Bool {
        let lock = open(runDirectory + "/serve.lock", O_RDWR)
        guard lock >= 0 else { return false }
        defer { close(lock) }
        return flock(lock, LOCK_EX | LOCK_NB) != 0
    }

    // MARK: - Socket helpers

    static func setTimeouts(_ fd: Int32, _ seconds: TimeInterval) {
        var value = timeval(tv_sec: Int(seconds), tv_usec: Int32((seconds - floor(seconds)) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &value, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &value, socklen_t(MemoryLayout<timeval>.size))
    }

    static func address(_ path: String) -> sockaddr_un? {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard bytes.count < capacity else { return nil }
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            buffer.copyBytes(from: bytes)
            buffer[bytes.count] = 0
        }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        return address
    }

    static func connect(_ fd: Int32, path: String) -> Bool {
        guard var address = address(path) else { return false }
        return withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) == 0
            }
        }
    }

    static func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let written = write(fd, buffer.baseAddress! + offset, buffer.count - offset)
                if written <= 0 {
                    if written < 0, errno == EINTR { continue }
                    return false
                }
                offset += written
            }
            return true
        }
    }

    /// Reads up to and including the first newline, at most `limit` bytes.
    static func readLine(_ fd: Int32, limit: Int) -> Data? {
        var line = Data()
        var chunk = [UInt8](repeating: 0, count: 65536)
        while line.count <= limit {
            let count = read(fd, &chunk, chunk.count)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return nil }
            if let newline = chunk[0..<count].firstIndex(of: 0x0A) {
                line.append(contentsOf: chunk[0...newline])
                return line.count <= limit + 1 ? line : nil
            }
            line.append(contentsOf: chunk[0..<count])
        }
        return nil
    }
}

// MARK: - Server

/// The running `serve`. Everything but the socket's accept loop is confined
/// to `queue`.
final class BackgroundServer: @unchecked Sendable {
    let queue = DispatchQueue(label: "rex-boing-agent.serve")
    let sampler = SnapshotSampler()
    var rings: HistoryRings
    var interval: Double
    var timer: DispatchSourceTimer?
    var lastProcessTable: Int64 = 0
    /// By the uptime clock: a wall clock set back would hold saves up until
    /// it caught up.
    var lastSave = ProcessInfo.processInfo.systemUptime
    var listenFD: Int32 = -1
    let clients = DispatchSemaphore(value: Background.maxClients)
    var signalSources: [DispatchSourceSignal] = []

    init(interval: Double) {
        self.interval = interval
        rings = HistoryRings(interval: interval)
        rings.tracksUsage = true
        rings.setKeepDays(Background.keepDays)
        // Before the first tick, so no queue is reading it yet.
        sampler.backgroundProcessInterval = Background.processEvery
        // The rings below are this agent's history. The sampler's own usage
        // ledger is Rex Boing's, nothing here reads it, and left on it held
        // a day of per-minute buckets: 31 MB of a 54 MB heap.
        sampler.recordsUsageLedger = false
    }

    static func run(interval requested: Double) -> Never {
        let interval = min(10, max(0.5, requested))
        let run = Background.runDirectory
        guard Background.privateDirectory(run, create: true) else {
            fail("\(run) is not a private directory of this user; refusing to use it.")
        }
        // The lock, not the socket, decides who runs.
        let lock = open(run + "/serve.lock", O_RDWR | O_CREAT, 0o600)
        guard lock >= 0 else { fail("cannot open \(run)/serve.lock: \(String(cString: strerror(errno)))") }
        // A serve that was just asked to stop may still be finishing: wait a
        // moment for it rather than giving up at once.
        let deadline = Date().addingTimeInterval(5)
        while flock(lock, LOCK_EX | LOCK_NB) != 0 {
            guard Date() < deadline else {
                emit(Data("rex-boing-agent: already keeping history in the background; nothing to do\n".utf8), to: .standardError)
                exit(0)
            }
            usleep(250_000)
        }
        let server = BackgroundServer(interval: interval)
        server.listen()
        server.load()
        server.handleSignals()
        server.queue.async { server.schedule() }
        Thread.detachNewThread { server.acceptLoop() }
        emit(Data(("rex-boing-agent: keeping \(server.rings.keepDays) days of history, sampling every "
            + "\(interval) s, on \(Background.socketPath)\n").utf8), to: .standardError)
        dispatchMain()
    }

    static func fail(_ message: String) -> Never {
        emit(Data("rex-boing-agent: serve: \(message)\n".utf8), to: .standardError)
        exit(1)
    }

    func listen() {
        let path = Background.socketPath
        unlink(path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0, var address = Background.address(path) else { Self.fail("cannot create a socket") }
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) == 0
            }
        }
        guard bound, chmod(path, 0o600) == 0, Darwin.listen(fd, 16) == 0 else {
            Self.fail("cannot listen on \(path): \(String(cString: strerror(errno)))")
        }
        listenFD = fd
    }

    func load() {
        guard FileManager.default.fileExists(atPath: Background.historyFile) else { return }
        if let data = Background.loadHistoryFile(),
           let wire = try? JSONDecoder().decode(WireHistory.self, from: data), wire.type == "history" {
            rings.load(wire)
        } else {
            emit(Data("rex-boing-agent: ignoring an unreadable \(Background.historyFile)\n".utf8), to: .standardError)
        }
    }

    func handleSignals() {
        var numbers = [SIGTERM, SIGINT]
        // A serve run by hand in a terminal that closes gets SIGHUP: save
        // the history and stop, as for SIGTERM. Under nohup, which ignores
        // it, it stays ignored: handling it would undo nohup.
        if !Self.isIgnored(SIGHUP) { numbers.append(SIGHUP) }
        for number in numbers {
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: queue)
            source.setEventHandler { [self] in finish() }
            source.resume()
            signalSources.append(source)
        }
    }

    /// Whether this process started with `number` ignored.
    static func isIgnored(_ number: Int32) -> Bool {
        var action = sigaction()
        guard sigaction(number, nil, &action) == 0 else { return false }
        return unsafeBitCast(action.__sigaction_u.__sa_handler, to: Int.self) == unsafeBitCast(SIG_IGN, to: Int.self)
    }

    func schedule() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now(), repeating: interval, leeway: .milliseconds(200))
        timer.setEventHandler { [self] in tick() }
        timer.resume()
        self.timer = timer
    }

    func tick() {
        let (snapshot, resync) = sampler.tick(refreshInterval: interval)
        var sample = snapshot.wireSample(full: false)
        sample.resync = resync
        rings.add(sample)
        // The sampler re-reads processes on its own every `processEvery`
        // seconds or so (the nearest tick to it), each table measuring the
        // time since the one before. Every new table goes in: usage adds up
        // the seconds the tables cover, so a table left out would take what
        // processes did in its seconds out of the totals. A table the
        // sampler only carried over keeps the time it was read (compared for
        // a change, not an increase, so a wall clock set back doesn't hold
        // tables up); one whose window spans a sleep or a clock step has no
        // valid rates, and the sampler gives it 31 seconds.
        let sampledAt = Int64(snapshot.processes.sampledAt.timeIntervalSince1970 * 1000)
        if sampledAt != lastProcessTable, snapshot.processes.interval > 0, snapshot.processes.interval <= 30,
           let table = snapshot.wireSample(full: true).processes {
            lastProcessTable = sampledAt
            rings.add(processes: table)
        }
        let every = rings.keepDays > Background.longSaveAfter ? Background.saveLongEvery : Background.saveEvery
        let uptime = ProcessInfo.processInfo.systemUptime
        if uptime - lastSave >= every {
            lastSave = uptime
            save()
        }
    }

    /// Writes the rings (gzip-compressed) through a temporary file, so a crash
    /// or a power cut leaves the old file or the new one, never half of one.
    func save() {
        let raw = rings.exported()
        let payload = Background.gzip(raw) ?? raw
        _ = Background.writeAtomically(payload, to: Background.historyFile)
    }

    func acceptLoop() {
        while true {
            let fd = accept(listenFD, nil, nil)
            if fd < 0 {
                if errno == EINTR { continue }
                usleep(100_000)
                continue
            }
            var uid: uid_t = 0
            var gid: gid_t = 0
            guard getpeereid(fd, &uid, &gid) == 0, uid == getuid() else {
                close(fd)
                continue
            }
            guard clients.wait(timeout: .now()) == .success else {
                close(fd) // busy: the client tries again on its next session
                continue
            }
            DispatchQueue.global(qos: .utility).async { [self] in
                defer { clients.signal() }
                handle(fd)
            }
        }
    }

    /// Answers one request line with one line, then waits briefly for the
    /// client to hang up, so the whole answer is read before the close.
    func handle(_ fd: Int32) {
        defer { close(fd) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        Background.setTimeouts(fd, 2)
        guard let line = Background.readLine(fd, limit: Background.maxRequest) else { return }
        struct Request: Decodable { var want: String?; var days: Int? }
        let request = try? JSONDecoder().decode(Request.self, from: line)
        var answer: Data
        var stopping = false
        func status() -> Data {
            let status = queue.sync {
                Background.Status(pid: getpid(), version: agentVersion, started: rings.started, interval: interval,
                                  keepDays: rings.keepDays, oldest: rings.oldest.map { Int64($0.timeIntervalSince1970 * 1000) },
                                  endpoint: Background.socketPath)
            }
            return (try? JSONEncoder().encode(status)) ?? Data()
        }
        switch request?.want {
        case "history":
            answer = queue.sync { rings.encoded(maxLength: Background.maxLine - 1) }
        case "export":
            answer = queue.sync { rings.exported() }
        case "retention":
            // The settings file is the caller's to write; this applies it
            // now, and saves, so a shorter retention is not undone by a
            // crash.
            queue.sync {
                rings.setKeepDays(request?.days ?? HistoryRings.defaultKeepDays)
                save()
            }
            answer = status()
        case "status":
            answer = status()
        case "stop":
            answer = Data(#"{"type":"stopping"}"#.utf8)
            stopping = true
        default:
            answer = Data(#"{"type":"error","message":"unknown request"}"#.utf8)
        }
        Background.setTimeouts(fd, 30)
        guard Background.writeAll(fd, answer + [0x0A]) else { return }
        var scratch = [UInt8](repeating: 0, count: 512)
        while read(fd, &scratch, scratch.count) > 0 {}
        if stopping {
            queue.async { [self] in finish() }
        }
    }

    /// Saves the rings and exits, leaving no socket behind.
    func finish() -> Never {
        save()
        unlink(Background.socketPath)
        exit(0)
    }
}
