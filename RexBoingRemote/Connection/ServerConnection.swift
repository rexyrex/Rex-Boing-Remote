import Foundation
import Combine
import OSLog
import RexBoingKit

let connectionLog = Logger(subsystem: "com.rexyrex.RexBoingRemote", category: "connection")

/// Keeps one server's agent stream alive and turns its samples into the
/// `Snapshot` and history Rex Boing's cards draw.
///
/// The rule this type exists to keep: once a server is added, the connection
/// comes back by itself — after the Mac sleeps, after either side reboots,
/// after Wi-Fi changes or a VPN drops — without the user doing anything, and
/// without hammering a server that is genuinely down. Only problems no retry
/// can fix (a changed host key, a removed key) stop it and ask for the user.
@MainActor
final class ServerConnection: ObservableObject, Identifiable {
    enum State: Equatable {
        /// Not running: the Mac is asleep, or the server was just added.
        case idle
        case connecting
        case live
        /// Waiting to retry after a failure the next attempt may not have.
        case waiting(until: Date, reason: String)
        /// Stopped on something retrying cannot fix.
        case attention(Issue)
    }

    enum Issue: Equatable {
        case hostKeyChanged
        case authenticationFailed(String)
        case agentMissing
        case localNetworkDenied
        case incompatibleAgent(String)

        var title: String {
            switch self {
            case .hostKeyChanged: return "The server's identity changed"
            case .authenticationFailed: return "The server refused Rex Boing Remote's key"
            case .agentMissing: return "The agent is missing on the server"
            case .localNetworkDenied: return "Local Network access is off"
            case .incompatibleAgent: return "The agent needs an update"
            }
        }

        /// What happened and what to do about it on this server. One added
        /// by pairing code has no Repair, since the app never had SSH access
        /// of its own to it: the fix there is the install command again.
        func explanation(for server: Server) -> String {
            let reinstall = "Run the install command on the server again (Add Server › Set it up from the server) "
                + "and paste the code it prints."
            let byCode = server.hostKeyAlias != nil
            switch self {
            case .hostKeyChanged:
                return "Its SSH host key no longer matches the one saved when it was added. "
                    + "That happens after a reinstall, but it is also what an impostor looks like, "
                    + "so Rex Boing Remote stopped. If you expected it, remove the server and add it again."
            case .authenticationFailed(let detail):
                return "The key may have been removed from the server's authorized_keys. "
                    + (byCode ? reinstall : "Repair reinstalls it.") + " \(detail)"
            case .agentMissing:
                return "The agent's file was removed or moved. " + (byCode ? reinstall : "Repair copies it back.")
            case .localNetworkDenied:
                return "macOS is blocking connections to your local network. Turn on Rex Boing Remote in "
                    + "System Settings › Privacy & Security › Local Network."
            case .incompatibleAgent(let version):
                return "The agent on the server (\(version)) speaks an older protocol. "
                    + (byCode ? "Update Agent in Settings replaces it. Or: " + reinstall : "Repair updates it.")
            }
        }

        /// Whether a slow retry is still worth it while waiting for the user.
        var retriesSlowly: Bool {
            switch self {
            case .hostKeyChanged, .incompatibleAgent: return false
            case .authenticationFailed, .agentMissing, .localNetworkDenied: return true
            }
        }
    }

    enum Demand: Equatable { case vitals, full }

    let id: Server.ID
    private(set) var server: Server

    @Published private(set) var state: State = .idle
    /// Nil until the first sample of the first session.
    @Published private(set) var snapshot: Snapshot?
    /// Updated just before `snapshot` is published, so a view reading both
    /// gets one coherent pair per sample.
    private(set) var history = MetricsHistory()
    let processHistory = ProcessHistory()
    /// The long record behind the History card: 15 minutes of samples, 4
    /// hours of half-minutes, 48 hours of 5-minute points. Filled from the
    /// samples this app sees, and from the server's background agent, when
    /// one runs, for the time the app was away. Updated with `history`.
    private(set) var rings = HistoryRings(interval: 2)
    /// The busiest process table of every quarter hour, from the server's
    /// background agent. Replaced by each history message.
    private(set) var awayProcesses = ProcessHistory()
    /// Whether the server's background agent answered in this session.
    @Published private(set) var background: Background = .unknown
    /// When the last history message arrived.
    private(set) var historyReceivedAt: Date?
    /// When the app last asked for one (`refreshHistory`), on the
    /// monotonic clock: asking again waits a while, answered or not.
    private var historyRequested: TimeInterval?
    /// The last sample as the agent sent it, and the last one with full
    /// detail and when it arrived. `snapshot` fills what a server doesn't
    /// report with zeros, as the cards want; the AI agents' tools read these
    /// instead, so a missing reading stays missing.
    private(set) var lastSample: WireSample?
    /// The lists only full detail has (sensors, fans, filesystems,
    /// interfaces, the process table) come with some samples, not every one:
    /// agents re-read slow sources less often. So each is carried over from
    /// the full sample before until a newer one comes, as the dashboard
    /// does, and `detailTimes` says when each came (`t`, milliseconds).
    private(set) var lastFullSample: WireSample?
    private(set) var lastFullSampleAt: Date?
    private(set) var lastProcessTableAt: Date?
    private(set) var detailTimes: [String: Int64] = [:]

    enum Background: Equatable {
        /// No session has got far enough to tell.
        case unknown
        /// The agent sent a history message: one runs, since `since`.
        case running(since: Date)
        /// The session's first sample came without one.
        case absent
    }
    @Published private(set) var hello: WireHello?
    @Published private(set) var notices: [String: String] = [:]
    /// When the last sample arrived, by this Mac's clock, for "updated 3 s
    /// ago". Not published of its own: it is set just before `snapshot`,
    /// which is, so a sample is one change rather than two.
    private(set) var lastSampleAt: Date?
    /// When the current problem began, for "offline for 3 minutes".
    @Published private(set) var downSince: Date?
    /// Why the last attempt failed, until the server is live again: what a
    /// retry that is connecting right now is retrying.
    private(set) var lastFailure: String?

    /// What the screen needs from this server right now: everything while
    /// any dashboard shows it (the popover's and the window's may both),
    /// vitals otherwise.
    var demand: Demand { viewers > 0 ? .full : .vitals }
    private var viewers = 0

    /// Claims full detail for a view showing this server's dashboard, until
    /// the lease is gone. Leases are counted, so one dashboard closing never
    /// takes the detail away from another still showing the same server;
    /// and they give it back when deallocated, so a view torn down without
    /// `onDisappear` (a popover's content released) can't leave it on.
    func addViewer() -> ViewerLease { ViewerLease(self) }

    fileprivate func viewerAdded() {
        viewers += 1
        if viewers == 1 { sendDemand() }
    }

    fileprivate func viewerRemoved() {
        guard viewers > 0 else { return }
        viewers -= 1
        if viewers == 0 { sendDemand() }
    }

    /// Seconds between samples while only vitals are wanted.
    var vitalsInterval: Double = 2 {
        didSet { if oldValue != vitalsInterval { sendDemand() } }
    }

    private var session: AgentSession?
    private var stopping = false
    private var attempt = 0
    private var addressIndex = 0
    private var retryTimer: Timer?
    /// The times below only measure how long something has taken, so they
    /// are on the monotonic clock (`Self.uptime`): a wall clock set forward
    /// would end every live stream at once, and one set back would blind
    /// the watchdog until it caught up.
    private var startedAt: TimeInterval?
    /// When the last sample arrived, on the monotonic clock.
    private var lastSampleUptime: TimeInterval?
    private var sawHello = false
    private var sawHistory = false
    private var sawSample = false
    private var avoidAgent = true
    /// Bumped by every start and stop. Work that waits on something — ssh
    /// -G, a Local Network probe — checks it afterwards, so an attempt that
    /// was stopped or replaced meanwhile never launches or changes state.
    private var generation = 0
    /// When the current session's first sample arrived.
    private var liveSince: TimeInterval?
    /// The host name and port `ssh -G` resolved the destination to, so an
    /// alias from ~/.ssh/config gets the Local Network diagnosis too.
    private var resolved: (host: String, port: Int?)?
    /// When a network change last brought a retry forward.
    private var lastNetworkRetry: TimeInterval?
    /// Set when a session's hello shows the server restarted since the last
    /// one: its first sample then carries nothing over from before.
    private var rebooted = false

    /// Seconds since the Mac started, not counting sleep, which no setting
    /// of the clock moves.
    nonisolated static var uptime: TimeInterval { ProcessInfo.processInfo.systemUptime }

    init(server: Server) {
        self.id = server.id
        self.server = server
    }

    /// Picks up edits to the saved server. A change to how it is reached
    /// restarts the stream; a cosmetic change (name, character) does not.
    func update(_ newValue: Server) {
        let reconnect = newValue.host != server.host || newValue.user != server.user
            || newValue.port != server.port || newValue.addresses != server.addresses
            || newValue.auth != server.auth || newValue.hostKeyAlias != server.hostKeyAlias
        server = newValue
        if reconnect { restart() }
    }

    // MARK: - Lifecycle

    func start() {
        guard session == nil else { return }
        retryTimer?.invalidate()
        retryTimer = nil
        stopping = false
        sawHello = false
        sawHistory = false
        sawSample = false
        liveSince = nil
        resolved = nil
        generation &+= 1
        let generation = self.generation
        state = .connecting
        startedAt = Self.uptime
        let target = SSH.Target.forServer(server, address: currentAddress)
        let server = self.server
        Task { [weak self] in
            // Resolving the user's config costs a few milliseconds and tells
            // whether a jump host is involved, which decides whether the
            // user's SSH agent may be needed to get there.
            let config = await SSH.resolve(target.destination)
            guard let self, self.generation == generation, self.state == .connecting,
                  self.session == nil, !self.stopping else { return }
            self.resolved = config["hostname"].map { ($0, config["port"].flatMap(Int.init)) }
            self.avoidAgent = !SSH.usesJumpHost(config)
            var arguments = SSH.background(target, auth: server.auth, avoidAgent: self.avoidAgent)
            switch server.auth {
            case .appKey:
                arguments.append("stream")
            case .userSSH:
                arguments.append(server.remoteAgentPath + " stream")
            }
            self.launch(arguments)
        }
    }

    private func launch(_ arguments: [String]) {
        let reference = SessionReference()
        let session = AgentSession(arguments: arguments) { [weak self] event in
            // Only the current session may change state. A session that was
            // stopped or replaced can still deliver a last sample or its end
            // a moment later, and acting on it would mark a dead stream live.
            guard let self, let current = self.session, current === reference.session else { return }
            self.handle(event)
        }
        reference.session = session
        self.session = session
        do {
            try session.start()
            connectionLog.info("\(self.server.name, privacy: .public): started ssh (pid \(session.pid))")
        } catch {
            self.session = nil
            scheduleRetry(reason: "Couldn't start ssh: \(error.localizedDescription)")
        }
    }

    /// Stops the stream on purpose — the Mac is going to sleep, or the
    /// server is being removed. No retry follows.
    func stop() {
        if session != nil { connectionLog.info("\(self.server.name, privacy: .public): stopping") }
        stopping = true
        generation &+= 1
        retryTimer?.invalidate()
        retryTimer = nil
        session?.stop()
        session = nil
        if case .attention = state { return }
        state = .idle
    }

    func restart() {
        stop()
        attempt = 0
        start()
    }

    /// Something suggests the network is back (wake, a new route, the user
    /// asked): try now instead of waiting out the backoff.
    func retryNow() {
        switch state {
        case .waiting:
            attempt = max(0, attempt - 1)
            retryTimer?.invalidate()
            retryTimer = nil
            start()
        case .attention(let issue) where issue.retriesSlowly:
            retryTimer?.invalidate()
            retryTimer = nil
            start()
        case .idle:
            start()
        default:
            break
        }
    }

    /// Called every couple of seconds by the fleet. A stream that has gone
    /// quiet is a dead stream — the link died somewhere ssh's keepalive has
    /// not noticed yet — so it is ended and retried rather than trusted.
    /// `now` is on the monotonic clock (`uptime`).
    func watchdog(now: TimeInterval = ServerConnection.uptime) {
        switch state {
        case .connecting:
            guard let startedAt, now - startedAt > 40 else { return }
            if let session {
                connectionLog.notice("\(self.server.name, privacy: .public): no hello in 40 s, ending the attempt")
                session.kill()
            } else {
                // Stuck before ssh even started; begin again.
                start()
            }
        case .live:
            let interval = demand == .full ? 1 : vitalsInterval
            let silence = max(12, interval * 4 + 4)
            guard let last = lastSampleUptime, now - last > silence else { return }
            if let session {
                connectionLog.notice("\(self.server.name, privacy: .public): silent for \(Int(now - last)) s, ending the session")
                session.kill()
            } else {
                // Live with nothing behind it can only be a bug, but the
                // promise is that a connection always comes back: so it does.
                connectionLog.error("\(self.server.name, privacy: .public): live without a session; reconnecting")
                scheduleRetry(reason: "The connection dropped.")
            }
        default:
            break
        }
    }

    /// A network change: a live stream that is already late is probably on a
    /// dead route, so it is restarted now instead of after the watchdog. A
    /// server waiting out its backoff is tried now, but at most every 30
    /// seconds: interfaces come and go in bursts (a VPN reconnecting,
    /// Tailscale re-routing). Problems that need the user are left to wake
    /// and Retry Now, so interface churn never fills a server's auth log
    /// with refused logins. `now` is on the monotonic clock (`uptime`).
    func networkChanged(now: TimeInterval = ServerConnection.uptime) {
        switch state {
        case .live:
            let interval = demand == .full ? 1 : vitalsInterval
            if let last = lastSampleUptime, now - last > max(4, interval * 2) {
                session?.kill()
            }
        case .waiting:
            if let last = lastNetworkRetry, now - last < 30 { return }
            lastNetworkRetry = now
            retryNow()
        case .idle:
            start()
        case .connecting, .attention:
            break
        }
    }

    // MARK: - Events

    private func handle(_ event: AgentSession.Event) {
        switch event {
        case .message(let message):
            handle(message)
        case .history(let wire):
            receive(wire)
        case .ended(let status, let stderr, let sinceOutput):
            session = nil
            guard !stopping else { return }
            connectionLog.notice("\(self.server.name, privacy: .public): ssh ended (status \(status)): \(stderr.suffix(300), privacy: .public)")
            if sawHello {
                // The agent was running, so the login worked and the agent
                // is there: this is a drop, whatever the login printed on
                // the way in (a shell startup file's "no such file or
                // directory" is not a missing agent).
                if downSince == nil { downSince = Date() }
                advanceAddress()
                scheduleRetry(reason: Self.explain(stderr: sinceOutput ?? "", status: status))
            } else {
                ended(status: status, stderr: stderr)
            }
        }
    }

    private func handle(_ message: WireMessage) {
        switch message {
        case .hello(let hello):
            sawHello = true
            connectionLog.info("\(self.server.name, privacy: .public): hello from agent \(hello.agent?.version ?? "?", privacy: .public)")
            if Self.restarted(from: self.hello?.host?.bootTime, to: hello.host?.bootTime) {
                // What the last full samples brought (processes, sensors,
                // filesystems, uptime) describes the machine before it
                // restarted: none of it is carried into this session.
                rebooted = true
                lastFullSample = nil
                lastFullSampleAt = nil
                lastProcessTableAt = nil
                detailTimes = [:]
            }
            self.hello = hello
            // Agents send their notices again in every session, so one
            // whose cause was fixed meanwhile goes away.
            notices = [:]
            if (hello.protocol ?? 0) < 1 {
                state = .attention(.incompatibleAgent(hello.agent?.version ?? "unknown"))
                // Let go of the session as well as stopping it: its samples
                // would mark it live again, and its end would schedule a
                // retry, which can only meet the same agent.
                session?.stop()
                session = nil
                return
            }
            sendDemand()
        case .sample(let sample):
            if !sawSample {
                sawSample = true
                // The agent sends its history between the hello and the
                // first sample, so by now there either was one or not.
                if !sawHistory { background = .absent }
            }
            let previous = rebooted ? nil : snapshot
            rebooted = false
            let next = Snapshot(sample: sample, host: hello?.host, previous: previous)
            if sample.resync != true {
                history.record(next)
                rings.interval = sample.interval ?? rings.interval
                rings.add(sample)
            }
            if sample.processes != nil { processHistory.record(next) }
            lastSample = sample
            if sample.detail == "full" { keepDetail(sample) }
            let now = Self.uptime
            lastSampleAt = Date()
            lastSampleUptime = now
            snapshot = next
            if state != .live {
                state = .live
                downSince = nil
                lastFailure = nil
                liveSince = now
            }
            // The backoff starts over once a session has stayed up a while,
            // not at its first sample: an agent that dies right after one
            // would otherwise be restarted every second, forever.
            if let liveSince, now - liveSince >= 30 { attempt = 0 }
        case .notice(let code, let message):
            notices[code] = message
        case .other:
            break
        }
    }

    /// Keeps a full sample, with the lists it didn't bring carried over from
    /// the one before.
    private func keepDetail(_ sample: WireSample) {
        var merged = sample
        let previous = lastFullSample
        let t = sample.t ?? 0
        func carry<Value>(_ name: String, _ fresh: Value?, _ older: Value?, _ put: (inout WireSample, Value) -> Void) {
            if fresh != nil {
                detailTimes[name] = t
            } else if let older {
                put(&merged, older)
            }
        }
        carry("sensors", sample.thermal?.sensors, previous?.thermal?.sensors) { sample, value in
            if sample.thermal == nil { sample.thermal = WireThermal() }
            sample.thermal?.sensors = value
        }
        carry("fans", sample.thermal?.fans, previous?.thermal?.fans) { sample, value in
            if sample.thermal == nil { sample.thermal = WireThermal() }
            sample.thermal?.fans = value
        }
        carry("volumes", sample.disk?.volumes, previous?.disk?.volumes) { sample, value in
            if sample.disk == nil { sample.disk = WireDisk() }
            sample.disk?.volumes = value
        }
        carry("interfaces", sample.network?.interfaces, previous?.network?.interfaces) { sample, value in
            if sample.network == nil { sample.network = WireNetwork() }
            sample.network?.interfaces = value
        }
        carry("processes", sample.processes, previous?.processes) { sample, value in sample.processes = value }
        if sample.processes != nil { lastProcessTableAt = Date() }
        lastFullSample = merged
        lastFullSampleAt = Date()
    }

    // MARK: - History

    /// Takes in a background agent's history: its points replace the app's
    /// own over the time they cover, the dashboard's graphs start from its
    /// latest points, and its process tables become `awayProcesses`.
    private func receive(_ wire: WireHistory) {
        let first = !sawHistory
        sawHistory = true
        historyReceivedAt = Date()
        rings.merge(wire)
        // Since when the server has kept history: its own oldest point (it
        // may predate this run of the background agent, saved across a
        // restart), not anything this app recorded itself.
        let oldest = (wire.tiers ?? []).compactMap { $0.t?.first }.min()
        let since = [oldest, wire.started].compactMap { $0 }.min()
            .map { Date(timeIntervalSince1970: Double($0) / 1000) } ?? Date()
        background = .running(since: since)

        let host = hello?.host
        let memory = host?.memoryBytes
        if first {
            // The cards' graphs would otherwise start empty after every
            // reconnect; the samples the agent took in the meantime fill
            // them instead. Later refreshes leave them to the live samples.
            var backfilled = MetricsHistory()
            for point in rings.fine.points.suffix(MetricsHistory.capacity) {
                backfilled.record(Snapshot(sample: point.sample(step: rings.interval, memoryTotal: memory), host: host))
            }
            history = backfilled
        }
        let tables = ProcessHistory()
        for table in rings.processes {
            guard let at = table.sampledAt else { continue }
            var sample = rings.point(containing: at).map { $0.point.sample(step: $0.step, memoryTotal: memory) } ?? WireSample()
            sample.t = at
            sample.processes = table
            tables.record(Snapshot(sample: sample, host: host))
        }
        awayProcesses = tables
        objectWillChange.send()
    }

    /// Asks the background agent for what it kept since the last history
    /// message, for an open dashboard or an AI agent's question. Only sent
    /// to agents that sent one: older agents read any unknown "want" as
    /// vitals. Not again within `age` of the last ask, answered or not.
    /// Returns whether it asked.
    @discardableResult
    func refreshHistory(olderThan age: TimeInterval = 60) -> Bool {
        guard let session, sawHistory, case .running = background else { return false }
        let now = Self.uptime
        if let asked = historyRequested, now - asked < age { return false }
        historyRequested = now
        session.send(["want": "history"])
        return true
    }

    private func sendDemand() {
        guard let session, sawHello else { return }
        switch demand {
        case .vitals:
            session.send(["want": "vitals"])
            session.send(["interval": vitalsInterval])
        case .full:
            session.send(["want": "full"])
            session.send(["interval": 1])
        }
    }

    private func ended(status: Int32, stderr: String) {
        if downSince == nil { downSince = Date() }
        let text = stderr.lowercased()
        let explanation = Self.explain(stderr: stderr, status: status)

        if text.contains("remote host identification has changed")
            || (text.contains("host key verification failed") && server.hostKeyAlias != nil)
            || text.contains("host key for") && text.contains("has changed") {
            state = .attention(.hostKeyChanged)
            return
        }
        if text.contains("host key verification failed") {
            // An unknown key for a server added from the user's SSH config:
            // treated like a change, since the key was saved during setup.
            state = .attention(.hostKeyChanged)
            return
        }
        if text.contains("permission denied") || text.contains("too many authentication failures") {
            state = .attention(.authenticationFailed(explanation))
            scheduleSlowRetry()
            return
        }
        if Self.agentMissing(stderr: stderr, status: status) {
            state = .attention(.agentMissing)
            scheduleSlowRetry()
            return
        }
        let host = resolved?.host ?? currentHostForProbe
        if text.contains("no route to host"), LocalNetwork.isLocal(host) {
            let port = resolved?.port ?? server.port ?? 22
            let generation = self.generation
            Task { [weak self] in
                let denied = await LocalNetwork.isDenied(host: host, port: port)
                guard let self, self.generation == generation, self.session == nil, !self.stopping else { return }
                if denied {
                    self.state = .attention(.localNetworkDenied)
                    self.scheduleSlowRetry()
                } else {
                    self.advanceAddress()
                    self.scheduleRetry(reason: explanation)
                }
            }
            return
        }
        advanceAddress()
        scheduleRetry(reason: explanation)
    }

    /// Delays: 1, 2, 4, 8, 15, 30 seconds, then once a minute, each with a
    /// little jitter so a fleet that dropped together does not retry in
    /// lockstep. A session that stays live for half a minute resets it.
    private func scheduleRetry(reason: String) {
        attempt += 1
        let steps: [Double] = [1, 2, 4, 8, 15, 30, 60]
        let base = steps[min(attempt - 1, steps.count - 1)]
        let delay = base * Double.random(in: 0.8...1.2)
        let until = Date().addingTimeInterval(delay)
        lastFailure = reason
        connectionLog.info("\(self.server.name, privacy: .public): retrying in \(String(format: "%.1f", delay), privacy: .public) s (\(reason, privacy: .public))")
        state = .waiting(until: until, reason: reason)
        arm(after: delay)
    }

    /// While a problem needs the user, keep trying every few minutes in case
    /// it was transient after all — a home directory mounted late, a key
    /// briefly unreadable — without filling the server's auth log.
    private func scheduleSlowRetry() {
        arm(after: 300 * Double.random(in: 0.9...1.1))
    }

    private func arm(after delay: TimeInterval) {
        retryTimer?.invalidate()
        let timer = Timer(timeInterval: delay, repeats: false) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.session == nil, !self.stopping else { return }
                self.start()
            }
        }
        timer.tolerance = min(5, delay * 0.1)
        // Common modes, so a retry still fires while a menu is open or an
        // alert is up.
        RunLoop.main.add(timer, forMode: .common)
        retryTimer = timer
    }

    // MARK: - Addresses

    /// For servers added by pairing code: the address to try next. Each
    /// failure moves on to the next one, so a laptop that left the LAN finds
    /// the server over Tailscale or the public address on its own.
    private var currentAddress: String? {
        guard !server.addresses.isEmpty else { return nil }
        return server.addresses[addressIndex % server.addresses.count]
    }

    private var currentHostForProbe: String {
        currentAddress ?? server.host
    }

    private func advanceAddress() {
        guard server.addresses.count > 1 else { return }
        addressIndex = (addressIndex + 1) % server.addresses.count
    }

    /// Whether a session that never said hello ended because the agent's
    /// file isn't there: the shell's "not found", or a complaint that names
    /// the agent. A shell startup file's own "No such file or directory",
    /// printed on every login, is not that, whatever else went wrong.
    static func agentMissing(stderr: String, status: Int32) -> Bool {
        if status == 127 { return true }
        return stderr.lowercased().split(separator: "\n").contains { line in
            line.contains("rex-boing-agent")
                && (line.contains("no such file or directory") || line.contains("command not found")
                    // cmd's "is not recognized as an internal or external
                    // command", PowerShell's "as the name of a cmdlet".
                    || line.contains("is not recognized as"))
        }
    }

    /// Whether two hellos' boot times are different starts of the machine.
    /// Agents that work the boot time out from the uptime can differ by a
    /// moment between sessions; a restart moves it by far more.
    static func restarted(from old: Int64?, to new: Int64?) -> Bool {
        guard let old, let new, old > 0, new > 0 else { return false }
        return abs(new - old) > 60_000
    }

    // MARK: - Messages

    /// The one line of ssh's stderr worth showing, rephrased where it helps.
    static func explain(stderr: String, status: Int32) -> String {
        let lines = stderr.split(separator: "\n").map {
            $0.trimmingCharacters(in: .whitespaces)
        }.filter { line in
            !line.isEmpty
                // Informational lines newer OpenSSH prints on every connect.
                && !line.hasPrefix("** ")
                && !line.lowercased().contains("post-quantum")
                && !line.lowercased().hasPrefix("warning: permanently added")
        }
        guard let line = lines.last else {
            return status == 0 ? "The server ended the session." : "The connection ended (status \(status))."
        }
        let lower = line.lowercased()
        if lower.contains("could not resolve hostname") { return "Can't find the server's address right now." }
        if lower.contains("operation timed out") || lower.contains("connection timed out") {
            return "The server isn't answering."
        }
        if lower.contains("connection refused") { return "The server refused the connection; SSH may be restarting." }
        if lower.contains("network is unreachable") { return "No network." }
        if lower.contains("no route to host") { return "No route to the server." }
        if lower.contains("broken pipe") || lower.contains("connection reset")
            || lower.contains("closed by remote host") || lower.contains("connection closed") {
            return "The connection dropped."
        }
        return String(line.prefix(200))
    }
}

/// One dashboard's claim on a server's full detail; see
/// `ServerConnection.addViewer()`. An `ObservableObject` only so a view can
/// hold it as a `@StateObject`, which lives exactly as long as the view.
@MainActor
final class ViewerLease: ObservableObject {
    private let connection: ServerConnection

    fileprivate init(_ connection: ServerConnection) {
        self.connection = connection
        connection.viewerAdded()
    }

    deinit {
        let connection = connection
        if Thread.isMainThread {
            MainActor.assumeIsolated { connection.viewerRemoved() }
        } else {
            Task { @MainActor in connection.viewerRemoved() }
        }
    }
}

/// Lets a session's event handler recognise its own session without keeping
/// it alive.
private final class SessionReference: @unchecked Sendable {
    weak var session: AgentSession?
}
