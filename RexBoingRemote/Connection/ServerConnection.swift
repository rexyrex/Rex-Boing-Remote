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
/// without hammering a server that is genuinely down. Problems a quick retry
/// can't fix (a changed host key, a removed key) ask for the user, and are
/// still checked every few minutes in case they fix themselves.
///
/// A stream that falls silent is not torn down on a guess. A busy server is
/// often just late, so the old session keeps its chance while a second one is
/// opened beside it: whichever speaks first is the one that goes on. A short
/// break is bridged the same way, and only a longer one shows as offline.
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
                    + "That happens after a reinstall, or when another machine answers at the same address, "
                    + "but it is also what an impostor looks like, so nothing was sent to it. If you expected "
                    + "it, remove the server and add it again."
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
            case .incompatibleAgent: return false
            // ssh checks the key before it sends anything, so asking again
            // gives nothing away, and the right machine may be back.
            case .hostKeyChanged, .authenticationFailed, .agentMissing, .localNetworkDenied: return true
            }
        }

        /// Whether a network change is worth a new try at once: where the
        /// network decides who answers. Never after a refused login, or
        /// interfaces that come and go would fill the server's auth log.
        var dependsOnNetwork: Bool {
            switch self {
            case .hostKeyChanged, .localNetworkDenied: return true
            case .authenticationFailed, .agentMissing, .incompatibleAgent: return false
            }
        }
    }

    enum Demand: Equatable { case vitals, full }

    /// How long each step waits, in seconds. Variables only so
    /// `Tools/connection-check.swift` can shorten them; nothing in the app
    /// changes them.
    struct Patience {
        /// A connected session that hasn't sampled for this long is late.
        var late = 5.0
        /// …and one that also doesn't answer a ping, or can't be pinged,
        /// gets a second session opened beside it.
        var replace = 8.0
        /// How long a ping may go unanswered before the link is suspect.
        var pong = 6.0
        /// Readings older than this are shown as offline.
        var offline = 20.0
        /// A silent session is ended for good after this long.
        var abandon = 60.0
        /// A session this old that drops is expected straight back, and
        /// isn't shown as offline until `bridge` has passed.
        var settled = 10.0
        var bridge = 8.0
        /// The longest an attempt may take to get to the agent's hello.
        var hello = 40.0
    }
    nonisolated(unsafe) static var patience = Patience()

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
    /// While live: since when the readings are overdue. The connection is
    /// being checked or bridged, and either comes back or goes offline.
    @Published private(set) var lateSince: Date?
    /// Since when the server has been live without a visible break.
    private(set) var connectedSince: Date?
    /// The round trip to the agent and back, smoothed: what a request takes
    /// through ssh, whichever tunnels it goes through, and the server's own
    /// scheduling. Nil for agents from before the ping. Not published: the
    /// next sample is a moment away.
    private(set) var latency: TimeInterval?
    /// The latest round trips, oldest first.
    private(set) var latencies: [TimeInterval] = []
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

    /// One ssh session and what it has said so far.
    private final class Link {
        var session: AgentSession!
        let address: String?
        var sawHello = false
        var sawHistory = false
        var sawSample = false
        /// When its last sample arrived, or it was last asked to change its
        /// pace: from then on the next sample is awaited.
        var awaitedSince: TimeInterval
        var liveSince: TimeInterval?
        /// The ping on its way, if one is.
        var ping: (number: Int, sent: TimeInterval)?
        var lastPing: TimeInterval?
        /// Whether this agent answers pings: unknown until the first answer,
        /// or until the first ping has waited too long for one.
        var answersPings: Bool?

        init(address: String?) {
            self.address = address
            awaitedSince = ServerConnection.uptime
        }
    }

    /// The session whose samples are shown.
    private var link: Link?
    /// A session on its way to its hello: the first one, or the one that
    /// takes over from a `link` that fell silent.
    private var pending: Link?
    /// When the attempt behind `pending` began, before ssh was even started;
    /// nil when none is under way.
    private var attemptStarted: TimeInterval?
    /// Not before this is another session opened beside a silent one.
    private var nextTakeover: TimeInterval = 0
    private var stopping = false
    private var attempt = 0
    private var addressIndex = 0
    /// Addresses where a machine with another host key answered since the
    /// server was last live: at a café, 192.168.1.20 is someone else's.
    private var strangers: Set<String> = []
    private var retryTimer: Timer?
    private var retryAt: Date?
    /// Ends the bridging of a drop.
    private var bridgeTimer: Timer?
    private var pingNumber = 0
    /// When the last sample arrived, on the monotonic clock (`Self.uptime`),
    /// like every time here that only measures how long something has taken:
    /// a wall clock set forward would end every live stream at once, and one
    /// set back would blind the watchdog until it caught up.
    private var lastSampleUptime: TimeInterval?
    /// Bumped by every start and stop. Work that waits on something — ssh
    /// -G, a Local Network probe — checks it afterwards, so an attempt that
    /// was stopped or replaced meanwhile never launches or changes state.
    private var generation = 0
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
        guard link == nil, attemptStarted == nil else { return }
        stopping = false
        state = .connecting
        open()
    }

    /// Whether nothing is running or on its way.
    private var isBetweenAttempts: Bool { link == nil && attemptStarted == nil }

    /// Begins one attempt at a session. It becomes `pending`, and `link`
    /// once its agent says hello; what the state shows meanwhile is up to
    /// the caller.
    private func open() {
        retryTimer?.invalidate()
        retryTimer = nil
        abandonAttempt()
        resolved = nil
        generation &+= 1
        let generation = self.generation
        attemptStarted = Self.uptime
        if link == nil, state != .live { state = .connecting }
        let server = self.server
        Task { [weak self] in
            // Resolving the user's config costs a few milliseconds and tells
            // whether a jump host is involved, which decides whether the
            // user's SSH agent may be needed to get there.
            var target = SSH.Target.forServer(server, address: self?.candidateAddresses.first)
            var config = await SSH.resolve(target.destination)
            guard let self, self.generation == generation, !self.stopping else { return }
            var address = self.candidateAddresses.first
            if !SSH.usesProxy(config) {
                let port = config["port"].flatMap(Int.init) ?? server.port ?? 22
                let chosen = await self.chooseAddress(port: port)
                guard self.generation == generation, !self.stopping else { return }
                if let chosen, chosen != address {
                    address = chosen
                    self.addressIndex = server.addresses.firstIndex(of: chosen) ?? self.addressIndex
                    target = SSH.Target.forServer(server, address: chosen)
                    config = await SSH.resolve(target.destination)
                    guard self.generation == generation, !self.stopping else { return }
                }
            }
            self.resolved = config["hostname"].map { ($0, config["port"].flatMap(Int.init)) }
            var arguments = SSH.background(target, auth: server.auth, avoidAgent: !SSH.usesJumpHost(config))
            switch server.auth {
            case .appKey:
                arguments.append("stream")
            case .userSSH:
                arguments.append(server.remoteAgentPath + " stream")
            }
            self.launch(arguments, address: address)
        }
    }

    private func launch(_ arguments: [String], address: String?) {
        let link = Link(address: address)
        link.session = AgentSession(arguments: arguments) { [weak self, weak link] event in
            // Only the current sessions may change state. One that was
            // stopped or replaced can still deliver a last sample or its end
            // a moment later, and acting on it would mark a dead stream live.
            guard let self, let link, link === self.link || link === self.pending else { return }
            self.handle(event, from: link)
        }
        pending = link
        do {
            try link.session.start()
            connectionLog.info("\(self.server.name, privacy: .public): started ssh (pid \(link.session.pid))")
        } catch {
            pending = nil
            attemptStarted = nil
            guard self.link == nil else { return }
            if downSince == nil { downSince = lastSampleAt ?? Date() }
            scheduleRetry(reason: "Couldn't start ssh: \(error.localizedDescription)")
        }
    }

    /// Lets go of the attempt under way, if one is.
    private func abandonAttempt() {
        generation &+= 1
        attemptStarted = nil
        pending?.session.kill()
        pending = nil
    }

    /// Stops the stream on purpose — the Mac is going to sleep, or the
    /// server is being removed. No retry follows.
    func stop() {
        if !isBetweenAttempts { connectionLog.info("\(self.server.name, privacy: .public): stopping") }
        stopping = true
        generation &+= 1
        retryTimer?.invalidate()
        retryTimer = nil
        bridgeTimer?.invalidate()
        bridgeTimer = nil
        attemptStarted = nil
        pending?.session.stop()
        pending = nil
        link?.session.stop()
        link = nil
        lateSince = nil
        if case .attention = state { return }
        state = .idle
    }

    func restart() {
        stop()
        attempt = 0
        strangers = []
        start()
    }

    /// Something suggests the network is back (wake, a new route, the user
    /// asked): try now instead of waiting out the backoff.
    func retryNow() {
        stopping = false
        switch state {
        case .waiting:
            attempt = max(0, attempt - 1)
            strangers = []
            open()
        case .attention(let issue) where issue.retriesSlowly:
            strangers = []
            open()
        case .idle:
            start()
        case .live where isBetweenAttempts:
            // Bridging a drop: the retry is a moment away anyway.
            open()
        default:
            break
        }
    }

    // MARK: - Watching over it

    /// How often the agent samples right now, in seconds.
    private var pace: Double { demand == .full ? 1 : vitalsInterval }

    /// Called every couple of seconds by the fleet. `now` is on the
    /// monotonic clock (`uptime`).
    func watchdog(now: TimeInterval = ServerConnection.uptime) {
        let patience = Self.patience
        if let started = attemptStarted, now - started > patience.hello {
            if let pending {
                connectionLog.notice("\(self.server.name, privacy: .public): no hello in \(Int(now - started)) s, ending the attempt")
                attemptStarted = now
                pending.session.kill()
            } else {
                // Stuck before ssh even started; begin again.
                open()
            }
        }
        guard let link, link.sawHello else {
            // Live with nothing behind it and nothing on its way can only be
            // a bug, but the promise is that a connection always comes back:
            // so it does.
            if state == .live, isBetweenAttempts, retryTimer == nil {
                connectionLog.error("\(self.server.name, privacy: .public): live without a session; reconnecting")
                goOffline()
                scheduleRetry(reason: "The connection dropped.")
            }
            return
        }

        let age = now - link.awaitedSince
        let slack = pace * 2.5
        // Often while someone looks at the figure, now and then otherwise,
        // and as soon as a sample is overdue.
        let pingGap: Double = demand == .full ? 5 : 20
        if age > pace + 1.5 || now - (link.lastPing ?? 0) >= pingGap { ping(link, now: now) }
        let unanswered = link.ping.map { now - $0.sent } ?? 0
        if link.answersPings == nil, unanswered > max(patience.pong, 10) {
            link.answersPings = false
            link.ping = nil
        }

        // Samples prove the link by themselves; an answer that got lost
        // while they flow says nothing.
        guard age > pace + 1.5 else {
            if unanswered > 30 { link.ping = nil }
            return
        }
        // An agent that answers pings but doesn't sample is alive on a
        // struggling server: a second one would only add to its load.
        let linkIsSuspect = link.answersPings == true ? unanswered > patience.pong : age > max(patience.replace, slack + pace)
        guard linkIsSuspect || age > max(patience.late, slack) else { return }
        if state == .live, lateSince == nil {
            connectionLog.notice("\(self.server.name, privacy: .public): nothing for \(Int(age)) s, checking")
            lateSince = lastSampleAt ?? Date()
        }
        if linkIsSuspect || age > patience.offline + slack { takeOver(now: now) }
        if age > patience.offline + slack { goOffline() }
        if age > patience.abandon + slack {
            connectionLog.notice("\(self.server.name, privacy: .public): silent for \(Int(age)) s, ending the session")
            link.awaitedSince = now
            link.session.kill()
        }
    }

    /// Opens a second session beside one that fell silent. The old one is
    /// kept until the new one's agent says hello, so a server that was only
    /// busy goes on where it was, and a link that died is replaced without
    /// ever having been offline.
    private func takeOver(now: TimeInterval = ServerConnection.uptime) {
        guard attemptStarted == nil, now >= nextTakeover else { return }
        connectionLog.notice("\(self.server.name, privacy: .public): opening a second session beside the silent one")
        nextTakeover = now + 10
        open()
    }

    /// The new session is the one that counts from here on.
    private func promote(_ link: Link) {
        guard link === pending else { return }
        pending = nil
        attemptStarted = nil
        if let old = self.link {
            connectionLog.notice("\(self.server.name, privacy: .public): the new session takes over")
            old.session.kill()
        }
        link.awaitedSince = Self.uptime
        self.link = link
    }

    /// Stops showing the server as live: its readings are too old to pass
    /// for current ones.
    private func goOffline() {
        guard state == .live else { return }
        bridgeTimer?.invalidate()
        bridgeTimer = nil
        lateSince = nil
        downSince = lastSampleAt ?? Date()
        let reason = lastFailure ?? "The server stopped answering."
        lastFailure = reason
        if retryTimer != nil, let retryAt {
            state = .waiting(until: retryAt, reason: reason)
        } else {
            state = .connecting
        }
    }

    /// A network change. A live stream may be on a route that is gone, which
    /// takes a while to notice from its silence, so it is asked at once. A
    /// server waiting out its backoff is tried now, but at most every 30
    /// seconds: interfaces come and go in bursts (a VPN reconnecting,
    /// Tailscale re-routing). `now` is on the monotonic clock (`uptime`).
    func networkChanged(now: TimeInterval = ServerConnection.uptime) {
        if let link, link.sawHello {
            ping(link, now: now)
            let age = now - link.awaitedSince
            if age > max(4, pace * 2) { takeOver(now: now) }
            return
        }
        switch state {
        case .waiting:
            guard mayRetryForNetwork(now) else { return }
            retryNow()
        case .attention(let issue) where issue.dependsOnNetwork:
            guard mayRetryForNetwork(now) else { return }
            retryNow()
        case .connecting:
            // An attempt from before the change may be waiting on an address
            // the Mac can no longer reach.
            guard let started = attemptStarted, now - started > 3, mayRetryForNetwork(now) else { return }
            open()
        case .idle:
            start()
        case .live, .attention:
            break
        }
    }

    private func mayRetryForNetwork(_ now: TimeInterval) -> Bool {
        if let last = lastNetworkRetry, now - last < 30 { return false }
        lastNetworkRetry = now
        return true
    }

    // MARK: - Events

    private func handle(_ event: AgentSession.Event, from link: Link) {
        if link === self.link, attemptStarted != nil, case .message(.sample) = event {
            // The one that fell silent is back: it was only late.
            connectionLog.notice("\(self.server.name, privacy: .public): the old session is back; dropping the new one")
            abandonAttempt()
        }
        switch event {
        case .message(let message):
            handle(message, from: link)
        case .history(let wire):
            receive(wire, from: link)
        case .pong(let number, let moment):
            answered(ping: number, at: moment, on: link)
        case .ended(let status, let stderr, let sinceOutput):
            guard !stopping else { return }
            connectionLog.notice("\(self.server.name, privacy: .public): ssh ended (status \(status)): \(stderr.suffix(300), privacy: .public)")
            if link === pending {
                pending = nil
                attemptStarted = nil
                // Beside a session that is still open, this was only an
                // attempt to replace it; the watchdog decides about another.
                guard self.link == nil else {
                    lastFailure = Self.explain(stderr: stderr, status: status)
                    return
                }
                failed(status: status, stderr: stderr, address: link.address)
            } else {
                self.link = nil
                // The agent was running, so the login worked and the agent
                // is there: this is a drop, whatever the login printed on
                // the way in (a shell startup file's "no such file or
                // directory" is not a missing agent).
                dropped(link, reason: Self.explain(stderr: sinceOutput ?? "", status: status))
            }
        }
    }

    /// A session that had been working ended. One that had settled usually
    /// comes straight back — a tunnel that reconnected, sshd restarted, a
    /// router that forgot the connection — so the server is given a few
    /// seconds before it is shown as offline.
    private func dropped(_ link: Link, reason: String) {
        // The next session may be better off at another address, unless this
        // one had been fine until now.
        if link.liveSince == nil { advanceAddress() }
        if attemptStarted != nil {
            // A replacement is already on its way.
            lastFailure = reason
            if state == .live { bridge() }
            return
        }
        guard state == .live, let liveSince = link.liveSince, Self.uptime - liveSince >= Self.patience.settled else {
            lateSince = nil
            if downSince == nil { downSince = Date() }
            scheduleRetry(reason: reason)
            return
        }
        lastFailure = reason
        let delay = nextDelay()
        connectionLog.info("\(self.server.name, privacy: .public): dropped (\(reason, privacy: .public)); back in \(String(format: "%.1f", delay), privacy: .public) s")
        bridge()
        arm(after: delay)
    }

    /// Goes on showing the last readings, marked late, for as long as a
    /// quick reconnect takes; then shows the server as offline after all.
    private func bridge() {
        if lateSince == nil { lateSince = lastSampleAt ?? Date() }
        bridgeTimer?.invalidate()
        let timer = Timer(timeInterval: Self.patience.bridge, repeats: false) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.bridgeTimer = nil
                guard self.link == nil else { return }
                self.goOffline()
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        bridgeTimer = timer
    }

    private func handle(_ message: WireMessage, from link: Link) {
        switch message {
        case .hello(let hello):
            link.sawHello = true
            promote(link)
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
                link.session.stop()
                self.link = nil
                lateSince = nil
                return
            }
            sendDemand()
            ping(link)
        case .sample(let sample):
            if !link.sawSample {
                link.sawSample = true
                // The agent sends its history between the hello and the
                // first sample, so by now there either was one or not.
                if !link.sawHistory { background = .absent }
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
            link.awaitedSince = now
            if link.liveSince == nil {
                link.liveSince = now
                strangers = []
            }
            snapshot = next
            if lateSince != nil {
                lateSince = nil
                lastFailure = nil
                bridgeTimer?.invalidate()
                bridgeTimer = nil
            }
            if state != .live {
                state = .live
                downSince = nil
                lastFailure = nil
                connectedSince = Date()
            }
            // The backoff starts over once a session has stayed up a while,
            // not at its first sample: an agent that dies right after one
            // would otherwise be restarted every second, forever.
            if let liveSince = link.liveSince, now - liveSince >= 30 { attempt = 0 }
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
    private func receive(_ wire: WireHistory, from link: Link) {
        let first = !link.sawHistory
        link.sawHistory = true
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
        guard let link, link.sawHistory, case .running = background else { return false }
        let now = Self.uptime
        if let asked = historyRequested, now - asked < age { return false }
        historyRequested = now
        link.session.send(["want": "history"])
        return true
    }

    private func sendDemand() {
        guard let link, link.sawHello else { return }
        // The next sample may still come at the old pace.
        link.awaitedSince = Self.uptime
        switch demand {
        case .vitals:
            link.session.send(["want": "vitals"])
            link.session.send(["interval": vitalsInterval])
        case .full:
            link.session.send(["want": "full"])
            link.session.send(["interval": 1])
        }
    }

    // MARK: - Pings

    /// Asks the agent to answer at once, which its next sample can't show:
    /// whether the link still works, and how long it takes there and back.
    /// Agents from before the ping ignore it, and are asked once a session.
    private func ping(_ link: Link, now: TimeInterval = ServerConnection.uptime) {
        guard link.sawHello, link.ping == nil, link.answersPings != false else { return }
        pingNumber += 1
        link.ping = (pingNumber, now)
        link.lastPing = now
        link.session.send(["ping": pingNumber])
    }

    private func answered(ping number: Int, at moment: TimeInterval, on link: Link) {
        link.answersPings = true
        guard let sent = link.ping, sent.number == number else { return }
        link.ping = nil
        let taken = max(0, moment - sent.sent)
        latencies.append(taken)
        if latencies.count > 60 { latencies.removeFirst(latencies.count - 60) }
        // A slow answer now and then says little about the link, so the
        // figure shown follows the latest few with some weight on the past.
        latency = latency.map { $0 * 0.7 + taken * 0.3 } ?? taken
    }

    /// What to do about a session that never got to the agent's hello.
    private func failed(status: Int32, stderr: String, address: String?) {
        lateSince = nil
        if downSince == nil { downSince = lastSampleAt ?? Date() }
        let text = stderr.lowercased()
        let explanation = Self.explain(stderr: stderr, status: status)

        // Both a key that changed and one that isn't known: a server's key
        // was saved during setup, so either way another one answered.
        if text.contains("remote host identification has changed") || text.contains("host key verification failed")
            || text.contains("host key for") && text.contains("has changed") {
            // With several addresses, this one may simply be another machine
            // on the network the Mac is on now. The others get their turn
            // first, and only when every one of them is a stranger is it
            // the server that changed.
            if let address { strangers.insert(address) }
            if let address, server.addresses.contains(where: { !strangers.contains($0) }) {
                advanceAddress()
                scheduleRetry(reason: "Another machine answered at \(address).")
            } else {
                state = .attention(.hostKeyChanged)
                scheduleSlowRetry()
            }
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
                guard let self, self.generation == generation, self.isBetweenAttempts, !self.stopping else { return }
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

    /// Delays: 1, 2, 4, 8, 15 seconds, every half minute for a few minutes
    /// (as long as a machine takes to restart), then once a minute, each
    /// with a little jitter so a fleet that dropped together does not retry
    /// in lockstep. A session that stays live for half a minute resets it.
    private func nextDelay() -> TimeInterval {
        attempt += 1
        let steps: [Double] = [1, 2, 4, 8, 15, 30, 30, 30, 30, 30, 30, 60]
        return steps[min(attempt - 1, steps.count - 1)] * Double.random(in: 0.8...1.2)
    }

    private func scheduleRetry(reason: String) {
        let delay = nextDelay()
        lateSince = nil
        lastFailure = reason
        connectionLog.info("\(self.server.name, privacy: .public): retrying in \(String(format: "%.1f", delay), privacy: .public) s (\(reason, privacy: .public))")
        arm(after: delay)
        state = .waiting(until: retryAt ?? Date(), reason: reason)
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
                guard let self, self.isBetweenAttempts, !self.stopping else { return }
                self.retryTimer = nil
                self.open()
            }
        }
        timer.tolerance = min(5, delay * 0.1)
        // Common modes, so a retry still fires while a menu is open or an
        // alert is up.
        RunLoop.main.add(timer, forMode: .common)
        retryTimer = timer
        retryAt = Date().addingTimeInterval(delay)
    }

    // MARK: - Addresses

    /// For servers added by pairing code: the address to try next. Each
    /// failure moves on to the next one, so a laptop that left the LAN finds
    /// the server over Tailscale or the public address on its own.
    private var currentAddress: String? {
        guard !server.addresses.isEmpty else { return nil }
        return server.addresses[addressIndex % server.addresses.count]
    }

    /// The addresses worth trying, the current one first. Where a stranger
    /// answered, only once there is nowhere else left.
    private var candidateAddresses: [String] {
        let count = server.addresses.count
        guard count > 0 else { return [] }
        let turned = (0..<count).map { server.addresses[(addressIndex + $0) % count] }
        let known = turned.filter { !strangers.contains($0) }
        return known.isEmpty ? turned : known
    }

    /// Where the next attempt goes: whichever address answers first, with a
    /// head start for the current one, which is the one that worked last.
    /// One that leads nowhere from this network then costs a moment, not
    /// ssh's whole timeout.
    private func chooseAddress(port: Int) async -> String? {
        let candidates = candidateAddresses
        guard candidates.count > 1, !Demo.isActive else { return candidates.first }
        return await AddressRace.winner(among: candidates, port: port) ?? candidates.first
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
                && !line.hasPrefix(AgentSession.slowPrefix)
        }
        guard let line = lines.last else {
            switch status {
            case 0: return "The server ended the session."
            // ssh gave up on its own. Its "Timeout, server not responding"
            // is below the log level the app runs it at.
            case 255: return "The server stopped answering."
            default: return "The connection ended (status \(status))."
            }
        }
        let lower = line.lowercased()
        // What a tunnel's ProxyCommand printed says more than ssh's own last
        // line, which is only that the pipe to it closed.
        let everything = stderr.lowercased()
        if everything.contains("websocket: bad handshake") || everything.contains("error 1033") {
            return "The tunnel can't reach the server yet."
        }
        // The connection was made but the SSH greeting never came: sshd is
        // starting, stopping or out of slots. ssh adds a line of its own
        // about the reset after it.
        if everything.contains("kex_exchange_identification") || everything.contains("banner exchange") {
            return everything.contains("timed out") || everything.contains("timeout")
                ? "The server is too busy to answer." : "The server is there, but SSH isn't ready yet."
        }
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
