import SwiftUI
import RexBoingKit

// The window: the fleet down the side, one server — or all of them — beside it.
//
// The popover is for a glance at one machine. This is for keeping an eye on
// several, or on one for an afternoon: an ordinary window that can be resized,
// put on another display and left there, with the servers always in reach in
// a sidebar and the selected one's cards laid out in as many columns as the
// width allows, their detail open, under a strip of headline readings.

/// What the window's sidebar has selected.
enum FleetSelection: Hashable {
    case overview
    case server(Server.ID)
}

@MainActor
final class FleetWindowModel: ObservableObject {
    @Published var selection: FleetSelection? = .overview
    /// Whether the window is where anyone can see it: not minimised, hidden,
    /// on another Space, covered or on a sleeping display. A board out of
    /// sight gives back its claim on full detail, and the toolbar's
    /// character stops.
    @Published var isVisible = true
}

struct FleetWindowView: View {
    /// Not observed here: the few things in the window that follow every
    /// server — the overview's count, the toolbar's character — watch it
    /// themselves, so a sample from one server doesn't redraw another's
    /// dashboard.
    var fleet: Fleet
    @ObservedObject var store: ServerStore
    @ObservedObject var settings: AppSettings
    @ObservedObject var model: FleetWindowModel
    var actions: PopoverActions

    var body: some View {
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 210, ideal: 240, max: 320)
        } detail: {
            detail
        }
        .navigationSplitViewStyle(.balanced)
        .frame(minWidth: 860, minHeight: 520)
        .toolbar { toolbar }
        // A server removed in Settings while it was on screen leaves the
        // overview, not a blank pane.
        .onChange(of: store.servers.map(\.id)) { _, ids in
            if case .server(let id) = model.selection, !ids.contains(id) {
                model.selection = .overview
            }
        }
    }

    private var selectedServer: (server: Server, connection: ServerConnection)? {
        guard case .server(let id) = model.selection,
              let server = store.server(id), let connection = fleet.connection(id) else { return nil }
        return (server, connection)
    }

    // MARK: Sidebar

    private var sidebar: some View {
        List(selection: $model.selection) {
            Section {
                Label {
                    HStack {
                        Text("All Servers")
                        Spacer()
                        LiveCount(fleet: fleet, total: store.servers.count)
                    }
                } icon: {
                    OverviewIcon()
                }
                .tag(FleetSelection.overview)
            }

            Section("Servers") {
                ForEach(store.servers) { server in
                    if let connection = fleet.connection(server.id) {
                        SidebarServerRow(server: server, connection: connection)
                            .tag(FleetSelection.server(server.id))
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 0) {
                Divider().opacity(0.5)
                Button(action: actions.addServer) {
                    Label("Add Server…", systemImage: "plus.circle.fill")
                        .font(.system(size: 12, weight: .medium))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .foregroundStyle(Brand.violet)
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
            }
        }
    }

    // MARK: Detail

    private var detail: some View {
        VStack(spacing: 0) {
            // A newer release, when there is one; otherwise nothing.
            UpdateNotice()
            detailContent
        }
    }

    @ViewBuilder
    private var detailContent: some View {
        if let selected = selectedServer {
            ServerBoard(
                server: selected.server, connection: selected.connection,
                settings: settings, isVisible: model.isVisible, openSettings: actions.openSettings)
                .id(selected.server.id)
        } else {
            Group {
                if store.servers.isEmpty {
                    EmptyFleet(addServer: actions.addServer)
                } else {
                    FleetBoard(fleet: fleet, store: store, settings: settings) { id in
                        model.selection = .server(id)
                    }
                }
            }
            .background(WindowBackdrop())
            .navigationTitle("Rex Boing Remote")
            .modifier(FleetSubtitle(fleet: fleet, total: store.servers.count))
        }
    }

    // MARK: Toolbar

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .navigation) {
            // The selected server's own character at its own pace, or the
            // fleet's at the busiest server's — what the menu bar shows.
            Group {
                if let selected = selectedServer {
                    ServerMascot(
                        character: selected.server.character, connection: selected.connection,
                        settings: settings, isVisible: model.isVisible)
                } else {
                    FleetMascot(fleet: fleet, settings: settings, isVisible: model.isVisible)
                }
            }
            .padding(.horizontal, 4)
        }

        ToolbarItem(placement: .primaryAction) {
            Button {
                if let selected = selectedServer {
                    selected.connection.retryNow()
                } else {
                    fleet.retryAll()
                }
            } label: {
                Label(selectedServer == nil ? "Reconnect All" : "Reconnect", systemImage: "arrow.clockwise")
            }
            .help(selectedServer == nil ? "Reconnect every server" : "Reconnect this server")
        }

        ToolbarItem(placement: .primaryAction) {
            Button(action: actions.addServer) {
                Label("Add Server", systemImage: "plus")
            }
            .help("Add Server")
        }

        ToolbarItem(placement: .primaryAction) {
            Button(action: actions.openSettings) {
                Label("Settings", systemImage: "gearshape")
            }
            .help("Settings")
        }
    }
}

// MARK: - What follows the whole fleet

/// All Servers' icon: violet, or white on a selected row, whose ground is
/// violet itself.
private struct OverviewIcon: View {
    @Environment(\.backgroundProminence) private var prominence

    var body: some View {
        Image(systemName: "square.grid.2x2")
            .foregroundStyle(prominence == .increased ? Color.white : Brand.violet)
    }
}

/// "3/4" beside All Servers.
private struct LiveCount: View {
    @ObservedObject var fleet: Fleet
    var total: Int

    var body: some View {
        Text(total == 0 ? "" : "\(fleet.liveCount)/\(total)")
            .font(.system(size: 11))
            .monospacedDigit()
            .foregroundStyle(.secondary)
    }
}

/// The overview's subtitle: how many servers are live.
private struct FleetSubtitle: ViewModifier {
    @ObservedObject var fleet: Fleet
    var total: Int

    func body(content: Content) -> some View {
        content.navigationSubtitle(text)
    }

    private var text: String {
        guard total > 0 else { return "No servers yet" }
        let live = fleet.liveCount
        return live == total
            ? "\(total) server\(total == 1 ? "" : "s"), all live"
            : "\(live) of \(total) servers live"
    }
}

/// The fleet's character in a header, at the busiest live server's pace.
struct FleetMascot: View {
    @ObservedObject var fleet: Fleet
    @ObservedObject var settings: AppSettings
    var isVisible = true

    var body: some View {
        let live = fleet.liveCount > 0
        if !live && !fleet.connections.isEmpty {
            RemoteCharacter(character: settings.fleetCharacter, isLive: false)
        } else {
            RexMascot(
                visualizer: settings.fleetCharacter, load: fleet.busiestLoad,
                animated: settings.animate && live && isVisible,
                color: live ? Brand.violet : Color.secondary)
        }
    }
}

/// A server's character, at its own pace.
struct ServerMascot: View {
    var character: Visualizer
    @ObservedObject var connection: ServerConnection
    @ObservedObject var settings: AppSettings
    var isVisible = true

    var body: some View {
        if connection.state == .live {
            RexMascot(
                visualizer: character, load: connection.snapshot?.cpu.total ?? 0,
                animated: settings.animate && isVisible, color: Brand.violet)
        } else {
            RemoteCharacter(character: character, isLive: false)
        }
    }
}

/// The window's ground: the system's, with Remote's violet let into the top.
struct WindowBackdrop: View {
    var body: some View {
        ZStack(alignment: .top) {
            Color(nsColor: .windowBackgroundColor)
            LinearGradient(
                colors: [Brand.violet.opacity(0.13), Brand.violet.opacity(0)],
                startPoint: .top, endPoint: .bottom)
                .frame(height: 280)
        }
        .ignoresSafeArea()
    }
}

// MARK: - Sidebar row

private struct SidebarServerRow: View {
    var server: Server
    @ObservedObject var connection: ServerConnection

    var body: some View {
        HStack(spacing: 8) {
            RemoteCharacter(character: server.character, isLive: isLive, width: 26)

            VStack(alignment: .leading, spacing: 1) {
                Text(server.name)
                    .font(.system(size: 12.5, weight: .medium))
                    .lineLimit(1)
                Text(caption)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 4)

            if isLive, let snapshot = connection.snapshot {
                Text(Format.percent(snapshot.cpu.total))
                    .font(.system(size: 11, weight: .medium, design: .rounded))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }
            StateDot(connection: connection)
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }

    private var isLive: Bool { connection.state == .live }

    private var caption: String {
        switch connection.state {
        case .live:
            if connection.lateSince != nil { return "Checking the connection…" }
            if let host = connection.hello?.host,
               let os = [host.osName, host.osVersion].compactMap({ $0 }).joined(separator: " ").nilIfEmpty {
                return os
            }
            return server.destinationLabel
        case .connecting: return "Connecting…"
        case .waiting: return "Reconnecting…"
        case .attention(let issue): return issue.title
        case .idle: return "Paused"
        }
    }
}

// MARK: - Fleet overview

/// Every server at once: the fleet's extremes across the top, and a tile for
/// each server with its vitals and whatever needs attention. The fleet list
/// of the popover, given a window's room.
struct FleetBoard: View {
    /// Not observed: each tile watches its own server, and the strip the
    /// fleet.
    var fleet: Fleet
    @ObservedObject var store: ServerStore
    @ObservedObject var settings: AppSettings
    var open: (Server.ID) -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .firstTextBaseline) {
                    RemoteWordmark(size: 22)
                    Spacer()
                    FleetBoardSummary(fleet: fleet, total: store.servers.count)
                }
                .entrance(0)

                if store.servers.count > 1 {
                    FleetStrip(fleet: fleet, unit: settings.temperatureUnit, open: open)
                        .entrance(1)
                }

                // Rows as full as each other: four servers in a width that
                // holds three are two over two, not three over one.
                BalancedRows(minimumWidth: 330, spacing: 12) {
                    ForEach(Array(store.servers.enumerated()), id: \.element.id) { index, server in
                        if let connection = fleet.connection(server.id) {
                            ServerTile(server: server, connection: connection, settings: settings)
                                .onTapGesture { open(server.id) }
                                .accessibilityAddTraits(.isButton)
                                .accessibilityHint("Opens this server's dashboard")
                                .accessibilityAction { open(server.id) }
                                .entrance(index + 2)
                        }
                    }
                }
            }
            .padding(18)
            .overlayScrollers()
        }
    }
}

/// "All 4 live", over the overview's tiles.
private struct FleetBoardSummary: View {
    @ObservedObject var fleet: Fleet
    var total: Int

    var body: some View {
        Text(summary)
            .font(.system(size: 12))
            .foregroundStyle(.secondary)
    }

    private var summary: String {
        let live = fleet.liveCount
        var text = live == total ? "All \(total) live" : "\(live) of \(total) live"
        if total == 1 { text = live == 1 ? "1 server, live" : "1 server, not live" }
        if fleet.needsAttention { text += " · one needs you" }
        return text
    }
}

/// Where the fleet is working hardest: the busiest processor, the fullest
/// memory and the hottest machine, each with whose it is, and what all of
/// them draw and move together.
struct FleetStrip: View {
    @ObservedObject var fleet: Fleet
    var unit: TemperatureUnit
    var open: (Server.ID) -> Void

    private struct Reading: Identifiable {
        var id: String
        var symbol: String
        var value: String
        var detail: String
        var accent: Color
        var tint: Color?
        var server: Server.ID?
    }

    var body: some View {
        let readings = readings
        if !readings.isEmpty {
            BalancedRows(minimumWidth: 168, spacing: 10) {
                ForEach(readings) { reading in
                    FleetFigure(
                        title: reading.id, symbol: reading.symbol, value: reading.value,
                        detail: reading.detail, accent: reading.accent, tint: reading.tint,
                        open: reading.server.map { id in { open(id) } })
                }
            }
        }
    }

    private var readings: [Reading] {
        let live = fleet.ordered.compactMap { item in
            item.connection.state == .live ? item.connection.snapshot.map { (item.server, $0) } : nil
        }
        guard !live.isEmpty else { return [] }
        var out: [Reading] = []
        if let (server, snapshot) = live.max(by: { $0.1.cpu.total < $1.1.cpu.total }) {
            out.append(Reading(
                id: "Busiest", symbol: "cpu", value: Format.percent(snapshot.cpu.total), detail: server.name,
                accent: Palette.cpu, tint: tint(.load(snapshot.cpu.total)), server: server.id))
        }
        if let (server, snapshot) = live.max(by: { $0.1.memory.fractionUsed < $1.1.memory.fractionUsed }) {
            out.append(Reading(
                id: "Fullest memory", symbol: "memorychip", value: Format.percent(snapshot.memory.fractionUsed),
                detail: server.name, accent: Palette.memory,
                tint: tint(.memory(snapshot.memory.pressureLevel)), server: server.id))
        }
        let temperatures = live.compactMap { item in item.1.thermal.headlineCelsius.map { (item.0, $0) } }
        if let (server, celsius) = temperatures.max(by: { $0.1 < $1.1 }) {
            out.append(Reading(
                id: "Hottest", symbol: "thermometer.medium", value: Format.temperature(celsius, unit: unit),
                detail: server.name, accent: Palette.thermal, tint: tint(.temperature(celsius)), server: server.id))
        }
        let watts = live.compactMap { $0.1.power.totalWatts ?? $0.1.power.gpuWatts }
        if !watts.isEmpty {
            out.append(Reading(
                id: "Power", symbol: "bolt", value: Format.watts(watts.reduce(0, +)),
                detail: watts.count == live.count ? "all together" : "\(watts.count) of \(live.count) report it",
                accent: Palette.power))
        }
        let down = live.reduce(0) { $0 + $1.1.network.rxBytesPerSecond }
        let up = live.reduce(0) { $0 + $1.1.network.txBytesPerSecond }
        out.append(Reading(
            id: "Network", symbol: "network", value: Format.rate(down + up),
            detail: "↓ \(Format.rate(down))  ↑ \(Format.rate(up))", accent: Palette.network))
        return out
    }

    private func tint(_ severity: Severity) -> Color? {
        severity == .calm ? nil : severity.swiftUIColor
    }
}

/// One of the strip's figures. One that is a server's opens it.
private struct FleetFigure: View {
    var title: String
    var symbol: String
    var value: String
    var detail: String
    var accent: Color
    var tint: Color?
    var open: (() -> Void)?

    @State private var isHovering = false

    var body: some View {
        HStack(alignment: .center, spacing: 11) {
            Image(systemName: symbol)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(accent)
                .frame(width: 30, height: 30)
                .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(accent.opacity(0.16)))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 0) {
                Text(title)
                    .font(.system(size: 9.5, weight: .semibold))
                    .kerning(0.5)
                    .textCase(.uppercase)
                    .foregroundStyle(.secondary)
                RollingText(value, size: 18, color: tint ?? .primary)
                Text(detail)
                    .font(.system(size: 10.5))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .minimumScaleFactor(0.8)
            }
            .lineLimit(1)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(CardGround(accent: accent, corner: 13, highlighted: isHovering && open != nil))
        .contentShape(Rectangle())
        .onHover { isHovering = $0 }
        .onTapGesture { open?() }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
        .accessibilityValue("\(value), \(detail)")
        .accessibilityAddTraits(open == nil ? [] : .isButton)
        .accessibilityAction { open?() }
    }
}

struct ServerTile: View {
    var server: Server
    @ObservedObject var connection: ServerConnection
    @ObservedObject var settings: AppSettings

    @State private var isHovering = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header

            if isLive, let snapshot = connection.snapshot {
                Sparkline(
                    values: connection.history.cpu.values, accent: Palette.cpu,
                    timestamps: connection.history.cpu.timestamps)
                    .frame(height: 52)
                    .allowsHitTesting(false)
                    .transition(.opacity)

                HStack(spacing: 12) {
                    TileLevel(
                        label: "CPU", value: Format.percent(snapshot.cpu.total), fraction: snapshot.cpu.total,
                        accent: Palette.cpu, tint: tint(.load(snapshot.cpu.total)))
                    TileLevel(
                        label: "Memory", value: Format.percent(snapshot.memory.fractionUsed),
                        fraction: snapshot.memory.fractionUsed, accent: Palette.memory,
                        tint: tint(.memory(snapshot.memory.pressureLevel)))
                    TileLevel(
                        label: "GPU", value: snapshot.gpu.available ? Format.percent(snapshot.gpu.utilization) : "—",
                        fraction: snapshot.gpu.available ? snapshot.gpu.utilization : 0, accent: Palette.gpu)
                    TileLevel(
                        label: "Temp",
                        value: snapshot.thermal.headlineCelsius
                            .map { Format.temperature($0, unit: settings.temperatureUnit) } ?? "—",
                        fraction: (snapshot.thermal.headlineCelsius ?? 0) / 100, accent: Palette.thermal,
                        tint: snapshot.thermal.headlineCelsius.flatMap { tint(.temperature($0)) })
                    let watts = snapshot.power.totalWatts ?? snapshot.power.gpuWatts
                    TileLevel(
                        label: "Power", value: watts.map { Format.watts($0) } ?? "—",
                        fraction: (watts ?? 0) / 150, accent: Palette.power)
                }

                footer(snapshot)
            } else {
                offline
            }
        }
        .padding(14)
        // The tallest in its row sets the height for all of them.
        .frame(maxWidth: .infinity, minHeight: 176, maxHeight: .infinity, alignment: .topLeading)
        .background(CardGround(
            accent: isLive ? Brand.violet : Color.secondary, corner: 14, highlighted: isHovering))
        .contentShape(Rectangle())
        .onHover { isHovering = $0 }
        .animation(Motion.settling, value: isLive)
        .accessibilityElement(children: .combine)
    }

    private var header: some View {
        HStack(spacing: 9) {
            ServerMascot(character: server.character, connection: connection, settings: settings)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 7) {
                    Text(server.name)
                        .font(.system(size: 15, weight: .bold, design: .rounded))
                        .lineLimit(1)
                    StateDot(connection: connection)
                }
                Text(connection.hello?.host == nil ? server.destinationLabel : subtitle)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            PlatformChip(os: server.os, arch: nil)
        }
    }

    private func footer(_ snapshot: Snapshot) -> some View {
        HStack(spacing: 12) {
            HStack(spacing: 8) {
                Text("↓ \(Format.rate(snapshot.network.rxBytesPerSecond))")
                Text("↑ \(Format.rate(snapshot.network.txBytesPerSecond))")
            }
            if let flag = flag(snapshot) {
                FlagChip(text: flag.text, color: flag.color)
            }
            Spacer(minLength: 4)
            LinkMeter(connection: connection)
        }
        .font(.system(size: 10.5))
        .monospacedDigit()
        .foregroundStyle(.secondary)
        .lineLimit(1)
    }

    private var offline: some View {
        HStack(alignment: .center, spacing: 10) {
            switch connection.state {
            case .waiting(let until, _): RetryRing(phase: .counting(until: until), color: Palette.elevated)
            case .connecting: RetryRing(phase: .trying, color: Palette.elevated)
            case .attention:
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Palette.critical)
            case .live, .idle: EmptyView()
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(connection.waitingText(for: server))
                    .fixedSize(horizontal: false, vertical: true)
                if let last = connection.lastSampleAt {
                    // Falls behind by as much as a retry takes, which is no
                    // matter for a time in minutes.
                    Text("Last reading \(Format.duration(Date().timeIntervalSince(last))) ago")
                        .foregroundStyle(.tertiary)
                }
            }
            .font(.system(size: 11.5))
            .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .transition(.opacity)
    }

    private var isLive: Bool { connection.state == .live }

    private var subtitle: String {
        var parts: [String] = []
        if let host = connection.hello?.host,
           let os = [host.osName, host.osVersion].compactMap({ $0 }).joined(separator: " ").nilIfEmpty {
            parts.append(os)
        }
        if isLive, let uptime = connection.snapshot?.serverUptime {
            parts.append("up \(Format.duration(uptime))")
        }
        return parts.isEmpty ? server.destinationLabel : parts.joined(separator: " · ")
    }

    private func tint(_ severity: Severity) -> Color? {
        severity == .calm ? nil : severity.swiftUIColor
    }

    private func flag(_ snapshot: Snapshot) -> (text: String, color: Color)? {
        if snapshot.extras.system?.rebootRequired == true { return ("Restart needed", Palette.elevated) }
        if let failed = snapshot.extras.system?.failedServices, !failed.isEmpty {
            return ("\(failed.count) failed service\(failed.count == 1 ? "" : "s")", Palette.high)
        }
        if snapshot.memory.pressureLevel == .critical { return ("Memory pressure", Palette.critical) }
        if snapshot.disk.fractionUsed > 0.92 { return ("Disk nearly full", Palette.high) }
        return nil
    }
}

/// A vital in a tile: its number over a bar for it.
private struct TileLevel: View {
    var label: String
    var value: String
    var fraction: Double
    var accent: Color
    var tint: Color?

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.system(size: 9.5))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.system(size: 13, weight: .semibold, design: .rounded))
                .monospacedDigit()
                .foregroundStyle(tint ?? .primary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            MiniBar(fraction: max(0, min(1, fraction)), accent: tint ?? accent, height: 3)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

// MARK: - One server

/// One server in the window: its banner, a strip of headline readings, and
/// every card with its detail open, in as many columns as fit.
struct ServerBoard: View {
    var server: Server
    @ObservedObject var connection: ServerConnection
    @ObservedObject var settings: AppSettings
    /// Whether the window is where anyone can see it.
    var isVisible: Bool
    var openSettings: () -> Void
    /// Full detail from the server for as long as this board exists and its
    /// window is in sight.
    @StateObject private var viewer: ViewerClaim

    /// About five minutes at the one-second cadence an open dashboard asks
    /// the agent for.
    private static let span = 300

    init(server: Server, connection: ServerConnection, settings: AppSettings,
         isVisible: Bool, openSettings: @escaping () -> Void) {
        self.server = server
        self.connection = connection
        self.settings = settings
        self.isVisible = isVisible
        self.openSettings = openSettings
        _viewer = StateObject(wrappedValue: ViewerClaim(connection))
    }

    private var unit: TemperatureUnit { settings.temperatureUnit }
    private var history: MetricsHistory { connection.history }

    var body: some View {
        VStack(spacing: 0) {
            ConnectionBannered(connection: connection) {
                if let snapshot = connection.snapshot {
                    board(snapshot)
                } else {
                    FirstConnection(server: server, connection: connection, animate: settings.animate)
                }
            }
            if let snapshot = connection.snapshot {
                Divider().opacity(0.5)
                footer(snapshot)
            }
        }
        .background(WindowBackdrop())
        // Here rather than where the board is placed, so the uptime in the
        // subtitle follows this server's samples.
        .navigationTitle(server.name)
        .navigationSubtitle(connection.hostLine(for: server))
        .onChange(of: isVisible, initial: true) { _, visible in
            // A window left minimised all afternoon shouldn't keep the
            // server sending everything, process table and all, every
            // second for nobody to see. Back in sight, the board asks
            // again, and for the history it missed.
            viewer.hold(visible)
            if visible { connection.refreshHistory() }
        }
        .environment(\.dashboardStyle, .window)
        .environment(\.graphSpan, Self.span)
        .environment(\.machineNoun, server.os == "darwin" ? "Mac" : "machine")
        .environment(\.processControl, ProcessControl(isLocal: false))
    }

    private func board(_ snapshot: Snapshot) -> some View {
        GeometryReader { proxy in
            ScrollView {
                VStack(spacing: 14) {
                    ServerBanner(server: server, connection: connection)
                        .entrance(0)

                    VitalsStrip(snapshot: snapshot, history: history, unit: unit, span: Self.span)
                        .entrance(1)

                    columns(MonitorColumns.count(for: proxy.size.width), snapshot)
                }
                .padding(.horizontal, 16)
                .padding(.top, 14)
                .padding(.bottom, 16)
                .overlayScrollers()
            }
        }
    }

    /// Dealt by hand, like Rex Boing's Monitor window, so that no card
    /// changes column when another changes height.
    @ViewBuilder
    private func columns(_ count: Int, _ snapshot: Snapshot) -> some View {
        let spacing = DashboardStyle.window.sectionSpacing
        switch count {
        case 3:
            HStack(alignment: .top, spacing: spacing) {
                column {
                    processor(snapshot); memory(snapshot)
                    pressure(snapshot); system(snapshot)
                }
                .entrance(2)
                column {
                    graphics(snapshot); gpuDetail(snapshot)
                    thermals(snapshot); power(snapshot); network(snapshot)
                }
                .entrance(3)
                column {
                    historyCard; processes(snapshot)
                    storage(snapshot); volumes(snapshot); notices
                }
                .entrance(4)
            }
        case 2:
            HStack(alignment: .top, spacing: spacing) {
                column {
                    processor(snapshot); memory(snapshot); thermals(snapshot)
                    power(snapshot); pressure(snapshot); system(snapshot)
                }
                .entrance(2)
                column {
                    graphics(snapshot); gpuDetail(snapshot); historyCard
                    processes(snapshot); network(snapshot)
                    storage(snapshot); volumes(snapshot); notices
                }
                .entrance(3)
            }
        default:
            column {
                processor(snapshot); graphics(snapshot); memory(snapshot); thermals(snapshot)
                historyCard; pressure(snapshot); system(snapshot); gpuDetail(snapshot)
                processes(snapshot); power(snapshot); network(snapshot)
                storage(snapshot); volumes(snapshot); notices
            }
        }
    }

    private func column<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        VStack(spacing: DashboardStyle.window.sectionSpacing) { content() }
            .frame(maxWidth: .infinity, alignment: .top)
    }

    // Each card at its own height: a row of columns offers every column the
    // tallest one's, and an unpinned card stretches to take it.

    private func processor(_ snapshot: Snapshot) -> some View {
        CPUCard(snapshot: snapshot, history: history, unit: unit)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func graphics(_ snapshot: Snapshot) -> some View {
        GPUCard(snapshot: snapshot, history: history, unit: unit)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func memory(_ snapshot: Snapshot) -> some View {
        MemoryCard(snapshot: snapshot, history: history)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func thermals(_ snapshot: Snapshot) -> some View {
        ThermalCard(snapshot: snapshot, history: history, unit: unit)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func power(_ snapshot: Snapshot) -> some View {
        PowerCard(snapshot: snapshot, history: history, unit: unit)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func network(_ snapshot: Snapshot) -> some View {
        NetworkCard(snapshot: snapshot, history: history)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func storage(_ snapshot: Snapshot) -> some View {
        StorageCard(snapshot: snapshot, history: history)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func processes(_ snapshot: Snapshot) -> some View {
        ProcessesCard(usage: nil, snapshot: snapshot, rowCount: 12)
            .fixedSize(horizontal: false, vertical: true)
    }

    private var historyCard: some View {
        HistoryCard(connection: connection, unit: unit, keepsHistory: server.keepHistory ?? false,
                    isWindows: server.isWindows, openSettings: openSettings)
            .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder
    private func pressure(_ snapshot: Snapshot) -> some View {
        if let pressure = snapshot.extras.pressure {
            PressureCard(pressure: pressure)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private func system(_ snapshot: Snapshot) -> some View {
        if snapshot.extras.pressure != nil || snapshot.extras.system != nil {
            SystemCard(snapshot: snapshot, hello: connection.hello)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private func gpuDetail(_ snapshot: Snapshot) -> some View {
        let gpus = snapshot.extras.gpus
        if gpus.count > 1 || gpus.contains(where: {
            ($0.engines?.count ?? 0) > 2 || $0.celsius != nil || $0.fanPercent != nil
        }) {
            GPUDetailCard(gpus: gpus, unit: unit)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private func volumes(_ snapshot: Snapshot) -> some View {
        if snapshot.extras.volumes.count > 1 {
            VolumesCard(volumes: snapshot.extras.volumes)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private var notices: some View {
        if !connection.notices.isEmpty {
            NoticesCard(notices: connection.notices)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var footerState: String {
        switch connection.standing {
        case .live: return "Live · every second"
        case .late: return "Checking the connection…"
        default: return StatusController.stateText(connection.state)
        }
    }

    /// What the cards take for granted: that the numbers are arriving, from
    /// which agent, and how long the machine has been up.
    private func footer(_ snapshot: Snapshot) -> some View {
        HStack(spacing: 14) {
            HStack(spacing: 6) {
                StateDot(connection: connection)
                Text(footerState)
            }
            LinkMeter(connection: connection)
            if snapshot.cpu.processCount > 0 {
                Text("\(snapshot.cpu.processCount) processes")
            }
            if let version = connection.hello?.agent?.version {
                Text("agent \(version)")
            }
            Spacer(minLength: 8)
            Text(server.destinationLabel)
                .font(.system(size: 11, design: .monospaced))
        }
        .font(.system(size: 11))
        .monospacedDigit()
        .foregroundStyle(.secondary)
        .lineLimit(1)
        .padding(.horizontal, 16)
        .padding(.vertical, 7)
        .background(.bar)
    }
}

/// A board's claim on its server's full detail: a lease while the window is
/// in sight, none while it is not. Released with the board, lease and all.
@MainActor
private final class ViewerClaim: ObservableObject {
    private let connection: ServerConnection
    private var lease: ViewerLease?

    init(_ connection: ServerConnection) {
        self.connection = connection
        lease = connection.addViewer()
    }

    func hold(_ wanted: Bool) {
        if !wanted {
            lease = nil
        } else if lease == nil {
            lease = connection.addViewer()
        }
    }
}
