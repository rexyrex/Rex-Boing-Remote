import SwiftUI
import RexBoingKit

struct SettingsView: View {
    @ObservedObject var store: ServerStore
    /// Not observed: what shows a server's state watches its connection.
    var fleet: Fleet
    @ObservedObject var settings: AppSettings
    var addServer: () -> Void

    var body: some View {
        TabView {
            ServersSettings(store: store, fleet: fleet, addServer: addServer)
                .tabItem { Label("Servers", systemImage: "server.rack") }
            GeneralSettings(settings: settings)
                .tabItem { Label("General", systemImage: "gearshape") }
        }
        .frame(width: 600, height: 460)
    }
}

private struct ServersSettings: View {
    @ObservedObject var store: ServerStore
    var fleet: Fleet
    var addServer: () -> Void
    @State private var selection: Server.ID?
    @StateObject private var setup = Setup()
    /// What the last repair, update or change said, per server: one server's
    /// error is not another's, and an answer that comes after the selection
    /// moved on is kept for when it comes back.
    @State private var messages: [Server.ID: String] = [:]
    @State private var confirmRemove: Server?
    @State private var removeAgent = true

    var body: some View {
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                List(selection: $selection) {
                    ForEach(store.servers) { server in
                        HStack {
                            if let connection = fleet.connection(server.id) {
                                StateIndicator(connection: connection)
                            }
                            Text(server.name)
                            Spacer()
                            if server.pinned { Image(systemName: "pin.fill").foregroundStyle(.tertiary) }
                        }
                        .tag(server.id)
                    }
                    .onMove { store.move(from: $0, to: $1) }
                }
                HStack {
                    Button(action: addServer) { Image(systemName: "plus") }
                        .help("Add Server")
                    Button {
                        if let id = selection, let server = store.server(id) { confirmRemove = server }
                    } label: { Image(systemName: "minus") }
                        .disabled(selection == nil)
                        .help("Remove Server")
                    Spacer()
                }
                .buttonStyle(.borderless)
                .padding(6)
            }
            .frame(width: 200)
            Divider()
            if let id = selection, let server = store.server(id), let connection = fleet.connection(id) {
                ServerDetail(
                    server: server, store: store, fleet: fleet, connection: connection, setup: setup,
                    message: Binding(get: { messages[id] }, set: { messages[id] = $0 }))
                    .id(id)
                    .padding()
            } else {
                Text(store.servers.isEmpty ? "No servers yet." : "Select a server.")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .onAppear { if selection == nil { selection = store.servers.first?.id } }
        .sheet(item: $confirmRemove) { server in
            VStack(alignment: .leading, spacing: 12) {
                Text("Remove \(server.name)?").font(.headline)
                Toggle("Also remove the agent and Rex Boing Remote's key from the server", isOn: $removeAgent)
                Text("The server's other SSH keys and settings are not touched.")
                    .font(.caption).foregroundStyle(.secondary)
                HStack {
                    Spacer()
                    Button("Cancel") { confirmRemove = nil }.keyboardShortcut(.cancelAction)
                    Button("Remove", role: .destructive) {
                        let target = server
                        let uninstall = removeAgent
                        confirmRemove = nil
                        selection = nil
                        fleet.connection(target.id)?.stop()
                        Task {
                            if uninstall { _ = await setup.uninstall(target) }
                            else if let alias = target.hostKeyAlias { KnownHosts.forget(alias: alias) }
                            store.remove(target.id)
                        }
                    }
                    .keyboardShortcut(.defaultAction)
                }
            }
            .padding(20)
            .frame(width: 380)
        }
    }
}

private struct StateIndicator: View {
    @ObservedObject var connection: ServerConnection
    var body: some View { StateDot(connection: connection) }
}

private struct ServerDetail: View {
    var server: Server
    @ObservedObject var store: ServerStore
    /// For acting on the server, looked up when an action finishes: one
    /// removed meanwhile is not restarted.
    var fleet: Fleet
    @ObservedObject var connection: ServerConnection
    @ObservedObject var setup: Setup
    @Binding var message: String?
    @State private var name = ""

    var body: some View {
        Form {
            TextField("Name", text: $name)
                .onSubmit { store.update(server.id) { $0.name = name } }
            LabeledContent("Address", value: server.destinationLabel)
            StatusRow(connection: connection)
            Toggle("Own rex in the menu bar", isOn: Binding(
                get: { server.pinned },
                set: { value in store.update(server.id) { $0.pinned = value } }))
            Picker("Character", selection: Binding(
                get: { server.character },
                set: { value in store.update(server.id) { $0.character = value } })) {
                ForEach(Visualizer.allCases) { visual in Text(visual.name).tag(visual) }
            }
            Picker("Beside the rex", selection: Binding(
                get: { server.readout },
                set: { value in store.update(server.id) { $0.readout = value } })) {
                ForEach(Server.Readout.allCases) { readout in Text(readout.label).tag(readout) }
            }
            BackgroundToggle(server: server, connection: connection, enabled: !setup.isRunning) { setBackground($0) }
            // Wherever the switch shows history kept: a server set up to
            // keep it some other way has a retention to choose too.
            if BackgroundToggle.keepsHistory(server, connection) {
                RetentionPicker(server: server, enabled: !setup.isRunning) { setRetention($0) }
            }
            LabeledContent("Agent", value: agentLine)
            HStack {
                Button("Reconnect") { fleet.connection(server.id)?.restart() }
                if server.hostKeyAlias == nil {
                    Button("Repair…") { repair() }
                        .help("Copies the agent and the key again, using your SSH access.")
                }
                // Not for an agent newer than the one bundled, from a newer
                // copy of the app on another Mac: that would be a downgrade.
                if server.auth == .appKey, let version = connection.hello?.agent?.version,
                   version != BundledAgent.version, !AppVersion.isNewer(version, than: BundledAgent.version) {
                    Button("Update Agent") { update() }
                }
                if setup.isRunning { ProgressView().controlSize(.small) }
            }
            if let message {
                Text(message).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .formStyle(.grouped)
        .onAppear { name = server.name }
        .onChange(of: name) { store.update(server.id) { $0.name = name.isEmpty ? $0.name : name } }
    }

    /// The server as setup needs it. One added by pairing code was never
    /// asked its architecture, which updating its agent needs (and Repair,
    /// the way out the update would point to, isn't offered for it); its
    /// agent says it in every hello.
    private var target: Server {
        var target = server
        if target.arch == nil { target.arch = connection.hello?.agent?.arch }
        return target
    }

    /// Keeps an architecture learnt from the agent, so the next update
    /// needn't wait for a connection.
    private func rememberArch() {
        guard server.arch == nil, let arch = target.arch else { return }
        store.update(server.id) { $0.arch = arch }
    }

    private var agentLine: String {
        let version = connection.hello?.agent?.version ?? server.agentVersion ?? "unknown"
        let os = [server.os, target.arch].compactMap { $0 }.joined(separator: " ")
        let auth = server.auth == .appKey ? "restricted key" : "your SSH setup"
        return "\(version) · \(os) · \(auth)"
    }

    private func repair() {
        message = nil
        Task {
            do {
                let repaired = try await setup.add(destination: server.host, name: server.name, port: server.port, existing: server)
                store.applySetup(repaired)
                fleet.connection(server.id)?.restart()
                message = "Repaired."
            } catch {
                message = (error as? Setup.Failure).map { [$0.message, $0.detail].compactMap { $0 }.joined(separator: "\n") }
                    ?? error.localizedDescription
            }
        }
    }

    /// Installs or removes the agent's background service on the server,
    /// then reconnects so the stream picks up (or stops expecting) history.
    private func setBackground(_ enabled: Bool) {
        message = nil
        Task {
            do {
                rememberArch()
                let (reply, upgraded) = try await setup.setBackgroundHistory(target, enabled: enabled)
                var text = reply
                store.update(server.id) {
                    $0.keepHistory = enabled
                    if upgraded { $0.agentVersion = BundledAgent.version }
                }
                // Turning history off deleted the server's setting with the
                // history: put the user's choice back.
                if enabled, let days = server.historyDays, days > RetentionPicker.defaultDays {
                    let (retained, alsoUpgraded) = try await setup.setHistoryRetention(target, days: days)
                    text += " " + retained
                    if alsoUpgraded { store.update(server.id) { $0.agentVersion = BundledAgent.version } }
                }
                fleet.connection(server.id)?.restart()
                message = text
            } catch {
                message = (error as? Setup.Failure).map { [$0.message, $0.detail].compactMap { $0 }.joined(separator: "\n") }
                    ?? error.localizedDescription
            }
        }
    }

    /// Changes how many days the agent keeps on the server.
    private func setRetention(_ days: Int) {
        message = nil
        Task {
            do {
                rememberArch()
                let (text, upgraded) = try await setup.setHistoryRetention(target, days: days)
                store.update(server.id) {
                    $0.historyDays = days > RetentionPicker.defaultDays ? days : nil
                    if upgraded { $0.agentVersion = BundledAgent.version }
                }
                if upgraded { fleet.connection(server.id)?.restart() }
                message = text
            } catch {
                message = (error as? Setup.Failure).map { [$0.message, $0.detail].compactMap { $0 }.joined(separator: "\n") }
                    ?? error.localizedDescription
            }
        }
    }

    private func update() {
        message = nil
        Task {
            do {
                rememberArch()
                let note = try await setup.upgrade(target)
                store.update(server.id) { $0.agentVersion = BundledAgent.version }
                fleet.connection(server.id)?.restart()
                message = ["Updated to \(BundledAgent.version).", note].compactMap { $0 }.joined(separator: " ")
            } catch {
                message = (error as? Setup.Failure)?.message ?? error.localizedDescription
            }
        }
    }
}

/// "Keep history while this Mac is away", with what the server says about it.
private struct BackgroundToggle: View {
    var server: Server
    @ObservedObject var connection: ServerConnection
    var enabled: Bool
    var set: (Bool) -> Void

    var body: some View {
        Toggle(isOn: Binding(get: { isOn }, set: set)) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Keep history while this Mac is away")
                Text(caption)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .disabled(!enabled)
    }

    private var isOn: Bool { Self.keepsHistory(server, connection) }

    /// The user's choice, or, for a server whose agent was set up to keep
    /// history some other way, what the server says.
    static func keepsHistory(_ server: Server, _ connection: ServerConnection) -> Bool {
        if let choice = server.keepHistory { return choice }
        if case .running = connection.background { return true }
        return false
    }

    private var caption: String {
        var text = "The agent keeps sampling on the server as a service of your user there "
            + "(\(manager)). It opens no port. Turning it off deletes what it kept."
        switch connection.background {
        case .running(let since):
            text += " Running, with history since \(HistoryCard.moment(since))."
        case .absent where server.keepHistory == true:
            text += server.isWindows
                ? " Not running now: Windows runs it while someone is signed in to the PC."
                : " Not running on the server right now."
        default:
            break
        }
        return text
    }

    private var manager: String {
        switch server.os {
        case "darwin": return "a LaunchAgent"
        case "windows": return "a scheduled task at sign-in"
        default: return "a systemd user service"
        }
    }
}

/// How long the agent keeps history on the server. The History card shows
/// the last 48 hours whatever this is; the rest is there to ask the server
/// about (`rex-boing-agent history`).
struct RetentionPicker: View {
    static let defaultDays = 2
    static let choices = [2, 7, 14, 30]

    var server: Server
    var enabled: Bool
    var set: (Int) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Picker("Keep on the server", selection: Binding(get: { days }, set: { if $0 != days { set($0) } })) {
                ForEach(Self.choices, id: \.self) { days in
                    Text(days == Self.defaultDays ? "48 hours" : "\(days) days").tag(days)
                }
            }
            .disabled(!enabled)
            Text(caption)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
    }

    private var days: Int { server.historyDays ?? Self.defaultDays }

    /// The agent's path on the server, from the home directory.
    private var agentPath: String {
        server.isWindows ? server.remoteAgentPath : server.remoteAgentPath.replacingOccurrences(of: "./", with: "~/", options: .anchored)
    }

    private var caption: String {
        let size = days == Self.defaultDays ? "under 1 MB" : "about \(max(1, Int((Double(days) * 0.75).rounded()))) MB"
        return "Vitals and what each process used every quarter hour, \(size) on the server. The History card shows "
            + "the last 48 hours. To ask about any of it, run this on the server, or have an agent run it: "
            + "\(agentPath) history --at 03:00 (or --from 3d --json). "
            + "A shorter time deletes what is older at once."
    }
}

private struct StatusRow: View {
    @ObservedObject var connection: ServerConnection

    var body: some View {
        LabeledContent("Status") {
            HStack(spacing: 6) {
                StateDot(connection: connection)
                Text(StatusController.stateText(connection.state))
                    .lineLimit(2)
            }
        }
    }
}

private struct GeneralSettings: View {
    @ObservedObject var settings: AppSettings

    var body: some View {
        Form {
            Picker("Update the menu bar every", selection: $settings.vitalsInterval) {
                ForEach(AppSettings.intervals, id: \.self) { value in
                    Text(value == 1 ? "second" : "\(Int(value)) seconds").tag(value)
                }
            }
            Text("An open dashboard always updates every second.")
                .font(.caption).foregroundStyle(.secondary)
            Picker("Temperature", selection: $settings.temperatureUnit) {
                ForEach(TemperatureUnit.allCases) { unit in Text(unit.label).tag(unit) }
            }
            Picker("Fleet character", selection: $settings.fleetCharacter) {
                ForEach(Visualizer.allCases) { visual in Text(visual.name).tag(visual) }
            }
            Toggle("Show the busiest server's CPU beside the fleet rex", isOn: $settings.showFleetReadout)
            Picker("Character colour", selection: $settings.rexColor) {
                ForEach(RexColor.allCases) { color in Text(color.label).tag(color) }
            }
            Text("Where a live server's rex starts while it has room. Either way it turns orange past 70% CPU and red at 100%. White follows the menu bar: black on a light one.")
                .font(.caption).foregroundStyle(.secondary)
            Toggle("Animate characters", isOn: $settings.animate)
            Toggle("Open the window when Rex Boing Remote starts", isOn: $settings.openWindowAtLaunch)
            Toggle("Open at login", isOn: Binding(
                get: { settings.launchAtLogin },
                set: { settings.setLaunchAtLogin($0) }))
            // The switch follows what macOS reports, so a refusal snaps it
            // back; this says why, rather than leaving it to look ignored.
            if let problem = settings.launchAtLoginProblem {
                Text(problem).font(.caption).foregroundStyle(.secondary)
            }
            AgentAccess(settings: settings)
            UpdatesSection(settings: settings)
            LabeledContent("Data") {
                Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([Paths.support]) }
            }
            LabeledContent("Version", value: BundledAgent.version)
        }
        .formStyle(.grouped)
    }
}

/// The update check's switch, where it stands, and the one button that fits:
/// download a newer release, or ask again now.
private struct UpdatesSection: View {
    @ObservedObject var settings: AppSettings
    @ObservedObject private var check = UpdateCheck.shared

    var body: some View {
        Section("Updates") {
            Toggle(isOn: $settings.checkForUpdates) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Check for new versions")
                    Text("Once a day the app asks GitHub for its latest release, carrying nothing about this Mac or "
                         + "your servers, and says so here, over the servers and in the rex's right-click menu when a newer one is out.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            HStack(alignment: .firstTextBaseline) {
                Text(message)
                    .font(.caption)
                    .foregroundStyle(isAvailable ? .primary : .secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                if isAvailable {
                    Button("Download…") { check.openReleasePage() }
                        .controlSize(.small)
                } else {
                    Button("Check Now") { check.checkNow() }
                        .controlSize(.small)
                        .disabled(!settings.checkForUpdates || Demo.isActive || check.status == .checking)
                }
            }
        }
    }

    private var isAvailable: Bool { settings.checkForUpdates && check.available != nil }

    private var message: String {
        if Demo.isActive { return "Demo mode never checks." }
        guard settings.checkForUpdates else { return "Off: the app connects only to your servers." }
        let current = check.currentVersion
        if let release = check.available {
            return "Rex Boing Remote \(release.version) is available. You have \(current)."
        }
        switch check.status {
        case .off, .idle: return "Not checked yet."
        case .checking: return "Checking…"
        case .failed(let reason): return "Couldn't check: \(reason). It tries again within the hour."
        case .checked:
            guard let date = check.lastChecked else { return "\(current) is the newest version." }
            let when = RelativeDateTimeFormatter().localizedString(for: date, relativeTo: Date())
            return "\(current) is the newest version. Checked \(when)."
        }
    }
}

/// The MCP server's switch, and the commands that register it with an agent,
/// built from this copy's own executable.
private struct AgentAccess: View {
    @ObservedObject var settings: AppSettings
    @State private var copied: String?

    var body: some View {
        Section("AI agents") {
            Toggle(isOn: $settings.mcpEnabled) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Let AI agents read your servers' readings")
                    Text("Agents you add Rex Boing Remote to, such as Claude Code, Codex, Antigravity or Claude Desktop, can ask what your "
                         + "servers report now and what they did over the last 48 hours; they can read, never change anything.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            ForEach(MCPBridge.registrationCommands(), id: \.client) { entry in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("Add to \(entry.client)")
                        Spacer()
                        Button(copied == entry.client ? "Copied" : "Copy") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(entry.command, forType: .string)
                            copied = entry.client
                        }
                        .controlSize(.small)
                    }
                    Text(entry.command)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            ConfigFileEntry(host: .antigravity, server: MCPBridge.antigravityServer())
            ConfigFileEntry(host: .claudeDesktop, server: MCPBridge.antigravityServer())
        }
    }
}

/// The entry for an agent that has no command to add a server with, only a
/// file it reads when it starts: Antigravity and Claude Desktop. The entry is
/// shown to copy, and Add puts it in that agent's file for the person,
/// keeping everything else there. The file is only read to show where it
/// stands, and written only by that button.
private struct ConfigFileEntry: View {
    /// One such agent: its name, its file, and where it lists its servers.
    struct Host {
        var name: String
        var displayPath: String
        var fileURL: URL
        var listedUnder: String

        static var antigravity: Host {
            Host(name: "Antigravity", displayPath: AntigravityConfig.displayPath,
                 fileURL: AntigravityConfig.fileURL, listedUnder: "Plugins › Installed › MCP Servers")
        }

        static var claudeDesktop: Host {
            Host(name: "Claude Desktop", displayPath: ClaudeDesktopConfig.displayPath,
                 fileURL: ClaudeDesktopConfig.fileURL, listedUnder: "Settings › Developer")
        }
    }

    let host: Host
    let server: AntigravityConfig.Server
    @State private var state: AntigravityConfig.State = .missing
    @State private var lastAction: Action?

    private enum Action: Equatable {
        case copied
        case added
        case failed(String)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("Add to \(host.name)")
                Spacer()
                Button(addTitle) { add() }
                    .controlSize(.small)
                    .disabled(!canAdd)
                Button(lastAction == .copied ? "Copied" : "Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(server.snippet, forType: .string)
                    lastAction = .copied
                }
                .controlSize(.small)
            }
            Text(server.snippet)
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Text(message)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .onAppear(perform: refresh)
        // The file may have been changed elsewhere meanwhile: by the agent
        // itself, or by hand.
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            refresh()
        }
    }

    private var path: String { host.displayPath }
    private var restart: String {
        "\(host.name) reads the file only when it starts, so restart it; the server then shows under \(host.listedUnder)."
    }

    private var addTitle: String {
        switch state {
        case .added: return "Added"
        case .elsewhere: return "Update"
        case .missing, .unreadable: return "Add"
        }
    }

    private var canAdd: Bool {
        switch state {
        case .missing, .elsewhere: return true
        case .added, .unreadable: return false
        }
    }

    private var message: String {
        if case .failed(let reason) = lastAction {
            return "Couldn't write \(path): \(reason). Copy the entry and paste it in yourself."
        }
        switch state {
        case .unreadable(let failure):
            return "\(path) \(failure), so Rex Boing Remote leaves it as it is. Copy the entry and paste it in yourself."
        case .added:
            return lastAction == .added
                ? "Added to \(path). Restart \(host.name) to pick it up; it then shows under \(host.listedUnder)."
                : "Already in \(path). If \(host.name) doesn't list \(server.name) under \(host.listedUnder), restart it."
        case _ where lastAction == .copied:
            return "Copied. Paste it into \(path), inside mcpServers if other servers are there. \(restart)"
        case .elsewhere(let command):
            return "\(path) has \(server.name) running \(command). Update points it at this copy and keeps everything else in the file."
        case .missing:
            return "\(host.name) has no command for this. Add puts the entry in \(path) and keeps everything else there; or copy it in yourself. \(restart)"
        }
    }

    private func refresh() {
        state = AntigravityConfig.state(of: server, at: host.fileURL)
    }

    private func add() {
        do {
            try AntigravityConfig.add(server, at: host.fileURL)
            lastAction = .added
        } catch {
            lastAction = .failed("\(error)")
        }
        refresh()
    }
}
