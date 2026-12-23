import SwiftUI
import RexBoingKit

/// One server, in Rex Boing's cards, plus the cards only a server has.
struct ServerDashboard: View {
    var server: Server
    @ObservedObject var connection: ServerConnection
    @ObservedObject var settings: AppSettings
    var back: () -> Void
    var openSettings: () -> Void
    var openWindow: () -> Void
    /// Full detail from the server for as long as this dashboard exists.
    @StateObject private var viewer: ViewerLease

    init(server: Server, connection: ServerConnection, settings: AppSettings,
         back: @escaping () -> Void, openSettings: @escaping () -> Void,
         openWindow: @escaping () -> Void = {}) {
        self.server = server
        self.connection = connection
        self.settings = settings
        self.back = back
        self.openSettings = openSettings
        self.openWindow = openWindow
        _viewer = StateObject(wrappedValue: connection.addViewer())
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider().opacity(0.5)
            ConnectionBannered(connection: connection) {
                if let snapshot = connection.snapshot {
                    content(snapshot)
                } else {
                    FirstConnection(server: server, connection: connection, animate: settings.animate)
                }
            }
        }
        .onAppear { connection.refreshHistory() }
        .environment(\.machineNoun, server.os == "darwin" ? "Mac" : "machine")
        .environment(\.processControl, ProcessControl(isLocal: false))
    }

    private func content(_ snapshot: Snapshot) -> some View {
        let history = connection.history
        let unit = settings.temperatureUnit
        return ScrollView {
            VStack(spacing: Metrics.sectionSpacing) {
                ServerBanner(server: server, connection: connection)
                    .entrance(0)

                HStack(alignment: .top, spacing: Metrics.sectionSpacing) {
                    CPUCard(snapshot: snapshot, history: history, unit: unit)
                    GPUCard(snapshot: snapshot, history: history, unit: unit)
                }
                .fixedSize(horizontal: false, vertical: true)
                .entrance(1)

                HStack(alignment: .top, spacing: Metrics.sectionSpacing) {
                    MemoryCard(snapshot: snapshot, history: history)
                    ThermalCard(snapshot: snapshot, history: history, unit: unit)
                }
                .fixedSize(horizontal: false, vertical: true)
                .entrance(2)

                HistoryCard(connection: connection, unit: unit, keepsHistory: server.keepHistory ?? false,
                            isWindows: server.isWindows, openSettings: openSettings)
                    .entrance(3)

                Group {
                    if snapshot.extras.pressure != nil || snapshot.extras.system != nil {
                        HStack(alignment: .top, spacing: Metrics.sectionSpacing) {
                            if let pressure = snapshot.extras.pressure {
                                PressureCard(pressure: pressure)
                            }
                            SystemCard(snapshot: snapshot, hello: connection.hello)
                        }
                        .fixedSize(horizontal: false, vertical: true)
                    }

                    if snapshot.extras.gpus.count > 1 || snapshot.extras.gpus.contains(where: { ($0.engines?.count ?? 0) > 2 || $0.celsius != nil || $0.fanPercent != nil }) {
                        GPUDetailCard(gpus: snapshot.extras.gpus, unit: unit)
                    }

                    ProcessesCard(usage: nil, snapshot: snapshot, rowCount: 8)
                    PowerCard(snapshot: snapshot, history: history, unit: unit)

                    HStack(alignment: .top, spacing: Metrics.sectionSpacing) {
                        NetworkCard(snapshot: snapshot, history: history)
                        StorageCard(snapshot: snapshot, history: history)
                    }
                    .fixedSize(horizontal: false, vertical: true)

                    if snapshot.extras.volumes.count > 1 {
                        VolumesCard(volumes: snapshot.extras.volumes)
                    }

                    if !connection.notices.isEmpty {
                        NoticesCard(notices: connection.notices)
                    }
                }
                .entrance(4)
            }
            .padding(11)
            .overlayScrollers()
        }
    }

    private var header: some View {
        HStack(spacing: 10) {
            Button(action: back) {
                Image(systemName: "chevron.left")
                    .font(.system(size: 12, weight: .semibold))
            }
            .buttonStyle(IconButtonStyle())
            .help("All servers")
            .accessibilityLabel("All servers")

            ServerMascot(character: server.character, connection: connection, settings: settings)

            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text(server.name)
                        .font(.system(size: 16, weight: .bold, design: .rounded))
                        .lineLimit(1)
                    StateDot(connection: connection)
                }
                Text(subtitle)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .help(subtitle)
            }
            Spacer(minLength: 4)
            HStack(spacing: 2) {
                Button(action: openWindow) {
                    Image(systemName: "macwindow")
                        .font(.system(size: 12.5))
                }
                .buttonStyle(IconButtonStyle())
                .help("Open in a window")
                .accessibilityLabel("Open in a window")
                Button(action: openSettings) {
                    Image(systemName: "gearshape")
                        .font(.system(size: 12.5))
                }
                .buttonStyle(IconButtonStyle())
                .help("Settings")
                .accessibilityLabel("Settings")
            }
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 10)
        .background(HeaderWash())
    }

    private var subtitle: String { connection.hostLine(for: server) }
}
