import SwiftUI
import RexBoingKit

/// One row per server: five vitals and whatever needs attention.
struct FleetList: View {
    /// Only for finding each row's connection, which the row watches.
    var fleet: Fleet
    @ObservedObject var store: ServerStore
    @ObservedObject var settings: AppSettings
    var open: (Server.ID) -> Void

    /// What a row takes with the space under it, for the popover's height.
    static let rowHeight: CGFloat = 58

    var body: some View {
        ScrollView {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Text("Server").frame(maxWidth: .infinity, alignment: .leading)
                    ForEach(["CPU", "Memory", "GPU", "Temp", "Power"], id: \.self) { label in
                        Text(label).frame(width: 58, alignment: .leading)
                    }
                }
                .font(.system(size: 9, weight: .semibold))
                .foregroundStyle(.tertiary)
                .textCase(.uppercase)
                // The rows' own insets, and the chevron's room.
                .padding(.leading, 20)
                .padding(.trailing, 34)
                .padding(.top, 10)
                .padding(.bottom, 5)

                ForEach(Array(store.servers.enumerated()), id: \.element.id) { index, server in
                    if let connection = fleet.connection(server.id) {
                        FleetRow(server: server, connection: connection, settings: settings)
                            .contentShape(Rectangle())
                            .onTapGesture { open(server.id) }
                            // A tap gesture is invisible to VoiceOver; this is
                            // the press it performs instead.
                            .accessibilityHint("Opens this server's dashboard")
                            .accessibilityAction { open(server.id) }
                            .padding(.horizontal, 9)
                            .padding(.bottom, 6)
                            .entrance(index)
                    }
                }
            }
            .padding(.bottom, 4)
            .overlayScrollers()
        }
    }
}

private struct FleetRow: View {
    var server: Server
    @ObservedObject var connection: ServerConnection
    @ObservedObject var settings: AppSettings

    @State private var hovering = false
    private var unit: TemperatureUnit { settings.temperatureUnit }

    var body: some View {
        HStack(spacing: 8) {
            HStack(spacing: 8) {
                RemoteCharacter(character: server.character, isLive: isLive, width: 27)
                VStack(alignment: .leading, spacing: 2) {
                    // The name comes first: beside a long one, what needs you
                    // is a symbol rather than a word.
                    ViewThatFits(in: .horizontal) {
                        nameLine(compact: false)
                        nameLine(compact: true)
                    }
                    // The uptime only where there is room for all of it.
                    ViewThatFits(in: .horizontal) {
                        Text((system + uptime).joined(separator: " · "))
                        Text(system.joined(separator: " · "))
                    }
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            if isLive, let snapshot = connection.snapshot {
                Vital(value: Format.percent(snapshot.cpu.total), fraction: snapshot.cpu.total, color: Palette.cpu)
                Vital(value: Format.percent(snapshot.memory.fractionUsed), fraction: snapshot.memory.fractionUsed, color: Palette.memory)
                if snapshot.gpu.available {
                    Vital(value: Format.percent(snapshot.gpu.utilization), fraction: snapshot.gpu.utilization, color: Palette.gpu)
                } else {
                    Vital(value: "—", fraction: 0, color: Palette.gpu)
                }
                let temperature = snapshot.thermal.headlineCelsius
                Vital(
                    value: temperature.map { String(format: "%.0f°", Format.temperatureValue($0, unit: unit)) } ?? "—",
                    fraction: (temperature ?? 0) / 100, color: Palette.thermal)
                let watts = snapshot.power.totalWatts ?? snapshot.power.gpuWatts
                Vital(value: watts.map { Format.watts($0) } ?? "—", fraction: min(1, (watts ?? 0) / 150), color: Palette.power)
            } else {
                HStack(spacing: 8) {
                    ring
                    Text(statusLine)
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                .frame(width: 58 * 5 + 32, alignment: .leading)
            }
            Image(systemName: "chevron.right")
                .font(.system(size: 9, weight: .bold))
                .foregroundStyle(hovering ? AnyShapeStyle(Brand.violet) : AnyShapeStyle(.quaternary))
                .offset(x: hovering ? 1.5 : 0)
                .accessibilityHidden(true)
        }
        .padding(.horizontal, 11)
        .frame(height: FleetList.rowHeight - 6)
        .background(CardGround(
            accent: isLive ? Brand.violet : Color.secondary, corner: Metrics.cardCorner, highlighted: hovering))
        .onHover { hovering = $0 }
        .animation(.easeOut(duration: 0.16), value: hovering)
        .animation(Motion.settling, value: isLive)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
    }

    private var isLive: Bool { connection.state == .live }

    @ViewBuilder private var ring: some View {
        switch connection.state {
        case .waiting(let until, _): RetryRing(phase: .counting(until: until), color: Palette.elevated, size: 13)
        case .connecting: RetryRing(phase: .trying, color: Palette.elevated, size: 13)
        case .attention:
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 11))
                .foregroundStyle(Palette.critical)
        case .live, .idle: EmptyView()
        }
    }

    private func nameLine(compact: Bool) -> some View {
        HStack(spacing: 6) {
            Text(server.name)
                .font(.system(size: 12, weight: .semibold))
                .lineLimit(1)
            StateDot(connection: connection)
            if let flag {
                if compact {
                    Image(systemName: "exclamationmark.circle.fill")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(flag.color)
                        .help(flag.text)
                        .accessibilityLabel(flag.text)
                } else {
                    FlagChip(text: flag.text, color: flag.color)
                }
            }
        }
    }

    private var system: [String] {
        guard let host = connection.hello?.host else { return [server.destinationLabel] }
        return [[host.osName, host.osVersion].compactMap({ $0 }).joined(separator: " ").nilIfEmpty].compactMap { $0 }
    }

    private var uptime: [String] {
        guard isLive, let uptime = connection.snapshot?.serverUptime else { return [] }
        return ["up \(Format.duration(uptime))"]
    }

    private var flag: (text: String, color: Color)? {
        if case .attention = connection.state { return ("Needs you", Palette.critical) }
        guard isLive, let snapshot = connection.snapshot else { return nil }
        if snapshot.extras.system?.rebootRequired == true { return ("Reboot", Palette.elevated) }
        if let failed = snapshot.extras.system?.failedServices, !failed.isEmpty {
            return ("\(failed.count) failed", Palette.high)
        }
        if snapshot.memory.pressureLevel == .critical { return ("Memory", Palette.critical) }
        if let fraction = Optional(snapshot.disk.fractionUsed), fraction > 0.92 { return ("Disk full", Palette.high) }
        return nil
    }

    private var statusLine: String {
        switch connection.state {
        case .idle: return "Paused"
        case .connecting: return "Connecting…"
        case .live: return ""
        case .waiting(_, let reason):
            // Under a minute, "Offline 0m" would add nothing to the reason.
            let offline = connection.downSince.map { Date().timeIntervalSince($0) } ?? 0
            return offline < 60 ? reason : reason + " Offline \(Format.duration(offline))."
        case .attention(let issue): return issue.title
        }
    }
}

private struct Vital: View {
    var value: String
    var fraction: Double
    var color: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(value)
                .font(.system(size: 11.5, weight: .medium))
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            MiniBar(fraction: max(0, min(1, fraction)), accent: color, height: 3)
        }
        .frame(width: 58, alignment: .leading)
    }
}

struct FlagChip: View {
    var text: String
    var color: Color

    var body: some View {
        Text(text)
            .font(.system(size: 9, weight: .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(Capsule(style: .continuous).fill(color.opacity(0.14)))
    }
}

extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
