import SwiftUI
import RexBoingKit

/// The popover: the fleet list, or one server's dashboard.
struct PopoverView: View {
    /// Not observed here, or every server's samples would redraw the
    /// dashboard on screen: rows and dashboards watch their own server, and
    /// the header's count the fleet.
    var fleet: Fleet
    @ObservedObject var store: ServerStore
    @ObservedObject var settings: AppSettings
    @ObservedObject var navigation: Navigation
    var actions: PopoverActions
    /// The tallest the content may be: the dashboard uses all of it, the
    /// fleet list only what its rows need.
    var maxHeight: CGFloat = 760
    /// Watched for the band a newer release adds under the header.
    @ObservedObject var updates = UpdateCheck.shared
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var height: CGFloat {
        if navigation.selected != nil { return maxHeight }
        let notice = updates.available == nil ? 0 : UpdateNotice.height
        if store.servers.isEmpty { return min(maxHeight, 380 + notice) }
        // The header, the column titles and the margins, and the rows.
        return min(maxHeight, 86 + CGFloat(store.servers.count) * FleetList.rowHeight + notice)
    }

    var body: some View {
        content
            .animation(reduceMotion ? nil : Motion.passage, value: navigation.selected)
            .frame(width: Metrics.dashboardWidth, height: height, alignment: .top)
            // The popover animates its own size. On the way it is taller or
            // shorter than the content, which keeps to its top.
            .frame(maxHeight: .infinity, alignment: .top)
            .clipped()
    }

    /// A server lies to the right of the list it is opened from: it comes in
    /// from there and goes back there, the list giving way a little.
    private var content: some View {
        ZStack(alignment: .top) {
            if let id = navigation.selected, let server = store.server(id), let connection = fleet.connection(id) {
                ServerDashboard(
                    server: server, connection: connection, settings: settings,
                    back: { navigation.selected = nil },
                    openSettings: actions.openSettings,
                    openWindow: actions.openWindow)
                    .id(id)
                    .transition(.offset(x: 90).combined(with: .opacity))
            } else {
                list
                    .transition(.offset(x: -60).combined(with: .opacity))
            }
        }
    }

    private var list: some View {
        VStack(spacing: 0) {
            header
            Divider().opacity(0.5)
            // A newer release, when there is one; otherwise nothing.
            UpdateNotice()
            if store.servers.isEmpty {
                EmptyFleet(addServer: actions.addServer)
            } else {
                FleetList(fleet: fleet, store: store, settings: settings) { id in
                    navigation.selected = id
                }
            }
        }
    }

    private var header: some View {
        HStack(spacing: 10) {
            FleetMascot(fleet: fleet, settings: settings)
            VStack(alignment: .leading, spacing: 1) {
                RemoteWordmark()
                PopoverSummary(fleet: fleet, total: store.servers.count)
            }
            Spacer(minLength: 4)
            HStack(spacing: 2) {
                Button(action: actions.openWindow) {
                    Image(systemName: "macwindow")
                        .font(.system(size: 12.5))
                }
                .buttonStyle(IconButtonStyle())
                .help("Open in a window")
                .accessibilityLabel("Open in a window")
                Button(action: actions.addServer) {
                    Image(systemName: "plus.circle")
                        .font(.system(size: 13))
                }
                .buttonStyle(IconButtonStyle())
                .help("Add Server")
                .accessibilityLabel("Add Server")
                Button(action: actions.openSettings) {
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

}

/// "3 of 4 servers live", under the name.
private struct PopoverSummary: View {
    @ObservedObject var fleet: Fleet
    var total: Int

    var body: some View {
        Text(summary)
            .font(.system(size: 10))
            .foregroundStyle(.secondary)
    }

    private var summary: String {
        guard total > 0 else { return "No servers yet" }
        let live = fleet.liveCount
        return live == total ? "\(total) server\(total == 1 ? "" : "s"), all live"
            : "\(live) of \(total) servers live"
    }
}

/// The first thing a new user sees: what the app does and the one button
/// that starts it.
struct EmptyFleet: View {
    var addServer: () -> Void

    var body: some View {
        VStack(spacing: 14) {
            Spacer()
            RexMascot(visualizer: .rex, load: 0.15, color: Brand.violet, scale: 2.5)
            Text("Watch your servers from the menu bar")
                .font(.system(size: 15, weight: .semibold))
            Text("Linux, macOS and Windows machines, over the SSH you already use. Nothing to open on your router, nothing running as root.")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 360)
            Button("Add a Server…", action: addServer)
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            Spacer()
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// Remote's violet let into the top of a panel's header: the first thing
/// that says this popover is not Rex Boing's.
struct HeaderWash: View {
    var body: some View {
        LinearGradient(
            colors: [Brand.violet.opacity(0.16), Brand.violet.opacity(0.03)],
            startPoint: .top, endPoint: .bottom)
    }
}

/// A still frame of a character, drawn by the menu bar's own code.
@MainActor
enum CharacterIcon {
    private static var cache: [Visualizer: NSImage] = [:]
    static let sleeping: NSImage = {
        let image = NSImage(size: Visualizer.canvasSize, flipped: false) { _ in
            guard let cg = NSGraphicsContext.current?.cgContext else { return false }
            ConnectionPose.draw(in: cg, ink: NSColor.black.cgColor, awake: 0, spring: 0)
            return true
        }
        image.isTemplate = true
        return image
    }()

    static func image(for visual: Visualizer) -> NSImage {
        if let cached = cache[visual] { return cached }
        let size = Visualizer.canvasSize
        let image = NSImage(size: size, flipped: false) { rect in
            guard let context = NSGraphicsContext.current?.cgContext else { return false }
            visual.draw(in: context, rect: rect, time: Visualizer.restingTime, load: 0.45, color: .black)
            return true
        }
        image.isTemplate = true
        cache[visual] = image
        return image
    }
}
