import SwiftUI
import AppKit
import QuartzCore
import RexBoingKit

// How a connection is doing, in the few forms the app shows it in: a dot, a
// meter, a banner, and what stands in for a dashboard that has nothing to
// show yet. Every list, header and dashboard uses these, so a server that is
// late or gone looks the same wherever it is seen.
//
// What moves here is moved by Core Animation, like everything in Rex Boing's
// cards that follows a reading (see its Motion.swift), and stands still under
// Reduce Motion.

extension ServerConnection {
    /// The state as it is shown: `state`, and whether a live stream's
    /// readings are overdue.
    enum Standing: Equatable {
        case live, late, connecting, waiting, attention, idle
    }

    var standing: Standing {
        switch state {
        case .live: return lateSince == nil ? .live : .late
        case .connecting: return .connecting
        case .waiting: return .waiting
        case .attention: return .attention
        case .idle: return .idle
        }
    }

    /// The state in a word or three, for beside a dot.
    func standingText(now: Date) -> String {
        switch state {
        case .live:
            guard let lateSince else { return "Live" }
            return "Checking · \(max(0, Int(now.timeIntervalSince(lateSince)))) s"
        case .connecting: return "Connecting…"
        case .waiting(let until, _): return "Retrying in \(max(0, Int(until.timeIntervalSince(now).rounded()))) s"
        case .attention: return "Needs attention"
        case .idle: return "Paused"
        }
    }
}

extension ServerConnection.Standing {
    var color: Color {
        switch self {
        case .live: return Palette.calm
        case .late, .connecting, .waiting: return Palette.elevated
        case .attention: return Palette.critical
        case .idle: return .secondary
        }
    }

    var label: String {
        switch self {
        case .live: return "Live"
        case .late: return "Checking the connection"
        case .connecting: return "Connecting"
        case .waiting: return "Reconnecting"
        case .attention: return "Needs attention"
        case .idle: return "Paused"
        }
    }
}

// MARK: - The dot

/// A ring leaves it with every reading that arrives; while one is being waited
/// for they follow each other without it.
struct StateDot: View {
    @ObservedObject var connection: ServerConnection

    var body: some View {
        let standing = connection.standing
        PulseDot(color: standing.color, size: 7, rhythm: rhythm(standing))
            .accessibilityElement()
            .accessibilityLabel(standing.label)
    }

    private func rhythm(_ standing: ServerConnection.Standing) -> PulseDot.Rhythm {
        switch standing {
        case .live: return .beat(connection.lastSampleAt?.timeIntervalSinceReferenceDate ?? 0)
        case .late, .connecting, .waiting: return .waiting
        case .attention, .idle: return .still
        }
    }
}

// MARK: - The meter

/// How good the link is: the round trip to the agent and back, and bars for
/// it. Nothing for a server that isn't live, or whose agent doesn't answer
/// pings yet.
struct LinkMeter: View {
    @ObservedObject var connection: ServerConnection
    /// With the last few minutes of round trips drawn beside the number.
    var traced = false

    var body: some View {
        if connection.state == .live, let latency = connection.latency {
            let trips = connection.latencies
            HStack(spacing: 5) {
                if traced, trips.count >= 6 {
                    TraceView(
                        values: trips, slots: 30, range: 0...max(0.04, (trips.max() ?? 0) * 1.15),
                        accent: color ?? Brand.violet, look: .tile)
                        .frame(width: 54, height: 18)
                        .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
                        .accessibilityHidden(true)
                }
                Image(systemName: "cellularbars", variableValue: Self.strength(latency))
                    .font(.system(size: 9.5, weight: .semibold))
                    .foregroundStyle(color ?? Brand.violet)
                Text(Self.text(latency))
                    .font(.system(size: 10.5, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(color ?? Color.secondary)
                    .lineLimit(1)
                    .fixedSize()
            }
            .help(Self.explanation(latency, trips))
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Round trip \(Self.text(latency))")
        }
    }

    /// The meter is coloured only when the link is worth a look.
    private var color: Color? {
        guard let latency = connection.latency else { return nil }
        if connection.lateSince != nil { return Palette.elevated }
        return latency < 0.4 ? nil : latency < 1 ? Palette.elevated : Palette.high
    }

    static func strength(_ latency: TimeInterval) -> Double {
        switch latency {
        case ..<0.06: return 1
        case ..<0.15: return 0.75
        case ..<0.4: return 0.5
        default: return 0.25
        }
    }

    static func text(_ latency: TimeInterval) -> String {
        if latency >= 1 { return String(format: "%.1f s", latency) }
        return "\(max(1, Int((latency * 1000).rounded()))) ms"
    }

    private static func explanation(_ latency: TimeInterval, _ trips: [TimeInterval]) -> String {
        var text = "A request takes \(Self.text(latency)) to the agent and back"
        if trips.count > 1, let least = trips.min(), let most = trips.max() {
            text += ", \(Self.text(least)) to \(Self.text(most)) lately"
        }
        return text + "."
    }
}

// MARK: - The ring

/// The time to the next try running out, or a try under way going round.
struct RetryRing: NSViewRepresentable {
    enum Phase: Equatable {
        case counting(until: Date)
        case trying
    }

    var phase: Phase
    var color: Color
    var size: CGFloat = 15

    func makeNSView(context: Context) -> RetryRingNSView { RetryRingNSView() }

    func updateNSView(_ view: RetryRingNSView, context: Context) {
        view.show(phase, color: NSColor(color), still: context.environment.accessibilityReduceMotion)
    }

    func sizeThatFits(_ proposal: ProposedViewSize, nsView: RetryRingNSView, context: Context) -> CGSize? {
        CGSize(width: size, height: size)
    }
}

final class RetryRingNSView: NSView {
    private let track = CAShapeLayer()
    private let arc = CAShapeLayer()
    private var phase: RetryRing.Phase?
    private var color = NSColor.clear
    private var still = false
    /// How long the wait was when it was first seen: a full ring.
    private var whole: TimeInterval = 1
    private var drawn = CGSize.zero

    override init(frame: NSRect) {
        super.init(frame: frame)
        wantsLayer = true
        layerContentsRedrawPolicy = .never
        for shape in [track, arc] {
            shape.fillColor = nil
            shape.lineWidth = 2
            shape.lineCap = .round
            shape.actions = ["strokeEnd": NSNull(), "strokeColor": NSNull(), "path": NSNull(), "transform": NSNull()]
            layer?.addSublayer(shape)
        }
    }

    @available(*, unavailable) required init?(coder: NSCoder) { fatalError() }

    override func hitTest(_ point: NSPoint) -> NSView? { nil }

    func show(_ phase: RetryRing.Phase, color: NSColor, still: Bool) {
        guard phase != self.phase || color != self.color || still != self.still else { return }
        if phase != self.phase, case .counting(let until) = phase { whole = max(1, until.timeIntervalSinceNow) }
        (self.phase, self.color, self.still) = (phase, color, still)
        track.strokeColor = color.withAlphaComponent(0.22).cgColor
        arc.strokeColor = color.cgColor
        run()
    }

    override func layout() {
        super.layout()
        guard bounds.size != drawn, bounds.width > 4 else { return }
        drawn = bounds.size
        let path = CGMutablePath()
        // From the top, clockwise.
        path.addArc(
            center: .zero, radius: min(bounds.width, bounds.height) / 2 - 1.5,
            startAngle: .pi / 2, endAngle: .pi / 2 - 2 * .pi, clockwise: true)
        for shape in [track, arc] {
            shape.path = path
            shape.position = CGPoint(x: bounds.midX, y: bounds.midY)
        }
        run()
    }

    /// A layer loses its animations when it leaves its window.
    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window != nil { run() }
    }

    private func run() {
        arc.removeAllAnimations()
        guard drawn != .zero, let phase else { return }
        switch phase {
        case .counting(let until):
            let left = max(0, until.timeIntervalSinceNow)
            arc.strokeEnd = still ? 1 : 0
            guard !still, left > 0 else { return }
            let empty = CABasicAnimation(keyPath: "strokeEnd")
            empty.fromValue = min(1, left / whole)
            empty.toValue = 0
            empty.duration = left
            empty.preferredFrameRateRange = CAFrameRateRange(minimum: 8, maximum: 15, preferred: 15)
            arc.add(empty, forKey: "countdown")
        case .trying:
            arc.strokeEnd = 0.28
            guard !still else { return }
            let turn = CABasicAnimation(keyPath: "transform.rotation.z")
            turn.fromValue = 0
            turn.toValue = -2 * Double.pi
            turn.duration = 0.9
            turn.repeatCount = .infinity
            turn.preferredFrameRateRange = CAFrameRateRange(minimum: 24, maximum: 60, preferred: 30)
            arc.add(turn, forKey: "turn")
        }
    }
}

// MARK: - The banner

/// Shown above the cards while the stream is down: what happened, when the
/// next try is, and the one button that helps.
struct ConnectionBanner: View {
    @ObservedObject var connection: ServerConnection
    var issue: String

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            mark
                .frame(width: 18, height: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(issue).font(.system(size: 11, weight: .semibold))
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    Text(detail(now: context.date))
                        .font(.system(size: 10.5))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 6)
            Button("Retry Now") { connection.retryNow() }
                .controlSize(.small)
                .disabled(connection.state == .connecting)
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 9)
        .background(tint.opacity(0.10))
        .overlay(alignment: .bottom) { tint.opacity(0.25).frame(height: 1) }
        .animation(Motion.settling, value: connection.standing)
    }

    @ViewBuilder private var mark: some View {
        switch connection.state {
        case .waiting(let until, _): RetryRing(phase: .counting(until: until), color: tint)
        case .connecting: RetryRing(phase: .trying, color: tint)
        default:
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 13))
                .foregroundStyle(tint)
        }
    }

    private var tint: Color {
        if case .attention = connection.state { return Palette.critical }
        return Palette.elevated
    }

    private func detail(now: Date) -> String {
        var text = ""
        switch connection.state {
        case .waiting(let until, _):
            text = "Retrying in \(max(0, Int(until.timeIntervalSince(now).rounded()))) s."
        case .attention(let issue):
            text = issue.explanation(for: connection.server)
        case .connecting:
            text = "Connecting…"
        default:
            break
        }
        if let last = connection.lastSampleAt {
            text += " Last reading \(Format.duration(now.timeIntervalSince(last))) ago."
        }
        return text
    }
}

/// Puts the banner over `content` while there is something to say, and lets
/// readings that are no longer arriving fade back.
struct ConnectionBannered<Content: View>: View {
    @ObservedObject var connection: ServerConnection
    @ViewBuilder var content: Content

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let issue = connection.issueTitle
        VStack(spacing: 0) {
            if let issue {
                ConnectionBanner(connection: connection, issue: issue)
                    .transition(reduceMotion ? .opacity : .move(edge: .top).combined(with: .opacity))
            }
            content
                .opacity(issue == nil ? 1 : 0.55)
        }
        .animation(Motion.settling, value: issue == nil)
        .clipped()
    }
}

// MARK: - Before the first reading

/// In place of a dashboard that has nothing to show yet: the server's
/// character on its way, or asleep, and what it is waiting for.
struct FirstConnection: View {
    var server: Server
    @ObservedObject var connection: ServerConnection
    var animate: Bool

    var body: some View {
        VStack(spacing: 14) {
            if isTrying {
                RexMascot(
                    visualizer: server.character, load: 0.2, animated: animate, color: Brand.violet, scale: 2.4)
            } else {
                RemoteCharacter(
                    character: server.character, isLive: false, width: Visualizer.canvasSize.width * 2.4)
            }
            HStack(spacing: 8) {
                if isTrying { RetryRing(phase: .trying, color: Brand.violet, size: 13) }
                Text(text)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: 420)
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .animation(Motion.settling, value: isTrying)
    }

    private var isTrying: Bool { connection.state == .connecting || connection.state == .live }

    /// The banner above says what is wrong; saying it twice helps nobody.
    private var text: String {
        switch connection.state {
        case .waiting: return "Nothing from \(server.name) yet. Its dashboard opens as soon as it answers."
        case .attention: return "\(server.name)'s dashboard opens once this is sorted out."
        default: return connection.waitingText(for: server)
        }
    }
}
