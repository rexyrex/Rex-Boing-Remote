import AppKit
import QuartzCore
import RexBoingKit

/// Transient art lives above the character, never above the number. The
/// one-shot clips are rendered only on an actual change of connection.
/// A sleeping server costs no display-link callbacks, even during a retry.
@MainActor
enum ConnectionPose {
    enum State { case live, connecting, offline }

    static let key = "connectionPose"

    /// The same sleep silhouette at menu-bar and window sizes. Coordinates
    /// are in points, y-up, with the feet resting on the runner's ground.
    nonisolated static func draw(in cg: CGContext, ink: CGColor, awake: CGFloat, spring: CGFloat) {
        cg.saveGState()
        defer { cg.restoreGState() }
        cg.setFillColor(ink)
        cg.setStrokeColor(ink)
        cg.setLineCap(.round)
        cg.setLineJoin(.round)
        func oval(_ x: CGFloat, _ y: CGFloat, _ rx: CGFloat, _ ry: CGFloat) {
            cg.fillEllipse(in: CGRect(x: x - rx, y: y - ry, width: 2 * rx, height: 2 * ry))
        }
        func line(_ points: [CGPoint], _ width: CGFloat) {
            cg.setLineWidth(width)
            cg.addLines(between: points)
            cg.strokePath()
        }
        let x = 15.5 + awake, y = 6.2 + 4.2 * awake + 1.15 * spring
        let tip = 4.3 + 8 * awake + 2 * spring
        cg.move(to: CGPoint(x: x - 2, y: y - 1.8))
        cg.addCurve(to: CGPoint(x: 2.5, y: tip),
                    control1: CGPoint(x: 8, y: y - 1.8), control2: CGPoint(x: 5, y: tip - 0.6))
        cg.addCurve(to: CGPoint(x: x - 2, y: y + 1.4),
                    control1: CGPoint(x: 5, y: tip + 0.5), control2: CGPoint(x: 8, y: y + 0.6))
        cg.fillPath()
        for side in [-1.0, 1.0] as [CGFloat] {
            let ankle = x + side * (3.5 + 0.6 * awake)
            line([CGPoint(x: x + side * 1.4, y: y), CGPoint(x: ankle + 1, y: y - 2),
                  CGPoint(x: ankle, y: 3.7), CGPoint(x: ankle + 1.4, y: 3.7)], 1.75)
        }
        oval(x, y, 6.25 - awake, 3.1 + 0.46 * awake)
        let hx = 22.4 - 0.6 * awake, hy = 6.85 + 7.85 * awake + 1.65 * spring
        line([CGPoint(x: x + 2.4, y: y), CGPoint(x: hx - 1, y: hy)], 4.6)
        oval(hx, hy, 3.95, 3.16)
        cg.move(to: CGPoint(x: hx, y: hy + 2.1))
        cg.addLine(to: CGPoint(x: hx + 4.9, y: hy + 1.1))
        cg.addLine(to: CGPoint(x: hx + 5.1, y: hy - 1.25))
        cg.addLine(to: CGPoint(x: hx + 4.3, y: hy - 2.2))
        cg.addLine(to: CGPoint(x: hx, y: hy - 2.2))
        cg.fillPath()
        cg.setBlendMode(.clear)
        if awake < 0.45 {
            line([CGPoint(x: hx - 0.7, y: hy + 0.7), CGPoint(x: hx + 0.37, y: hy + 0.25),
                  CGPoint(x: hx + 1.38, y: hy + 0.7)], 0.78)
        } else {
            oval(hx + 0.5, hy + 0.55, 0.78, 0.75 + 0.2 * spring)
        }
        oval(hx + 4.04, hy + 0.45, 0.33, 0.34)
    }

    /// At rest the layer holds one still, or nothing for a live host.
    /// The badge beneath it is always authoritative. Only neutral rings
    /// are added during an actual connection attempt.
    static func image(scale: CGFloat, color: NSColor, awake: CGFloat = 0,
                      spring: CGFloat = 0, search: CGFloat? = nil) -> CGImage? {
        let size = Visualizer.canvasSize
        guard let cg = CGContext(data: nil, width: Int(ceil((size.width + SignalBadge.width) * scale)),
                                 height: Int(ceil(size.height * scale)), bitsPerComponent: 8, bytesPerRow: 0,
                                 space: CGColorSpaceCreateDeviceRGB(),
                                 bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return nil }
        cg.scaleBy(x: scale, y: scale)
        draw(in: cg, ink: color.cgColor, awake: awake, spring: spring)
        if let search {
            let dot = CGPoint(x: size.width + 1.3, y: size.height / 2 + 0.6)
            cg.setLineCap(.round)
            cg.setLineWidth(1.35)
            for (i, radius) in [CGFloat(3), 5.2].enumerated() {
                let progress = max(0, min(1, (search - CGFloat(i) * 0.31) / 0.69))
                cg.setStrokeColor(color.withAlphaComponent(sin(.pi * progress)).cgColor)
                cg.addArc(center: dot, radius: radius, startAngle: .pi * 0.04, endAngle: .pi * 0.46, clockwise: false)
                cg.strokePath()
            }
        }
        return cg.makeImage()
    }

    static func transition(from old: State, to state: State, layer: CALayer,
                           visual: CALayer, neutral: NSColor, liveInk: NSColor) {
        let waking = state == .live, settling = old == .live
        let duration = state == .connecting ? 0.96 : 0.36
        let count = state == .connecting ? 24 : 10
        let frames: [CGImage] = (0...count).compactMap { i in
            let t = CGFloat(i) / CGFloat(count)
            let u = min(1, t * (state == .connecting ? 3 : 1))
            let eased = u * u * (3 - 2 * u)
            let awake = waking ? eased : (settling ? 1 - eased : 0)
            let spring = waking ? sin(.pi * u) : (settling ? -0.42 * sin(.pi * u) : 0)
            return image(scale: layer.contentsScale, color: waking ? liveInk : neutral,
                         awake: awake, spring: spring, search: state == .connecting ? t : nil)
        }
        guard frames.count == count + 1 else { return }
        let art = CAKeyframeAnimation(keyPath: "contents")
        art.calculationMode = .discrete
        art.values = frames
        art.duration = duration
        layer.add(art, forKey: key)
        if waking {
            // Hand back to the user's selected character at the top of the spring.
            for (target, show) in [(layer, false), (visual, true)] {
                let fade = CAKeyframeAnimation(keyPath: "opacity")
                let ink = visual.opacity
                fade.values = show ? [0, 0, ink] : [ink, ink, 0]
                fade.keyTimes = [0, 0.76, 1]
                fade.duration = duration
                target.add(fade, forKey: "wake")
            }
        }
    }
}
