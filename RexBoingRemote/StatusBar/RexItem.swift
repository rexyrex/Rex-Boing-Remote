import AppKit
import QuartzCore
import RexBoingKit

/// Forwards display-link callbacks through a weak reference, so the link
/// (which retains its target) never keeps an item alive.
@MainActor
private final class DisplayLinkProxy: NSObject {
    weak var item: RexItem?

    @objc func step(_ link: CADisplayLink) {
        item?.step(link)
    }
}

/// The green a live rex rests in, which `LoadInk` carries to orange past 70%
/// load and to red at 100%: green while a server has room, red when it is
/// flat out. The palette's own green on a dark bar, a darker one on a light
/// bar, where the palette's falls under 3:1.
///
/// The same colours as Rex Boing's `LoadInk.rest`, repeated here because the
/// RexBoingKit release this builds against predates it. Switch to that once
/// the package is moved past 1.3.0.
private enum RestInk {
    static let color = NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? onDark : onLight
    }

    private static let onDark = NSColor(Palette.calm)
    private static let onLight = NSColor(srgbRed: 0.11, green: 0.56, blue: 0.28, alpha: 1)
}

/// One menu bar item: an animated rex, Remote's signal mark and an optional
/// readout, drawn with Rex Boing's own renderer so the characters move
/// exactly as they do there.
///
/// The rex's pace follows `load` (0–1), and so does its colour: green at
/// rest, orange and then red as the server works harder. When the server it
/// stands for is offline, `isAsleep` stills it, dims it and drops the colour
/// for the menu bar's own, which is the menu bar's way of saying "not live"
/// without a word of text.
@MainActor
final class RexItem: NSObject {
    let statusItem: NSStatusItem
    var onClick: ((RexItem, NSEvent?) -> Void)?

    var character: Visualizer = .rex { didSet { if oldValue != character { present() } } }
    /// Eased towards frame by frame while the rex moves; a still one is
    /// redrawn for it at once, its colour being all that shows the load.
    var load: Double = 0 { didSet { if oldValue != load, !shouldAnimate { retune() } } }
    var availability: ConnectionPose.State = .live {
        didSet {
            guard oldValue != availability else { return }
            cancelTransition()
            refreshReadout()
            retune()
            guard animate, !reduceMotion, isSeen, let visualLayer else { return }
            if availability == .live { present() }
            if availability != .offline || oldValue == .live {
                ConnectionPose.transition(from: oldValue, to: availability, layer: connectionLayer,
                                          visual: visualLayer, neutral: neutralInk, liveInk: rampedColor)
            }
        }
    }
    private var isAsleep: Bool { availability != .live }
    var animate = true { didSet { if oldValue != animate { retune() } } }
    /// Where a live rex's colour starts: green, or the menu bar's own colour
    /// as it was before the rex turned green.
    var color: RexColor = .green { didSet { if oldValue != color { refreshReadout() } } }
    var readout: ReadoutCell? { didSet { if oldValue != readout { refreshReadout() } } }
    /// Also what VoiceOver reads for the item, which has no text of its
    /// own: the server's name and how it is.
    var toolTip: String? {
        didSet {
            // Set on every sample; giving the button the same text again
            // would only rebuild its tooltip area.
            guard oldValue != toolTip else { return }
            statusItem.button?.toolTip = toolTip
            statusItem.button?.setAccessibilityLabel(toolTip)
        }
    }

    private let canvas = VisualCanvas()
    private var displayLink: CADisplayLink?
    private var rootLayer: CALayer?
    private var visualLayer: CALayer?
    private let connectionLayer = CALayer()
    private var layout = SignalBadge.layout(cells: [])
    private var clock: Double = 0
    private var smoothedLoad: Double = 0
    private var lastFrame: CFTimeInterval = 0
    private var scheduledRate: Double = 0
    private var inkAlpha: Float = 1
    private var neutralInk = NSColor.labelColor
    /// Where the live rex's colour starts: `RestInk`, or the label colour for
    /// White → Red, resolved opaque under the button's appearance.
    private var restInk = NSColor.labelColor { didSet { if oldValue != restInk { rampedInk = nil } } }
    /// The last colour taken from `LoadInk` and the load it was for: past
    /// 70% every frame would otherwise build a new one, for a colour already
    /// on screen.
    private var rampedInk: NSColor?
    private var rampedInkLoad: Double = -1

    // Whether anyone can see the item. While nobody can — the displays
    // asleep, another user's session on screen, or the item itself out of
    // sight (a full-screen app's hidden menu bar, a menu bar manager's
    // overflow) — the rex stands still and the readout is drawn on return,
    // as Rex Boing's own item does.
    private var displaysAwake = true { didSet { if oldValue != displaysAwake { visibilityChanged() } } }
    private var sessionActive = true { didSet { if oldValue != sessionActive { visibilityChanged() } } }
    private var windowVisible = true { didSet { if oldValue != windowVisible { visibilityChanged() } } }
    private var isSeen: Bool { displaysAwake && sessionActive && windowVisible }
    /// A readout that changed while the item was out of sight.
    private var readoutPending = false
    /// Read once and then on change, not three times a frame.
    private var reduceMotion = NSWorkspace.shared.accessibilityDisplayShouldReduceMotion {
        didSet { if oldValue != reduceMotion { retune() } }
    }
    private var observers: [(center: NotificationCenter, token: NSObjectProtocol)] = []

    // The Smooth setting of Rex Boing: up to 30 fps, 18 frames a cycle.
    private let maximumFrameRate: Double = 30
    private let framesPerCycle: Double = 18

    init(autosaveName: String) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusItem.autosaveName = autosaveName
        super.init()
        if let button = statusItem.button {
            button.target = self
            button.action = #selector(clicked)
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
            button.image = nil
            button.imagePosition = .noImage
        }
        refreshReadout()
        startAnimation()
        observe()
    }

    /// Whether the item is somewhere it can be clicked. On a notched Mac a
    /// full menu bar puts the overflow behind the camera housing, left of the
    /// area the screen reports as free to the notch's right.
    var isOnScreen: Bool {
        guard let window = statusItem.button?.window, let screen = window.screen ?? NSScreen.main else {
            return false
        }
        let frame = window.frame
        guard screen.frame.intersects(frame) else { return false }
        if let right = screen.auxiliaryTopRightArea, screen.auxiliaryTopLeftArea != nil {
            return frame.minX >= right.minX - 1
        }
        return true
    }

    func remove() {
        displayLink?.invalidate()
        displayLink = nil
        for observer in observers { observer.center.removeObserver(observer.token) }
        observers = []
        NSStatusBar.system.removeStatusItem(statusItem)
    }

    @objc private func clicked() {
        onClick?(self, NSApp.currentEvent)
    }

    // MARK: - Drawing

    private func refreshReadout() {
        guard let button = statusItem.button else { return }
        let cells = readout.map { [$0] } ?? []
        layout = SignalBadge.layout(cells: cells)
        if statusItem.length != layout.size.width { statusItem.length = layout.size.width }
        guard isSeen else {
            readoutPending = true
            return
        }
        readoutPending = false
        let scale = button.window?.backingScaleFactor ?? NSScreen.main?.backingScaleFactor ?? 2

        var image: CGImage?
        button.effectiveAppearance.performAsCurrentDrawingAppearance {
            let label = NSColor.labelColor.usingColorSpace(.deviceRGB) ?? .labelColor
            neutralInk = label.withAlphaComponent(1)
            restInk = color == .white
                ? neutralInk
                : (RestInk.color.usingColorSpace(.deviceRGB) ?? neutralInk).withAlphaComponent(1)
            inkAlpha = Float(label.alphaComponent) * (isAsleep ? 0.45 : 1)
            image = SignalBadge.compose(
                readouts: StatusBarRenderer.renderReadouts(
                    cells: cells, layout: layout, monochrome: isAsleep, scale: scale),
                layout: layout, ink: label.withAlphaComponent(CGFloat(inkAlpha)), live: !isAsleep, scale: scale)
        }

        button.wantsLayer = true
        let root = rootLayer ?? {
            let layer = CALayer()
            layer.contentsGravity = .center
            layer.autoresizingMask = [.layerWidthSizable, .layerHeightSizable]
            button.layer?.addSublayer(layer)
            rootLayer = layer
            return layer
        }()
        let visual = visualLayer ?? {
            let layer = CALayer()
            layer.delegate = canvas
            layer.autoresizingMask = [.layerMaxXMargin, .layerMinYMargin, .layerMaxYMargin]
            root.addSublayer(layer)
            root.addSublayer(connectionLayer)
            visualLayer = layer
            return layer
        }()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        root.frame = CGRect(origin: .zero, size: layout.size)
        root.contentsScale = scale
        root.contents = image
        visual.frame = layout.visual
        visual.contentsScale = scale
        visual.opacity = isAsleep ? 0 : inkAlpha
        connectionLayer.frame = CGRect(origin: layout.visual.origin, size: CGSize(
            width: layout.visual.width + SignalBadge.width, height: layout.visual.height))
        connectionLayer.contentsScale = scale
        connectionLayer.contents = isAsleep ? ConnectionPose.image(scale: scale, color: neutralInk) : nil
        connectionLayer.opacity = isAsleep ? inkAlpha : 0
        CATransaction.commit()
        // A moving rex is redrawn by its next frame anyway.
        if !shouldAnimate { present() }
    }

    /// Re-resolves colours after the menu bar switched appearance.
    func appearanceChanged() {
        cancelTransition()
        refreshReadout()
    }

    private func cancelTransition() {
        connectionLayer.removeAnimation(forKey: ConnectionPose.key)
        connectionLayer.removeAnimation(forKey: "wake")
        visualLayer?.removeAnimation(forKey: "wake")
    }

    private func present() {
        guard !isAsleep, let visualLayer else { return }
        canvas.visual = character
        canvas.time = shouldAnimate ? clock : Visualizer.restingTime
        canvas.load = smoothedLoad
        canvas.color = rampedColor
        visualLayer.setNeedsDisplay()
    }

    /// `LoadInk`'s colour for the load on screen, in two hundred steps: finer
    /// than the eye tells apart in a field this size, coarse enough that a
    /// steady load builds nothing.
    private var rampedColor: NSColor {
        let quantised = (smoothedLoad * 200).rounded() / 200
        if let rampedInk, quantised == rampedInkLoad { return rampedInk }
        let color = LoadInk.color(forLoad: quantised, neutral: restInk)
        rampedInk = color
        rampedInkLoad = quantised
        return color
    }

    // MARK: - Animation

    private var shouldAnimate: Bool {
        animate && !isAsleep && !reduceMotion && isSeen
    }

    private func startAnimation() {
        guard displayLink == nil, let button = statusItem.button else { return }
        let proxy = DisplayLinkProxy()
        proxy.item = self
        let link = button.displayLink(target: proxy, selector: #selector(DisplayLinkProxy.step(_:)))
        link.add(to: .main, forMode: .common)
        displayLink = link
        retune()
    }

    private var rate: (fps: Double, pace: Double) {
        let desired = character.rate(forLoad: smoothedLoad, speedFactor: 1)
        let floor = max(6, maximumFrameRate / 3)
        let fps = min(maximumFrameRate, max(floor, desired * framesPerCycle))
        return (fps, min(desired, fps / Visualizer.minimumFramesPerCycle))
    }

    private func retune() {
        if !isSeen || !animate || reduceMotion { cancelTransition() }
        guard let link = displayLink else { return }
        guard shouldAnimate else {
            link.isPaused = true
            scheduledRate = 0
            smoothedLoad = load
            // Nobody would see the frame; coming back into view draws one.
            if isSeen { present() }
            return
        }
        if link.isPaused {
            link.isPaused = false
            lastFrame = 0
        }
        let fps = rate.fps
        guard scheduledRate == 0 || abs(fps - scheduledRate) / scheduledRate > 0.2 else { return }
        scheduledRate = fps
        link.preferredFrameRateRange = CAFrameRateRange(
            minimum: Float(max(1, fps * 0.5)), maximum: Float(fps), preferred: Float(fps))
    }

    fileprivate func step(_ link: CADisplayLink) {
        guard shouldAnimate else {
            retune()
            return
        }
        let now = link.timestamp
        let delta = lastFrame == 0 ? 0 : min(0.25, max(0, now - lastFrame))
        lastFrame = now
        if delta > 0 {
            // Eased towards the latest sample over about half a second, so a
            // new reading glides in rather than jolting the pace.
            smoothedLoad += (load - smoothedLoad) * (1 - exp(-delta / 0.6))
            let current = rate
            let deliverable = scheduledRate > 0 ? min(current.fps, scheduledRate) : current.fps
            clock += min(current.pace, deliverable / Visualizer.minimumFramesPerCycle) * delta
        }
        present()
        retune()
    }

    // MARK: - Visibility

    private func observe() {
        let workspace = NSWorkspace.shared.notificationCenter
        observers.append((workspace, workspace.addObserver(
            forName: NSWorkspace.screensDidSleepNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.displaysAwake = false }
        }))
        observers.append((workspace, workspace.addObserver(
            forName: NSWorkspace.screensDidWakeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.displaysAwake = true }
        }))
        observers.append((workspace, workspace.addObserver(
            forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.sessionActive = false }
        }))
        observers.append((workspace, workspace.addObserver(
            forName: NSWorkspace.sessionDidBecomeActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.sessionActive = true
                self?.recheckVisibility()
            }
        }))
        // Reduce Motion can be switched while the app runs.
        observers.append((workspace, workspace.addObserver(
            forName: NSWorkspace.accessibilityDisplayOptionsDidChangeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.reduceMotion = NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
            }
        }))
        // Any window's, not only the one the item has now: a menu bar
        // manager can move the item into a new window. Reading one flag
        // for a notification that comes when windows move is no cost.
        let local = NotificationCenter.default
        observers.append((local, local.addObserver(
            forName: NSWindow.didChangeOcclusionStateNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.recheckVisibility() }
        }))
        recheckVisibility()
    }

    /// Reads whether the item's window is on screen. Called on each update
    /// too, which costs one flag, so an item whose window changed without a
    /// word never stays paused.
    func recheckVisibility() {
        guard let window = statusItem.button?.window else { return }
        windowVisible = window.occlusionState.contains(.visible)
    }

    private func visibilityChanged() {
        if isSeen && readoutPending { refreshReadout() }
        retune()
    }
}

