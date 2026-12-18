// Mordred's install progress window (macOS). scripts/install-standalone.sh compiles and starts it
// (start_progress_window) and writes the status file it shows (progress_write_file). Every word on
// screen comes from that file, already in the Mac's language: there is no text of its own here.
// It only reads the file and checks that the installer still runs; it cannot affect the install.
// Usage: "Mordred Installer" STATUS_FILE
import AppKit

/// The status file (install-standalone.sh, progress_write_file). Unknown keys are ignored.
struct Status: Decodable {
    var state = "running"  // running | done | failed
    var pid: Int32 = 0  // the installer; the window quits when it is gone
    var started: Double = 0  // seconds since 1970
    var permille: Double = 0  // overall progress, 0...1000
    var step_line = ""
    var detail = ""
    var log = ""
    var title = ""
    var note = ""
    var elapsed = ""  // "Elapsed: {time}"
    var show_log = ""
    var close = ""

    private enum CodingKeys: String, CodingKey {
        case state, pid, started, permille, step_line, detail, log, title, note, elapsed, show_log, close
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        state = try c.decodeIfPresent(String.self, forKey: .state) ?? state
        pid = try c.decodeIfPresent(Int32.self, forKey: .pid) ?? pid
        started = try c.decodeIfPresent(Double.self, forKey: .started) ?? started
        permille = try c.decodeIfPresent(Double.self, forKey: .permille) ?? permille
        step_line = try c.decodeIfPresent(String.self, forKey: .step_line) ?? step_line
        detail = try c.decodeIfPresent(String.self, forKey: .detail) ?? detail
        log = try c.decodeIfPresent(String.self, forKey: .log) ?? log
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? title
        note = try c.decodeIfPresent(String.self, forKey: .note) ?? note
        elapsed = try c.decodeIfPresent(String.self, forKey: .elapsed) ?? elapsed
        show_log = try c.decodeIfPresent(String.self, forKey: .show_log) ?? show_log
        close = try c.decodeIfPresent(String.self, forKey: .close) ?? close
    }
}

func label(_ size: CGFloat, weight: NSFont.Weight = .regular, color: NSColor = .labelColor, wraps: Bool = false)
    -> NSTextField
{
    let field = wraps ? NSTextField(wrappingLabelWithString: "") : NSTextField(labelWithString: "")
    field.font = .systemFont(ofSize: size, weight: weight)
    field.textColor = color
    field.lineBreakMode = wraps ? .byWordWrapping : .byTruncatingTail
    field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
    return field
}

final class ProgressController: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private let statusURL: URL
    private var status = Status()
    private var window: NSWindow!
    private let headline = label(15, weight: .semibold)
    private let stepLine = label(13)
    private let bar = NSProgressIndicator()
    private let detail = label(11, color: .secondaryLabelColor)
    private let elapsed = label(11, color: .secondaryLabelColor)
    private let note = label(11, color: .secondaryLabelColor, wraps: true)
    private let logButton = NSButton(title: "", target: nil, action: nil)
    private var finishing = false
    private let clock: DateComponentsFormatter = {
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = [.hour, .minute, .second]
        formatter.unitsStyle = .positional
        formatter.zeroFormattingBehavior = .dropLeading
        return formatter
    }()

    init(statusURL: URL) {
        self.statusURL = statusURL
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        guard let first = read(), first.state == "running", !installerGone(first) else {
            NSApp.terminate(nil)  // nothing to show: no status yet, or the install is already over
            return
        }
        status = first
        buildMenu()
        buildWindow()
        show()  // the texts first: the window's height depends on them
        placeWindow()
        let timer = Timer(timeInterval: 0.5, target: self, selector: #selector(tick), userInfo: nil, repeats: true)
        RunLoop.main.add(timer, forMode: .common)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    /// The installer is gone without a last word (killed, or the Mac logged out).
    private func installerGone(_ status: Status) -> Bool {
        status.pid > 0 && kill(status.pid, 0) != 0 && errno == ESRCH
    }

    private func read() -> Status? {
        guard let data = try? Data(contentsOf: statusURL) else { return nil }
        return try? JSONDecoder().decode(Status.self, from: data)
    }

    private func buildMenu() {
        let menu = NSMenu()
        let close = NSMenuItem(title: status.close, action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        let quit = NSMenuItem(title: status.close, action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        quit.isHidden = true
        quit.allowsKeyEquivalentWhenHidden = true
        menu.addItem(close)
        menu.addItem(quit)
        let item = NSMenuItem()
        item.submenu = menu
        let main = NSMenu()
        main.addItem(item)
        NSApp.mainMenu = main
    }

    private func buildWindow() {
        bar.style = .bar
        bar.isIndeterminate = false
        bar.minValue = 0
        bar.maxValue = 1000
        logButton.bezelStyle = .rounded
        logButton.target = self
        logButton.action = #selector(showLog)
        elapsed.font = .monospacedDigitSystemFont(ofSize: 11, weight: .regular)
        elapsed.setContentCompressionResistancePriority(.required, for: .horizontal)
        elapsed.setContentHuggingPriority(.required, for: .horizontal)

        let detailRow = NSStackView(views: [detail, NSView(), elapsed])
        detailRow.orientation = .horizontal
        let buttonRow = NSStackView(views: [NSView(), logButton])
        buttonRow.orientation = .horizontal
        let stack = NSStackView(views: [headline, stepLine, bar, detailRow, note, buttonRow])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        stack.setCustomSpacing(14, after: detailRow)
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)
        stack.translatesAutoresizingMaskIntoConstraints = false
        for row in [bar, detailRow, note, buttonRow] as [NSView] {
            row.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -40).isActive = true
        }
        note.preferredMaxLayoutWidth = 420

        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 10),
            styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.delegate = self
        let content = NSView()
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            stack.topAnchor.constraint(equalTo: content.topAnchor),
            stack.bottomAnchor.constraint(equalTo: content.bottomAnchor),
            content.widthAnchor.constraint(equalToConstant: 460),
        ])
        window.contentView = content
    }

    /// Size the window to its texts and put it in a top corner of the screen.
    private func placeWindow() {
        window.layoutIfNeeded()
        if let content = window.contentView { window.setContentSize(content.fittingSize) }
        if let screen = NSScreen.main {
            // A top corner: the installer's dialogs and the Touch ID window open in the middle.
            let visible = screen.visibleFrame
            let size = window.frame.size
            let right = NSApp.userInterfaceLayoutDirection == .rightToLeft
            let x = right ? visible.minX + 24 : visible.maxX - size.width - 24
            window.setFrameOrigin(NSPoint(x: x, y: visible.maxY - size.height - 24))
        }
        window.orderFrontRegardless()
        window.makeKey()
    }

    /// Put the status on screen. Texts change only with the status; the clock changes every tick.
    private func show() {
        window.title = status.title
        headline.stringValue = status.title
        if stepLine.stringValue != status.step_line {
            stepLine.stringValue = status.step_line
            NSAccessibility.post(
                element: window as Any, notification: .announcementRequested,
                userInfo: [.announcement: status.step_line, .priority: NSAccessibilityPriorityLevel.medium.rawValue])
        }
        bar.doubleValue = max(bar.doubleValue, min(status.permille, 1000))  // never backward
        bar.setAccessibilityLabel(status.title)
        bar.setAccessibilityValueDescription(status.step_line)
        detail.stringValue = status.detail
        note.stringValue = status.note
        logButton.title = status.show_log
        logButton.isHidden = status.log.isEmpty || status.show_log.isEmpty
        let seconds = max(0, Date().timeIntervalSince1970 - status.started)
        let time = status.started > 0 ? (clock.string(from: seconds) ?? "") : ""
        elapsed.stringValue = time.isEmpty ? "" : status.elapsed.replacingOccurrences(of: "{time}", with: time)
    }

    @objc private func tick() {
        if finishing { return }
        if let next = read() { status = next }  // a file that cannot be read keeps the last status
        show()
        switch status.state {
        case "done":
            finishing = true  // show the full bar for a moment; the installer's own dialog says the rest
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { NSApp.terminate(nil) }
        case "failed":
            NSApp.terminate(nil)  // the installer's dialog says why, and opens the log
        default:
            if installerGone(status) { NSApp.terminate(nil) }
        }
    }

    @objc private func showLog() {
        guard !status.log.isEmpty else { return }
        let log = URL(fileURLWithPath: status.log)
        guard let console = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Console") else {
            NSWorkspace.shared.open(log)
            return
        }
        NSWorkspace.shared.open([log], withApplicationAt: console, configuration: NSWorkspace.OpenConfiguration())
    }
}

guard CommandLine.arguments.count >= 2 else {
    FileHandle.standardError.write(Data("usage: Mordred Installer STATUS_FILE\n".utf8))
    exit(64)
}
let controller = ProgressController(statusURL: URL(fileURLWithPath: CommandLine.arguments[1]))
let app = NSApplication.shared
app.setActivationPolicy(.regular)
if let icon = NSImage(systemSymbolName: "arrow.down.circle.fill", accessibilityDescription: nil) {
    app.applicationIconImage = icon
}
app.delegate = controller
app.run()
