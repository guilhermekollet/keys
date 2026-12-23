import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI

/// What opens a locked vault, in the window and in the menu bar panel. With Touch ID, the sensor
/// is already waiting when it shows: a finger on it opens the vault, with no click and no window
/// of the system's. The button is the way to the Mac's password, and all there is on a Mac
/// without the sensor (or with the lid closed).
struct UnlockControls: View {
    @EnvironmentObject private var vault: Vault
    @State private var touchAvailable = TouchWait.isAvailable
    /// The menu bar panel's size, beside the text instead of above it.
    var compact = false

    private var waitsForTouch: Bool { touchAvailable && !vault.keyAccessFailed }

    var body: some View {
        Group {
            if compact {
                VStack(alignment: .leading, spacing: 10) {
                    if waitsForTouch {
                        HStack(spacing: 10) {
                            sensor(.small)
                            hint.font(.system(size: 12))
                        }
                    }
                    button.buttonStyle(PillButtonStyle(prominent: !waitsForTouch))
                }
            } else {
                VStack(spacing: 0) {
                    if waitsForTouch {
                        sensor(.regular)
                        hint
                            .font(.system(size: 13))
                            .padding(.top, 12)
                    }
                    button
                        .buttonStyle(PillButtonStyle(prominent: !waitsForTouch, large: !waitsForTouch))
                        .keyboardShortcut(.defaultAction)
                        .padding(.top, waitsForTouch ? 24 : 0)
                }
            }
        }
        // The lid may have opened, or the sensor come back from too many wrong fingers.
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            touchAvailable = TouchWait.isAvailable
        }
        .onAppear {
            guard !compact, vault.state == .locked, !vault.askedOnLaunch else { return }
            vault.askedOnLaunch = true
            // With no sensor to wait at, the system's window comes up by itself, once per launch.
            if !touchAvailable { Task { await vault.unlock() } }
        }
    }

    private func sensor(_ size: NSControl.ControlSize) -> some View {
        TouchIDSensor(vault: vault, size: size, isAvailable: $touchAvailable)
            .fixedSize()
            .accessibilityElement()
            .accessibilityLabel(Text(localized("Encoste o dedo no Touch ID para destrancar.")))
    }

    private var hint: some View {
        Text(localized("Encoste o dedo no Touch ID para destrancar."))
            .foregroundStyle(Theme.muted)
            .accessibilityHidden(true)
    }

    private var button: some View {
        Button {
            Task { await vault.unlock() }
        } label: {
            if vault.keyAccessFailed {
                Label(localized("Tentar de novo"), systemImage: "arrow.clockwise")
            } else if waitsForTouch {
                Text(localized("Usar a senha do Mac…"))
            } else {
                Label(localized("Destrancar com Touch ID"), systemImage: "touchid")
            }
        }
        .disabled(vault.isUnlocking)
    }
}

/// Keeps the Touch ID sensor waiting for a finger while a locked vault's screen is in front.
///
/// Only then: a sensor left waiting behind other apps would open the vault with a finger meant
/// for them. It stops when the window is no longer the key one, the screen locks or the system's
/// own window is asking, and starts again when that is over.
@MainActor
final class TouchWait {
    typealias Ask = (LAContext) async throws -> Void

    private let vault: Vault
    private let ask: Ask
    /// Told of each context before it asks, to draw it (see TouchIDSensor).
    var onAsk: (LAContext) -> Void = { _ in }
    var onUnavailable: () -> Void = {}

    /// Whether the window showing this is the one in front, taking the keyboard.
    var isInFront = false {
        didSet {
            // Coming to the front again is a new chance after whatever stopped it.
            if isInFront, !oldValue { gaveUp = false }
            refresh()
        }
    }
    private var context: LAContext?
    private var waiting: Task<Void, Never>?
    /// It ended without a finger, by the system or an error: asking again at once could go round
    /// for ever, so it waits for something to change.
    private var gaveUp = false
    var isWaiting: Bool { waiting != nil }

    static var isAvailable: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    init(vault: Vault, ask: @escaping Ask = TouchWait.askSensor) {
        self.vault = vault
        self.ask = ask
    }

    /// Asks for a finger alone. With this policy the system draws in the LAAuthenticationView of
    /// the same context instead of opening its window.
    static func askSensor(_ context: LAContext) async throws {
        try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: localized("destrancar o cofre"))
    }

    /// Starts or stops waiting, as the vault and the window now are.
    func refresh() {
        // The button's own question: once it is over, dismissed say, the sensor waits again.
        if vault.isUnlocking { gaveUp = false }
        guard isInFront, vault.state == .locked, !vault.isUnlocking, !vault.keyAccessFailed, !vault.isSample else { return stop() }
        guard waiting == nil, !gaveUp else { return }
        waiting = Task { [weak self] in await self?.wait() }
    }

    /// Something outside changed (the screen was unlocked): worth another try.
    func tryAgain() {
        gaveUp = false
        refresh()
    }

    func stop() {
        waiting?.cancel()
        waiting = nil
        context?.invalidate()
        context = nil
    }

    private func wait() async {
        while !Task.isCancelled {
            guard vault.checkBeforeTouch() else { return giveUp() }
            let context = LAContext()
            self.context = context
            onAsk(context)
            do {
                try await ask(context)
                // Stopped just as the finger came: the window is no longer in front.
                guard !Task.isCancelled else { return }
                // Let go before the vault changes: `refresh` would invalidate the context in use.
                self.context = nil
                waiting = nil
                await vault.unlock(touch: context)
                return
            } catch {
                guard !Task.isCancelled else { return }
                self.context = nil
                switch (error as? LAError)?.code {
                case .authenticationFailed:
                    // Another finger, or a bad read. The system locks the sensor after five.
                    continue
                case .biometryLockout, .biometryNotAvailable, .biometryNotEnrolled, .biometryDisconnected, .biometryNotPaired:
                    giveUp()
                    return onUnavailable()
                default:
                    return giveUp()
                }
            }
        }
    }

    private func giveUp() {
        guard !Task.isCancelled else { return }
        gaveUp = true
        waiting = nil
    }
}

/// The system's Touch ID mark, drawn inside our window, and the wait behind it.
private struct TouchIDSensor: NSViewRepresentable {
    @ObservedObject var vault: Vault
    let size: NSControl.ControlSize
    @Binding var isAvailable: Bool

    func makeNSView(context: Context) -> SensorView {
        SensorView(wait: TouchWait(vault: vault), size: size)
    }

    func updateNSView(_ view: SensorView, context: Context) {
        view.wait.onUnavailable = { isAvailable = false }
        // Once the vault has published what changed.
        Task { @MainActor [weak view] in view?.refresh() }
    }

    static func dismantleNSView(_ view: SensorView, coordinator: ()) {
        view.end()
    }

    final class SensorView: NSView {
        let wait: TouchWait
        private let size: NSControl.ControlSize
        private var mark: LAAuthenticationView
        private var observers: [(center: NotificationCenter, token: NSObjectProtocol)] = []
        private var ended = false

        init(wait: TouchWait, size: NSControl.ControlSize) {
            self.wait = wait
            self.size = size
            mark = LAAuthenticationView(context: LAContext(), controlSize: size)
            super.init(frame: .zero)
            place(mark)
            // The mark belongs to one context, and a context asks once.
            wait.onAsk = { [weak self] context in
                guard let self else { return }
                mark.removeFromSuperview()
                mark = LAAuthenticationView(context: context, controlSize: self.size)
                place(mark)
            }
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { fatalError() }

        private func place(_ mark: NSView) {
            mark.translatesAutoresizingMaskIntoConstraints = false
            addSubview(mark)
            NSLayoutConstraint.activate([
                mark.leadingAnchor.constraint(equalTo: leadingAnchor),
                mark.trailingAnchor.constraint(equalTo: trailingAnchor),
                mark.topAnchor.constraint(equalTo: topAnchor),
                mark.bottomAnchor.constraint(equalTo: bottomAnchor),
            ])
        }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            stopObserving()
            guard let window, !ended else { return wait.isInFront = false }
            let center = NotificationCenter.default
            for name in [NSWindow.didBecomeKeyNotification, NSWindow.didResignKeyNotification] {
                observe(center, name, object: window) { $0.refresh() }
            }
            // The vault often locks with the screen, while its window stays the key one.
            observe(DistributedNotificationCenter.default(), .init("com.apple.screenIsUnlocked"), object: nil) { view in
                view.refresh()
                view.wait.tryAgain()
            }
            observe(NSWorkspace.shared.notificationCenter, NSWorkspace.screensDidWakeNotification, object: nil) { view in
                view.refresh()
                view.wait.tryAgain()
            }
            refresh()
        }

        func refresh() {
            guard !ended else { return }
            wait.isInFront = window?.isKeyWindow == true && !Self.screenIsLocked
        }

        func end() {
            ended = true
            stopObserving()
            wait.stop()
        }

        private static var screenIsLocked: Bool {
            (CGSessionCopyCurrentDictionary() as? [String: Any])?["CGSSessionScreenIsLocked"] as? Bool ?? false
        }

        private func observe(_ center: NotificationCenter, _ name: Notification.Name, object: Any?, _ act: @escaping @MainActor (SensorView) -> Void) {
            let token = center.addObserver(forName: name, object: object, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { if let self { act(self) } }
            }
            observers.append((center, token))
        }

        private func stopObserving() {
            for observer in observers { observer.center.removeObserver(observer.token) }
            observers = []
        }
    }
}
