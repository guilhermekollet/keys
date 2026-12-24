import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI

/// The locked window, laid out as the system's Passwords app: the app's icon with the Touch ID mark
/// on its corner, what to do, and a button for the password. The sensor is already waiting when it
/// shows: a finger on it opens the vault, with no click and no window of the system's.
struct LockedScreen: View {
    @EnvironmentObject private var vault: Vault
    @State private var touchAvailable = TouchWait.isAvailable

    var body: some View {
        VStack(spacing: 0) {
            icon
            Text(localized("O app Keys está bloqueado"))
                .font(.system(size: 22, weight: .bold))
                .padding(.top, 32)
            Text(touchAvailable ? localized("Use o Touch ID ou digite a senha para continuar.") : localized("Digite a senha para continuar."))
                .font(.system(size: 17))
                .padding(.top, 5)
            PasswordButton()
                .buttonStyle(WidePillStyle())
                .keyboardShortcut(.defaultAction)
                .padding(.top, 20)
            if let problem = vault.problem {
                note(problem).foregroundStyle(.red)
            }
            if vault.hasUnsavedEdits {
                note(localized("As últimas alterações ainda não foram salvas. Deixe o Keys aberto: elas estão criptografadas na memória e ele continua tentando salvar."))
                    .foregroundStyle(.secondary)
            }
        }
        .foregroundStyle(Color(nsColor: .labelColor))
        .multilineTextAlignment(.center)
        .padding(.horizontal, 40)
        .padding(.top, 8)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        // Centered in the whole window, title bar included.
        .ignoresSafeArea()
        .followsTouchID($touchAvailable)
        .onAppear {
            guard !vault.askedOnLaunch else { return }
            vault.askedOnLaunch = true
            // With no sensor to wait at, the system's window comes up by itself, once per launch.
            if !touchAvailable { Task { await vault.unlock() } }
        }
    }

    private var icon: some View {
        // The icon's tile is 824 of its 1024 points: 64 here.
        Image(nsImage: NSApp.applicationIconImage)
            .resizable()
            .frame(width: 79.5, height: 79.5)
            .frame(width: 64, height: 64)
            .accessibilityHidden(true)
            .overlay(alignment: .topLeading) {
                if touchAvailable, !vault.keyAccessFailed {
                    // The sensor waits underneath: the system opens its own window unless its mark is
                    // in ours. What shows is the symbol, as in Passwords, bolder and always there.
                    ZStack {
                        TouchIDSensor(vault: vault, size: .small, isAvailable: $touchAvailable)
                            .fixedSize()
                        Circle().fill(.white)
                        Image(systemName: "touchid")
                            .font(.system(size: 32))
                            .foregroundStyle(Color(nsColor: .systemPink))
                    }
                    .frame(width: 45, height: 45)
                    .accessibilityElement()
                    .accessibilityLabel("Touch ID")
                    .shadow(color: .black.opacity(0.2), radius: 2, y: 1)
                    .offset(x: 36, y: 31.5)
                }
            }
    }

    private func note(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 12))
            .frame(maxWidth: 440)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 14)
    }

    /// The button of the system's locked apps: wide and quiet.
    private struct WidePillStyle: ButtonStyle {
        @Environment(\.isEnabled) private var isEnabled

        func makeBody(configuration: Configuration) -> some View {
            configuration.label
                .font(.system(size: 13))
                .frame(width: 220, height: 28)
                .background(Color.primary.opacity(configuration.isPressed ? 0.16 : 0.08), in: Capsule())
                .contentShape(Capsule())
                .opacity(isEnabled ? 1 : 0.4)
        }
    }
}

/// What opens the vault from the menu bar panel: the same wait, in a line.
struct PanelUnlock: View {
    @EnvironmentObject private var vault: Vault
    @State private var touchAvailable = TouchWait.isAvailable

    var body: some View {
        let waits = touchAvailable && !vault.keyAccessFailed
        VStack(alignment: .leading, spacing: 10) {
            if waits {
                HStack(spacing: 10) {
                    TouchIDSensor(vault: vault, size: .small, isAvailable: $touchAvailable)
                        .fixedSize()
                        .accessibilityHidden(true)
                    Text(localized("Encoste o dedo no Touch ID para destrancar."))
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.muted)
                }
            }
            PasswordButton()
                .buttonStyle(PillButtonStyle(prominent: !waits))
        }
        .followsTouchID($touchAvailable)
    }
}

/// Opens the system's window, which takes the Mac's password.
private struct PasswordButton: View {
    @EnvironmentObject private var vault: Vault

    var body: some View {
        Button(vault.keyAccessFailed ? localized("Tentar de novo") : localized("Usar Senha…")) {
            Task { await vault.unlock() }
        }
        .disabled(vault.isUnlocking)
    }
}

private extension View {
    /// The lid may have opened, or the sensor come back from too many wrong fingers.
    func followsTouchID(_ available: Binding<Bool>) -> some View {
        onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            available.wrappedValue = TouchWait.isAvailable
        }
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
    /// Told when it starts and stops waiting.
    var onChange: (Bool) -> Void = { _ in }

    /// Whether the window showing this is the one in front, taking the keyboard.
    var isInFront = false {
        didSet {
            // Coming to the front again is a new chance after whatever stopped it.
            if isInFront, !oldValue { gaveUp = false }
            refresh()
        }
    }
    private var context: LAContext?
    private var waiting: Task<Void, Never>? {
        didSet { if (waiting == nil) != (oldValue == nil) { onChange(isWaiting) } }
    }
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
        /// The mark for when nothing waits: the system draws its own only while it is asking.
        private let idle: NSImageView
        private var observers: [(center: NotificationCenter, token: NSObjectProtocol)] = []
        private var ended = false

        init(wait: TouchWait, size: NSControl.ControlSize) {
            self.wait = wait
            self.size = size
            mark = LAAuthenticationView(context: LAContext(), controlSize: size)
            let side = mark.fittingSize.height
            let symbol = NSImage(systemSymbolName: "touchid", accessibilityDescription: nil)?
                .withSymbolConfiguration(.init(pointSize: side * 0.82, weight: .regular))
            idle = NSImageView(image: symbol ?? NSImage())
            idle.contentTintColor = .systemPink
            idle.imageScaling = .scaleProportionallyDown
            idle.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
            idle.setContentCompressionResistancePriority(.defaultLow, for: .vertical)
            super.init(frame: .zero)
            place(mark)
            place(idle)
            mark.isHidden = true
            wait.onChange = { [weak self] waiting in
                self?.idle.isHidden = waiting
                self?.mark.isHidden = !waiting
            }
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
