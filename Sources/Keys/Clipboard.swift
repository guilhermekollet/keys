import AppKit

/// Copies values to the clipboard and, for secrets, clears them again after a while.
@MainActor
enum Clipboard {
    /// Marks the copy as concealed and transient, so clipboard managers and Universal Clipboard
    /// leave it out (see nspasteboard.org).
    private static let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
    private static let transient = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")
    private static var clearing: Task<Void, Never>?

    /// A private key's longest stay on the clipboard, whatever the setting says.
    static let localOnlySeconds = 30

    /// `localOnly` keeps the copy off Universal Clipboard and clears it within
    /// `localOnlySeconds` even when the setting says never: for private keys.
    static func copy(_ text: String, secret: Bool, localOnly: Bool = false) {
        let board = NSPasteboard.general
        // Written straight after clearing: `declareTypes` would start the contents over and drop
        // the current-host-only option.
        if localOnly {
            board.prepareForNewContents(with: .currentHostOnly)
        } else {
            board.clearContents()
        }
        board.setString(text, forType: .string)
        if secret {
            board.setString("", forType: concealed)
            board.setString("", forType: transient)
        }
        clearing?.cancel()
        let setting = Preferences.clipboardSeconds
        let seconds = localOnly ? min(setting > 0 ? setting : localOnlySeconds, localOnlySeconds) : setting
        Toaster.shared.copied(clearsAfter: secret && seconds > 0 ? seconds : nil)
        guard secret, seconds > 0 else { return }
        let copied = board.changeCount
        clearing = Task {
            try? await Task.sleep(for: .seconds(seconds))
            guard !Task.isCancelled else { return }
            // Something else copied in the meantime: leave it alone.
            if board.changeCount == copied { board.clearContents() }
        }
    }
}
