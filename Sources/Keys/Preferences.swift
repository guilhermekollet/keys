import AppKit

/// The app's settings, in UserDefaults. None of them is secret.
enum Preferences {
    static let unlockMinutesKey = "unlockMinutes"
    static let lockMinutesKey = "lockAfterMinutes"
    static let lockOnSleepKey = "lockOnSleep"
    static let clipboardSecondsKey = "clipboardSeconds"
    /// When the last backup was exported, to remind the person how old it is.
    static let lastBackupKey = "lastBackupAt"
    static let appearanceKey = "appearance"
    /// Whether an access's password shows while the pointer is over it (on by default, as in Passwords).
    static let revealOnHoverKey = "revealPasswordOnHover"
    /// Whether passwords are checked against public breaches. On unless turned off: only a
    /// five-character prefix of each password's hash leaves the Mac (see BreachCheck).
    static let checkBreachesKey = "checkBreaches"
    static var checkBreaches: Bool { UserDefaults.standard.object(forKey: checkBreachesKey) as? Bool ?? true }

    /// Whether an access gets its site's icon by itself when its address is typed. On unless turned
    /// off: only the site is asked, and only for its front page (see SiteIcon).
    static let siteIconsKey = "siteIcons"
    static var siteIcons: Bool { UserDefaults.standard.object(forKey: siteIconsKey) as? Bool ?? true }

    /// Whether the key shows in the menu bar. On unless turned off in Settings, or by ⌘-dragging the
    /// icon out of the menu bar, which macOS reports through the same setting.
    static let menuBarIconKey = "showMenuBarIcon"

    /// When the last backup was exported, or nil if none was. It is written as seconds since 2001
    /// (what `@AppStorage` reads as a number); builds before kept a date there, which still counts.
    static func lastBackup(in defaults: UserDefaults = .standard) -> Date? {
        switch defaults.object(forKey: lastBackupKey) {
        case let date as Date: date
        case let seconds as Double where seconds > 0: Date(timeIntervalSinceReferenceDate: seconds)
        default: nil
        }
    }

    static func recordBackup(at date: Date = Date(), in defaults: UserDefaults = .standard) {
        defaults.set(date.timeIntervalSinceReferenceDate, forKey: lastBackupKey)
    }

    /// Light or dark, or whichever the Mac is in.
    enum Appearance: String, CaseIterable, Identifiable {
        case system, light, dark
        var id: Self { self }

        var title: String {
            switch self {
            case .system: localized("Igual ao sistema")
            case .light: localized("Claro")
            case .dark: localized("Escuro")
            }
        }
    }

    static let unlockMinuteChoices = [15, 60, 120, 240, 480]
    static let lockMinuteChoices = [0, 5, 15, 30, 60]
    static let clipboardSecondChoices = [15, 30, 60, 120, 0]

    static func register() {
        UserDefaults.standard.register(defaults: [
            unlockMinutesKey: 120,
            lockMinutesKey: 0,
            lockOnSleepKey: true,
            clipboardSecondsKey: 30,
            appearanceKey: Appearance.system.rawValue,
            // Where the menu bar icon goes the first time, in points from the right edge of the
            // menu bar: close enough to the clock that a notch doesn't hide it on a full menu bar.
            // Once the person ⌘-drags the icon, macOS keeps their place instead.
            "NSStatusItem Preferred Position Item-0": 290,
        ])
    }

    /// Minutes a Touch ID unlock lasts: after that the vault locks and asks again.
    static var unlockMinutes: Int { UserDefaults.standard.integer(forKey: unlockMinutesKey) }
    /// Minutes without using the Mac before the vault locks itself sooner; 0 never does.
    static var lockMinutes: Int { UserDefaults.standard.integer(forKey: lockMinutesKey) }
    static var lockOnSleep: Bool { UserDefaults.standard.bool(forKey: lockOnSleepKey) }
    /// Seconds before a copied secret is cleared from the clipboard; 0 leaves it there.
    static var clipboardSeconds: Int { UserDefaults.standard.integer(forKey: clipboardSecondsKey) }

    static var appearance: Appearance {
        Appearance(rawValue: UserDefaults.standard.string(forKey: appearanceKey) ?? "") ?? .system
    }

    /// Puts every window, the menu bar panel and Settings in the chosen appearance. With the
    /// system's, they follow the Mac as it switches between light and dark.
    @MainActor
    static func applyAppearance() {
        NSApp.appearance = switch appearance {
        case .system: nil
        case .light: NSAppearance(named: .aqua)
        case .dark: NSAppearance(named: .darkAqua)
        }
    }

    /// "15 min", "2 h": a duration of `minutes`, as the settings and the Touch ID prompt say it.
    static func duration(_ minutes: Int) -> String {
        minutes < 60 || minutes % 60 != 0 ? localized("\(minutes) min") : localized("\(minutes / 60) h")
    }
}
