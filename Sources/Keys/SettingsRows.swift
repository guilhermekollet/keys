import SwiftUI

/// Settings that belong together: a quiet title, a card with a hairline between its rows, and an
/// optional note under it.
struct SettingsGroup<Content: View>: View {
    let title: String?
    let note: String?
    @ViewBuilder let content: Content

    init(_ title: String? = nil, note: String? = nil, @ViewBuilder content: () -> Content) {
        self.title = title
        self.note = note
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            if let title {
                Text(title)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Theme.muted)
                    .padding(.horizontal, SettingsRowMetrics.inset)
                    .accessibilityAddTraits(.isHeader)
            }
            VStack(spacing: 0) {
                Group(subviews: content) { rows in
                    ForEach(rows) { row in
                        if row.id != rows.first?.id { RowDivider() }
                        row
                    }
                }
            }
            .padding(.horizontal, SettingsRowMetrics.inset)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.surface, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            if let note { SettingsNote(note) }
        }
    }
}

enum SettingsRowMetrics {
    /// From a card's edge to its text, which the titles and notes outside it line up with.
    static let inset: CGFloat = 12
    /// Every menu's width, so their edges line up down the card.
    static let menuWidth: CGFloat = 96
}

/// Small print under a card.
struct SettingsNote: View {
    let text: String

    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text)
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.muted)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, SettingsRowMetrics.inset)
    }
}

/// One setting: its name and what it does on the left, its control against the right edge.
struct SettingsRow<Control: View>: View {
    let title: String
    let detail: String?
    var monospacedDetail = false
    @ViewBuilder let control: Control

    init(_ title: String, detail: String? = nil, monospacedDetail: Bool = false, @ViewBuilder control: () -> Control) {
        self.title = title
        self.detail = detail
        self.monospacedDetail = monospacedDetail
        self.control = control()
    }

    var body: some View {
        HStack(spacing: 20) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 13))
                if let detail {
                    Text(detail)
                        .font(.system(size: monospacedDetail ? 11 : 11.5, design: monospacedDetail ? .monospaced : .default))
                        .foregroundStyle(Theme.muted)
                        .textSelection(.enabled)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            control
                .buttonStyle(PillButtonStyle(prominent: false))
                .fixedSize()
        }
        .frame(minHeight: 26)
        .padding(.vertical, 9)
    }
}

/// A setting that is on or off.
struct SettingsSwitch: View {
    let title: String
    let detail: String?
    @Binding var isOn: Bool

    init(_ title: String, detail: String? = nil, isOn: Binding<Bool>) {
        self.title = title
        self.detail = detail
        _isOn = isOn
    }

    var body: some View {
        SettingsRow(title, detail: detail) {
            Toggle(title, isOn: $isOn).toggleStyle(.contrast).accessibilityLabel(title)
        }
    }
}

/// A setting picked from a short list.
struct SettingsMenu<Value: Hashable>: View {
    let title: String
    let detail: String?
    @Binding var selection: Value
    let choices: [Value]
    let label: (Value) -> String

    init(_ title: String, detail: String? = nil, selection: Binding<Value>, choices: [Value], label: @escaping (Value) -> String) {
        self.title = title
        self.detail = detail
        _selection = selection
        self.choices = choices
        self.label = label
    }

    var body: some View {
        SettingsRow(title, detail: detail) {
            Picker(title, selection: $selection) {
                ForEach(choices, id: \.self) { Text(label($0)).tag($0) }
            }
            .labelsHidden()
            .buttonSizing(.flexible)
            .frame(width: SettingsRowMetrics.menuWidth)
        }
    }
}

/// A few choices side by side in a capsule, the picked one in the contrast color.
struct CapsuleChoice<Value: Hashable>: View {
    let title: String
    let choices: [Value]
    @Binding var selection: Value
    let label: (Value) -> String

    var body: some View {
        HStack(spacing: 2) {
            ForEach(choices, id: \.self) { choice in
                let active = selection == choice
                Button { selection = choice } label: {
                    Text(label(choice))
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(active ? Theme.ink : Theme.paper)
                        .padding(.horizontal, 11)
                        .frame(height: 22)
                        .background(active ? Theme.accent : .clear, in: Capsule())
                        .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(active ? .isSelected : [])
            }
        }
        .padding(2)
        .background(Theme.paper.opacity(0.07), in: Capsule())
        .accessibilityElement(children: .contain)
        .accessibilityLabel(title)
    }
}

/// A switch in the app's contrast color when on and gray when off. The system's, tinted for the
/// dark look, showed the same white knob on a gray track either way.
struct ContrastSwitchStyle: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        ContrastSwitch(configuration: configuration)
    }
}

extension ToggleStyle where Self == ContrastSwitchStyle {
    static var contrast: ContrastSwitchStyle { ContrastSwitchStyle() }
}

private struct ContrastSwitch: View {
    let configuration: ToggleStyleConfiguration
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Button { configuration.isOn.toggle() } label: {
            Circle()
                .fill(configuration.isOn ? Theme.ink : Self.restingKnob)
                .frame(width: 18, height: 18)
                .padding(2)
                .frame(width: 38, alignment: configuration.isOn ? .trailing : .leading)
                .background(configuration.isOn ? Theme.accent : Theme.paper.opacity(0.2), in: Capsule())
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .opacity(isEnabled ? 1 : 0.45)
        .animation(reduceMotion ? nil : .snappy(duration: 0.18), value: configuration.isOn)
        // VoiceOver reads and works it as a switch, with the name its row gives it.
        .accessibilityAddTraits(.isToggle)
        .accessibilityValue(configuration.isOn ? localized("Ligado") : localized("Desligado"))
    }

    private static let restingKnob = Theme.adaptive(dark: 0xD4D4D4, light: 0xFFFFFF)
}
