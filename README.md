<div align="center">
  <img src="Resources/icon-1024.png" alt="Keys" width="96" height="96">

  <h1>Keys</h1>

  <p>Everything you need to pick a project up again — context, environment variables, accesses and
  passwords — encrypted on your Mac and opened with Touch ID.</p>

  <p>
    <a href="https://github.com/guilhermekollet/keys/actions/workflows/ci.yml"><img src="https://github.com/guilhermekollet/keys/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-b8a4f8" alt="MIT license"></a>
    <img src="https://img.shields.io/badge/macOS-26%2B-0d0d0d" alt="macOS 26+">
    <img src="https://img.shields.io/badge/Swift-6.2-F05138" alt="Swift 6.2">
  </p>
</div>

Months after you last touched a project, a bug report arrives. Where is the code? How do you run
it? Which `.env` did production use? What was the database password, and why was it built this
way? Keys keeps those answers together, one project at a time, in a vault that never leaves your
Mac.

**Keys** is the app's name in every language, in the app and in Finder, the Dock and the menu bar.
Its icon is a solid key pointing down.

> **Language note:** the app's interface follows your Mac's language: Portuguese (Brazil), English or
> Spanish, and English on a Mac set to any other language. Code, comments and docs are in English.

## Contents

- [Features](#features)
- [How the vault is protected](#how-the-vault-is-protected)
- [Requirements](#requirements)
- [Getting started](#getting-started)
- [Development](#development)
- [Project layout](#project-layout)
- [Contributing](#contributing)
- [License](#license)

## Features

**Projects**
- **Projects inside projects**: a company and its products, a product and its services, as deep
  as you need. The sidebar shows the tree, with every group folded when the app opens (the open
  project's groups unfold to show it). Each project shows the path above it and its
  subprojects, and searching a project also searches what's inside it. Deleting a project keeps
  its subprojects, one level up.
- A project per thing you maintain, with a symbol, a one-line summary and tags.
- **Archive** what you no longer work on: it leaves the sidebar, searches and the menu bar, with
  nothing deleted, and shows only in **Ajustes › Arquivados** (Settings › Archived). There you
  bring it back, or delete it for good after a confirmation. Archiving a project takes its
  subprojects along; unarchiving, or deleting, does too.
- **One list per project**: its accesses, variables (by environment) and links together, with
  chips to show one kind, a search over names, usernames and addresses (never values) and a
  button to add any of them. The context stays pinned above it and folds to a line.
- **Accesses** open with a click in a panel floating on the right, where they're edited as you
  type, with a password generator and an icon of your choice (or the one for its kind).
- **Site icons**: an access's address brings its site's own icon as soon as you leave the field (a
  ring turns in its place meanwhile, and the usual icon is back if none comes), asked straight from the
  site, or pick or drop an image of yours. Projects and subprojects take a picture too, or the
  icon of any site whose address you type or paste, with those they link to at hand. Both live in the encrypted vault, so they show offline and go along in backups.
  Click an access's icon, or use its menu, to ask the site again whenever you want: a new one can be
  undone, and without an answer the icon stays. **Ajustes › Geral** (Settings › General) gets every
  missing one at once, refreshes those already there, or turns this off.
- **Folders** group a project's accesses: create one from the add button, drag accesses onto it or
  use **Move to folder**, and fold it to a line. Deleting a folder keeps its accesses. For
  folders inside folders, use subprojects.
- **Move an access** to any other project or subproject in use, from its right-click menu or **More**
  in its panel. Merging a backup keeps it only where it was last moved to.
- **Context**: free Markdown text for how to run it, how it's deployed, where things are, the
  decisions taken, gotchas and who to ask. An outline gets you started.
- The project's folder on your Mac, opened in Finder or Terminal with one click.
- **Links**: repository, production, dashboards, docs.

**Environment variables**
- One set per environment (development, staging, production…), edited in place.
- Import a `.env` file or paste one; values already there are updated, new keys added, and names
  like `*_TOKEN`, `*_SECRET` or `DATABASE_URL` are marked secret on the way in.
- Copy a whole set as `.env`, or save it as a file next to the code.

**Accesses**
- Dashboards, databases, servers, API keys and email accounts, with username, password, address and
  notes.
- A password generator without look-alike characters or quotes that break shells and `.env` files.

**SSH keys and the SSH agent**
- Keep SSH, age and PGP keys and certificates in a project. The private half never enters the
  vault: it is sealed in a keyring next to it, or born in the Secure Enclave and never leaves it.
- **An SSH agent**, turned on in **Ajustes › Agente SSH** (Settings › SSH agent): `ssh`, `git` and
  `scp` ask Keys for each signature, with no private key file in `~/.ssh`. The system's Touch ID
  window says which key, which host and which program asked. It works with the vault locked: the
  agent opens only the keyring, never the vault.
- It signs only what it understands, a login to a host `ssh` confirmed or a file signature
  (`git` commits): any other data is refused. Keys can't be added to it, removed or locked.
- Rules per key: log in, sign commits, or both; ask every time or remember a login for 1, 5 or 15
  minutes; any host or only listed ones (by their host keys); forwarding with `ssh -A` refused
  unless allowed for listed hosts, asking each time. Every request is recorded in
  `~/Library/Logs/Keys/agent.log`, without keys or the data signed.
- One button writes `~/.ssh/keys.conf` and an `Include` line at the top of `~/.ssh/config`; an
  option sets `SSH_AUTH_SOCK` for apps and Git signing.

**Everyday details**
- Search everything with the magnifying glass beside the sidebar button, or ⌘F: the field slides
  down at the top of the sidebar and looks at names, context, tags, links, variable names and
  usernames. ↓ and ↑ move through the results; Esc closes it. Secret values are never searched.
- **The menu bar**: click the icon, click a project (and a subproject, if it has them), and search
  its accesses and variables; each one copies with a click, without opening the main window. Typing before choosing a project
  searches all of them (try "aurora prod database"). Esc goes back to the projects.
- **A finger is enough**: while the locked window (or the menu bar panel) is in front, the Touch ID
  sensor is already waiting, with nothing to click. **Usar Senha…** (Use Password…) is there for the Mac's password.
- Touch ID unlocks the vault for **2 hours**, then it locks and asks again (15 minutes to 8 hours,
  in **Ajustes**). It also locks when the Mac sleeps or the screen locks, unless you turn that
  off, and can lock sooner when the Mac sits idle.
- Secrets are copied as concealed, so clipboard managers skip them, and cleared after 30 seconds.

## How the vault is protected

| Piece | Where it lives |
| --- | --- |
| Projects, variables, accesses | One file, `~/Library/Application Support/Keys/vault.keys`, encrypted with ChaCha20-Poly1305 under a random 256-bit vault key. |
| The vault key | Inside the same file, sealed for the device key (P256 key agreement + HKDF-SHA256). |
| The device key | Created inside the Mac's **Secure Enclave**, which never lets it out. Using it requires Touch ID or the Mac's password. |
| The device key's handle | Your login Keychain, in an item of its own for each key. It is encrypted by the Secure Enclave and useless on any other Mac. Keys never replaces or deletes one. |
| Automatic copies | `Backups/` next to the vault: the vault as it was before each session's first change, the 20 most recent of each vault, encrypted the same way (so they also open only on this Mac). |
| Exported backups | A `.keys-backup` file wherever you save it, sealed with ChaCha20-Poly1305 under a key derived from a password you choose (PBKDF2-HMAC-SHA256, 1,000,000 rounds, random salt). The password is never stored. |

There is no master password, no account and no server, and nothing in the vault is sent anywhere.
Two things reach the network, and Settings turns each off: the check for breached passwords (the
first five characters of each one's hash) and the sites' icons (a request for the site's front page,
with nothing else of the address; see [SECURITY.md](SECURITY.md)). The flip side is that **the vault
itself only opens on the Mac that created it**: Migration Assistant or Time Machine copy the file,
but not the key in the Secure Enclave.

### If the vault doesn't open

- **Keys couldn't read the key in the Keychain** (it is locked, access was denied, or the app's
  signature changed): nothing is lost. Unlock the Keychain or allow access, and choose
  **Tentar de novo** (Try again).
- **The vault doesn't open here** (its key isn't in the Keychain, or doesn't work on this Mac):
  import a backup, or start a new vault. Either way the old vault is renamed to
  `vault-unreadable-<date>.keys` and no key is deleted. If its key comes back, quit Keys, move the
  new `vault.keys` elsewhere and give the old file that name: it opens again.

### If the vault can't be saved

Keys still locks. The edits that didn't reach the disk stay in memory, encrypted like the file, and
it keeps trying to save them, so leave it open while you free space or restore access to the
folder; quitting warns first. They don't survive a crash or a power cut.

### If two copies of Keys have the vault open

Opening and locking don't write anything, only edits do, and an edit never replaces a vault that
changed since that copy opened it. The copy that saves second leaves `vault.keys` alone, puts its
version in `vault-unsaved-<date>-<code>.keys` next to it, locks and shows that name. The same
happens to edits that waited for a save while the file changed. Unlocking again opens the current
vault.

To bring the two together: quit every copy of Keys, move `vault.keys` elsewhere and give the
`vault-unsaved-…` file that name. Open it and export a backup. Then quit, put the first file back,
open it and import the backup. A project edited in both keeps the copy changed last, and one
deleted in only one comes back, so keep both files until you have checked.

Versions from before this check still replace the file without looking: while one of them is
installed, don't open the same vault with it and another copy at once.

Creating a vault, or importing one, never writes over a `vault.keys` that is already there.

### About the Keychain items

Don't delete the Keychain items named "Keys": without its item, a vault and its automatic copies
can't be opened. Vaults from versions that kept a single item (account `device-key`) keep using
it, with nothing to migrate.

### The SSH agent

The agent is Keys' own executable started with `--agent` by a login item (`SMAppService`), so the
Keychain lets it read the keyring's key just as it lets the app. It listens on
`~/.keys/agent.sock`, in a folder only you can open, and refuses connections from other login
sessions. The program asking is identified by the kernel's audit token, which tells a reused pid or
a program that ran another one after connecting from the one that connected.

Before anything is asked, the rules decide: a host outside a key's list, a forwarded connection,
or data that is neither a login nor a file signature is refused without a prompt. A login must be
for the session `ssh` bound the connection to (OpenSSH's `session-bind@openssh.com`, whose host
signature is checked); hosts that present OpenSSH host certificates are bound by their own key, and a
key's host list may name the certificate authority. After Touch ID the keyring's MAC is checked
before signing, so a name or a rule changed in the file is caught; the Keychain keeps the newest
generation of the keyring the app wrote, so an older copy put back in its place is refused.

Identical requests from the same parent (a `git` fetching submodules, a rebase signing commits)
share one approval while they keep coming, within two minutes and up to 32 signatures, logged as
such. Forwarded and unconfirmed logins never share one. A remembered login is tied to the key,
the account, the host, the program and the app macOS holds responsible for it (checked by its
signature, not its name); it is forgotten when the vault or the screen locks and when the Mac
sleeps, and each signature given without asking shows a notification. Names in the Touch ID
window are cleaned of line breaks and direction marks, and a program not signed by Apple is shown
by its path.

### Moving to another Mac

1. On the old Mac, **Ajustes › Cofre e backup › Exportar…** (Settings › Vault and backup ›
   Export…). Choose a long password; the app writes a `.keys-backup` file.
2. Take the file to the new Mac (AirDrop, a USB drive, iCloud Drive: it's useless without the
   password).
3. On the new Mac, open the app and choose **Tenho um backup de outro Mac** (I have a backup from
   another Mac), or **Importar backup…** if it says the vault doesn't open there. Type the
   password: the backup becomes that Mac's vault, sealed for its own Secure Enclave key, and opens
   with its Touch ID from then on.

Importing into a vault that's already open merges: projects that aren't there come in, and a
project in both keeps whichever copy was changed last. Nothing is deleted. Export a backup now and
then and keep it off the Mac too: it's also what saves the vault if the Mac is lost.

See [SECURITY.md](SECURITY.md) for what this protects against, and what it doesn't.

## Requirements

- macOS 26 (Tahoe) or later on a Mac with a Secure Enclave (Apple silicon, or Intel with a T2 chip).
- To build from source: Swift 6.2 or later — Xcode 26 or later, or the matching Command Line Tools.
  From the macOS 27 SDK on, SwiftUI needs Xcode to compile; with only the Command Line Tools,
  `build.sh` and `scripts/test.sh` build against the macOS 26 SDK the tools still include (see
  `scripts/sdk.sh`).

## Getting started

```bash
git clone https://github.com/guilhermekollet/keys.git
cd keys
scripts/create-signing-cert.sh   # recommended, see "Signing" below
./build.sh
open build/Keys.app
```

On first launch, click **Criar cofre** (Create vault). From then on Keys opens with Touch ID (or the
Mac's password, on a Mac without Touch ID or with the lid closed). It lives in the Dock and in the
menu bar; closing the window keeps it open. **Mostrar o Keys na barra de menus** (Show Keys in the menu
bar), in **Ajustes**, takes the icon out of the menu bar and leaves Keys in the Dock.

On a MacBook with a notch, menu bar icons that don't fit are hidden behind it. Keys asks for a
place near the clock the first time; if it's still hidden, hold <kbd>⌘</kbd> and drag a few other
icons out of the menu bar.

### Signing

The Keychain remembers which app may read the device key's handle by its signature. An ad hoc
signature changes on every build, so macOS would ask again each time.
`scripts/create-signing-cert.sh` creates a self-signed certificate in your login keychain, which
`build.sh` uses automatically; choose **Always Allow** the first time macOS asks. To use another
identity, set `KEYS_SIGNING_IDENTITY`.

## Development

```bash
swift build                     # debug build (only the Command Line Tools: SDKROOT="$(scripts/sdk.sh)" swift build)
scripts/test.sh                 # tests (works with Xcode or with only the Command Line Tools)
./build.sh                      # release build and app bundle
open build/Keys.app --args --sample   # a made-up vault in memory: no Touch ID, nothing saved
build/Keys.app/Contents/MacOS/Keys --snapshot /tmp/keys-screens   # draw every screen to PNG and quit
KEYS_VAULT_DIR=/tmp/keys-dev build/Keys.app/Contents/MacOS/Keys   # a separate vault and keys, to try things safely
```

`KEYS_VAULT_DIR` keeps that folder's keys under a Keychain service of their own
(`com.guilhermekollet.keys.custom-folder`), so it can't reach your vault's. Run the executable as
above: `open` brings an app that is already running to the front, without the variable, and that
would be your own vault. Builds from before this separation share and replace your vault's key,
so never use the variable with one. A vault one of them made in such a folder doesn't open in
this version: export a backup with that build and import it here.

`--sample` is the way to work on the interface without touching your vault, and `--snapshot` draws
each screen with it (main window per filter, lock screens, settings, menu bar panel, access editor)
without Touch ID or permission to record the screen. The translucent sidebar and toolbar come out
blank in those drawings; everything else is as on screen.

Keys shares Mara AI's design: near-black and off-white, with the text color itself as the contrast
color (white on the dark look, black on the light one), the system font, pill-shaped buttons and
a solid key as its mark. It follows the Mac's light or dark mode, or the one picked in
**Ajustes › Geral**. The tokens and shared controls are in
`Sources/Keys/Theme.swift`.

## Project layout

```
Sources/Keys/
  KeysApp.swift              App entry point, main window, menu bar item, commands
  Vault.swift              The vault while the app runs: unlock, lock, saving, backups, auto-lock
  VaultFile.swift          The file format and its encryption
  VaultBackup.swift        Password-protected backups, for moving to another Mac, and merging them
  BackupViews.swift        Exporting and importing backups
  DeviceKey.swift          The Secure Enclave keys and their add-only handles in the Keychain
  Models.swift             Projects, environments, variables, accesses, search
  Folders.swift            Folders of accesses inside a project
  FolderViews.swift        A folder in the project's list, its menus and naming it
  DotEnv.swift             Reading and writing .env files
  PasswordGenerator.swift  Random passwords
  SiteIcon.swift           Finds a site's own icon, asking only the site
  IconImage.swift          Turns any picture into a small, clean icon, and shows it
  VaultIcons.swift         Which accesses get their site's icon, and when
  IconPicker.swift         Getting an icon from the site, a file or a drop
  Clipboard.swift          Concealed copies that clear themselves
  RootView.swift           Lock screen, sidebar and the split view
  TouchIDUnlock.swift      The Touch ID sensor waiting on the lock screen and in the panel
  ProjectView.swift        A project's header, its pinned context and its links
  ProjectItems.swift       The project's single list: filter chips, search and adding
  VariablesTab.swift       An environment's block in the list, import and export
  CredentialsTab.swift     Accesses, their editor and the password generator
  MenuBarPanel.swift       Quick search from the menu bar
  SettingsView.swift       Settings
  Agent/                   The SSH agent: its socket, the program asking, approvals, setup and settings
  main.swift               Starts the app, or the SSH agent with --agent
  TitlebarAccessory.swift  Places the sidebar button beside the window's controls
  Theme.swift              Colors, the key mark and the shared controls (pills, cards, tabs)
  SampleVault.swift        The made-up vault behind --sample
  Snapshot.swift           --snapshot: draws every screen to PNG
  Localization.swift       Picks the interface language and the app's name; translations in Resources/*.lproj
Tests/KeysTests/           Swift Testing suite
scripts/                   Icon generation, signing, test runner, commit helper
```

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) to get set up, and the
[Code of Conduct](CODE_OF_CONDUCT.md). Found a security issue? See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Guilherme Kollet
