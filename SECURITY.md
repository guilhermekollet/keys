# Security Policy

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's **Report a vulnerability** button in the
repository's Security tab to send a private report, and include steps to reproduce.

## Threat model

Keys keeps passwords, API keys and environment variables, so this section says plainly what it
defends against.

**Protected**

- Someone who gets the vault file or a backup — from a backup drive, a cloud sync folder, another
  user account or a stolen disk image — without this Mac. The vault key is sealed for a key that
  only this Mac's Secure Enclave can use.
- Someone using this Mac while the vault is locked. Opening it takes Touch ID or the Mac's
  password, enforced by the Secure Enclave, not just by the app.
- Someone who gets an exported backup but not its password. The contents are sealed under a key
  derived from the password; the header (format, rounds, salt, date) is authenticated too, so
  lowering the round count or swapping the salt makes the file refuse to open.
- Tampering. Both seals authenticate the file's header; a changed byte, or contents and keys mixed
  from different vaults, is refused as damaged.
- Code injected into the app when it starts. Every build, signed ad hoc or with a certificate,
  runs with the hardened runtime, so macOS ignores `DYLD_INSERT_LIBRARIES` and similar tricks.
- Exported `.env` files being read by other users of the Mac: they are created readable only by
  you from the first byte, and an export never writes through a symbolic link.
- A site's icon giving the vault away. Only the site itself is asked, never an icon service, over
  HTTPS and only for names on the internet (no IP addresses, no names of this Mac or its network).
  It is sent no path, query, username or password from the address, no cookies, and nothing that
  names Keys. The icon may sit on another server the site names, as in a browser, or on its parent
  domain. It is kept inside the encrypted vault, never in a cache of its own.
- An image meant to do harm, from a site or a file. Answers are limited in size, time and redirects;
  only common picture formats are read (not SVG), their dimensions are checked before decoding,
  and what is kept is a new 128 by 128 PNG without the original's metadata.
- Copied secrets lingering. They are marked concealed and transient for clipboard managers and
  Universal Clipboard, and cleared after 30 seconds by default.

**Not protected**

- Malware running as your user while the vault is open: the contents are in the app's memory.
  The vault stays open for the unlock time you choose (2 hours by default), so a shorter one
  narrows that window.
- Someone who knows your Mac's password and has your Mac.
- Losing the Mac or resetting its Keychain without an exported backup: the vault can't be opened
  anywhere else. This is the price of having no master password; an exported backup is the way
  back.
- A weak backup password. Exported backups are as strong as their password: PBKDF2 with a million
  rounds makes each guess slow, but it isn't memory-hard, so a short or common password can still
  be guessed by someone who has the file. The app asks for at least 10 characters; a long phrase
  is much better.
- A network that is watched seeing which sites' icons are asked for: like any visit, the name of
  the site shows. **Ajustes › Geral** turns the icons off. Getting every missing icon at once
  happens only when you ask for it.
- `.env` files you export: they are plain text by design, because that is what tools read.

## What matters most here

- Any way to read the vault's contents without the Secure Enclave key and user presence.
- Secrets reaching disk unencrypted (logs, caches, crash reports, temporary files), except files
  the person exports on purpose.
- Secret values appearing in search indexes, Spotlight, or anything sent off the Mac. The only
  requests Keys makes are the breach check's (five characters of a hash) and the sites' icons (a
  site's name); any other, or more in one of those, is a bug.
- The vault being saved in a way that loses data (a partial write, a backup not taken, edits
  dropped when a save fails, a copy of the app saving over another's changes, a new vault written over another, one vault's copies pruned to make
  room for another's).
- Locking that leaves the key or readable contents in the app: edits waiting to be saved are kept
  only sealed.
- A device key's handle being replaced or deleted, reached from another vault folder, or taken for
  missing when the Keychain only refused to read it.
- An import that loses data: merging must never delete a project, and a vault this Mac can't
  open must be set aside, not overwritten.
