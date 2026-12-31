# SafeGram

A hardened, privacy-focused fork of [Telegram Desktop][tdesktop] **v7.5.4** built for Windows x64 — with client-side ad hiding, an encrypted local anti-delete & edit-history archive, privacy guards, and clean quality-of-life controls.

[![SafeGram Windows x64 Release](https://github.com/Zero-Ace5/SafeGram/actions/workflows/safegram-win.yml/badge.svg)](https://github.com/Zero-Ace5/SafeGram/actions/workflows/safegram-win.yml)
[![License: GPLv3](https://img.shields.io/badge/license-GPLv3%20%2B%20OpenSSL-blue.svg)](LICENSE)

> **Security first:** Zero Ghost Mode, zero protocol spoofing, zero plugin/hooking runtime, zero third-party servers, zero telemetry. Upstream auto-updater and crash reporting are **disabled at compile time**.

---

## Features

All custom logic is isolated under [`Telegram/SourceFiles/ext/`](Telegram/SourceFiles/ext/) with minimal surgical hooks into core `tdesktop`, making diffs straightforward to audit and rebase onto future Telegram releases. Configure everything under **Settings → SafeGram**.

### Ad Block & Encrypted Local Archive
- **Client-Side Ad Block** — hides sponsored messages in channels, bots, and peer search purely in the UI (no Premium spoofing, no fake view events).
- **Local Anti-Delete** — passively keeps deleted incoming messages (optionally your own too), with configurable opacity (`100%`–`25%`) and custom deleted label prefix (default `[Deleted]`, or empty to hide).
- **Local Edit History** — saves previous text versions before edits; right-click any edited message → **View Local Edit History** (with **Copy All**).
- **Local Message Bookmarks** — right-click any message → **Bookmark Locally** with an optional private note and jump-to-message browser.
- **Per-Chat Opt-Out** — exclude any sensitive chat from local anti-delete & edit capture right from the message context menu.
- **Retention & 1-Click Wipe** — auto-prune archive after `7`, `30`, `90` days, or keep `Forever`, plus instant permanent wipe.
- **Encrypted at Rest (`tdata/safegram/archive.enc`)** — compressed with `zlib` and encrypted with **AES-256-GCM** using a random 256-bit key (`archive.key`) protected by **Windows DPAPI** (`CryptProtectData` / `CryptUnprotectData`), with `OPENSSL_cleanse` wiping key/plaintext buffers in memory.

### Privacy & Safety Guards
- **Streamer Mode** — hides notification sender names/previews and spoilers phone numbers during screen sharing.
- **Local Mute (This Device Only)** — optional per-chat/topic local mute menu (`1 hour`, `8 hours`, `1 day`, or `forever`) that suppresses notifications locally without syncing mute state to Telegram servers or other devices.
- **Mute All Bot Notifications** — optional toggle to suppress notifications from all bots (private bot chats and bot messages in groups).
- **Hide Phone Number** — masks your phone number in Settings and Profile headers (on by default).
- **Confirm Before Outgoing Calls** — confirmation prompt before starting voice or video calls.

### Appearance & Quality of Life
- **Hide Stories Bar** — removes the top stories strip cleanly.
- **Disable Pull-to-Next Channel** — prevents accidental channel switching when scrolling past the bottom.
- **Compact Tailless Bubbles** — cleaner Material-inspired message bubble corners.
- **Seconds in Timestamps** — shows `HH:mm:ss` / `h:mm:ss AP` on messages.
- **Offline Peer Metadata** — displays Peer ID, DC ID, and approximate account registration date in profiles (computed locally, zero network calls).
- **Hide Settings Clutter** — hides Premium/Stars/Gift/Business upsell blocks from the main Settings list.
- **Recent Actions Header Button** — shows a direct **Recent actions** button between Search and Menu in groups/channels where you have admin access (toggleable in Settings).
- **Local Account Slot Limit** — configurable between `3`, `6`, or `10` local accounts.
- **Context Menu Extras** — *Jump to First Message*, *Copy Peer & Message ID*, *View Local Edit History*, *Bookmark Locally*, *Deleted Messages (This Chat)*, and per-chat Anti-Delete toggle.

---

## Explicitly Excluded (Safety & ToS)

SafeGram intentionally omits features that compromise account security, violate Telegram's protocol expectations, or expand the attack surface:

- No **Ghost Mode** (no read-receipt, typing, or online-status spoofing)
- No **`noforwards` / protected-chat save bypass** or **view-once TTL bypass**
- No **automated mass actions** (no bulk delete loops or staggered auto-forwarders)
- No **fake local Telegram Premium spoofing** or upload-speed protocol hacks
- No **Python / native hooking plugin runtime** (prevents arbitrary code execution inside the app process)
- No **remote forced-update metadata channels**, **analytics**, or **third-party endpoints**

---

## Download & Verify

1. Grab `SafeGram-win64-portable.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Zero-Ace5/SafeGram/releases) (or from the **Artifacts** section of a completed [SafeGram Windows x64 Release](https://github.com/Zero-Ace5/SafeGram/actions/workflows/safegram-win.yml) run).
2. Verify SHA-256 checksums before running:

```powershell
Get-FileHash .\SafeGram-win64-portable.zip -Algorithm SHA256
Get-FileHash .\SafeGram.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

3. Run `SafeGram.exe` in its own dedicated folder (portable mode stores settings and `tdata/safegram/` next to the executable).

---

## Build via GitHub Actions (No Local 60+ GB Toolchain Needed)

Builds are fully automated on `windows-latest` via [`.github/workflows/safegram-win.yml`](.github/workflows/safegram-win.yml) (`Ninja Multi-Config`, MSVC `14.44`, Release x64, `/Z7` debug info stripped, LTO off, auto-updater & crash reports disabled).

1. Fork this repository as **Public** (recommended for free Windows CI minutes and GPLv3 transparency).
2. Enable **Actions** and keep only **SafeGram Windows x64 Release** enabled.
3. Obtain your own `api_id` and `api_hash` from [my.telegram.org/apps](https://my.telegram.org/apps) and store them as repository **Secrets**:
   - `TDESKTOP_API_ID`
   - `TDESKTOP_API_HASH`
4. Push to `safegram` to build and auto-publish a GitHub Release (auto-increments `safegram-vX.Y.Z-N` from `Telegram/build/version`, single workflow run):

```powershell
git push
```

> **Note:** Editing Markdown files (`*.md`) does not trigger a CI rebuild (`paths-ignore`).

### Automatic Weekly Upstream Updates

[`.github/workflows/safegram-upstream-sync.yml`](.github/workflows/safegram-upstream-sync.yml) runs weekly (Mondays 04:00 UTC) to check `telegramdesktop/tdesktop` for new stable releases:
- If a clean 3-way merge succeeds, it commits to `safegram`, tags `safegram-vX.Y.Z-1`, runs the chained `prepare-cache` → `build-win64` Windows Release build, and publishes the portable zip + `SHA256SUMS.txt` automatically as `github-actions[bot]`.
- If a merge conflict or build error occurs, nothing broken is released and a GitHub Issue is opened listing the exact files/logs.
- Manual trigger supports `mode: pr_only` if you want to review the diff before building.

### Local Build Instructions (Upstream)

If you prefer building locally:

- [Windows](docs/building-win.md)
- [macOS](docs/building-mac.md)
- [GNU/Linux using Docker](docs/building-linux.md)

---

## Data Storage & Security Notes

- **Settings:** `tdata/safegram/settings.json` (plain JSON toggles only, written atomically with owner-only permissions).
- **Archive:** `tdata/safegram/archive.enc` (AES-256-GCM encrypted payload) + `tdata/safegram/archive.key` (DPAPI-protected master key tied to your Windows user profile; moving `tdata/safegram/` to another Windows account/PC fails closed).
- **API Credentials:** Injected only at CI build time from GitHub Secrets — never committed to source.
- **Updates:** Manual only (via GitHub Releases or building from source). Official `telegramdesktop` auto-updater is compiled out.

---

## Credits & License

Built on [Telegram Desktop][tdesktop] (`v7.5.4`) using the [Telegram API][telegram_api] and [MTProto][telegram_proto]. Feature inspiration from [Materialgram](https://github.com/kukuruzka165/materialgram) and [AyuGramDesktop](https://github.com/AyuGram/AyuGramDesktop) (strictly excluding ToS-breaking and protocol-spoofing features).

Core third-party libraries include Qt 6, OpenSSL, WebRTC, FFmpeg, Opus, OpenAL Soft, zlib, lz4, xxHash, Hunspell, zxcvbn-c, GSL, Range-v3, QR Code generator, twidget, litehtml, Gumbo, and Nova — see [`LEGAL`](LEGAL) for full notices.

Licensed under **GNU GPLv3 with OpenSSL exception** — see [`LICENSE`](LICENSE).

[tdesktop]: https://github.com/telegramdesktop/tdesktop
[telegram_api]: https://core.telegram.org
[telegram_proto]: https://core.telegram.org/mtproto
