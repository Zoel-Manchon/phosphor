# phosphor

![Rust](https://img.shields.io/badge/Rust-CE422B?style=flat-square&logo=rust&logoColor=white)
![egui](https://img.shields.io/badge/egui-6E7681?style=flat-square)
![baseline SHA-256](https://img.shields.io/badge/baseline-SHA--256-1E6B53?style=flat-square)
![signed HMAC](https://img.shields.io/badge/signed-HMAC-1F2A37?style=flat-square)
![export JSON / CEF](https://img.shields.io/badge/export-JSON_/_CEF-1F2A37?style=flat-square)
![license MIT](https://img.shields.io/badge/license-MIT-2A3340?style=flat-square)

**A desktop file integrity monitor that assumes the attacker will come for the
baseline too.**

> The phosphor is what makes the signal visible on a CRT. This one makes tampering
> visible on your filesystem. Don't trust it — verify it.

![demo](docs/demo.gif)

---

## At a glance

|  |  |
| --- | --- |
| **What it is** | Anchor a SHA-256 baseline of a folder, then watch it in real time. Any modification, addition or deletion shows the moment it happens. Light and dark themes, keyboard- and screen-reader-friendly. |
| **The one idea** | A file integrity monitor whose own record can be rewritten is theatre. With a key set, `.phosphor.json` is signed with HMAC-SHA256 and verified in constant time — an attacker who edits a file **and** rewrites the baseline still cannot forge the signature. *Quis custodiet ipsos custodes.* |
| **Why hashes, not timestamps** | Modification times lie. They are forgeable, `cp -p` preserves them, and an attacker can reset them. A content hash cannot be talked out of it: change one byte, the digest changes. |
| **Built with** | Rust · eframe/egui · sha2 · hmac · walkdir · notify · notify-rust · serde |
| **Size** | **36 tests**, the whole core unit-tested with no UI |
| **Run it** | `cargo run --release`, or `cargo run --release -- <folder>` to open a folder straight away |

**Contents** — [What it does](#what-it-does) · [Architecture](#architecture) ·
[Detection and signing](#detection-and-signing) · [Features](#features) ·
[Building and running](#building-and-running) · [Status](#status)

---

## What it does

1. **Anchor** — pick a folder; phosphor walks it, computes a SHA-256 of every file, and
   persists that snapshot (`.phosphor.json`) as the trusted baseline.
2. **Watch** — a background thread subscribes to filesystem events; the instant a file
   changes, phosphor re-verifies and the finding appears. No polling.
3. **Report** — every deviation is listed with its kind written out, an icon and a
   colour: **modified**, **added**, **deleted**, or **unreadable** when phosphor could
   not read a file at all. A seal at the top shows the verdict at a glance: whole when
   the tree matches, broken with the number of changes when it doesn't.

---

## Architecture

```mermaid
flowchart TB
    subgraph UI["ui/ — presentation, egui"]
        APP["PhosphorApp<br/>immediate-mode state"]
        THEME["theme<br/>light and dark palettes"]
        WID["widgets<br/>seal · buttons · chips"]
    end
    subgraph CORE["core/ — domain, zero UI dependencies"]
        BASE["baseline<br/>scan · hash"]
        STORE["store<br/>load · verify · atomic save"]
        INT["integrity<br/>diff → findings"]
        WATCH["watcher<br/>fs events → mpsc"]
        TASK["task<br/>scans off the UI thread"]
        IGN["ignore<br/>gitignore-style globs"]
        SIGN["signing<br/>HMAC-SHA256"]
        REP["report<br/>JSON / CEF export"]
    end
    OS[("OS FS events<br/>inotify · FSEvents · Win32")]
    DISK[(".phosphor.json<br/>signed baseline")]
    SIEM[("SIEM<br/>JSON / CEF")]

    APP --> BASE & STORE & INT & WATCH & TASK & REP & THEME & WID
    STORE <--> DISK
    STORE -.uses.-> SIGN
    SIGN -.signs and verifies.-> DISK
    WATCH -.subscribes.-> OS
    OS -.events.-> WATCH
    REP --> SIEM
    BASE -.uses.-> IGN

    classDef core fill:#12261f,stroke:#3f9d70,color:#e9f6ef
    class CORE core
```

The **core** is pure and synchronous — hashing, diffing, ignore matching, HMAC and
export are each unit-tested in isolation with no UI in sight.

Concurrency is confined to two places. The **watcher**: `notify` runs an OS thread,
pushes signals down an `mpsc` channel and wakes the UI, which drains it without blocking.
And the **task**: scans and hashing run on a worker thread, so a large folder never
freezes the window. No shared-memory locks and no data races, guaranteed at compile
time rather than by review.

---

## Detection and signing

```mermaid
sequenceDiagram
    actor Op as Operator
    participant UI as PhosphorApp
    participant W as watcher thread
    participant OS as filesystem
    participant C as core
    participant D as .phosphor.json

    Op->>UI: set folder + HMAC key
    Op->>UI: anchor
    UI->>C: scan (skipping ignored) → SHA-256 every file
    C->>D: write baseline + HMAC-SHA256 tag
    Op->>UI: watch live
    UI->>W: start watching
    Note over OS: attacker edits a file
    OS-->>W: change event
    W-->>UI: signal (mpsc)
    UI->>C: re-scan and diff against the baseline
    C-->>UI: findings
    UI-->>Op: modified finding + desktop notification
    Note over D: the attacker cannot forge a new baseline:<br/>no key, no valid signature
```

Without the key, the best an attacker can do is invalidate the signature — which is
itself the alarm. The quieter moves are covered too:

- **Stripping the signature.** An unsigned `.phosphor.json` opened with a key set is
  flagged, not silently trusted.
- **Rewriting or deleting the baseline while guarding.** phosphor keeps the copy it
  loaded, warns, and offers to write it back.
- **Hiding behind an unreadable file.** A file or folder phosphor cannot read is
  reported as unreadable, never as deleted and never skipped in silence.

---

## Features

- **Anchor / verify / watch** — SHA-256 baseline, manual or real-time checks.
- **Re-baseline** — accept the current state as the new trusted snapshot.
- **Ignore patterns** — gitignore-style rules, editable in-app. Defaults skip `target`,
  `node_modules`, `.git`, `*.log` and `*.tmp`. The rules are saved with the baseline,
  so a later check can't be weakened by editing them.
- **HMAC-signed baseline** — verified in constant time, written atomically.
- **Desktop alerts** — a native notification for each new change while guarding, so it
  works unattended in the background.
- **SIEM export** — findings as structured JSON or CEF (ArcSight) for a SOC pipeline,
  with expected and actual hashes.
- **Accessible interface** — light and dark themes with WCAG AA contrast, state never
  shown by colour alone, visible keyboard focus, and labels for screen readers.
  Shortcuts: `Ctrl+O` to choose a folder, `F5` to verify.

Cross-platform: `notify` maps to inotify on Linux, FSEvents on macOS and
ReadDirectoryChanges on Windows.

---

## Building and running

A native desktop app, best run on the host OS. See **BUILD_WINDOWS.md** for a native
Windows build — fluid GPU rendering, native dialogs, and notifications that fire while
minimised.

Needs Rust 1.95 or later (egui/eframe 0.38).

```bash
cargo run --release
cargo run --release -- ~/site    # open a folder straight away
cargo test                       # 36 passed
cargo clippy --all-targets -- -D warnings
```

---

## Status

Everything above works: 36 tests green, the core unit-tested with no UI, and the
watcher, signing and export paths all in place.

Still open:

- [ ] **Argon2-derived key from a passphrase.** Today the HMAC key is used directly,
      which means its strength is whatever the operator typed.
- [ ] Multiple guarded folders in tabs.
- [ ] Scheduled re-scans for headless operation.

---

## License

MIT — see [LICENSE](LICENSE).
