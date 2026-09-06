# phosphor

![Rust](https://img.shields.io/badge/Rust-CE422B?style=flat-square&logo=rust&logoColor=white)
![egui](https://img.shields.io/badge/egui-6E7681?style=flat-square)
![baseline SHA-256](https://img.shields.io/badge/baseline-SHA--256-E8B339?style=flat-square)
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
| **What it is** | Anchor a SHA-256 baseline of a folder, then watch it in real time. Any modification, addition or deletion shows the moment it happens. Amber-CRT interface. |
| **The one idea** | A file integrity monitor whose own record can be rewritten is theatre. With a key set, `.phosphor.json` is signed with HMAC-SHA256 and verified in constant time — an attacker who edits a file **and** rewrites the baseline still cannot forge the signature. *Quis custodiet ipsos custodes.* |
| **Why hashes, not timestamps** | Modification times lie. They are forgeable, `cp -p` preserves them, and an attacker can reset them. A content hash cannot be talked out of it: change one byte, the digest changes. |
| **Built with** | Rust · eframe/egui · sha2 · hmac · walkdir · notify · notify-rust · serde |
| **Size** | **16 tests**, the whole core unit-tested with no UI |
| **Run it** | `cargo run --release` |

**Contents** — [What it does](#what-it-does) · [Architecture](#architecture) ·
[Detection and signing](#detection-and-signing) · [Features](#features) ·
[Building and running](#building-and-running) · [Status](#status)

---

## What it does

1. **Anchor** — pick a folder; phosphor walks it, computes a SHA-256 of every file, and
   persists that snapshot (`.phosphor.json`) as the trusted baseline.
2. **Watch** — a background thread subscribes to filesystem events; the instant a file
   changes, phosphor re-verifies and the finding appears. No polling.
3. **Report** — every deviation is classified and colour-coded: **✗ modified**,
   **+ added**, **− deleted**. A green **✔ INTEGRITY OK** when the tree matches.

---

## Architecture

```mermaid
flowchart TB
    subgraph UI["ui/ — presentation, egui amber-CRT"]
        APP["PhosphorApp<br/>immediate-mode state"]
        THEME["theme"]
    end
    subgraph CORE["core/ — domain, zero UI dependencies"]
        BASE["baseline<br/>scan · hash · persist"]
        INT["integrity<br/>diff → findings"]
        WATCH["watcher<br/>fs events → mpsc"]
        IGN["ignore<br/>gitignore-style globs"]
        SIGN["signing<br/>HMAC-SHA256"]
        REP["report<br/>JSON / CEF export"]
    end
    OS[("OS FS events<br/>inotify · FSEvents · Win32")]
    DISK[(".phosphor.json<br/>signed baseline")]
    SIEM[("SIEM<br/>JSON / CEF")]

    APP --> BASE & INT & WATCH & IGN & SIGN & REP & THEME
    BASE <--> DISK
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

The **watcher** is where all the concurrency is confined: `notify` runs an OS thread and
pushes signals down an `mpsc` channel that the UI drains each frame, never blocking. No
shared-memory locks and no data races, guaranteed at compile time rather than by
review.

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
    UI-->>Op: ✗ MODIFIED + desktop notification
    Note over D: the attacker cannot forge a new baseline:<br/>no key, no valid signature
```

Without the key, the best an attacker can do is invalidate the signature — which is
itself the alarm.

---

## Features

- **Anchor / verify / watch** — SHA-256 baseline, manual or real-time checks.
- **Re-baseline** — accept the current state as the new trusted snapshot.
- **Ignore patterns** — gitignore-style rules, editable in-app. Defaults skip `target`,
  `node_modules`, `.git`, `*.log` and `*.tmp`.
- **HMAC-signed baseline** — verified in constant time.
- **Desktop alerts** — a native notification when changes are detected while guarding,
  so it works unattended in the background.
- **SIEM export** — findings as structured JSON or CEF (ArcSight) for a SOC pipeline.

Cross-platform: `notify` maps to inotify on Linux, FSEvents on macOS and
ReadDirectoryChanges on Windows.

---

## Building and running

A native desktop app, best run on the host OS. See **BUILD_WINDOWS.md** for a native
Windows build — fluid GPU rendering, native dialogs, and notifications that fire while
minimised.

```bash
cargo run --release
cargo test                       # 16 passed
cargo clippy -- -D warnings
```

---

## Status

Everything above works: 16 tests green, the core unit-tested with no UI, and the
watcher, signing and export paths all in place.

Still open:

- [ ] **Argon2-derived key from a passphrase.** Today the HMAC key is used directly,
      which means its strength is whatever the operator typed.
- [ ] Multiple guarded folders in tabs.
- [ ] Scheduled re-scans for headless operation.

---

## License

MIT — see [LICENSE](LICENSE).
