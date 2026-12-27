# phosphor

![Rust](https://img.shields.io/badge/Rust-1.95+-CE422B?style=flat-square&logo=rust&logoColor=white)
![baseline SHA-256](https://img.shields.io/badge/baseline-SHA--256-1E6B53?style=flat-square)
![signed HMAC + Argon2id](https://img.shields.io/badge/signed-HMAC_+_Argon2id-1F2A37?style=flat-square)
![license MIT](https://img.shields.io/badge/license-MIT-2A3340?style=flat-square)

**A desktop file integrity monitor that assumes the attacker will come for the
baseline too.**

Phosphor takes a SHA-256 fingerprint of every file in a folder, signs the list with
your key, and tells you the moment a file is edited, added or deleted.

[![Files join a seal one by one; then three files change and the seal breaks](docs/demo.gif)](docs/demo.mp4)

<p align="center"><b><a href="docs/demo.mp4">Watch the full demo with narration</a></b> (54 seconds, captions included)</p>

**Contents:** [Quick start](#quick-start) · [Using the app](#using-the-app) ·
[Command line](#command-line) · [Excluding files](#excluding-files) ·
[How it resists tampering](#how-it-resists-tampering) · [Architecture](#architecture) ·
[Contributing](#contributing)

## Why

- **Dates lie.** Anyone who can edit a file can also reset its modification time. Change
  one byte and the SHA-256 changes, and there is no way to set it back.
- **A record that can be rewritten protects nothing.** If an attacker can edit a file
  *and* the list it is checked against, the check passes. With a signing key, phosphor's
  list can't be rewritten without being noticed.

## Quick start

You need [Rust](https://rustup.rs) 1.95 or later.

```bash
git clone https://github.com/Zoel-Manchon/phosphor.git
cd phosphor
cargo run --release
```

Then, in the window:

1. **Choose the folder** to protect.
2. **Type a signing key.** It's optional, but without one the baseline can be rewritten
   unnoticed. Phosphor never saves the key, so keep it somewhere safe.
3. Select **Anchor baseline**, then **Start guarding**.

Edit any file in that folder and the seal breaks.

To open a folder straight away, use `cargo run --release -- <folder>`. The finished program
is `target/release/phosphor`, a single file you can copy anywhere.
[BUILD_WINDOWS.md](BUILD_WINDOWS.md) covers native Windows builds (in Spanish).

> Version 0.2 has been tested on Windows 11. On Linux (Ubuntu) and macOS, CI builds it and
> runs its tests, but the window itself hasn't been tried there yet.

## Using the app

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/app-dark.png">
  <img src="docs/app-light.png" alt="Phosphor showing three changes: api\shell.php added, index.html modified with its old and new fingerprint, and robots.txt deleted">
</picture>

The seal shows the verdict: whole when everything matches, open with the number of changes
when it doesn't, and cracked when the baseline itself can't be trusted.

| To | Do this |
| --- | --- |
| Check once | **Verify now**, or `F5` |
| Check on every change | **Start guarding**. You also get a desktop notification for new changes |
| Trust the current state | **Accept as new baseline…** If something changed after the last check, phosphor shows it to you first instead of accepting it |
| Send the findings elsewhere | **Export report…**, as JSON or CEF, with the expected and actual hashes |
| Open another folder | **Browse…**, or `Ctrl+O` |

While guarding, phosphor checks the folder:

- when the system reports a change, after a short pause so that a burst of writes counts
  as one (2 seconds at most);
- every 10 minutes even if nothing was reported, in case the system dropped an event. For
  folders that take over a minute to check, the interval is longer;
- when the folder disappears or comes back, for example on an external drive.

Each finding is one of four kinds: **modified**, **added**, **deleted** or **unreadable**.
A file phosphor can't read is never reported as deleted, and never skipped in silence.

The interface has light and dark themes with WCAG AA contrast, works from the keyboard, is
labelled for screen readers, and never relies on colour alone.

## Command line

`--check` compares a folder with the baseline you anchored in the app, without opening a
window. Use it from a scheduled task, a cron job or CI.

```console
$ phosphor --check C:\Users\Public\website
added       api\shell.php
modified    index.html
deleted     robots.txt
3 findings (checked 32 files)
```

| Exit code | Meaning |
| --- | --- |
| `0` | Every file matches the baseline |
| `1` | Something changed, or a file couldn't be read |
| `2` | Couldn't check: no baseline, wrong or missing key, or a baseline that can't be trusted |

Add `--json` or `--cef` to get the report in that format.

If the baseline is signed, put its key in the `PHOSPHOR_KEY` environment variable. It isn't
an argument because other users of the machine can often read those. For example, to check
every hour with cron:

```cron
0 * * * * PHOSPHOR_KEY="$(cat /root/.phosphor-key)" phosphor --check /srv/website || logger -p auth.alert "phosphor: check /srv/website"
```

Anyone who can read that key can sign a baseline of their own, so make sure the account
you are protecting against can't.

## Excluding files

Select **Exclusions** to edit the list, one pattern per line. By default it skips `target`,
`node_modules`, `.git`, `*.log` and `*.tmp`.

| Pattern | Excludes |
| --- | --- |
| `node_modules` | Any file or folder with that name |
| `*.log` | Any file whose name matches |
| `cache/` | Folders with that name, but not files |
| `docs/private`, `/build` | That path, counted from the protected folder |
| `logs/*.txt` | Matches in that folder only. `*` doesn't cross folders |
| `assets/**/*.map` | Matches at any depth. `**` covers any number of folders |

Lines that start with `#` are comments. Negated patterns (`!keep.log`) aren't supported.

The patterns are stored and signed with the baseline, so nobody can hide a file by editing
them later.

## How it resists tampering

The baseline is a file called `.phosphor.json` inside the protected folder. With a key set,
it is signed with HMAC-SHA256. The signing key is derived from what you type with Argon2id
(64 MiB, 3 passes, random salt), which makes guessing it slow.

| If an attacker | Phosphor |
| --- | --- |
| Edits a file and resets its date | Reports it: only the content counts |
| Rewrites the baseline to match | Rejects it: the signature doesn't match |
| Removes the signature | Warns you, if you opened the folder with a key |
| Rewrites or deletes the baseline while you are guarding | Keeps using the copy in memory and offers to restore the file |
| Makes a file unreadable | Reports it as unreadable |

What it can't do:

- **Protect you from someone who has your key**, or who controls the machine enough to
  replace phosphor itself.
- **Undo changes.** It tells you what changed. It can restore its own baseline, but not
  your files.
- **See changes that are reverted between two checks.**

### Upgrading from 0.1

- Baselines signed by 0.1 still open. Accept the baseline again to get the stronger
  signature. After that, 0.1 can no longer verify it.
- Patterns with a slash, such as `target/`, did nothing in 0.1 and now work. If you had any,
  review the exclusions and accept a new baseline.

## Architecture

```mermaid
flowchart LR
    subgraph FRONT["Two ways in"]
        APP["ui/<br/>egui window"]
        CLI["cli<br/>--check"]
    end
    subgraph CORE["core/ (no UI dependencies)"]
        WATCH["watcher<br/>file events, debounce"]
        TASK["task<br/>background scans"]
        BASE["baseline + ignore<br/>walk and hash"]
        INT["integrity<br/>compare"]
        STORE["store + signing<br/>load, verify, save"]
        REP["report<br/>JSON, CEF"]
    end
    DISK[(".phosphor.json")]

    APP --> WATCH & TASK
    TASK --> BASE
    CLI --> BASE
    APP & CLI --> INT & STORE & REP
    STORE <--> DISK
```

- **`core/`** hashes, compares, signs and exports, and is tested without a window.
- **`ui/`** draws the state and never does slow work: scans run on a worker thread, so a
  large folder doesn't freeze the window.
- **The watcher** runs on its own thread and only sends "something changed". The check always
  reads the files again.
- **The baseline is written atomically**: to a new temporary file that then replaces the old
  one, so a crash can't leave it half written.

Built with [eframe/egui](https://github.com/emilk/egui), `sha2`, `hmac`, `argon2`, `notify`
and `walkdir`.

## Contributing

Issues and pull requests are welcome. Before opening one, run:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

There are 67 tests, including some that drive the app's logic against real folders. When you
fix a bug, add a test that fails without the fix. Code comments are in Spanish; the
interface and this README are in English.

Ideas that are still open:

- Guard several folders at once, in tabs.
- Try and package it on Linux and macOS.

## License

[MIT](LICENSE)
