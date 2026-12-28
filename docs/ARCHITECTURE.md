# Architecture

Vigil is a Rust workspace that builds one Windows executable, `vigil.exe`: a native window drawn with gpui-kit,
a tray icon with the background watch, and the command lines. The core does everything that touches the system;
the window displays data and asks for things.

## Why this stack

- **One self-contained executable** (no runtime to install): the window renders on the GPU through Direct3D, so
  it starts in about a quarter of a second, runs as a single process and stays near 100 MB.
- **Native Windows access** through Microsoft's `windows` crate: one kernel query per process sample, PDH counters,
  DXGI, the Credential Manager, task dialogs, the notification area.
- **Type safety where it matters most**: the action engine that deletes, disables and quarantines as administrator,
  and the window, which hands it typed requests only.
- **A Windows 11 look** (Mica, Fluent design, the native title bar) with accessibility from the framework: every
  control is a UI Automation element with its role, name and state (see [NATIVE-UI.md](NATIVE-UI.md)).

## Layout

```
Cargo.toml              workspace
crates/
  vigil-i18n/           translations of the core's texts (English source in the code, catalogs in locales/)
  vigil-sys/            the one reader of Windows, for the pages and the scan alike (read-only): processes
                        (NtQuerySystemInformation), PDH metrics, DXGI GPUs, connections, elevation, the process
                        inspector (modules, hosted services), Windows services, startup entries, scheduled
                        tasks (Task Scheduler COM), firewall rules (INetFwPolicy2), installed programs (the
                        Uninstall keys), packaged apps, file signatures and version information, reliability
                        and sign-in events (the Event Log API), local accounts, groups and sessions (NetApi32,
                        Remote Desktop Services), the security posture (registry, WMI, the TPM API), Microsoft
                        Defender (WMI), Windows, shares and WMI subscriptions (`system.rs`), registry hooks,
                        certificate stores, network configuration, BITS (COM), service permissions, the
                        vulnerable driver blocklist, Windows Update history, startup impact, power and battery,
                        restore points, the watch's event-log reader. Shared pieces: `paths.rs` (where Windows
                        and Vigil keep things), `folders.rs` (which folders any program can write to),
                        `worker.rs` (work with a time limit, COM), `wmi.rs`
  vigil-scan/           read-only scan: collection (`collect/`: vigil-sys' readers, the registry and the disk, and
                        one embedded PowerShell script for the event logs), rules, analysis, posture, reports
                        (JSON, HTML) and export (CSV, SARIF), the signature cache, the AI agent (the OpenAI-
                        and Anthropic-compatible API standards, local CLI agents, the tool-calling loop),
                        anonymization, VirusTotal, the release check, and one module per source: browser
                        extensions and policies (`browsers.rs`), hooks, secrets, COM, remote access agents,
                        shell extensions, certificates, AMSI, network, BITS, hidden services and tasks,
                        vulnerable drivers
  vigil-actions/        every change to the system: the engine (guards, journal, quarantine, undo, tool runner) and
                        the operations, one `OPS` table per module (`ops/`, `storage/` for cleanup, duplicates
                        and the Recycle Bin, accounts, firewall, defender, tuning, autostart…)
  vigil-maint/          what the maintenance pages show, read-only: volumes, cleanup targets and what they hold,
                        the space analyzer, duplicate files, hardware, tuning state, insights
  vigil-core/           the service layer: app state, planner, request validation (`requests/`), native
                        confirmation, the action path (`service::run_action`), the window's reads and scan flow
                        (`api.rs`), settings and secrets, the background watch (`watch/`), its notifications and
                        automatic scans (`autoscan.rs`), the AI investigation, the Assistant, the MCP tool
                        registry and server (`mcp/`, `vigil mcp`), export, duplicates, restore points, the
                        update check (`version_check.rs`), the display sanitizer (`display.rs`), and the
                        read-only command lines (`vigil scan`, `list`, `ports`, `services`, `programs`,
                        `reliability`, `export`)
  vigil-app/            vigil.exe: the window (src/nav.rs, src/shell, src/pages, src/settings_ui, src/ui,
                        src/theme.rs), the live sampler, the tray and single-instance pieces (src/platform.rs),
                        the dialogs, the Ctrl+K palette (src/search.rs, src/palette.rs), the welcome
                        (src/welcome.rs), the catalogs (locales/) and the demo data (data/demo.json)
  vigil-testkit/        for tests only: random and damaged input, temporary trees and profiles
installer/              vigil.nsi (the per-machine installer, NSIS), build-setup.ps1, test-installer.ps1,
                        smoke-window.ps1 (every page and dialog of the window)
```

## One reader for each thing

What a page shows and what the scan judges come from the same code, so they never disagree:

- A page reads through `vigil-core`, which asks `vigil-sys`. The scan's collectors (`vigil-scan/src/collect/live.rs`,
  `system.rs`) ask the same functions and only change the shape: they write the keys and words that saved reports
  already use.
- Folders come from `vigil_sys::paths`; whether any program can write to one, from `vigil_sys::folders`.
- A list that several places need is written once: the sections and pages (`nav.rs`), the operations (`OPS`), the
  scan's jobs (`collect.rs`), the languages. Tests compare the copies that cannot be avoided (the smoke test's
  pages, the README, the demo's data) with the original.

## Security model

- The window displays data and asks for things; it never decides. It sends a typed `Request`
  (`vigil-core/src/requests/`), which rebuilds the action from the core's own state (the loaded report, the live
  process list, the targets it measured) and validates every value. `vigil-app` does not even depend on the action
  engine; a test checks that no file other than `actions.rs` hands anything to the action path.
- Every change is confirmed in a **native** Windows task dialog shown by the core (`confirm.rs`), owned by the main
  window, so text from the inspected computer cannot trigger an action. The window cannot answer one: the `Ui` it
  hands the core gives only the owner window and progress, and `confirm::ask` is private to the core. The same holds
  for the consent before findings go to an AI, and for History's undo. Destructive actions default to "Cancel" and
  offer a restore point first.
- A report opened from a folder any program can change (anything but the copy's own scans folder) is shown read-only:
  no plan or action is built from it, and a request from a finding must name the op and target the page showed.
- Only `vigil_actions::execute()` changes the system; it re-reads live state, applies the guards and journals what
  is needed to undo.
- Text that comes from the system (process names, paths, command lines, registry values) is drawn as plain text:
  nothing in the window interprets markup or follows links. `display.rs` shows bidirectional and invisible
  characters visibly (`⟨U+202E⟩`), in the window and in every confirmation, so a name cannot disguise itself. URLs,
  consoles and tools the window may open are allowlisted in the core.
- The background watch (`vigil-core/src/watch/`) only reads. Once a minute it compares a fingerprint of startup
  entries, services, scheduled tasks, drivers, registry hooks, certificates, DNS and proxies, security switches and
  remote-access ports (plus BITS jobs every five minutes and new events from a few Windows logs) with the last one
  saved in
  `%LOCALAPPDATA%\Vigil\watch\watch.json`, and turns each difference into an alert. A named mutex lets one copy of
  Vigil watch at a time, and a second mutex keeps one window per session (a second start shows the first window).
  The watch mutex's DACL allows only SYSTEM, Administrators and this user. When its name is already taken and no
  Vigil runs, another program is squatting on it: Vigil watches under a fallback name rather than not at all.
  That folder is the user's, and an elevated Vigil writes there too, so `userdir.rs` opens it by handle
  (`NtCreateFile` relative to the parent, no reparse points) and replaces the file by a flushed temporary file and
  a rename. A lock file shared by both copies serializes every change.
  - **What an elevated copy keeps to itself.** An elevated copy keeps its own state in
    `%ProgramData%\Vigil\watch\watch.json` (administrators only): its full baseline, plus the alerts that quote what
    only administrators can read. Those are scheduled tasks and their files, Defender exclusions, Security log
    events, and the absent-entry marks for them (`watch::split_private`).
  - **What it writes to the user's file.** Only the rest of the baseline and the other alerts. It moves alerts an
    older version left there that quote such data, and it never takes its baseline from the user's file, which any
    program of the user can change. Its first check records quietly.
  - **Showing alerts.** The window shows both lists merged (`Watcher::alerts`); private alerts carry ids from
    `1 << 40`, so the two never collide.

  Starting in the tray at sign-in is itself an action (`vigil.autostart`): confirmed, journaled and undoable like
  any other change.
- **What runs as administrator.** Everything the elevated process loads or runs comes from where only
  administrators can write:
  - DLLs from System32 only: the C runtime is linked statically (`.cargo/config.toml`), the PE's
    `DependentLoadFlags` is `LOAD_LIBRARY_SEARCH_SYSTEM32` (`/DEPENDENTLOADFLAG:0x800`, `vigil-app/build.rs`), and
    `main()` calls `SetDefaultDllDirectories` with the same flag before anything else.
  - The scan's PowerShell script through standard input, with `PSModulePath` limited to Windows' own modules. Its
    own activity is left out of the findings only by the exact hash of its command line and text, so a program that
    imitates it is reported.
  - Folders from `SHGetKnownFolderPath`, not from environment variables.
  - The data folder owned by Administrators and closed to everyone but Administrators and SYSTEM. It is created
    in one step with that security descriptor (`CreateDirectoryW`; the installer does the same). One that someone
    else owns or may write to is moved aside to `Vigil.untrusted-<time>`, never deleted, and a new one is created
    (the window and History say so). If it cannot be made private, the elevated copy runs read-only.
  - Reports read back at most 64 MB, state files (`watch.json`, `settings.json`, `ignored.json`) at most 8 MB.

  User-controlled programs (links, browsers, per-user uninstallers) start unelevated through Explorer
  (`vigil_actions::desktop`). A `vigil.exe` in a folder a standard program can change (`vigil_sys::location`: an
  `AccessCheck` of the folder and the file with the unelevated token) would load what is planted next to it, so
  Vigil warns before asking for rights. Cancel keeps it in read-only mode; started elevated directly, Cancel closes
  it. The installer's Program Files folder passes silently.
- **Quarantine restore** writes only to a local folder that is not the Windows folder, System32 or the data folder
  (`guard_file`). It holds every folder on the way open by handle, refusing reparse points and checking the final
  path, and creates the file with `CREATE_NEW`, so it never overwrites and never follows a junction swapped in
  meanwhile.
- The AI agent's answer is data: validated against a schema, never executed, and it can never lower the verdict of
  an item the local rules rate critical. API keys live in Windows Credential Manager; Settings only learns whether
  one is stored.
- **AI tools.** One registry of read-only tools (`vigil-core/src/mcp/registry.rs`, plus the context tools in
  `mcp/context.rs`: scan digest, related findings, a program's events, a file's history) serves two callers: `vigil mcp`
  (`mcp/server.rs`, MCP over stdio, newline-delimited JSON-RPC) and "Investigate with AI" (`investigate.rs`). The
  investigation loop (`vigil-scan/src/ai/agent.rs`) speaks tool calling in both API standards and gives the local
  agents the same tools by starting `vigil mcp` for that run (Claude Code `--mcp-config --strict-mcp-config`, Codex
  `-c mcp_servers.vigil.*`, Gemini CLI project settings plus a policy that allows only those tools). Trust
  boundaries: tool results are system data wrapped in a `{"tool", "data"}` envelope and capped per call and per
  investigation; the loop has limits on steps, calls, bytes and time, and can be cancelled; the final answer is
  validated (`investigate::validate`); the consent dialog is native; nothing a model returns can reach
  `vigil_actions::execute()`.
- **Signatures.** `vigil_sys::signature` asks Windows (`WTGetSignatureInfo`, the function behind
  `Get-AuthenticodeSignature`, then `WinVerifyTrust`): the catalogs that sign Windows' own files, then the file itself.
  The scan, the guards, the pages and the watch share it, and one rule of what counts as signed by Microsoft.
- **Signature cache.** Only an elevated scan keeps one, in `%ProgramData%\Vigil`; an entry is reused only while the
  file's content hash, size, time and file ID match, for at most 7 days on the same Windows build.
- **Network.** Besides the AI provider the user chose (after consent), the only call is the optional daily check for
  a new version (`vigil-scan/src/release.rs`, off by default): GitHub's latest-release endpoint of this repository,
  over HTTPS, with the version as the only thing sent. Nothing is ever downloaded or installed.
- Two API standards cover every model server: OpenAI Chat Completions (`vigil-scan/src/ai/openai.rs`) and Anthropic
  Messages (`ai/anthropic.rs`), each with any address the user sets. An address on this computer is "local": the
  data stays on the PC. When that server is Ollama (`/api/version`), `ai/ollama.rs` asks `/api/tags` which models
  really run here and refuses its cloud models, which would relay the inventory to ollama.com. Every network check
  goes through the `Probe` trait, so the tests use fakes and local servers only.

## The window

- `nav.rs` lists the sections and their pages once: key, icon, what each reads from the live sampler, the words that
  find it in the palette, and how it is built. The pane, the tabs, the palette, `--page`, the notifications, the
  README check and the smoke test all go by it.
- `shell/` is the window's content: the NavigationView (`pane.rs`), the title, tabs and status bar (`frame.rs`), the
  palette's side (`find.rs`) and opening and exporting reports (`reports.rs`). It builds a page the first time it opens
  and keeps it: a page (`pages::Page`) is told when it opens, with what to show first (`app::Focus`), and when it
  closes.
- Each page in `src/pages` reads through `data.rs` (the core, or `data/demo.json` with `--demo`) on the background
  executor and redraws when its data or the shared state it shows changes (`app.rs`: `Report`, the loaded report;
  `Scan`, the scan in progress; `Background`, the watch and Defender's scans).
- Live pages (Home, Processes, Performance, Optimize) take their numbers from one sampler thread
  (`live.rs`) that runs only while such a page is open and the window is visible.
- Requests run on their own thread (`actions.rs`) so the confirmation's modal loop never blocks the window; scans,
  the space analysis and the AI investigation report progress through channels.

## Stored formats

The report (`-report.json`), the journal (`journal.jsonl`), quarantine records and backups have stable formats, so
History can undo what an earlier session recorded and reports open in any later version. Recorded reference data
next to each crate keeps them stable:

| What | Where | Checked |
|---|---|---|
| Analysis of two fictitious infected computers | `vigil-scan/tests/data` | items, ids, verdicts, levels, scores, flags, summary, HTML |
| Actions offered per finding (planner) | `vigil-core/tests/data` | the 61 actions of the 23 items |
| A journal, a quarantined file and a task backup | `vigil-actions/tests/data/formats` | read, undone, restored byte for byte |
| Insights and cleanup targets | `vigil-maint/tests/data` | texts and order |

## Languages

English is the source language everywhere. The window's texts live in `crates/vigil-app/locales/<code>.json`
(`en.json` is the source); the core translates its texts with `vigil_i18n::tr!` and
`crates/vigil-i18n/locales/<code>.json`. Tests fail when a catalog misses a string the code uses, when it keeps one
no code uses, and when a translation does not keep the English placeholders.

## Build and release

- `.github/workflows/ci.yml` runs on every push to main and every pull request: formatting, clippy with warnings as
  errors, the tests, and an installer job that builds the setup and, on the runner (an administrator without UAC),
  installs it silently, checks the files, the Start menu shortcut and its AppUserModelID, runs `vigil --help` and
  an MCP handshake, upgrades from an earlier release, installs over itself and uninstalls
  (`installer/test-installer.ps1`).
- `.github/workflows/release.yml` runs on a `v*` tag: the same checks and installer test, then the setup, the
  portable executable and `SHA256SUMS.txt` (LF line ends) attached to a draft release.

## Commands

```bat
cargo run -p vigil-app                      :: the app (debug builds do not ask for UAC; add -- --elevate)
cargo run -p vigil-app -- --demo            :: every page with fictitious data
cargo run -p vigil-app -- scan --ai off     :: command-line scan, local rules only
cargo build --release -p vigil-app          :: target\release\vigil.exe (fxc.exe from the Windows SDK)
powershell -File installer\build-setup.ps1 -Out dist                 :: the setup (NSIS)
powershell -File installer\test-installer.ps1 -ChecksOnly -Exe target\release\vigil.exe   :: checks needing no rights
cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings
```
