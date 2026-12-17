# System Monitor

A lightweight, cross-platform system monitoring tool that runs in the background and alerts you when something needs attention. Like having a sysadmin watching your machine 24/7.

## Why not just use top or htop?

| | `top` | `htop` | `system-monitor` |
|---|---|---|---|
| CPU / memory / disk | per-process only | per-process only | per-process + system-wide trends |
| Trend analysis | - | - | tracks patterns over time (increasing, volatile, steady) |
| Anomaly detection | - | - | flags unusual network activity and resource spikes |
| Desktop notifications | - | - | alerts you when thresholds are breached |
| Remote alerts | - | - | webhook to Slack, Discord, ntfy or any URL |
| Status bar / script output | - | - | `status --short` and `status --json` |
| Per-process watch rules | - | - | alert when a named app exceeds a memory or CPU limit |
| Background daemon | - | - | runs silently, no terminal needed |
| Temperature monitoring | - | - | CPU/GPU temps with configurable warnings |
| Temp file cleanup | - | - | find and clean old temp files by age |
| Recommendations | - | - | actionable suggestions based on system state |
| Runtime dependencies | pre-installed | ncurses | none — single static binary |
| Requires terminal open | yes | yes | no — daemon mode runs in background |

`top` and `htop` show you what's happening **right now**. system-monitor tells you **what's wrong and what to do about it**.

## Quick install

**macOS / Linux (Homebrew):**
```bash
brew tap miky-rola/tap && brew trust miky-rola/tap && brew install system-monitor && brew services start system-monitor
```
> Recent Homebrew versions require `brew trust miky-rola/tap` before installing from a third-party tap. If you omit it and see an "untrusted tap" error, run it and retry.

**Cargo:**
```bash
cargo install system-monitor-rs
system-monitor daemon
```

**Linux (binary):**
```bash
curl -L https://github.com/miky-rola/system-monitor/releases/latest/download/system-monitor-linux-x86_64.tar.gz | tar xz && sudo mv system-monitor-linux-x86_64 /usr/local/bin/system-monitor
```

**macOS Apple Silicon (binary):**
```bash
curl -L https://github.com/miky-rola/system-monitor/releases/latest/download/system-monitor-macos-aarch64.tar.gz | tar xz && sudo mv system-monitor-macos-aarch64 /usr/local/bin/system-monitor
```

**Windows:** Download from [GitHub Releases](https://github.com/miky-rola/system-monitor/releases) and add to PATH.

## Upgrade

**Homebrew:**
```bash
brew update && brew upgrade system-monitor && brew services restart system-monitor
```
> If `brew update` reports the tap is untrusted, run `brew trust miky-rola/tap` once, then re-run the upgrade.

**Cargo:**
```bash
cargo install system-monitor-rs --force
```

**Windows:**
```powershell
Invoke-WebRequest -Uri https://github.com/miky-rola/system-monitor/releases/latest/download/system-monitor-windows-x86_64.exe.zip -OutFile system-monitor.zip; Expand-Archive -Force system-monitor.zip -DestinationPath "$env:LOCALAPPDATA\system-monitor"
```

**Binary (Linux/macOS):** Re-run the install command above — it always pulls the latest release.

### Build from source

```bash
git clone https://github.com/miky-rola/system-monitor && cd system-monitor && cargo build --release
```

## Usage

```bash
system-monitor                  # Full system report (30s collection)
system-monitor daemon           # Background monitor with notifications
system-monitor status           # Quick snapshot; --short or --json for status bars and scripts
system-monitor doctor           # Diagnostic report with suggested commands; --prompt, --copy
system-monitor show-temp-files  # List the 500 largest temp files with sizes and ages
system-monitor clean-temp       # Interactively clean temp files by age
system-monitor config           # Show config path and current settings
```

### Global flags

```
--config <path>    Use a custom config file
--no-notify        Disable all alerts (desktop notifications and webhook)
--interval <secs>  Override daemon check interval
```

### macOS notifications

Alerts are delivered through macOS Notification Center. If they don't appear, allow notifications for **Script Editor** in System Settings → Notifications, and make sure Focus / Do Not Disturb is off. On Apple Silicon, CPU/GPU temperatures are read from the built-in thermal sensors — no extra setup needed.

### Status bars and scripts

`system-monitor status` takes one quick sample (well under a second) and prints
it without the startup banner, so it can feed a status bar or a script:

```bash
system-monitor status            # a few readable lines
system-monitor status --short    # CPU 14% | MEM 61% | 58°C | OK
system-monitor status --json     # one line of JSON
```

`--short` ends with `OK`, or with `ALERT:` and the thresholds that are breached
(for example `ALERT: memory, temperature`). The temperature is left out on
machines without a sensor. `--json` has a stable shape:

```json
{"schema_version":1,"health":"ok","cpu_percent":14.2,"memory_percent":61.0,"swap_percent":12.5,"temperature_celsius":58.1,"disk_percent":71.3,"alerts":[],"top_processes":[{"name":"node","pid":4242,"cpu_percent":88.0,"memory_bytes":734003200}]}
```

`health` is `alert` whenever `alerts` is not empty, using the same thresholds as
the daemon. `disk_percent` is the fullest disk. `swap_percent`,
`temperature_celsius` and `disk_percent` are `null` when there is no such
reading. A process's `cpu_percent` is per core, so 100 means one full core.

A few ways to use it:

```bash
# tmux (~/.tmux.conf)
set -g status-right '#(system-monitor status --short)'
```

```sh
#!/bin/sh
# SwiftBar: save as sysmon.10s.sh in your plugin folder
system-monitor status --short
```

```json
// Waybar
"custom/sysmon": { "exec": "system-monitor status --short", "interval": 10 }
```

### Doctor

`system-monitor doctor` prints one diagnostic report: vital signs, active alerts
and other findings, the heaviest processes, the hottest sensors, temp-file
totals, and commands you could run next (`renice`, `kill`,
`system-monitor clean-temp`). It only prints the commands and never runs them,
and it never suggests stopping a critical system process.

```bash
system-monitor doctor            # readable report
system-monitor doctor --prompt   # Markdown, ready to paste into an AI assistant
system-monitor doctor --copy     # also copy the output to the clipboard
```

`--prompt` leaves the hostname out, but it does list process names, so read it
before sharing. `--copy` uses `pbcopy` on macOS, `clip` on Windows, and
`wl-copy`, `xclip` or `xsel` on Linux.

### Webhook alerts

To get alerts on your phone or in a chat channel, which is the practical option
on a headless server, add a webhook URL:

```toml
[notifications]
desktop = false   # optional: skip desktop notifications on a headless machine
webhook_url = "https://ntfy.sh/my-topic"
```

Every alert is then also sent there, with the same cooldown as desktop
notifications. The payload is chosen from the URL:

| URL host | What is sent |
|---|---|
| `hooks.slack.com` | Slack message (`{"text": ...}`) |
| `discord.com` | Discord message (`{"content": ...}`) |
| `ntfy.sh` | plain text with a `Title` header |
| anything else | JSON with `source`, `host`, `kind`, `title` and `message` |

Set `webhook_format` to `generic`, `slack`, `discord` or `ntfy` to choose
yourself, for example for a self-hosted ntfy server. Pushover is not supported
directly, because it needs a token and user key rather than a single URL.

Webhooks are sent with the system `curl`, which must be on your `PATH`. It
ships with macOS, Windows 10 and later, and most Linux distributions. The URL
is treated as a secret: it is passed to `curl` on standard input, so it never
shows up in the process list, and `system-monitor config` prints only its host.

### Watch rules

Watch rules let the daemon alert on specific apps, such as a leaking dev server
or a local model that will not let go of the CPU:

```toml
[[watch]]
process = "ollama"
memory_mb = 8192     # combined memory, in MiB
cpu_percent = 100    # combined CPU; 100 = one full core
for_secs = 300       # only after the limit has been exceeded for 5 minutes

[[watch]]
process = "node"
memory_mb = 4096
```

`process` matches any process whose name contains it, ignoring case, and the
limits apply to the combined usage of everything that matches, so an app split
across many helper processes is judged as a whole. Set `memory_mb`,
`cpu_percent` or both. `for_secs` defaults to 0, which alerts on the first
check over the limit. Watch alerts use the same channels and cooldown as the
other alerts.

### Apply coolant

When you run `system-monitor` (interactive monitor mode) and a temperature sensor
is over the configured threshold, it offers to "apply coolant":

```
Temperature is 92.4°C (over the 80.0°C threshold).
Apply coolant by lowering priority of the top CPU processes? [y/N]:
```

Software can't physically cool the chip, so "coolant" means **reducing CPU load**:
answering `y` lowers the OS scheduling priority of the heaviest CPU-consuming
processes (`renice` on macOS/Linux, `PriorityClass = Idle` on Windows). It never
kills anything; critical system processes and the monitor itself are always
skipped. On macOS and Linux the lowered priority stays until the process
restarts, because raising it again needs `sudo renice`.

Configure it under `[coolant]` (see below): `enabled`, how many processes to
target (`top_processes`), and the priority to set (`nice_level`). Two lists
narrow what may be throttled, both matching any process whose name contains the
text, ignoring case: if `allow` is not empty only matching processes are
touched, and anything matching `deny` is always left alone.

#### Automatic coolant in the daemon

By default the prompt only appears in interactive mode and the background daemon
never throttles on its own. To let it act, opt in:

```toml
[coolant]
auto_daemon = true
consecutive_checks = 3        # checks in a row over the temperature threshold
allow = ["ollama", "node"]    # optional
deny = ["postgres"]           # optional
```

The daemon then applies coolant once a sensor has stayed over
`thresholds.temperature_celsius` for `consecutive_checks` checks in a row. It
throttles each process only once, logs what it did, and sends a
"Coolant applied" alert. Because the change lasts until a process restarts, an
`allow` list is a good idea.

## Running as a service

**macOS (Homebrew):**
```bash
brew services start system-monitor
```

**macOS (manual):**
```bash
cp service/com.mikyrola.system-monitor.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.mikyrola.system-monitor.plist
```

**Linux (systemd):**
```bash
cp service/system-monitor.service ~/.config/systemd/user/
systemctl --user enable --now system-monitor
```

**Windows:** See [service/README-windows.md](service/README-windows.md).

## Configuration

Works out of the box with sensible defaults — no config file needed. Run `system-monitor config` to see your current settings and config path.

To customize thresholds, copy the example config:

**macOS:**
```bash
mkdir -p "$HOME/Library/Application Support/system-monitor"
cp config.example.toml "$HOME/Library/Application Support/system-monitor/config.toml"
```

**Linux:**
```bash
mkdir -p ~/.config/system-monitor
cp config.example.toml ~/.config/system-monitor/config.toml
```

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force -Path "$env:APPDATA\system-monitor"
Copy-Item config.example.toml "$env:APPDATA\system-monitor\config.toml"
```

Then edit the file to change any values. See [config.example.toml](config.example.toml) for all options. Defaults:

| Setting | Default |
|---------|---------|
| CPU alert threshold | 90% |
| Memory alert threshold | 80% |
| Temperature warning | 80°C |
| Disk alert threshold | 90% |
| Daemon check interval | 60s |
| Notification cooldown | 5 min |

## Example output

![System Monitor Screenshot 1](https://res.cloudinary.com/dxbz61zly/image/upload/v1736711345/Screenshot_2025-01-12_193745_nmffv9.png)

![System Monitor Screenshot 2](https://res.cloudinary.com/dxbz61zly/image/upload/v1736711377/Screenshot_2025-01-12_194048_jofbyg.png)

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature-name`
3. Write tests first, then implement
4. Run `cargo test && cargo clippy -- -D warnings`
5. Submit a Pull Request

## License

MIT - see [LICENSE](LICENSE)

## Contact

Miky Rola - mikyrola8@gmail.com
Project Link: https://github.com/miky-rola/system-monitor
