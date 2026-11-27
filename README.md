# Universal Miner Sweet-Spot Finder

Point it at a miner on your network. It works out what firmware is running,
decides whether that firmware is **open source and programmable**, reads the
firmware's *own* lowest/highest frequency, voltage or power settings, then
sweeps them and reports the most efficient setting it measured.

If the firmware is closed source, it says so and refuses to touch the miner.

Nothing is guessed and nothing is hard-coded per model: the limits come from
the firmware itself. The same adapter code covers a Bitaxe, a NerdQAxe, a
BraiinsOS Antminer, or anything else with an open, documented API.

Writes are fail-closed. A real device is **read-only until its exact
manufacturer / model / hardware-revision / firmware identity is listed in
`support.verified`**; the shipped list is empty on purpose. Run `scan` first:
its report says whether that exact device is writable, and why.

---

## Windows EXE (no Python needed)

A ready-built single file ships in the repository root as
[`Universal-Miner-Sweetspot.exe`](Universal-Miner-Sweetspot.exe). Download or
copy it to a normal folder you can write to (not `C:\Program Files`), and run it:

```powershell
Universal-Miner-Sweetspot.exe discover
Universal-Miner-Sweetspot.exe scan 192.0.2.10
Universal-Miner-Sweetspot.exe web --open
```

To move it to another PC, copy that one file - there is nothing to install and
no other file to bring along.

It keeps `runs/`, `devices/` and `network-report.html` next to the EXE. The
first start is a few seconds slower because the single file unpacks itself into
a temporary folder. Build it yourself with:

```powershell
python -m PyInstaller --onefile --name Universal-Miner-Sweetspot ^
  --icon "tiktok-app-icon.ico" ^
  --add-data "config.json;." --add-data "royal_R_3d_loop.gif;." --add-data "brand.mp4;." ^
  --exclude-module cv2 sweetspot.py
```

`tiktok-app-icon.ico` is the multi-size Windows icon generated from
`tiktok app logo.jpg`; the build embeds it into the EXE.

---

## macOS app (static checks only)

`macos/Universal Miner Sweetspot - Mac.zip` contains an unsigned `.app` bundle
with both Intel and Apple Silicon Python runtimes. It was inspected statically
on Windows (ZIP integrity, plist parse, shell syntax, Mach-O headers and file
hashes) but it is **NOT RUNTIME-TESTED ON A REAL MAC**. Launcher execution,
Gatekeeper/quarantine behaviour and first-run dialogs remain unverified. The
app console binds to `127.0.0.1` only. See `macos/README-Mac.txt` for details.

---

## Quick start

1. **Install Python** (once only - skip this if you use the EXE above) -
   <https://www.python.org/downloads/>
   - During install, tick **"Add python.exe to PATH"**.
   - Everything here is standard library only - there is nothing to `pip install`.

2. **Double-click `Find-Miners.bat`** - it searches your network and numbers
   every miner it finds, so you do not have to look up the IP yourself. It also
   writes **`network-report.html`**: every miner, its firmware and its declared
   limits. The IPs in that page are links into the local web console, so let
   `Find-Miners.bat` start the console (it offers to) - a `file://` copy opened
   without the console has nothing to serve those links and clicking does
   nothing.

3. **Double-click `Start-Sweetspot.bat`**, type the IP (or pick from the list
   `Find-Miners.bat` printed).

4. Read the detection screen. It shows the firmware, whether it is open source,
   and the limits the firmware declares.

5. Say `y` to sweep. Your original settings are restored when it finishes, and
   its HTML report opens automatically. Nothing is applied to the miner: to use
   the measured winner, run with `--save` (or press **Save best point** in the
   console) and confirm it explicitly.

Three more helpers:

| File | What it does |
|---|---|
| `Find-Miners.bat` | Scans the local network, lists every miner with its firmware, writes `network-report.html`, and lets you pick one. Read-only. |
| `Open-Console.bat` | Starts the local web console in the background, waits for the port it actually bound, opens that URL in your browser, then closes its own window. A second launch opens the existing dashboard instead of starting another server. The server keeps running with no window; a startup error keeps the window open with the end of the per-user `console-startup.log`. `console.bat` is an alias. Foreign programs are never stopped. |
| `Scan-Miner.bat` | Read-only. Detects one miner's firmware and prints its limits. Changes nothing. |
| `Run-Multiple-Miners.bat` | Scan several IPs, then ask about each programmable one in turn. There is no unattended multi-miner sweep and nothing is saved automatically. |

Prefer the command line? Same thing:

```powershell
python sweetspot.py discover                     # find miners, then pick one
python sweetspot.py scan 192.0.2.10          # read-only detection
python sweetspot.py web --open                   # local console in the browser
python sweetspot.py run  192.0.2.10          # sweep (asks first)
```

---

## Which firmwares are supported?

| Firmware | Devices | Open source | Sweep | What is swept |
|---|---|---|---|---|
| **AxeOS / ESP-Miner** | Bitaxe Gamma/Supra/Hex, NerdQAxe, 601/602 ... | Yes (GPL-3.0) | Full | frequency + core voltage |
| **BraiinsOS / BOS+** | Antminer S19/S21 family, ... | Yes | Full | power target in watts (it autotunes freq/volt itself) |
| **CGMiner / BFGMiner** | many older miners | Yes | Read only | nothing - telemetry only, refuses to write |
| **LuxOS / VNish / Bitmain / Whatsminer / Innosilicon / Avalon** | stock firmware | No | Refused | nothing - closed source |
| **Unknown** | anything else | - | Refused | nothing - nothing to build a plan from |

The "refused" cases are not a bug. A closed-source firmware has no documented,
safe way to change its limits, so there is nothing this tool could honestly
discover or safely write.

Open source and programmable is necessary but not sufficient. A device is
writable only when its **complete identity** - `manufacturer`, `model`,
`hardware_revision` and `firmware` - exactly matches an entry in
`config.json` → `support.verified` (case-insensitive, no partial matches). The
shipped `verified` list is **empty on purpose**, so every real device starts
read-only until you add the exact combination you have checked yourself:

```jsonc
"support": {
  "verified": [
    { "manufacturer": "Bitaxe", "model": "gamma",
      "hardware_revision": "v2.0", "firmware": "v2.15.1" }
  ]
}
```

An incomplete identity is reported as unknown and is also read-only. The only
way a real device becomes writable is an explicit exact-identity entry - never a
shared model name, a similar ASIC, or a firmware version prefix.

---

## Commands

### `discover` - find the miners first

```powershell
python sweetspot.py discover
python sweetspot.py discover --subnet 192.0.2.0/24
python sweetspot.py discover --json
python sweetspot.py discover --all --yes
python sweetspot.py discover --open          # write the HTML and open it
```

Searches the network this PC is on (or the subnets you name), prints a numbered
list, and lets you choose which miner to check:

```
Found 3 miner(s):

   #  IP              Firmware                  Tune  Open  Details
  --  ----------------------------------------------------------------------
   1  192.0.2.10   AxeOS / ESP-Miner         yes   yes   gamma v2.15.1
   2  192.0.2.11   BraiinsOS / BOS+          yes   yes   S19j Pro
   3  192.0.2.12   Bitmain stock (Antminer)  no    no    Antminer S19

  Which one do you want to check? [1-3, numbers like '1 3', a=all, q=quit]:
```

The **Tune** column is the answer to "can this one be swept?" - `no` means the
firmware is closed source or has no writable setting. Selecting a miner runs the
same read-only detection as `scan`, then asks whether to sweep it.

| Option | Meaning |
|---|---|
| `--subnet SPEC` | What to search. `192.0.2.0/24`, `192.0.2`, or repeat it for several networks. Default: this PC's own /24. |
| `--ports LIST` | Ports to probe. Default `80,8080,443,4028,50051`. |
| `--probe-timeout N` | Per-port connect timeout while searching (default 0.35 s). |
| `--workers N` | Parallel connections (default 128). |
| `--all` | Skip the picker and use every miner found. |
| `--yes` | Skip the sweep prompt only when exactly one miner is selected. A multi-miner selection is always confirmed one miner at a time. |
| `--show-unknown` | Also list devices that answered but are not miners. |
| `--html [PATH]` | Write a browser-viewable report. Default `network-report.html` next to `sweetspot.py`. |
| `--no-html` | Do not write the HTML report. |
| `--open` | Open the HTML report in the default browser when the scan finishes. |
| `--console-url URL` | Base URL the miner IPs in the report link to (default: the running console's actual URL, otherwise `http://127.0.0.1:8765`). |
| `--no-links` | Write the report with plain, non-clickable IPs. |
| `--no-save` | Do not write `devices/<ip>.json`. |
| `--json` | Print the discovery result as JSON and stop (no picker, no HTML). |

Discovery never writes to a device. It only connects, reads and identifies.

`network-report.html` is a single self-contained file (inline CSS, no internet
needed). It lists every miner with its IP, firmware, model/build, whether it is
open source, whether it can be tuned, the ports that answered, its confidence,
and the **limits the firmware itself declared** (frequency, voltage, power cap).
It also notes anything worth knowing, such as a closed firmware or a Bitaxe with
`overclockEnabled = 0`. With `--show-unknown` the devices that answered but were
not miners are listed at the bottom.

Both HTML pages (this one and each sweep's `report.html`) show the animated
`royal_R_3d_loop.gif` in the top-left corner, exactly like the dashboard in the
other Bitaxe project. The GIF is embedded into the page as a `data:` URI, so the
file still animates when you open it on another PC or send it to someone - you
do not need to keep the GIF next to the HTML.

```powershell
python sweetspot.py discover --html                 # network-report.html
python sweetspot.py discover --html miners.html  # somewhere else
python sweetspot.py discover --open                 # write it and open it
python sweetspot.py discover --no-html              # terminal list only
```

### `scan <ip>` - look first, change nothing

```powershell
python sweetspot.py scan 192.0.2.10
python sweetspot.py scan 192.0.2.10 --json
python sweetspot.py scan 192.0.2.10 --user root --password <your-password>
```

Shows:

- open ports and the SSH banner
- firmware family, build, model, ASIC and algorithm
- whether it is **open source** and **programmable**
- the **declared limits** read from the firmware (`400-1000 MHz`, `1000-1400 mV`, ...)
- the evidence each conclusion is based on, and a confidence level

It also writes `devices/<ip>.json` (see below). Add `--no-save` to skip that,
`--no-preflight` to skip the live sanity checks.

`scan` never writes to the miner.

### `run <ip>` - the sweep

```powershell
python sweetspot.py run 192.0.2.10
python sweetspot.py run 192.0.2.10 --plan grid --yes
python sweetspot.py run 192.0.2.10 --priority hashrate
python sweetspot.py run 192.0.2.10 --dry-run
```

| Option | Meaning |
|---|---|
| `--plan auto` | Adaptive: volt scan -> frequency scan -> fine volt. About a third of the points. **Default.** |
| `--plan grid` | Every combination in the window. Slower, more thorough. |
| `--priority efficiency` | Recommend the lowest J/TH (cheapest to run). **Default.** |
| `--priority hashrate` | Recommend the highest TH/s. |
| `--settle N` / `--measure N` / `--samples N` | Override the timing per point. |
| `--yes` | Do not ask for the sweep confirmation. |
| `--save` | After a clean run, ask whether to save the most efficient point. Default: save nothing. |
| `--yes-save` | Save the most efficient point after a clean run without the save prompt. `--yes` alone never saves. |
| `--force` | Sweep even when the miner has no pool work. |

A run only recommends. It never writes a winner unless you pass `--save` and
confirm, or run `sweetspot.py save --dir <run folder>` later. A run that was
stopped, hit a safety guard, errored, or could not verify its restore can never
be saved.
| `--dry-run` | Print the plan and exit; nothing is written. |
| `--outdir DIR` | Write results somewhere other than `runs/<ip>_<timestamp>`. |
| `--no-open` | Do not open `report.html` when the run finishes. It opens by default. |
| `--quiet` | Skip the detection/plan chatter, print only the report. |

On a two-knob device the auto plan looks like this:

```
stage 1: Core voltage at 525 MHz     6 points
stage 2: Frequency at the winning voltage   12 points
stage 3: one step either side of the winner  2 points
```

### `resume --dir <folder>` - continue an interrupted run

```powershell
python sweetspot.py resume --dir runs/192.0.2.10_2026-10-25_19-03-20
```

Reads `run.json` from that folder, keeps every point that already produced a
measurement, and retries only the points that failed for a transient reason
(offline, apply failed, no data). The IP and settings come from the saved run.

### `devices` - what has been discovered so far

```powershell
python sweetspot.py devices
```

Lists every `devices/<ip>.json` with its firmware and whether it is programmable.

### `web` - the local console

```powershell
python sweetspot.py web            # prefers http://127.0.0.1:8765/network
python sweetspot.py web --open     # same, and opens the browser
python sweetspot.py web --port 8766
```

Port 8765 is preferred, but a conflict is no longer fatal. The console binds
its socket first; if 8765 is occupied it tries 8766, 8767 and the next ports,
then an OS-assigned port. The bound socket is kept open, so nothing can take
the chosen port before the server uses it. Every URL printed, opened, stored,
or written into a regenerated report uses that actual port. A program already
holding 8765 is left running; the console never kills it.

Or just double-click **`Open-Console.bat`** (or `console.bat`, same thing).
It starts the server with no window, reads the port and URL from
`console-state.json`, opens the recorded URL in your browser, and then closes
its launcher window. Launching it again opens the existing dashboard instead
of starting a second server. The server keeps running after that; stop only
that console with **`Stop-Console.bat`**, which checks the recorded PID,
command line, ownership of the recorded port and `Server` header before
stopping anything.

State and diagnostics live in `%LOCALAPPDATA%\Universal-Miner-Sweetspot`
(override with `SWEETSPOT_STATE_DIR`), not beside the EXE:

- `console-state.json` - `pid`, `port`, `host`, `url`, attempted ports
- `console-startup.log` - startup output and the exact bind error

If startup fails, the launcher stays open and prints the end of
`console-startup.log`; a windowless EXE also shows a short error dialog with
that log path. No secrets are written to either file. If `network-report.html`
is missing, the console runs one read-only scan after binding and writes the
report with links pointing at the actual port, so opening the console does not
land on an empty page.

The console serves two pages from one local web server:

| Page | What it shows |
|---|---|
| `/network` | The `network-report.html` that `discover` wrote. The IP of every miner is a link; the page inlines the report and rewrites those links to `/miner/<ip>`, so a click always stays on the console that served it. |
| `/miner/<ip>` | That miner's sweet-spot page: model, firmware, live hashrate, power, J/TH, ASIC and VR temperature, frequency, voltage, fan, the declared operating envelope, the guards, the sweep plan it *would* run, and what the saved runs actually verified. |

A report regenerated at console startup points its miner IPs at the port that
was actually bound. An older report may still contain `8765` links from when
it was written; served through the console those links are rewritten to
relative `/miner/<ip>` paths, so a click stays on the console that rendered the
page even after a fallback port change. Use `discover --no-links` for plain,
non-clickable IPs, or `--console-url` to choose a different host.

**Start / Stop / Open report** are on every miner page:

- **Start Sweet Spot** asks for confirmation, re-reads the miner, then spawns
  `python sweetspot.py run <target> --yes` in the background with a
  run lock, `console.log` and a stop file. It does **not** open a console
  window: the server itself has no visible window, and the CLI's output
  streams into the **Sweet Spot run log** on the page. Nothing is written by the
  web process itself. If the miner is offline, read-only, fails the support
  policy, needs a login, or a run is already active, the page explains why in
  the run bar instead of silently disabling the button. `overclockEnabled = 0`
  blocks Start: the firmware has locked frequency/voltage changes, so no sweep
  is attempted. When a run finishes on its own, the page opens its report
  automatically - but the winner is **not** applied.
- **Save best point** is shown only when the last run finished cleanly, restored
  its originals and measured a usable point. It asks for the browser's
  `confirm()`, then calls `sweetspot.py save`, which re-reads the miner,
  revalidates the point against the firmware's current limits, applies it and
  reads it back. A stopped, failed or unverified run can never be saved.
- **Stop** writes the stop file. The engine finishes the current step, restores
  the original settings, writes `report.html`, and releases the lock. A stopped
  run does **not** save its best point - nothing is saved automatically, ever.
- **Open report** always opens `/report/<ip>`. A finished run serves its
  `report.html`; a missing report shows a page that says why and links back.
- The **Sweet Spot run log** polls `/log/<ip>` every 2 s while a run is active
  and every 8 s otherwise. `console.log` in the run folder keeps the complete
  output. It is this tool's own output, not the miner's firmware log.
- The **Miner Logs** panel is the firmware's own live log. On AxeOS/ESP-Miner it
  follows `ws://<ip>/api/ws`; `/minerlog/<ip>` returns a JSON snapshot and
  `/minerlog/<ip>/stream` is a Server-Sent Events stream. Lines are shown only
  when the firmware sends them, ANSI colour is stripped, and a firmware with no
  log endpoint says so instead of inventing entries.
- Live readings refresh every 2 s from `/live?ip=<ip>`. That endpoint re-reads
  the adapter (AxeOS: `GET /api/system/info`), so every number, unit and
  freshness stamp on the page is a new firmware read. A field the firmware does
  not report is shown as unavailable, never as zero.
- The page requires an explicit loopback origin (`http://127.0.0.1`,
  `http://localhost` or `http://[::1]` on the bound port) with a page token,
  and uses an enforced loopback-only bind. Non-loopback hosts are refused
  before any socket is created; there is no LAN opt-in. `/start`, `/stop` and
  `/save` are the only POST routes. `/save` acts only after the browser confirmation and reuses the
  same re-detect / validate / apply / read-back / restore-on-failure path as the
  CLI; `/start` and `/stop` use the existing snapshot/guard/restore path.

A `run.json` left at `status: running` with no live console process is shown as
**interrupted**, never as an active run. It also refuses to invent numbers. If
the firmware does not report power, J/TH is left blank; if the live frequency
or voltage is outside the window the firmware declares, it is shown in amber
instead of being clamped; a miner with no saved run says **no verified sweet
spot yet**, and a failed run is shown with its failed point and whether the
original settings were restored.

Beside the IP address on the miner page - and beside each miner IP in
`/network` - a small indicator shows what that IP is doing right now. While that
IP's run is live, four little cubes gather into one block, hold, and build again
(the same building-blocks animation on both pages). Both turn into a small
static dot the moment **Stop** is pressed (amber) and when the run is done
(green), failed (rose), stopped (amber) or still waiting (dim). They are driven
by the same run lock, stop file and `run.json` as the run bar
(`/status?ip=<ip>`), so no timer can make an untested IP look busy. A run started
from the CLI (`sweetspot.py run`, `Run-Multiple-Miners.bat`) or by another
console process does not hold this console's run lock and is therefore not drawn
as running here. On `/network` the indicator is added to the served copy only;
`network-report.html` on disk stays byte-for-byte as `discover` wrote it.

The console streams the animated `royal_R_3d_loop.gif` from the project folder
(or the Desktop copy when present) rather than embedding it, so the pages stay
small. `network-report.html` keeps its own embedded GIF.

On the miner pages, the two-line "Universal Miner / Sweet-Spot Console" title is
replaced by the looping clip `brand.mp4` (served as `/brand.mp4`), sized to fit
inside the header bar between the logo and the Refresh button: 52 px tall and
400 px wide, narrowing automatically on small screens. If the file is missing,
the text title comes back automatically. The clip is muted so browsers allow it
to autoplay, and range requests are supported so it starts instantly.

---

## Exit codes

| Code | Meaning |
|---|---|
| 0 | finished, usable results |
| 1 | nothing answered at that address / no miner found by `discover` |
| 2 | run failed (no telemetry, no original settings, ...) |
| 3 | finished, but no usable point |
| 4 | stopped by a safety guard (temperature / errors / power) |
| 5 | not open source, or not programmable - refused |
| 6 | credentials required (`--user` / `--password`) |

---

## What happens during a sweep

For every point in the plan:

1. Apply the setting through the firmware's own API.
2. Check the device really applied it (a large mismatch aborts on the first point).
3. Wait for it to **settle** (60 s in the shipped `config.json`, 300 s on
   BraiinsOS; the code fallback when the key is missing is 150 s).
4. **Measure** for 180 s (three minutes), sampling 6 times, averaging the settled
   part (300 s on BraiinsOS).
5. Record TH/s, watts, J/TH, ASIC temp, VR temp, fan rpm, hardware error %.
6. Stop immediately if a safety guard trips.

Afterwards the original settings are read back and verified, and the report is
written. The whole time, the miner keeps hashing - this is a measurement run,
not a factory reset.

### Safety guards (defaults, `config.json`)

| Guard | Default | Action |
|---|---|---|
| ASIC temperature | 75 C | stop, restore, report |
| VR temperature | 87 C | stop, restore, report |
| Hardware errors | 2.0 % | stop, restore, report |
| Hashrate present | required | never sweep a miner that is idle |
| Missing telemetry | required | refuse before the first write (no ASIC temp, power or hashrate = no sweep) |
| Offline points | 2 | stop after two unreachable points |
| Recovery wait | 300 s | how long to wait for a rebooting miner |
| Power draw above `maxPower` | `power_policy: "stop"` | stop, restore, report (102% tolerance) |
| Exact identity | `support.verified` | unknown or unlisted device is read-only |

Guards are checked *during* the settle and measure phases, not just at the end
of a point.

A crash or Ctrl-C still leaves `sweep.csv` and `run.json` on disk, and the
`finally` block still restores the original settings. Such a run can never be
saved: `save` only accepts a finished run whose restore was verified.

### Disk space

A sweep writes only a few KB per point, but it refuses to *start* when the
results drive has less than 20 MB free, and warns below 500 MB. If one
bookkeeping write fails mid-run (a disk that fills up under you), the run keeps
measuring: the points stay in memory and in `sweep.csv`, and the write is
retried on the next point. Stop it with Ctrl-C or the console's Stop button and
`resume` once there is space again.

### Power cap and grid runs

A point that draws more than the firmware's declared `maxPower` (102% tolerance)
is an over-cap point. By default (`"power_policy": "stop"`) that ends the sweep
and restores the originals, because the point is outside what the board says it
may draw.

A full grid inevitably visits over-cap combinations (the top of the frequency
range exceeds the cap at every voltage). With `"power_policy": "record"` the
point is still measured, recorded with verdict `POWER`, and the sweep carries
on; `POWER` rows are never recommended. Temperature, VR temperature, overheat
flags and hardware faults always stop the run regardless of the policy.

---

## Where the results go

Every run gets its own folder:

```
runs\<IP>_<date>_<time>\
    sweep.csv                   raw data, every point (flushed as it goes)
    run.json                    run state, resumable
    FINAL_RECOMMENDATION.txt    the answer, plain text
    report.html                 the answer, pretty - double-click to open
```

`FINAL_RECOMMENDATION.txt` contains the recommended setting, the declared
limits it came from, the max-hashrate alternative, the full sorted table, and a
ready-to-paste hint for applying the winner (or a line saying it is already
applied, after you explicitly saved it).

`report.html` shows the same thing as cards plus a sortable-looking table.

A failed run still writes a report explaining what happened - it never leaves an
empty folder.

`devices\<IP>.json` is generated by `scan` and by the start of `run`. It holds
the detection result, the capabilities, the sweep plan and the safety settings
for that specific miner, and it is what you would edit to pin a device to a
narrower window.

---

## How detection works

Detection is a read-only audit, in this order:

0. **Network discovery** (only for `discover`) - connect to the miner ports of
   every address on the subnet in parallel, then run the steps below on each
   address that answered. One entry per IP; a miner on an unusual port is still
   found because the port that answered is carried into detection.
1. **Port map** - 22, 80, 443, 8080, 4028, 50051 (and whatever port you named).
2. **HTTP / HTTPS probing** with a short timeout, following redirects.
3. **Fingerprint scoring** over page titles, API answers, headers, auth realms
   and SSH banners, producing a family plus a confidence level.
4. **Adapter build** - once a family is known, the matching adapter is asked
   for its capabilities. That adapter reads the firmware's own lists
   (`frequencyOptions`, `voltageOptions`, tuner constraints, the efficiency
   profile, ...) and turns them into knobs.
5. **Pre-flight checks** - is it hashing? is it in a fault state? is the
   declared window sane? These become warnings or, in bad cases, a refusal.

On a miner that only exposes a CGMiner statistics port, the stats text usually
names the real vendor (`AVALON0`, `Antminer S19`, `Whatsminer M30S`, ...). The
tool uses that to report the **firmware** as closed, even though the stats
daemon itself is open source - so a stock Avalon is never confused with a
tunable open-source build.

The knobs carry two things:

- `minimum` / `maximum` - the **window this tool will actually visit**: the
  firmware's options clipped to the `config.json` floor and ceiling.
- `values` - the exact list tried inside that window.

If the two differ, that is intentional and visible: the report says
`declared 400-1000 MHz (12 tested)`.

BraiinsOS is different by design. It has its own tuner, so the tool sweeps
**power targets in watts** and lets the firmware choose frequency and voltage.

---

## `config.json`

Only the keys you want to change need to be present; everything else falls back
to the defaults in `minerscan/settings.py`.

```jsonc
{
  "safety": {
    "max_asic_temp_c": 75,
    "max_vr_temp_c": 87,
    "max_error_pct": 2.0,
    "min_hashrate_ghs": 1.0,
    "require_hashrate": true,
    "max_offline_points": 2,
    "stop_on_error": true,
    "power_policy": "stop"     // or "record": keep over-cap points and continue
  },
  "timing": {
    "settle_time_seconds": 60,
    "measure_time_seconds": 180,
    "samples_per_point": 6,
    "guard_poll_seconds": 10,
    "offline_grace_seconds": 60,
    "recover_wait_seconds": 300
  },
  "timing_overrides": {
    "braiinsos": { "settle_time_seconds": 300, "measure_time_seconds": 300 }
  },
  "plan": {
    "mode": "auto",            // or "grid"
    "max_points": 24,          // 0 = no cap (every combination in the window)
    "coarse_voltage_points": 6,
    "frequency_points": 12
  },
  "axeos": {
    "frequency_floor": 525,    // tool refuses to go below this
    "frequency_ceiling": 1000, // and above this
    "voltage_floor": 1100,
    "voltage_ceiling": 1300,
    "max_frequency_points": 8,
    "max_voltage_points": 6
  },
  "braiinsos": {
    "power_floor_w": 300,
    "power_ceiling_w": 4000,
    "power_step_w": 100,
    "max_power_points": 10
  },
  "support": {
    "verified": []             // exact identities allowed to be written; empty = read-only
  }
}
```

There are no fallback frequency or voltage lists. If the firmware does not
declare usable `frequencyOptions` / `voltageOptions`, the adapter refuses the
device instead of inventing values. The same applies to a BraiinsOS miner whose
constraints do not declare a valid power-target minimum and maximum.

The window is a request, not a promise: every planned point is an option the
firmware itself declares, clipped to the window. A board whose own minimum is
higher than `voltage_floor` starts at that minimum, and the console says so.
For example, an AxeOS miner at `192.0.2.13` declares 500-1000 MHz and 1120-1400 mV
(absolute minimum 1050 mV), so its sweep covers 525-1000 MHz but its voltage
stage starts at 1120 mV even though the tool's floor is 1100 mV.

The grid is never extended beyond the firmware's own list. When the declared
list stops below the window (for example a Gamma advertising 625-690 MHz), the
sweep simply tops out at the firmware's own maximum. Firmware-declared values
below the tool's floor or above its ceiling are dropped, and the report says how
many. The tool never guesses that a board "probably" accepts a higher frequency
or voltage.

Use a different file with `--config path\to\file.json`, before or after the
subcommand.

### Making a sweep shorter

Lower `settle_time_seconds` and `measure_time_seconds` for a rough answer, or
raise them (and `samples_per_point`) for a trustworthy one. The tool prints the
estimated duration before it starts.

---

## Adding support for a new firmware

An adapter is a small class; everything else is generic. Implement the contract
in `minerscan/adapters/base.py`:

| Method | Purpose |
|---|---|
| `describe()` | family key, label, source URL |
| `capabilities()` | read the firmware's limits and return `Capabilities` with `Knob`s |
| `read()` | one telemetry `Reading` (hashrate, power, temps, errors) |
| `snapshot()` / `apply(point)` / `restore(snapshot)` | read, change, and put back settings |
| `preflight()` | refuse unsafe states before writing |

Then register it:

1. Add a `FirmwareInfo` entry to `FIRMWARES` in `minerscan/fingerprints.py`
   (family, license, open-source flag, evidence markers).
2. Add signatures to `SIGNATURES` so `classify()` can recognise the pages/APIs.
3. Export your adapter from `minerscan/adapters/__init__.py` and let
   `minerscan/detect.py` build it for your family.

Knob keys must match the keys your `Reading.applied` dict reports, otherwise the
engine cannot verify that a setting was applied. Raise `NotWritable` for
read-only firmware and `AuthRequired` when a login is needed.

---

## Testing without hardware

`tools/mock_miner.py` is a fake miner with a small physics model inside, so a
sweep produces a believable curve with a real optimum:

```powershell
python tools/mock_miner.py --mode axeos --port 8080
python sweetspot.py scan 127.0.0.1:8080
python sweetspot.py run  127.0.0.1:8080

python tools/mock_miner.py --mode braiinsos --port 8081 --auth root:example
python tools/mock_miner.py --mode closed    --port 8082
python tools/mock_miner.py --mode cgminer   --port 4028
```

It can also simulate a reboot mid-sweep (`--drop-at 4 --drop-seconds 5`), which
is how the recovery path is tested.

The full self-test runs entirely on `127.0.0.1` with short timings:

```powershell
python tools/selftest.py          # fast suite
python tools/selftest.py --full   # also tests reboot recovery
```

It checks detection for every supported family, network discovery (open-source
and closed-source miners), the HTML network report, the auth and closed-source
refusals, capability discovery, a full sweep, restore, resume, the safety guard,
report generation, the CLI exit codes, and the fail-closed gates (exact-identity
support allowlist, missing telemetry, overclock lock, baseline faults,
firmware-declared limits, explicit save, and per-miner approval). Exit code 0
means everything passed.

---

## Files

```
Universal-Miner-Sweetspot.exe  ready-built Windows EXE (copy to any PC, no install)
sweetspot.py              command line entry point
config.json               safety / timing / plan defaults
Find-Miners.bat           network discovery helper
Open-Console.bat          starts the local web console
console.bat               alias for Open-Console.bat
royal_R_3d_loop.gif       animated logo, embedded in every HTML report
brand.mp4                 looping header clip on the miner console pages
network-report.html       generated: every miner found, viewable in a browser
preview/stats-sample.html static sample of the 14 console stat boxes
minerscan/
    brand.py              inlines the animated logo into the HTML pages
    webui.py              web console (network report, per-miner pages, live reads, logs)
    minerlog.py           live firmware log: RFC 6455 WebSocket client + ring buffer
    discover.py           find every miner on the local network, HTML report
    detect.py             port map, probing, fingerprint scoring, adapter build
    fingerprints.py       firmware table and signatures
    http.py               small HTTP client (timeouts, auth, redirects)
    model.py              Knob / Capabilities / Reading
    settings.py           defaults and merging
    sweep.py              plans (grid / auto) and the measurement engine
    report.py             FINAL_RECOMMENDATION.txt and report.html
    adapters/
        base.py           the adapter contract
        axeos.py          frequency + core voltage
        braiinsos.py      power target
        cgminer.py        read-only telemetry
macos/
    README-Mac.txt        macOS notes (static checks only)
    Universal Miner Sweetspot - Mac.zip  unsigned macOS app bundle;
                          NOT RUNTIME-TESTED ON A REAL MAC
tools/
    mock_miner.py         fake miners for testing
    selftest.py           end-to-end test suite
    test_port_repair.py   port-conflict and launcher regressions
    test_console_security.py  loopback and CSRF regressions
```

---

## Please note

- This changes real settings on real hardware. Start with `scan`.
- A miner that is already unstable will not get better from being swept.
- Restoring the original settings is automatic, but check the report's
  "restored" line - if it failed, put your settings back by hand.
- Nothing is applied automatically. A clean run only measures, restores and
  recommends, then opens its HTML report. To apply the winner, pass `--save`
  (or `--yes-save`) when starting the run, press **Save best point** in the
  console and confirm, or run `sweetspot.py save --dir <run folder>`. A run that
  was stopped, hit a safety guard, errored, or could not verify its restore can
  never be saved.
- Devices are read-only until their exact identity is in `support.verified`
  (see "Which firmwares are supported?"). This is deliberate: unknown hardware
  and firmware are never written to.
- Do not run a sweep during a heatwave, on a miner with a failing fan, or on a
  power supply you do not trust.
