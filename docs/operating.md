# Operating Guide: GRC Fleet Auditor

A hands-on runbook for the analyst who runs this tool. For the design rationale see
[design.md](design.md); for first-time live validation see [validation.md](validation.md).
For installation, see the [README](../README.md#install-run-host).

---

## The golden rule

**Only scan what you are authorized to scan.** This tool performs *active* network
discovery and logs into hosts. Run it only against IP ranges your organization has given
you written sign-off to assess. The tool will refuse to run without an explicit scope and
records every action in an audit log, but it cannot grant you authority you don't have.

---

## 1. What it does (in one breath)

`discover (nmap)` → `classify` → `SSH in` → `detect oscap/CIS content` →
`run OpenSCAP CIS scan` → `persist` → `report (HTML + JSON/CSV + drift)`.

Discovery runs `nmap <timing> -sV` over nmap's default ports, plus any
`scope.nmap_extra_args`. `-sV` sends service version probes to every open port it finds,
because classify reads the SSH banner to pick Ubuntu candidates. Cover that in the scope of
your written authorization.

Every host ends in an **honest coverage bucket**. Partial coverage is never dressed up as
a clean result; see the status table in §6.

---

## 2. Before you operate

**Run host** (where you run the tool) must be **Linux** (WSL2 is fine):
- `nmap`: `grc-setup` installs it for you (or the first run does, on demand); it detects
  the package manager and asks for `sudo` only if it must. `sudo apt install nmap` by hand
  still works.
- Python 3.10+ and this project's deps installed into a **virtualenv** (see §3.1). Modern
  Debian/Kali/Ubuntu refuse a bare `pip install` into the system Python (PEP 668,
  `externally-managed-environment`), so the venv is **required, not optional**: do *not*
  use `--break-system-packages`. Full rationale in [validation.md](validation.md) §0.
- Network line-of-sight to the targets, and SSH reachability
- Your SSH key loaded in `ssh-agent`

**Target hosts** (to be deep-scanned) must be **Ubuntu** with:
- `oscap` installed + the matching SCAP Security Guide datastream
  (`/usr/share/xml/scap/ssg/content/ssg-ubuntu<NNNN>-ds.xml`). On Ubuntu 22.04 the oscap
  package is **`libopenscap8`** (newer releases: `openscap-scanner`), and the datastream
  comes from a [ComplianceAsCode release](https://github.com/ComplianceAsCode/content/releases)
  **rather than** an `ssg-*` apt package (those aren't in Ubuntu's archive). Exact, tested commands:
  [validation.md](validation.md) §1.1.
- An SSH account you hold a key for, with **passwordless sudo** (CIS reads root-only files)

> Hosts missing `oscap`/content are reported `scanner_absent`; the tool **never installs
> anything** on a host under audit.

---

## 3. One-time setup

### 3.1 Install (run host)

The quick path puts the single-word commands on your PATH and bootstraps everything:
```bash
cd grc-fleet-scanner
./install.sh        # symlinks grc-* into ~/.local/bin (no root); offers to fix PATH
grc-setup           # builds .venv + deps and installs nmap on this host
grc-demo            # offline sanity check: renders a sample report
```
Or set the virtualenv up by hand (the `python -m grc_auditor ...` form works either way):
```bash
cd grc-fleet-scanner
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

### 3.2 Bootstrap host keys (host identity is verified, strictly)
The tool refuses unknown host keys (no auto-accept). Pre-populate `known_hosts` and
**verify each fingerprint out-of-band** before trusting it:
```bash
ssh-keyscan -t ed25519 <host_or_cidr_members> >> ~/.ssh/known_hosts
# compare against the host's own:  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```
Treat `known_hosts` as audit-controlled inventory. A *changed* key later surfaces as
`host_key_mismatch` (a security finding), and must be re-verified, not blindly re-added.

### 3.3 Write `config.yaml`
The first `grc-run` (or `grc-dry`) in a directory with no `config.yaml` scaffolds one from
the example (with an **empty** scope) and stops so you can fill it in:
```bash
grc-run              # writes ./config.yaml, then exits asking for an authorized scope
$EDITOR config.yaml  # set scope.cidrs to your AUTHORIZED range + credential_groups
```
Or copy the example yourself:
```bash
cp config.example.yaml config.yaml && $EDITOR config.yaml
```
Either way an empty scope stays refused (the authorization guard). Full field reference in §5.

---

## 4. Running

Always **dry-run first**; it discovers and classifies but does **no SSH and no scanning**:
```bash
grc-dry -v                              # or: python -m grc_auditor run -c config.yaml --dry-run -v
```
Confirm the host list and scope look right, then run for real:
```bash
grc-run                                 # or: python -m grc_auditor run -c config.yaml
grc-report                              # open the latest run's HTML report
```
The audit commands (`grc-run`, `grc-dry`) read `./config.yaml` and pass any extra
flags straight through; they're thin wrappers around `python -m grc_auditor ...`, which works
identically if you'd rather call it directly.

**Reading the console summary:**
```
Run 20260627T161000Z-3f9a1c complete.   # sortable UTC stamp + short random suffix
  Hosts discovered : 42      # alive hosts found by nmap
  Scanned          : 31      # successfully audited against CIS
  Coverage gaps    : 7       # Ubuntu hosts we could NOT fully assess (investigate these)
  Fleet pass rate  : 88.4%   # aggregate CIS pass % across scanned hosts
  Report           : .../runs/<run_id>/report.html
```

**List prior runs:**
```bash
grc-history                             # or: python -m grc_auditor history
```
`grc-history` and `grc-report` look for runs in the same place `grc-run` writes them: the
`output_dir` of `./config.yaml` when that file exists, else `./grc-output`. Pass `-c FILE` to
read another config (from cron or another directory, for example), or `-o DIR` to name the
directory outright; `-o` wins over the config. A relative `output_dir` resolves against the
directory you run the command from, as it does for `grc-run`. Neither command creates
anything when there is no history yet.

### CLI flags (override config per-run)
| Flag | Effect |
|---|---|
| `-c, --config PATH` | config file (default `./config.yaml`; scaffolded if absent) |
| `--dry-run` | discover + classify only; no SSH, no scan |
| `--cidr CIDR` | override scope CIDR (repeatable); works when the file's `scope.cidrs` is empty |
| `--exclude CIDR` | override exclusions (repeatable) |
| `-o, --output DIR` | override output directory |
| `--cis-level {1,2}` | override global CIS level |
| `--concurrency N` | override parallel SSH/scan workers |
| `--low-confidence-threshold PCT` | flag a score LOW CONFIDENCE below this % of the benchmark producing a verdict (default 90) |
| `--os-detect` | enable nmap OS detection (`-O`; needs root on the run host) |
| `-v, --verbose` | debug-level console logging |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success: at least one host reached `scanned` (or this was a `--dry-run`). |
| `1` | Discovery failure, or `rmf` could not parse an ARF file or found no 800-53 mappings in it. |
| `2` | Genuine config error: `config.yaml` exists but failed to load or validate (e.g. the authorization guard refused an empty scope, or a key is misspelled). Something is actually wrong; fix the file and re-run. For `rmf`, a path that does not exist or holds no `arf.xml`. |
| `3` | Zero-scanned: the run completed and wrote a report, but no host reached `scanned` -- every host landed in a coverage gap (`no_credentials`, `unreachable`, `scanner_absent`, etc.), or discovery found nothing. Not raised for `--dry-run` (which never scans by design) or for a fleet that is entirely `non_ubuntu` (never scan candidates in the first place). The console summary and the report's top banner explain which. |
| `4` | Config scaffolded: no `config.yaml` existed, so `run` just wrote a starter one and stopped. Nothing ran and nothing is broken; edit `scope.cidrs` and re-run. Distinct from `2`: a caller/CI step can now tell "we created your config for you" apart from "your config is broken". |

---

## 5. Configuration reference

```yaml
scope:
  cidrs: [192.0.2.0/24]      # REQUIRED: a list of authorized ranges. Empty => refuses to
                             #   run unless --cidr supplies the scope.
                             #   Refused if wider than /16 (blast-radius guard).
  exclude: [192.0.2.1]       # IPs/ranges to skip; re-enforced before SSH, not just nmap
  nmap_timing: "-T3"         # cautious default; only -T0..-T5 accepted
  nmap_extra_args: []        # allowlist: discovery, port, timing, verbosity flags (-Pn, -p22, --open, ...)
  ssh_concurrency: 10        # bounded parallel SSH/scan workers (1..100)
  host_timeout_seconds: 600  # per-host scan timeout, 1..86400 seconds

output_dir: "./grc-output"   # history.db + per-run reports/evidence
cis_level: 1                 # global default: 1 = baseline, 2 = stricter
ssg_dir: "/usr/share/xml/scap/ssg/content"   # where SSG content lives on targets
low_confidence_threshold: 90 # flag a host LOW CONFIDENCE below this % of checks running
treat_unknown_linux_as_ubuntu: false  # default false; if true, probe unknown-Linux hosts
                             #   as Ubuntu candidates (SSH detect stays authoritative)
fetch_remote_resources: false # default false; if true, oscap fetches off-box OVAL/CVE
                             #   content (higher coverage; target reaches out).
os_detect: false             # default false; nmap -O OS detection (feeds the classify hint).
                             #   Part of config_hash. Also settable via --os-detect.
# known_hosts: "~/.ssh/known_hosts"          # omit => ~/.ssh/known_hosts; set => only this file

credential_groups:           # first matching group (top-down) wins
  - name: prod
    targets: [192.0.2.0/24]  # CIDRs / exact IPs / ["default"] catch-all. Omitted =>
                             #   catch-all; an empty list [] is refused.
    ssh_user: grc-scan
    key_path: "~/.ssh/grc_scan_ed25519"   # omit => rely on ssh-agent
    use_agent: true
    ssh_port: 22
    sudo: true               # uses passwordless `sudo -n` for root-only checks
    cis_level: 2             # optional per-group override of global cis_level
```

Every value is type-checked when the config loads. A wrong type, such as `cis_level: two`,
a scalar where a list belongs, a malformed CIDR in `targets`, or an `nmap_timing` outside
`-T0`..`-T5`, stops `run` with exit `2` and a `config error:` line naming the key. A key the
loader does not know, such as a misspelled `credentail_groups`, stops it the same way. Booleans must be unquoted `true` or `false`: a
quoted `'false'` is refused, because it is a string and would otherwise read as true.

**A host is missing from the report entirely.** nmap marks a host down when it does not
answer the ping probe, and a host marked down never gets a row. Cloud VMs and hosts behind
a firewall that drops ICMP often look like this. Set `nmap_extra_args: ["-Pn"]` to treat
every address in scope as up. On a large scope this is slower, because nmap probes every
address. [validation.md](validation.md) §4 covers it for a single cloud host.

---

## 6. Interpreting the report

Open `runs/<run_id>/report.html`. The **coverage map** tells you, for every host, why it
is where it is. Act on the gaps:

| Status | Meaning | What to do |
|---|---|---|
| `scanned` | Audited against CIS | Review failing controls / score |
| `non_ubuntu` | Alive, not Ubuntu | Out of scope for this tool; inventory only |
| `no_credentials` | Ubuntu, no credential group matched its IP | Add/adjust a `credential_groups` entry |
| `unreachable` | Expected reachable but SSH failed, or a host named by itself in a credential group shows no open SSH port | Check network/sshd/firewall/key |
| `scanner_absent` | `oscap`/SSG content missing on host | Provision oscap + SSG on the target: run `grc-target-setup` there (see `grc-provision`), or the manual steps in [validation.md](validation.md) §1.1 (`libopenscap8` + a datastream from a ComplianceAsCode release) |
| `unsupported_version` | No SSG CIS level 1 or 2 profile for that Ubuntu release | EOL/odd release: upgrade or accept gap |
| `host_key_mismatch` | **SSH host key ≠ pinned key** | **SECURITY: investigate** (MITM? re-provision?) before re-trusting |
| `scan_error` | Scan errored, **or** completed with too little coverage to certify (below the hard floor) | Read the host's `oscap.stderr.txt` + `audit.log`; if "assessment incomplete", fix the scan account's sudo/privilege |
| `discovered` | Shown as "Discovered, unprocessed". Only a `--dry-run` leaves a host here: it was found and classified as a candidate, and the dry run stopped before SSH. | Nothing; run without `--dry-run` to audit it |

**Other report sections:** executive summary (posture + biggest risks), fleet trend
(pass-rate sparkline over recent runs), severity breakdown, and top failing controls.
For authoritative NIST 800-53 references, run the `rmf` command: it reads each rule's
own reference embedded in the raw ARF evidence.

```bash
grc-rmf grc-output/runs/<run_id>                 # one run: searches it for every arf.xml
grc-rmf -o rollup.csv grc-output/runs/<run_id>/192.0.2.10/arf.xml
```

`rmf` takes one or more `arf.xml` files or directories, and searches each directory for
`arf.xml` files. It writes `control-rollup.csv` in the current directory unless `-o` names
another file, and overwrites that file without asking. Paths from more than one run merge
into one rollup, with a note on stderr, so pass a single run directory for a per-run view.

**Assessment confidence (read this before trusting a score).** Each scanned host shows a
confidence % = how much of the benchmark actually produced a verdict. A low-privilege scan
leaves many checks `notchecked`, so a high *score* can cover only a few checks that ran.
Any host below `low_confidence_threshold` (default 90%) is flagged **LOW · N unverified**
next to its score, with a callout in the executive summary. Treat low-confidence scores as
untrustworthy until the scan account's `sudo` access is fixed. Tune the threshold via
`low_confidence_threshold` in config or `--low-confidence-threshold` on the CLI.

One low-confidence host also keeps the fleet posture from reading `strong`. The headline then
says how many selected checks returned no verdict, and the console prints the same count as
`No verdict` under the pass rate. The exit code does not change: it reports whether anything
was scanned and never rates the posture.

> The configurable threshold controls the **badge**. Raising it above 90 also raises the bar
> for a `strong` posture. Lowering it hides the badge but not the headline count. Below a
> separate **hard, non-overridable floor (50%)** a scan is too incomplete to certify at all:
> the host is recorded as `scan_error` ("assessment incomplete"), never `scanned`, regardless
> of the threshold you set. A near-empty scan can never read as a clean host.
**Always read the coverage-gaps count alongside the pass rate**, never the pass rate alone.

**Where everything lands** under `output_dir/runs/<run_id>/`:
- `report.html`: the fleet dashboard
- `report.json`: full data for GRC-platform ingestion
- `hosts.csv`, `findings.csv`: spreadsheet/ticketing exports
- `audit.log`: every action the tool took (an audit artifact in its own right)
- `<host_ip>/results.xml`, `arf.xml`, `report.html`: **raw OpenSCAP evidence** (immutable)
- `<host_ip>/oscap.stdout.txt`, `oscap.stderr.txt`: captured scanner output
- `manifest.json`: SHA-256 + size of every report/evidence file (chain-of-custody seal)
- `effective-config.json`: the resolved config (after CLI overrides) this run used
- `output_dir/history.db`: run history that powers drift

Outputs are written **owner-only** (umask `0o077`): the evidence encodes the fleet's full
internal posture and scope, so it must not be world-readable on a shared run/jump host.

---

## 7. Recurring runs (scheduling)

The tool is on-demand and persists history; schedule it **externally**.

**cron (run host):**
```cron
# 02:30 every Monday
30 2 * * 1  cd /opt/grc-fleet-scanner && . .venv/bin/activate && python -m grc_auditor run -c config.yaml >> /var/log/grc-audit.cron.log 2>&1
```

**systemd timer:** a `grc-audit.service` (`Type=oneshot`, `ExecStart=...python -m grc_auditor run -c config.yaml`) plus a `grc-audit.timer` (`OnCalendar=weekly`).

> Run `grc-setup` once before scheduling. Under cron/systemd there's no terminal to answer a
> `sudo` prompt, so if `nmap` is missing the run tries `sudo -n` once and then fails fast with
> the manual command rather than hanging; it never blocks a scheduled job. Installing `nmap`
> up front avoids that path entirely.

Each run appends an immutable, timestamped result set, so trend/drift accrues automatically.

---

## 8. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `config error: scope.cidrs is empty` | Populate `scope.cidrs` (the authorization guard) |
| `installing nmap failed ...` / `no supported package manager` | Auto-install couldn't proceed (unknown distro, or `sudo -n` refused under cron). Run the exact manual command it prints, e.g. `sudo apt-get install -y nmap`, then re-run |
| `nmap ... still not on PATH` | Package installed but the binary isn't on this shell's PATH: open a new shell or install `nmap` by hand |
| Host shows `host_key_mismatch` | **Stop.** Verify the host's real key (§3.2); only re-trust after confirming a legitimate re-provision |
| Host shows `unreachable` | sshd down / firewall / wrong key / agent not loaded: test `ssh -i <key> <user>@<ip>` |
| Host shows `scanner_absent` | oscap/SSG not installed on target, or `ssg_dir` wrong: run `grc-target-setup` on the target (`grc-provision` shows how), or install per [validation.md](validation.md) §1.1 |
| Host shows `scan_error` | Read `<ip>/oscap.stderr.txt` and the run `audit.log` |
| Scans hang / slow | Lower `ssh_concurrency`, raise `host_timeout_seconds`, or use `-T2` |
| Permission/sudo failures | The scan account needs **passwordless** sudo on targets |

Run with `-v` for debug logging; the per-run `audit.log` has the full trace.

---

## 9. Security & audit hygiene

- **Authorization first.** Keep the written scope approval with the run output.
- **Credentials:** prefer `ssh-agent`; use a dedicated least-purpose scan account; protect
  any key authorized for sudo across the fleet. The tool never uses password auth.
- **Host identity:** keep `known_hosts` under change control; treat `host_key_mismatch`
  as a security event.
- **Evidence:** the raw ARF/HTML per host and the `audit.log` are your audit trail: retain
  them per your evidence-retention policy; never edit them.
- **The tool never:** installs software on audited hosts, modifies their configuration,
  auto-accepts unknown host keys, or scans outside the configured scope.

---

## 10. First time? 

Don't point it at the fleet on day one. Run one Ubuntu VM through
[validation.md](validation.md) end-to-end (including the seven negative-path checks in its §6), then
widen `scope.cidrs` to the authorized range.
