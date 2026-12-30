# GRC Fleet Auditor

Discover hosts on an **authorized** network, audit the reachable Ubuntu hosts against the
**CIS Benchmark** (via OpenSCAP), and produce a fleet compliance report with drift history:
built as audit evidence for a GRC (Governance, Risk & Compliance) analyst.

<!-- network-map:start -->
## Network map

A Python CLI runs on a Linux run host. It probes the configured scope with nmap, then connects to each Ubuntu target over SSH to run an OpenSCAP scan. Results go to a SQLite history file and an output folder on the run host.

```mermaid
flowchart LR
  subgraph h_run_host["Linux run host where grc-run is installed"]
    n_cli["grc-run CLI and nmap discovery"]
    n_history[("history.db run history")]
    n_runs[("grc-output/runs reports and raw evidence")]
  end
  subgraph h_targets["Ubuntu target hosts in the configured scope"]
    n_target["SSH and OpenSCAP on each target"]
  end
  n_scap(["ComplianceAsCode SCAP content releases on GitHub"])
  n_cli -->|"nmap discovery probes the scope"| n_target
  n_cli -->|"SSH, runs oscap xccdf eval"| n_target
  n_cli -->|"writes"| n_history
  n_cli -->|"writes"| n_runs
  n_target -->|"HTTPS download at setup"| n_scap
  classDef process fill:#e8f1ff,stroke:#3567b5,color:#10233f
  classDef job fill:#fff4dd,stroke:#b07a12,color:#3a2700
  classDef client fill:#eefbea,stroke:#3b8a2e,color:#12300c
  classDef store fill:#f3ecff,stroke:#6a46b0,color:#24133f
  classDef external fill:#f4f4f4,stroke:#777,color:#222,stroke-dasharray: 4 3
  class n_cli,n_target process
  class n_history,n_runs store
  class n_scap external
```

Boxes are processes in this repo, slanted boxes are scheduled or CI jobs, double boxes are clients, cylinders are data stores, and dashed rounded boxes are outside services. Each outer box is a host boundary. Every part cites a file and line in this repo, checked at commit `ea0e92a`.
<!-- network-map:end -->

The tool's job is **discovery + fleet orchestration + reporting**. It does *not*
reimplement compliance checks: it wraps OpenSCAP so the verdicts stay authoritative and
audit-defensible.

> ⚠️ **Authorized use only.** This tool actively scans networks and logs into hosts. Run it
> only against systems you have **written authorization** to assess. It refuses to run
> without an explicit scope and logs every action, but it cannot grant you authority you
> don't have.

> ℹ️ **Status:** functional and tested offline (pytest suite plus shell harnesses). The live
> scan was last validated end-to-end on 2026-11-17, against an Ubuntu 22.04 VM provisioned by
> `grc-target-setup`: the happy path, with pass and fail totals matching OpenSCAP's own report,
> plus the negative-path honest-gap checks (`no_credentials`, `unreachable`, `scanner_absent`,
> `host_key_mismatch`, `non_ubuntu`, missing sudo) and drift across runs. See
> [docs/design.md](docs/design.md) §11 for what that run did not cover. Run
> [docs/validation.md](docs/validation.md) against one Ubuntu VM in any new environment before
> relying on a fleet run.

## Sample report

![Top of the sample fleet report: executive summary, coverage map, failing controls by severity](docs/sample/report-top.png)

[docs/sample/report.html](docs/sample/report.html) is the full report from `grc-demo`.
Its hosts and scan results are fabricated by `smoketest.py`, so it runs with no network,
nmap, SSH or oscap. GitHub shows HTML as source, so download the file and open it in a
browser. A test fails if the committed sample drifts from what the template renders;
refresh it with `python smoketest.py --write-sample`.

---

## Pipeline

```
discover (nmap) → classify → reach (SSH) → detect (oscap/SSG) → scan (oscap) → persist (SQLite) → report (HTML/JSON/CSV + drift)
```

Every host ends in an honest coverage bucket: `scanned`, `non_ubuntu`, `no_credentials`,
`unreachable`, `scanner_absent`, `unsupported_version`, `host_key_mismatch`, or
`scan_error`. Partial coverage is never presented as a clean result, and a high score that
only reflects the checks that actually ran is flagged **low confidence**.

## Features

- Active network discovery (nmap) with cautious defaults and large-scope chunking
- Authenticated CIS scanning via OpenSCAP + the SCAP Security Guide (Ubuntu 20.04, 22.04 and 24.04)
- Strict SSH host-key verification, agent-based keys + sudo
- HTML dashboard: executive summary, coverage map, severity breakdown, fleet trend,
  and assessment-confidence flags
- Machine-readable exports (JSON/CSV) + retained raw OpenSCAP evidence (ARF/HTML) per host
- `rmf` export: a NIST 800-53 control rollup (RMF SSP evidence) built from the retained ARF's
  authoritative per-rule references
- Run-over-run **drift** history in SQLite
- Never modifies the system under audit (missing scanner → flagged, never installed)
- Single-word commands (`grc-run`, `grc-dry`, ...) with a self-bootstrapping
  virtualenv and run-host `nmap` auto-install; targets are prepped explicitly and separately

## Requirements

**Run host** (where you run the tool): **Linux** (Debian/Ubuntu/Kali/WSL2), **Python 3.10+**,
`git`, and SSH access to the targets. `nmap` is installed for you by
`grc-setup` (or on demand at the start of the first run).

**Target hosts** (to be deep-scanned): **Ubuntu** (20.04/22.04/24.04) with `oscap` +
the matching SCAP Security Guide datastream, and an SSH account with **passwordless sudo**
(CIS reads root-only files). Hosts without `oscap` are reported `scanner_absent`: the tool
never installs anything on a host under audit.

Ubuntu 20.04 left standard support in May 2025, and SCAP Security Guide v0.1.77 is the last
release with content for it. `grc-target-setup` installs v0.1.77 on a 20.04 host, so the checks
there get no more upstream updates. The live validation above ran on 22.04 only.

## Install (run host)

Works on Debian, Ubuntu, Kali, and WSL2. Two commands, no root:

Run this from inside a Linux shell (WSL2, a VM, or a Linux box), not from Windows PowerShell.

```bash
git clone https://github.com/MrToAster13/grc-fleet-scanner.git
cd grc-fleet-scanner
./install.sh        # puts the grc-* commands on your PATH (~/.local/bin)
grc-setup           # builds the virtualenv + deps, and installs nmap on this host
```

If you accept `install.sh`'s offer to add `~/.local/bin` to your PATH, run the `export` line
it prints before `grc-setup`: the PATH change is not live in the current shell until then. A
new shell picks it up on its own.

`install.sh` symlinks the single-word launchers into `~/.local/bin` and records where the repo
lives (it offers to add `~/.local/bin` to your PATH if it isn't already). Because they are
links, a `git pull` that changes a launcher takes effect with no reinstall. Re-run `install.sh`
after a pull that adds a new command, or after you move the repo. An install made before
this change holds copies, so re-run `install.sh` once to switch it to links. `grc-setup` then
builds the `.venv`, installs the Python dependencies, and makes sure `nmap` is present:
auto-installing it through your package manager (apt/dnf/pacman/zypper/brew) and asking for
`sudo` only when it has to. Sanity-check it offline:

```bash
grc-demo            # renders a sample report you can open in a browser
```

`install.sh` and the manual steps below are the supported installs. `pip install .` is not:
the repo ships no package metadata, so pip builds a package without the report template,
the starter config or the `grc-*` commands.

### Manual install (from source, no launchers)

```bash
sudo apt update && sudo apt install -y git python3 python3-venv python3-pip nmap
git clone https://github.com/MrToAster13/grc-fleet-scanner.git && cd grc-fleet-scanner
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt   # requirements.txt plus pytest
python -m pytest        # expect: all passed, 0 failed
python smoketest.py     # renders a sample report you can open in a browser
```

## Quick start

From any working directory:

```bash
grc-run             # first run scaffolds ./config.yaml, then stops so you can edit it
$EDITOR config.yaml # set scope.cidrs to your AUTHORIZED range + credential_groups
grc-dry             # discover + classify only; NO SSH, NO scanning (always do this first)
# on each TARGET (not this run host): grc-provision --print | ssh <user>@<target> 'sudo bash -s -- --scan-user grc-scan'
grc-run             # full audit against ./config.yaml
```

The first `grc-run` writes a starter `config.yaml` (from `config.example.yaml`, with an
**empty** scope) and exits: it refuses to run until you set an authorized range, and an
empty scope stays refused. That's the authorization guard, on purpose.

The commands `grc-run` and `grc-dry` read `./config.yaml`; extra flags pass straight through to the tool:

| Command | Does |
|---|---|
| `grc-run` | full fleet audit |
| `grc-dry` | discover + classify only: no SSH, no scan |
| `grc-history` | list prior runs |
| `grc-report` | open the latest run's HTML report (or print its path when headless) |
| `grc-rmf` | export a NIST 800-53 control rollup (SSP evidence) from a run's ARF |
| `grc-demo` | render a sample report offline |
| `grc-setup` | build the venv/deps + install nmap on this run host |
| `grc-provision` | how to prepare an Ubuntu **target** (`grc-target-setup`) |

Reports and evidence land under `grc-output/runs/<run_id>/` (`report.html`, `report.json`,
`hosts.csv`, `findings.csv`, `audit.log`, and per-host raw OpenSCAP evidence); `grc-report`
opens the latest for you. The launchers just wrap `python -m grc_auditor ...`, which still
works directly (`python -m grc_auditor run -c config.yaml`) if you prefer. Full field
reference, scheduling, troubleshooting, and report interpretation are in the
[operating guide](docs/operating.md).

## Documentation

| Doc | Purpose |
|---|---|
| [docs/operating.md](docs/operating.md) | Operator runbook: setup, config reference, reading the report, scheduling, troubleshooting |
| [docs/sample/](docs/sample/) | A sample report rendered from fabricated data, plus the README screenshot |
| [docs/validation.md](docs/validation.md) | Validate the live scan leg against one Ubuntu VM (incl. negative-path checks) |
| [docs/design.md](docs/design.md) | Design, decisions, coverage model, and what's out of scope |
| [docs/adr/](docs/adr/) | Architecture decision records, one load-bearing decision per file |
| [CONTEXT.md](CONTEXT.md) | Domain glossary: run, dry run, comparable run, baseline, scope changed, drift, trend point, triage, assessment, verdict, fleet pass rate |
| [CHANGELOG.md](CHANGELOG.md) | What's changed |

Agent decision logs for some changes sit in `.factory/log/`, one file per ticket. They
record how a change was made and are not needed to run the tool.

## Security & authorization

- Only scan ranges you are **authorized** to assess; keep the written approval with the output.
- Prefer `ssh-agent`; use a dedicated least-purpose scan account; protect any sudo-capable key.
- Host identity is verified against `known_hosts`; a changed key surfaces as
  `host_key_mismatch` (a security finding), never auto-accepted.
- Raw evidence and `audit.log` are your audit trail: retain per policy; never edit them.

## License

Released under the [MIT License](LICENSE).

## Contributing

Issues and PRs welcome. Run `python -m pytest` and `bash tests/shell/run-all.sh` before submitting; keep the
offline `python smoketest.py` working.

A pre-commit hook runs the suite for you and blocks a commit if it fails. It prefers the
repo's `.venv`, which the launchers build from `requirements.txt` alone, so install pytest
into it first and then enable the hook once per clone:

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
git config core.hooksPath .githooks
```
