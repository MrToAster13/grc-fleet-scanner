# Changelog

All notable changes to GRC Fleet Auditor. This project is pre-1.0. Changes after the
latest tag go under **Unreleased**.

## [Unreleased]

### Fixed
- **A half-run scan no longer reads as a strong fleet.** The pass rate leaves out checks that
  never ran, so a host with 50 passes and 50 `notchecked` results gave a 100% pass rate and
  the headline "Fleet compliance is strong". One low-confidence host now caps the posture at
  `moderate`, and the headline and the console summary say how many selected checks returned
  no verdict. A scan below the 50% floor (`scan_error`) counts the same way. On such a run the
  trend sentence says "Pass rate", not "Posture", since the rate can rise while the posture
  falls. Lowering `low_confidence_threshold` hides the LOW badge but does not bring `strong`
  back. With no low-confidence host in the run or its baseline, it reads as before (ELI-1656).
- The trend sentence also says "Pass rate" when the baseline had a low-confidence host (ELI-1656).
- **`grc-target-setup` installs CIS content on Ubuntu 20.04.** It always took the latest
  ComplianceAsCode release, and releases after v0.1.77 have no 20.04 datastream, so it stopped
  with "release has no ssg-ubuntu2004-ds.xml". On 20.04 it now installs v0.1.77, checked
  against that release's sha512, and says those checks get no more updates (ELI-1344).
- **`grc-target-setup` refuses an Ubuntu release the scanner does not list before it installs
  anything.** On 26.04 it used to install content that has no CIS profile and then print
  "done". It also reads a `VERSION_ID` such as `22.04.3` as `22.04`, as the scanner does
  (ELI-1344).
- **Ubuntu 18.04 is no longer listed as supported.** Its content has one `cis` profile and no
  level 1 or 2 server profile, so no 18.04 host could be scanned: it ended
  `unsupported_version`, or `scanner_absent` when the content was missing. It now ends
  `unsupported_version` either way, and `grc-target-setup` refuses it (ELI-1344).

## [0.1.0] - 2026-11-17

First tagged release. The live scan was validated against an Ubuntu 22.04 VM on 2026-11-17;
[docs/design.md](docs/design.md) §11 lists what that run covered. Everything below landed
before this tag.

### Security
- **A repeated rule counts once in a host's scan, and the RMF rollup gets the size cap.**
  `scap_xml.read_results` is now the one reader of SCAP evidence for both `scan.py` and
  `rmf.py`. The scan used to count every copy of a repeated `rule-result`, so a target
  could pad its pass count; it now keeps one rule outcome per rule at the most
  decision-critical verdict, as the RMF rollup already did. `grc-rmf` now refuses an ARF
  over 256 MiB and cleans rule ids the same way the scan does (ELI-1083).
- **Each audited host is treated as hostile.** A remote command's stdout and stderr are
  capped at 16 MiB combined, and its timeout is now a total deadline, not an idle timer
  per read, so a host that keeps sending output no longer holds a worker or fills memory.
  An evidence file over 256 MiB is refused during the SFTP pull, counted on the bytes
  received rather than the host's own stat, and a failed pull leaves no partial file.
  When `known_hosts` is set, it is the only file trusted; a key that appears only in
  `~/.ssh/known_hosts` is rejected. A run is stamped finished only after its report is
  written, and `grc-report` warns when it skips a newer run that has no report.
  `grc-rmf` output is private (umask `0o077`) like run output. `grc-target-setup`
  refuses a `--scan-user` with a dot or a trailing `~`, which sudo would skip in
  `/etc/sudoers.d`, and refuses an `--ssg-dir` or datastream that the scan user can
  write (ELI-929).
- **`nmap_extra_args` is an allowlist, and hosts outside the scope never reach SSH.**
  The old check refused a fixed list of flag names, so `-sC`, `-A`, `--script-args=`,
  `-iR100`, prefix forms such as `--excludefil=`, and attached values such as `-oNfile` or
  `-iLfile` all passed. Extra args are now limited to host discovery, port, timing and
  verbosity flags, each matched as a whole token. After discovery the run also drops any
  host outside `scope.cidrs` and logs the count, the same way it already re-enforced
  `scope.exclude` (ELI-926).
- **The scan account no longer gets passwordless root for every command.**
  `grc-target-setup --scan-user` wrote `NOPASSWD:ALL`, so anyone holding the run-host key had
  root on every audited host. The drop-in now allows only the scanner's sudo commands with
  their exact arguments: the `true` probe, `mktemp -d /var/lib/grc_audit.XXXXXX`, `chgrp`
  of that dir to the scan account's group and `chmod 0750`, `oscap xccdf eval` into it for CIS level 1 or 2, and `rm -rf` of it. The
  scanner now has root create its oscap output dir in `/var/lib` instead of making it as the
  scan account under `/tmp`, so the account cannot plant a symlink there for a root oscap
  write to follow, and other local users cannot read the results. `--ssg-dir` with a trailing slash now names the same datastream path the
  scanner sends. The authorized key line now carries
  `from="<run host>",restrict`, and `--pubkey` requires the new `--from` option. A re-run
  replaces an older drop-in and an older unrestricted key line. docs/validation.md shows the
  narrowed rule and a passphrase-protected, agent-held key (ELI-718).

### Fixed
- **`grc-target-setup` no longer exits 141 on Ubuntu 22.04.** Its last step ran
  `oscap --version | head -1` under `pipefail`. 22.04's oscap 1.2.17 prints a long capability
  list, so `head` closed the pipe, oscap died with SIGPIPE, and the script stopped with exit
  141 after it had installed everything, without printing "done". Found by the 2026-11-17 live
  validation (ELI-1178).
- **A named host whose sshd is down shows `unreachable`, not `non_ubuntu`.** The Ubuntu hint
  comes from the SSH banner, so with sshd stopped classify filed the host as `non_ubuntu` and
  the run exited 0 as if the host were out of scope. A host named by itself, as a bare IP or a
  `/32`, in any credential group on port 22, with no open SSH port, is now `unreachable` and
  counts as a coverage gap. A host whose nmap fingerprint shows a non-Linux OS, or that only
  falls inside a wider range, keeps the old behavior. Found by the 2026-11-17 live validation (ELI-1178).
- **A misspelled config key or a bad `nmap_timing` stops the run.** `load_config` used to
  ignore keys it did not read, so `credentail_groups:` loaded as zero credential groups and
  every Ubuntu host landed in `no_credentials`. It now refuses an unknown key at the top
  level, under `scope`, or in a credential group, with exit `2` and the key's name. A
  `scope.nmap_timing` outside `-T0`..`-T5` is refused the same way. It used to load, nmap
  ran with `-T3`, and `effective-config.json` recorded the value that was never used. A
  blank `nmap_timing` still means `-T3`, and the config now stores `-T3` for it, so
  `effective-config.json` and the config hash record the timing nmap ran. A config with a
  blank or padded `nmap_timing` gets a new hash once, so its next run does not compare drift
  against older runs. Old configs that carry a removed key now fail to load until the key
  is deleted (ELI-1146).
- **Docs match the code.** `docs/operating.md` gives the exit codes `rmf` really returns,
  says what to pass to `rmf` and where its CSV lands, says discovery runs `nmap -sV`, and
  lists the `discovered` status a dry run leaves. The manual SCAP content steps in
  `docs/validation.md` verify the release's sha512 file before unzipping, as
  `grc-target-setup` does. README and `docs/design.md` date the last live validation to
  2026-06-30 and say the scan path has changed since. README says `pip install .` is not a
  supported install (ELI-1146).
- **`git pull` now updates installed launchers.** `install.sh` copied `bin/*` into
  `~/.local/bin`, so a pull updated the Python package but left the old launcher logic in
  place. It now symlinks them, replaces copies left by an older install, and removes links
  whose launcher is gone from the repo. Re-run `install.sh` once to switch an existing
  install to links (ELI-716).
- **`grc-history` and `grc-report` read the configured `output_dir`.** Both looked only
  in `./grc-output`, so a config with another `output_dir`, or a call from cron in another
  directory, reported no runs. Each now takes `-c CONFIG`, reads `./config.yaml` when it
  exists, and keeps `-o` as the override. `history` opens `history.db` read-only and no
  longer creates an empty `grc-output/history.db` where none existed (ELI-717).
- **A credential group's `ssh_port` no longer gets its hosts gated as unreachable.** Triage
  checked only port 22, so a host whose sshd listens on the group's port was marked
  `unreachable` before any connect. Triage now gates only groups on port 22. For any other
  port it leaves the host to the SSH reach stage, because nmap's default port set may not
  cover that port and an unseen port proves nothing (ELI-630).
- **The `bastion` error no longer says a forward must be on port 22.** Since ELI-630 a
  forward on any `ssh_port` reaches the SSH stage, so the message dropped that claim. It
  now says that discovery scans nmap's default ports, and that a forward on another port
  belongs in `scope.nmap_extra_args` (for example `["-p22,2222"]`) (ELI-640).

### Changed
- **CI runs once per PR commit.** The push trigger fires only on `main`, so a PR commit runs
  through `pull_request` alone, and a newer commit cancels the PR's in-progress run (ELI-1094).
- **The public-tree guards search every tracked text file.** The private-range and
  tracker-id checks in `tests/test_public_tree.py` used to search a path allowlist. They now
  search every tracked text file, with an explicit exclusion table for tracker ids (ELI-1066).
- **pytest moved to `requirements-dev.txt`.** The run host installs `requirements.txt`
  alone. The CLI's program name is `python -m grc_auditor` on every Python version, the
  shell-test job is pinned to `ubuntu-24.04`, and every test module has a row in
  `tests/README.md` (ELI-1067).
- **One entry point for the shell harnesses.** `tests/shell/run-all.sh` runs every
  `tests/shell/test_*.sh` and fails if any fails or none exist. CI, the pre-commit hook,
  AGENTS.md and tests/README.md all call it; before this, AGENTS.md and tests/README.md
  named one harness of the three CI ran, and the hook ran only pytest. The README and
  design doc no longer quote a hand-kept test count, and the README states Python 3.10+
  like the other docs (ELI-719).
- **Comparable-run history moved into `history.py`.** The rules for which prior runs drift
  and the trend line may compare against (finished, not a dry run, same `config_hash`) now
  live in one module, `history.RunHistory`, instead of two SQL queries in `store.py`.
  `Store.previous_run_id` and `Store.fleet_pass_rate_history` are removed; the store exposes
  raw per-run facts through `Store.run_summaries()`. The pass rate formula now lives only in
  `models.pass_rate`. Report output is unchanged, with one edge case fixed: the trend line
  no longer charts runs newer than the run being reported. See
  `docs/adr/0001-comparable-run-history.md`.
- **Per-host verdicts have one writer, `assess.assess_host`.** The reach, detect and scan
  pass for one host moved out of `cli._process_host` into the new `assess.py`, and it is
  the only code after triage that writes `host.status` and `host.detail`. `detect` now
  returns a `ScanPlan` or a `Verdict`, and `scan_host` returns a `ScanResult` or raises
  `ScanFailed`; neither writes host status. `models.finalize_scan_status` is replaced by
  `assess.scan_verdict`, which keeps the same never-false-pass rules and detail text.
  `assess_host` takes a `connect` factory, so the tests drive the real detect and scan
  code against a fake host with no monkeypatching. Two edge cases changed: if the scan
  raises an unexpected error and the temp-dir cleanup then fails too, the detail names the
  first error instead of the cleanup's, and the per-host scan log line now comes after
  cleanup. See `docs/adr/0002-one-writer-per-host-verdict.md`.
- **Fleet posture rules moved into `posture.py`.** The scan-candidate rule, the assessed
  share, the posture ladder with its thresholds, and the zero-scanned predicate now live in
  one module instead of being split across `report.py` and `models.py`. The ladder's 75% and
  90% pass-rate cutoffs are named constants (`WEAK_PASS_RATE`, `STRONG_PASS_RATE`) next to
  `MIN_COVERAGE_FOR_POSTURE` and `STRONG_COVERAGE_THRESHOLD`. `RunRecord.zero_scanned` is
  replaced by `posture.zero_scanned(run)`, which reads the run's own `dry_run` marker, so
  `write_reports`, `cli._print_summary` and `cli._exit_code_for_run` no longer take a separate
  `dry_run` argument. A run with no recorded marker counts as a real run, as before. Report
  output, console output and exit codes are unchanged.
- **MVP carve (ELI-142): `--deep`, bastion, and the CIS-NIST/ISO crosswalk are cut.**
  `--deep`, `fetch_remote_resources`'s one-flag preset, and `bin/grc-deep` are gone; set
  `cis_level: 2` and `fetch_remote_resources: true` directly in config instead.
  `credential_groups[].bastion` is removed; jump through a bastion with a local SSH port
  forward (`ssh -L ...`) and point the group at the forwarded port (a config with a leftover
  `bastion:` key now raises a `ConfigError` naming this, rather than silently scanning the
  target directly). `crosswalk.py` and its non-exhaustive CIS to NIST 800-53 / ISO 27001
  mapping are removed from the report and CSV export (`rmf.py`'s ARF-authoritative NIST 800-53
  rollup, `control-rollup.csv`, is unaffected and is the one to use for SSP evidence).
  `fleet_trend` (drift sparkline, cut candidate 5 in the carve) was kept on purpose: design.md
  requires it, so it stayed in scope rather than being cut.
  This changes `config_hash` for every existing config (fewer canonical fields to hash), so
  the first run after upgrading has no drift baseline to compare against; that is expected,
  not a bug.
  The scaffold-success exit code also changed, from **2** (pre-carve: scaffolding and a
  genuine `ConfigError` were indistinguishable) to **4** (`EXIT_CONFIG_SCAFFOLDED`), so a
  caller can tell "we just wrote you a config" apart from a real failure. The scaffold
  *failure* paths (no `config.example.yaml` to scaffold from, or an OSError while writing it)
  stay at exit **2**: nothing was written, so that is a genuine `ConfigError`, not a scaffold.

### Added
- **A committed sample report.** `docs/sample/report.html` and a screenshot of its top section
  sit in the README, so a visitor sees the output without cloning. `smoketest.render_sample`
  renders the fabricated run, `python smoketest.py --write-sample` refreshes the file, and
  `tests/test_sample_report.py` fails if the committed sample drifts from the template (ELI-927).
- **Zero-scanned signal.** A run that completes and writes a report while scanning
  zero hosts (every host landed in a coverage gap, or discovery found nothing) is
  now unmistakable: the console summary prints a loud warning, the HTML report
  gets a banner at the top, and the process exits `3` instead of `0`. All three
  surfaces read one predicate, `posture.zero_scanned()`, so they can't drift
  apart. The alarm is deliberately silent for `--dry-run` (which never scans by
  design) and for a fleet that is entirely `non_ubuntu` (those hosts were never
  scan candidates). Exit codes are documented in `docs/operating.md` §4.
- **Single-word commands + one-command install.** `./install.sh` copies prefixed launchers
  into `~/.local/bin` (no root; offers to fix PATH) and records the repo location; each
  launcher self-bootstraps the virtualenv + deps on first use, so the workflow is now
  `install.sh` → `grc-setup` → `grc-run`. The audit commands (`grc-run`, `grc-dry`)
  read `./config.yaml` and pass extra flags straight through to `python -m grc_auditor ...`, which
  is unchanged and still works directly; `grc-history`, `grc-report`, `grc-rmf`, `grc-demo`,
  `grc-setup`, and `grc-provision` each map to their own subcommand or task.
- **Run-host `nmap` auto-install.** When discovery finds `nmap` missing on the *run host*, the
  new `grc_auditor.deps` module installs it through the detected package manager
  (apt-get/dnf/pacman/zypper/brew). It escalates only as far as the environment allows: direct
  as root, interactive `sudo` with a terminal, and (under cron/CI with no terminal) one
  `sudo -n` attempt that fails fast with the exact manual command rather than hanging on a
  prompt. Every step is written to the run's `audit.log`. This is the **run host only**; the
  audit pipeline's hands-off guarantee (a target missing `oscap` → `scanner_absent`, never
  installed) is untouched.
- **`grc-target-setup`: scripted target provisioning.** A self-contained script the operator
  runs *on the Ubuntu target* (never invoked by the run host) that installs `oscap` + the
  matching SCAP Security Guide datastream and, optionally, a passwordless-sudo scan account
  with an authorized key (`--scan-user` / `--pubkey`). Idempotent and self-verifying; automates
  `docs/validation.md` §1. `grc-provision` on the run host shows how to deliver it.
- **`run` scaffolds a config when none exists.** `--config` now defaults to `./config.yaml`;
  if it's missing, `run` writes a starter from `config.example.yaml` with an **empty** scope and
  exits asking for an authorized range. A blind re-run stays refused by the existing empty-scope
  authorization guard, so the scaffold can never quietly scan the example's sample range.
- **`rmf` subcommand: NIST 800-53 control rollup for SSP evidence.** Reads a run's retained
  OpenSCAP ARF and aggregates each rule's pass/fail by the 800-53 control it maps to, using
  the datastream's OWN authoritative per-rule references (not the indicative family
  cross-walk). Emits `control-rollup.csv`: control, pass/fail counts, a suggested
  Implementation Status (`Implemented`/`Planned`/`Not Assessed`), and a draft justification,
  to fill an RMF SSP's control worksheet from real evidence. Reports honestly that the SSG
  references are 800-53 **Rev 4** (a DoD baseline is Rev 5), that the status is a suggestion
  from automated CIS checks (not an ATO decision), and that the results are the CIS profile,
  not a DISA STIG.
- **Structural never-false-pass chokepoint**: a single `finalize_scan_status` gate (now `assess.scan_verdict`)
  decides `SCANNED`. A scan that evaluated nothing (empty/rule-result-less `results.xml`)
  or whose coverage falls below a **hard, non-overridable confidence floor (50%)** is
  recorded as `scan_error` ("evidence retained but not certifiable"), never a clean pass,
  independent of the operator-tunable low-confidence badge.
- **Assessment confidence**: `ScanResult.assessment_confidence` reports the % of the
  benchmark that produced a real verdict. A high score that reflects only the checks that
  actually ran (e.g. a low-privilege scan with many `notchecked`) is flagged **LOW
  CONFIDENCE** in the report (per-host badge + executive-summary callout) and exported in
  `hosts.csv`. The threshold is configurable (`low_confidence_threshold`, default 90;
  `--low-confidence-threshold` CLI override).
- **Parse reconciliation**: `scan.py` warns when OpenSCAP's own `<score>` diverges from
  the parsed pass/fail counts, so a mis-parse can't masquerade as truth.
- **Persistence** of `not_checked` / `other` counts (with a forward-safe column migration
  that upgrades an existing `history.db` in place).
- **`HostStatus.HOST_KEY_MISMATCH`**: a changed SSH host key is reported as a security
  finding (possible MITM / unverified re-provisioning), not plain "unreachable".
- Report sections: executive summary, fleet trend sparkline, and severity breakdown. (An
  earlier non-exhaustive, orientation-only CIS to NIST 800-53 / ISO 27001 cross-walk was cut
  in the ELI-142 carve; `rmf`'s ARF-authoritative NIST 800-53 rollup supersedes it.)
- **Opt-in unknown-Linux promotion** (`treat_unknown_linux_as_ubuntu`, default off):
  hosts that look like some non-specific Linux (no Ubuntu marker, but not clearly
  non-Linux) can be promoted to Ubuntu *candidates* so the authoritative SSH detect
  stage gets to confirm or reject them. The flag is part of the canonical config, so
  it changes `config_hash`: two runs that differ only by it don't share provenance.
- Project docs: README, operating guide, design doc, single-VM validation guide; MIT
  LICENSE; 97-test pytest suite with namespaced XCCDF fixtures.

### Fixed
- **Launchers repair a venv whose dependency install failed.** Every `grc-*` launcher
  skipped setup once `.venv/bin/python` existed, so one failed `pip install` left a broken
  venv that no later run fixed. The deps are now tracked by `.venv/.grc-deps-stamp`, written
  only after `pip install -r requirements.txt` succeeds. A run reinstalls when the stamp is
  missing, older than `requirements.txt`, or written by a different Python version. A venv
  left without pip by a failed creation is rebuilt in place on the next run. An install from
  before this fix has no stamp, so its next run reinstalls once (ELI-632).
- **`grc-report` opens the newest run that has a report.** A failed run leaves its run directory behind without a `report.html`. `grc-report` used to pick that newest directory and exit with an error. It now skips runs without a report and opens the newest run that has one. If no run has one, it exits 1 with one error line.
- **`history` columns line up.** The `STARTED` column was 22 characters wide, but the store writes 25-character timestamps, so `SCOPE` sat out of line. The column is now 25 wide.
- **Config typos fail as `config error`, not tracebacks or silent passes (ELI-631).**
  `load_config` now type-checks every value. A wrong type (`cis_level: two`,
  `ssh_port: ssh`, `scope` as a list, a scalar `cidrs`, `exclude` or `nmap_extra_args`, a
  credential group that is not a mapping, an empty `output_dir:`) raises `ConfigError`
  naming the key, so `run` exits `2` with one `config error:` line. Quoted booleans
  (`sudo: 'false'`) are refused instead of read as true. `cidrs: [10]` is refused instead of
  scanning `0.0.0.10/32`. Group `targets` must be valid CIDRs, IPs, `default` or `*`, and an
  explicit `targets: []` is refused instead of becoming a catch-all. `host_timeout_seconds`
  must be 1 to 86400. `run --cidr X` now works when the file's `scope.cidrs` is empty; with
  neither, the empty-scope refusal is unchanged. The `bastion` error no longer names a
  `host` key that groups do not have, and says the forward must be in `scope.cidrs`. Some
  values that used to load are now refused: `sudo: 1`, a blank `sudo:`, `use_agent:` or
  `os_detect:` (a blank `use_agent:` used to turn the agent off without a word), and a
  fractional `host_timeout_seconds`. An empty `key_path: ''` or `known_hosts: ''` still
  loads but now reads as unset, so such a config's hash changes once and its next run has
  no drift baseline.
- **Executive posture now accounts for fleet coverage.** Posture used to come from the
  scanned-host pass rate alone, so a 50-host fleet with 2 hosts scanned and passing read
  "strong" at 4% coverage. Posture now also reads the assessed share (scanned hosts over
  scan candidates, i.e. every host except `non_ubuntu`). Below 50% a non-weak pass rate
  reports the new `incomplete` posture (red badge); "strong" also needs at least 90%.
  A weak pass rate stays `weak` at any coverage. Fully covered fleets read exactly as
  before. Thresholds and reasoning are in `docs/design.md` §4 (ELI-166).
- **Executive headline names its own coverage math.** The `incomplete`/`moderate`
  headlines quote a percentage of scan candidates (excluding `non_ubuntu`), while the
  coverage sentence just below quotes a percentage of all discovered hosts; the two
  figures can legitimately differ, but nothing on the page said why. The headline now
  spells out the numerator, denominator, and excluded-host count (e.g. "4.8% of scan
  candidates (2 of 42; 8 non-Ubuntu hosts excluded)") whenever that count is nonzero,
  so a reader can reconcile it against the coverage sentence. Both denominators are
  unchanged (ELI-340).
- **Dropped an unreachable `share is None` fallback** in the `strong` posture check.
  `assessed_share` can only return `None` when a run has no scan candidates at all, but
  that branch is only reached once a host has already been scanned, which means the
  candidate set (and therefore `share`) is never empty there. Removed instead of adding
  a test for a path that cannot occur (ELI-340).
- **`unknown` verdicts no longer read as trustworthy coverage (never-false-pass).** The prior
  confidence fix excluded the whole `other` bucket from the denominator, but the parser dumps
  XCCDF `unknown` (a check that ran but reached no verdict: OVAL probe error) into `other`
  alongside out-of-scope `notselected`. A scan returning mostly `unknown` could therefore read
  100% confidence and certify SCANNED. `unknown` is now counted with `error` (it owed a verdict
  and produced none); only genuinely out-of-scope results (`notselected`/`informational`/
  `fixed`) stay in `other` and out of the denominator. Verdict text is also lowercased so the
  scan parser and the `rmf` parser bucket identically.
- **Root-login groups (`sudo: false`) are no longer false-errored.** `scan_host` hardcoded
  `sudo -n` on the oscap run and the temp-dir cleanup, ignoring a credential group's
  `sudo: false` (which `detect` honors to mean "the login user is already root"). On a box
  without sudo that turned a fully scannable host into a `scan_error`. `ScanPlan` now carries
  `sudo` and `scan_host` respects it.
- **Drift and trend ignore crashed runs.** `previous_run_id` filtered on `run_id` alone, so a run
  that crashed mid-fleet (partial hosts persisted, `finished_at` NULL) could become the drift
  baseline and produce a spurious delta; `fleet_pass_rate_history` (the trend sparkline) had the
  same gap. Both now require `finished_at IS NOT NULL`, so the two posture displays agree on what
  counts as a completed run.
- **`rmf` never downgrades a fail.** A merged / multi-`TestResult` ARF can repeat a rule's
  `idref`; last-write-wins could drop a real failure and report the control `Implemented` in SSP
  evidence. A failing result now sticks for that rule.
- **OS detection is provenance-tracked.** `--os-detect` (and `--deep`'s OS-detect) fed discovery
  without entering `config_hash`/`effective-config.json`, so two runs that behaved differently
  could hash identically. `os_detect` is now a canonical config field (settable in YAML or via
  the flags), honoring the "two runs hash the same iff they behave the same" invariant. Note: like
  any change to the canonical config, adding this field shifts `config_hash`: a run of an
  unchanged config now hashes differently than the same config did before this release.
- **Out-of-profile rules no longer tank assessment confidence.** A complete CIS scan reports a
  `notselected` result for every datastream rule outside the chosen profile (241 of 639 on a
  real Ubuntu 22.04 run), which the parser buckets into `other`. `assessment_confidence` was
  dividing by *every* rule-result, so those out-of-scope rules read as "checks that did not
  run," dragging a clean, fully-privileged scan down to 62% and stamping it **LOW confidence /
  "insufficient privilege / scores NOT trustworthy."** Confidence is now measured only over the
  checks that *owed* a verdict (`pass + fail + notapplicable + error + notchecked`); a rule the
  profile never selected neither helps nor hurts it. The same run now reads 100% and certifies
  cleanly. The never-false-pass guard is unchanged: `error`/`notchecked` (the real
  insufficient-privilege signal) still lower confidence, and a scan where nothing owed a verdict
  is `scan_error`, never a clean pass. The LOW badge's "N unverified" count likewise drops
  `other`.
- **Actionable `scanner_absent` remediation.** The detail for missing SSG content pointed the
  operator at apt package `ssg-base`, but that package is not in the Ubuntu 22.04 archive (a
  live fire-test confirmed `apt install` can't find it). The detail now points at the real
  source: a SCAP Security Guide / ComplianceAsCode `ssg-ubuntu*-ds.xml` datastream, or
  setting `ssg_dir`, so the guidance is a next step, not a dead end. (The oscap-binary detail
  already named the correct package, `libopenscap8`.)
- **No false "first recorded run" in the report.** The executive-summary trend sentence
  claimed "(first recorded run)" whenever a fleet delta couldn't be computed, including when
  a *later* run simply scored nothing (e.g. every host `scanner_absent`), which misstated the
  audit history. It now distinguishes a genuine first run from "this run scored nothing" and
  "the prior run had no score"; the trend-chart caption likewise reads "Not enough scored runs
  yet to plot a trend." rather than "First recorded run with results".
- **Parse reconciliation no longer false-alarms.** The score-vs-counts check compared
  oscap's *weighted* `<score>` against a flat pass-ratio with too tight a tolerance, so a
  legitimate result warned "verify raw evidence" on every parse. It now flags only a gross
  contradiction, preserving the alarm's signal value.
- **Assessment confidence is now in the JSON export.** `to_dict()` surfaces the per-host
  `assessment_confidence` / `total_outcomes` that `dataclasses.asdict()` omitted, so the
  JSON matches the CSV and HTML.
- **Honest low-confidence badge.** The per-host badge said "N not run" using only
  `not_checked`; an error-driven low score then rendered "0 not run". It now reports the
  count of all undetermined checks (error + notchecked + other) as "N unverified".
- **`config_hash` is computed from the effective configuration.** It now hashes the
  resolved, override-applied config (canonicalized, order-independent) instead of the raw
  YAML with selective mirroring, so **every** run-affecting override, `--cis-level` (which
  changes the rule set), `--cidr`, `--concurrency`, threshold, changes the hash. Two runs
  hash identically iff they would behave identically. The effective config is also written
  per run as `effective-config.json`.
- **Runs persist incrementally and can't hang forever.** The run row is written before any
  SSH and each host is persisted as it completes, so a crash mid-fleet leaves a
  visibly-incomplete run with partial results instead of orphaned evidence and no record.
  SFTP transfers now carry a channel timeout, so a stalled/hostile host can no longer wedge
  a worker (and thus the whole run) indefinitely.
- **Graceful error on a non-numeric `low_confidence_threshold`** in YAML: a `ConfigError`
  instead of an unhandled `ValueError` traceback.
- **Faithful reload of coverage counts.** A run persisted before the `not_checked`/`other`
  columns existed reloads with those counts as `None` ("unknown"), so its confidence reads
  honestly as unknown instead of a fabricated 0 that would inflate an old low-privilege
  scan toward a false-clean reading.
- **Collision-resistant run ids.** A run id is now a sortable UTC timestamp plus a short
  random suffix, so two runs started in the same second can no longer share an id and
  overwrite or be confused with each other's on-disk evidence. `begin_run` is also
  idempotent (it clears any rows already recorded for the id), so a resumed/retried run
  can't double-insert hosts or findings.
- **Inconclusive os-release is retry-able, not terminal.** A host whose `/etc/os-release`
  is readable but carries no `ID=` field (empty / garbled / truncated) is now recorded as
  `scan_error` ("inconclusive: re-run to confirm") instead of `non_ubuntu`. A transient
  truncation can no longer permanently bucket a possibly-Ubuntu host out of scope.

### Changed
- **Offline suite grew to 148 tests** (+25): package-manager detection, the sudo/no-TTY
  privilege matrix, the `sudo -n` fail-fast path, best-effort refresh, audit logging, the
  never-install-during-parse guarantee, and the config default/scaffold-and-refuse behavior.
  Still hermetic: the installer's `which`/`run`/TTY seams are injected, so nothing is
  installed and nothing can hang.
- **Testable remote-exec seam.** Introduced `RemoteHostProtocol` and a `FakeRemoteHost`
  double so the detect/scan decision layer (the load-bearing middle of the never-false-pass
  guarantee, previously with zero coverage) is now exercised by offline decision-table tests
  (non-ubuntu, sudo-absent, scanner-absent, unsupported-version, happy path; oscap error /
  no-results / clean scan). This locks the injection and status-mapping fixes against
  regression.
- Documentation consolidated into `docs/` with a single canonical home per topic.
- **Live-validation guide fire-tested + corrected.** `docs/validation.md` was run
  end-to-end against a real cloud Ubuntu 22.04 target and rewritten to match reality: the
  mandatory venv (PEP 668), the correct `oscap` package (`libopenscap8` on 22.04; the old
  `openscap-scanner`/`ssg-debderived` names aren't in Ubuntu's archive), pulling SSG content
  from the ComplianceAsCode release, an `echo`-based `authorized_keys` install (the
  interactive-`tee` paste silently corrupts the key), a pre-flight `AUTH_OK` SSH check, and
  the cloud-target classification fix (`nmap_extra_args: ["-Pn","-p22"]` +
  `treat_unknown_linux_as_ubuntu`). The run also live-validated the honest-coverage chain
  (`non_ubuntu` → `scanner_absent` → `scanned`).
- **Operating guide + status synced to the fire-tested reality.** `docs/operating.md` still
  showed a bare `pip install` (fails under PEP 668) and vague "provision oscap + SSG (config
  mgmt)" with no commands: the exact snags the live run hit. It now mandates the venv and
  cross-references `validation.md` §0/§1.1 for the real install (`libopenscap8`, SSG datastream
  from a ComplianceAsCode release), keeping `validation.md` the single source of truth. The
  README and `design.md` "live scan leg not yet validated" status is corrected (it has now
  been validated end-to-end) and the stale "96-test suite" count is updated to 97 everywhere.
- Refactor: single source of truth for the low-confidence default and rule
  (`models.DEFAULT_LOW_CONFIDENCE_THRESHOLD`, `ScanResult.is_low_confidence`); shared
  threshold validation; the report template renders low-confidence by IP membership rather
  than re-deriving the comparison.

### Security (hardening from an adversarial review)
- **Fixed a root-RCE on the audited host.** The remote temp dir came from the target's own
  `mktemp` stdout and was interpolated unquoted into a `sudo` cleanup command, so a hostile
  host could run arbitrary commands as root via the scan account. The path is now validated
  against a strict allowlist, and all remote commands go through a new shell-quoting argv
  seam (`RemoteHost.run_argv`).
- **Fixed stored XSS in the HTML report.** Jinja2 autoescape was effectively off (the
  `select_autoescape` filename check never matched `report.html.j2`), so a malicious host's
  hostname/banner/os-release or oscap rule titles rendered as live markup in the analyst's
  browser. Autoescaping is now forced on.
- **Fixed CSV formula injection.** Target-derived cells in `hosts.csv`/`findings.csv` that
  begin with `= + - @` are now quote-prefixed so a spreadsheet cannot execute them.
- **Closed scope / blast-radius gaps.** All scope inputs now run through one set of
  validators on both the file and CLI-override paths: `--cidr` is validated (it previously
  bypassed validation), an over-broad scope (wider than `/16`, e.g. `/8` or `0.0.0.0/0`) is
  refused, `ssh_concurrency` is bounded to 1 to 100, `nmap_extra_args` may not smuggle in
  targets or scope/output-altering flags, and `scope.exclude` is re-enforced after discovery
  before any SSH (defense in depth).
- **Hardened untrusted-XML parsing.** `results.xml` (written by a possibly-hostile target)
  and nmap output are now parsed with `defusedxml`, blocking entity-expansion ("billion
  laughs") DoS, DTD retrieval, and external-entity references regardless of the interpreter's
  expat version. Target-supplied rule ids/titles/severities are also control-char-stripped
  and length-bounded before entering the report model.
- **Evidence sealed at rest + owner-only outputs.** Each run writes a `manifest.json` of
  SHA-256 digests (and sizes) over the report and every retained per-host artifact, so a
  post-hoc edit to evidence on disk is detectable. All run output is now created owner-only
  (umask `0o077`) so the fleet's posture/scope isn't world-readable on a shared run host. The
  residual-trust boundary (a host rooted by the tool can forge its own scorecard) is
  documented in `docs/design.md`.

### Security / integrity posture
- The tool never installs software on or modifies the hosts it audits.
- Host-key verification is strict (`RejectPolicy`); unknown keys are rejected, not
  auto-accepted.
- The failure mode is visible under-reporting, never an invisible false pass.

---
