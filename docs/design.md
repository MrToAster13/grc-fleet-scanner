# Design

The rationale behind GRC Fleet Auditor: what it is, the decisions that shaped it, and
what is deliberately out of scope. For day-to-day use see [operating.md](operating.md);
for what changed see [../CHANGELOG.md](../CHANGELOG.md).

---

## 1. Purpose

A Python CLI, run from a Linux workstation or jump host, that **discovers hosts on an
authorized network, audits the reachable Ubuntu hosts against the CIS Benchmark via
OpenSCAP, and produces a fleet compliance report with drift history** intended as audit
evidence for a GRC (Governance, Risk & Compliance) analyst.

The tool's value is **discovery + fleet orchestration + reporting**. It does **not**
reimplement compliance checks; it wraps a trusted scanner (OpenSCAP) so the verdicts stay
authoritative and audit-defensible.

## 2. Hard preconditions

- **Authorization.** The operator must have written sign-off to actively scan the target
  IP ranges. The tool refuses to run without an explicit scope and logs every action it
  takes. It cannot manufacture authority to scan.
- **Run host.** Must run from Linux (WSL2 is fine). OpenSCAP itself never runs here:
  `oscap` is always invoked on the remote target over SSH (see `scan.py` and `remote.py`).
  The run host must be Linux because the entire launcher layer (`install.sh`, `bin/*`,
  `grc-target-setup`) is bash, not just the Python core.
- **Network line-of-sight.** The run host must reach the target CIDRs and SSH to the
  in-scope hosts.

## 3. Pipeline

```
discover (nmap) → classify → reach (SSH) → detect (oscap/SSG) → scan (oscap) → persist (SQLite) → report
```

1. **Scope**: load YAML config; CLI flags override.
2. **Discover**: cautious `nmap` sweep over in-scope CIDRs → live hosts, OS fingerprint,
   open ports, banners. Exclusions honored. Every action logged.
3. **Classify**: Ubuntu vs non-Ubuntu (conservative hint); match each to a credential group.
4. **Reach**: SSH (agent keys, host keys verified against `known_hosts`),
   `sudo` for root-only checks.
5. **Detect**: confirm exact Ubuntu version; verify `oscap` + matching SSG content; a
   pre-flight `oscap info` confirms the resolved profile exists before scanning.
6. **Scan**: run OpenSCAP with the matching CIS profile; pull back raw ARF/HTML + scanner
   stdout/stderr.
7. **Persist**: timestamped, immutable result set in SQLite + raw artifacts on disk.
8. **Report**: HTML dashboard (coverage map, executive summary, severity breakdown, fleet
   trend, top failing controls, **assessment confidence**) + JSON/CSV exports + retained
   raw OpenSCAP evidence.

## 4. Coverage model

Every host lands in exactly one honest bucket. The report surfaces all of them so partial
coverage is never mistaken for a clean result:

| Status | Meaning |
|---|---|
| `scanned` | Audited against CIS |
| `non_ubuntu` | Alive, not Ubuntu (inventory only) |
| `no_credentials` | Ubuntu, no credential group matched its IP |
| `unreachable` | Expected reachable but SSH failed |
| `scanner_absent` | `oscap`/SSG content not present (never installed) |
| `unsupported_version` | No SSG CIS level 1 or 2 profile for that Ubuntu release |
| `host_key_mismatch` | SSH host key ≠ pinned key: a **security finding** |
| `scan_error` | Scan attempted but errored, or completed with too little coverage to certify (below the hard confidence floor) |

**Fleet pass rate, one definition.** "Fleet pass rate" is always `100 * passed /
(passed + failed + error)` summed across `SCANNED` hosts only (`ScanResult.total_evaluated`
is that denominator). `not_applicable`, `not_checked`, and `other` never enter either side of
the ratio. `models.pass_rate()` is the only place the formula lives.
`models.RunRecord.fleet_pass_rate()` calls it for a loaded run, and `history.RunHistory`
calls it on the per-run sums `store.Store.run_summaries()` returns for prior trend points.
Every report surface (executive summary, fleet trend, JSON/CSV exports) reads one of those
two; do not compute the ratio anywhere else.

### Fleet coverage and the executive posture

The executive summary's posture (`strong`, `moderate`, `weak`) is driven by the fleet pass
rate, and that rate only covers hosts that reached `scanned`. On its own it would call a
50-host fleet "strong" when 2 hosts were scanned and passed, even though 40 Ubuntu hosts
were never assessed. So posture also reads the **assessed share**: scanned hosts divided by
scan candidates, where a candidate is every host except `non_ubuntu`. The rules, in order:

| Condition | Posture |
|---|---|
| Nothing scanned, or no evaluable results | `no-data` (unchanged) |
| Pass rate below 75% | `weak`, at any coverage |
| Assessed share below **50%** | `incomplete` |
| Pass rate 90% or more, assessed share **90%** or more, and no low-confidence host | `strong` |
| Anything else that would have been `strong` or `moderate` | `moderate` |

Why these numbers:

- **50% floor.** Below it, most of the in-scope fleet is unknown and the pass rate describes
  the minority that happened to be reachable. That sample is biased: the hosts we could not
  reach (missing credentials, broken SSH, no scanner) are usually the least maintained. This
  mirrors the per-host hard confidence floor of 50%: a fleet assessed less than halfway
  cannot be rated, just as a host whose benchmark ran less than halfway cannot be certified.
  `incomplete` renders with the red badge, so it never reads as clean.
- **90% for strong.** It matches the default `low_confidence_threshold` (90%), which already
  sets the bar for trusting a single host's score. A fleet earns "strong" on the same terms:
  at most one host in ten unassessed.
- **A low-confidence host blocks strong.** The pass rate leaves out checks that never ran, so
  a host with 50 passes and 50 `notchecked` results has a 100% pass rate. `strong` therefore
  needs every scan to clear the same per-host rule that sets the LOW badge
  (`ScanResult.is_low_confidence`), and one scan below it caps the fleet at `moderate`. A scan
  below the 50% hard floor counts too, although its host ends `scan_error`: otherwise a host
  with 49% of its checks run would leave a better posture than one with 50%. The headline of
  any run with such a host ends with how many of its selected checks returned no verdict. The
  console summary prints the same count under the pass rate. When this run or its baseline has
  such a host, or the baseline predates the stored coverage counts, the trend sentence names
  the pass rate, not the posture, because the two can move in opposite directions.
- **Weak stays weak.** Missing hosts can only hide more failures, so low coverage never
  softens a weak verdict into `incomplete`.

Edges:

- **All `non_ubuntu`.** No scan candidates, nothing scanned: `no-data`. The coverage gate
  never fires on an empty candidate set, so there is no division by zero and no invented
  share.
- **`non_ubuntu` hosts never lower the share.** They are out-of-scope inventory, the same
  reason `coverage_gaps()` excludes them. The coverage sentence under the headline still
  divides by every discovered host, as before.
- **Small fleets.** The rule is a plain percentage, so one gap weighs more in a small fleet:
  with 2 candidates and 1 scanned the share is 50% (rated, capped at `moderate`); with 3 of
  4 scanned it is 75% (`moderate`). A small fleet reaches `strong` only when every
  candidate is scanned (any fleet under 10 candidates needs all of them). This is
  deliberate: a single unassessed host in a 4-host fleet is a quarter of the estate.

These values live as
`MIN_COVERAGE_FOR_POSTURE` and `STRONG_COVERAGE_THRESHOLD` in `grc_auditor/posture.py`,
next to the pass-rate cutoffs `WEAK_PASS_RATE` (75%) and `STRONG_PASS_RATE` (90%), and
are not operator-tunable, for the same reason the per-host floor is not: a config knob
would let a run be dressed up as clean. `low_confidence_threshold` can't do that either: a
value above 90 makes `strong` harder to reach, and a value below 90 hides the badge and its
callout but never brings `strong` back. `posture.py` also owns the scan-candidate rule, the
assessed share, and the zero-scanned predicate behind the report banner, the console warning
and exit code `3`, so the report and the CLI read one set of fleet posture rules.

## 5. Design principles

- **Audit integrity over coverage.** Never modify the system under assessment. Partial
  coverage is acceptable; silent or fabricated coverage is not.
- **Fail toward under-reporting, never toward a false pass.** A check that did not run is
  never counted as a pass; an unassessable host gets an explicit gap status, not an
  invented score. This is enforced *structurally*, not by convention: a single chokepoint
  (`assess.scan_verdict`) gates the `scanned` verdict, and a scan that evaluated nothing,
  or whose coverage falls below a **hard, non-overridable floor (50%)**, is recorded as
  `scan_error`, never a clean pass. Above that floor, **assessment confidence** (the % of
  the benchmark that produced a verdict) still flags a high score that only reflects the few
  checks that actually ran (typically a low-privilege scan) via the operator-tunable badge.
  The same rule applies one level up: the fleet posture can't read `strong` unless 90% of
  scan candidates were assessed and no host is low-confidence, and is `incomplete`
  below 50% (see section 4).
- **Authoritative check logic.** Compliance verdicts come from OpenSCAP, not hand-rolled
  checks, to keep evidence defensible.
- **Evidence is sealed at rest; the scanner on the target is trusted.** Each run writes a
  `manifest.json` of SHA-256 digests over the report and every retained per-host artifact, so
  post-hoc tampering with evidence on disk is detectable. This does **not** defend against a
  *host that forges its own results before they are pulled*: the tool reaches the target as
  root and trusts the `oscap` binary and the `results.xml` it produces, so a host already
  rooted can fabricate a clean scorecard. That is an inherent residual-trust property of any
  local/agent scanner (a host compromised enough to forge evidence is, by definition, not in
  a true-clean state): treat a target the tool reaches as root as able to lie about itself.
  Output is written owner-only (umask `0o077`) since it encodes the fleet's full internal
  posture and scope.
- **Profile-version match is mandatory.** A host is scanned only with the SSG profile
  matching its exact Ubuntu version; mismatches are flagged, never scanned.
- **Everything the tool does is logged**: the run log is itself an audit artifact.
- **Safe, configurable defaults.** Conservative scan timing, bounded concurrency, and a
  low-confidence threshold out of the box; all tunable.

## 6. Locked design decisions

| Dimension | Decision |
|---|---|
| Meaning of "systems" | Hosts on a network |
| Discovery | Active network scan (nmap) |
| Depth | Scan, then SSH deep-dive on hosts with credentials |
| Framework | CIS Ubuntu Benchmark |
| Build vs wrap | **Wrap OpenSCAP** (SCAP Security Guide CIS profile); do not reimplement checks |
| Missing scanner | Detect, flag, **do not install** on the audited host |
| Auth + privilege | SSH keys via ssh-agent + `sudo`; verify host keys |
| Output | HTML dashboard + JSON/CSV exports + retained raw evidence |
| Cadence | On-demand CLI, persist immutable history, report drift; schedule externally |
| Language | Python |
| Scale | Tens to low hundreds of hosts; cautious (`-T3`, ~10 parallel SSH, per-host timeouts) |
| CIS profile level | **Level 1** default; configurable globally and per credential-group |

## 7. Components

| Module | Responsibility |
|---|---|
| `models.py` | **Contract:** `HostStatus`, `HostRecord`, `ScanResult` (incl. `assessment_confidence`), `RunRecord` |
| `config.py` / `profiles.py` | **Contract:** YAML schema + validation; SSG datastream/profile registry |
| `discovery.py` | nmap orchestration + XML parse |
| `classify.py` | Ubuntu hint + credential-group matching |
| `remote.py` | SSH, host-key verification, sudo, SFTP; a clear failure taxonomy |
| `detect.py` | Ubuntu version + oscap/SSG presence + profile resolution |
| `scan.py` | remote `oscap` eval + evidence retrieval + mapping the read results onto a `ScanResult` + reconciliation |
| `scap_xml.py` | the one reader of SCAP evidence for `scan.py` and `rmf.py`: safe parse, size cap, cleaned target-supplied fields, one rule outcome per repeated rule |
| `assess.py` | per-host reach, detect and scan; the only writer of a host's verdict after triage, including the `scan_verdict` chokepoint (see [ADR 0002](adr/0002-one-writer-per-host-verdict.md)) |
| `store.py` | **Contract:** SQLite schema + immutable run persistence (forward-safe migration) |
| `history.py` | comparable-run rules (finished, not a dry run, same `config_hash`) for the drift baseline and the trend line, over the store's raw run summaries (see [ADR 0001](adr/0001-comparable-run-history.md)) |
| `posture.py` | fleet posture rules: scan candidates, assessed share, the posture ladder and its thresholds, the zero-scanned predicate |
| `report.py` | HTML dashboard + JSON/CSV + drift |
| `cli.py` | orchestration, argparse, bounded concurrency (runs `assess.assess_host` per host that triage left `discovered`) |

The three frozen contracts (the config schema, the per-host result model, and the SQLite
schema) are stable seams that let the modules evolve independently.

## 8. Deliberately out of scope (v1)

- Long-running daemon / live web service.
- Auto-remediation (OpenSCAP can generate fixes; assessment-only for v1). The
  report does show remediation guidance: the SSG rationale and fix
  text (shell, else Ansible) read from the Benchmark in each host's results.xml.
  `findings.csv` carries it for every failed rule on every host. The HTML shows
  it in a collapsed block labeled "from SSG, not applied by this tool" for the
  top failing controls only, and only when every failing host reported the same
  text, so one rooted host cannot set the guidance shown for the others. The text
  comes from the target, like the rule title, so a rooted host that is the only
  one failing a rule can still supply its own. The tool never runs a fix on a target.
- Non-Ubuntu deep-dive (other OSes appear in inventory as discovered-only).
- Pulling inventory from CMDB / Ansible / cloud APIs (active scan is the v1 source).
- Vault / short-lived credential issuance (agent-based keys for v1).

## 9. Drift baselines and scope

`compute_drift` and the fleet trend line only ever compare a run against a
prior run that audited the **same scope and configuration**, matched via the
persisted `config_hash` (it already encodes CIDRs/exclude, credential groups,
CIS level, and every other behavior-affecting setting via `Config.canonical`).
A narrowed CIDR, a different credential group, or any other config change
produces a different hash and is never silently diffed against as if it were
a compliance-posture change. When no comparable prior run exists, the report
says so plainly (distinguishing "first recorded run" from "an earlier run
exists but audited a different scope") instead of falling back to the nearest
run regardless of scope. Absence of a trend is a legitimate result.

**A `grc-dry` pass is never a valid drift or trend baseline, full stop.**
`dry_run` is deliberately excluded from `Config.canonical`/`config_hash` (a
dry run and a full run of the identical config hash identically), so
`config_hash` matching alone cannot tell them apart. A dry run performs no
scan and carries no compliance evidence; comparing against it, or charting it
on the trend line, would either silently skip a real comparable baseline or
report on a run that never assessed anything. Each run row now
carries an explicit `runs.dry_run` marker, and that marker decides whenever
it is set. A dry run that found zero candidates leaves no host rows, so only
the marker can identify it. Rows written before the marker existed
(`dry_run` NULL) fall back to a structural signature: a dry run persists its
candidate hosts while they are still in `HostStatus.DISCOVERED` ("alive, not
yet processed"), because it never runs the classify -> reach -> detect ->
scan pipeline on them. A real run always advances every candidate to a
terminal status before persisting it, so among finished runs, a run holding a
host row still `discovered` is a dry run.

The trend line once had the same scope blindness as drift: it charted the
last N finished runs with no config_hash filter, so a scope change read as a
compliance swing. It now uses the same comparable-run rule as drift, so there
is no remaining reason to consider removing `fleet_trend` outright.

All of these rules (finished, not a dry run, same `config_hash`) live in one
module, `history.py`. `history.RunHistory.baseline()` picks the drift
baseline and `history.RunHistory.trend()` picks the trend points, so the two
displays cannot disagree on what counts as a comparable run. The store only
reports raw per-run facts through `Store.run_summaries()`. See
[ADR 0001](adr/0001-comparable-run-history.md) and the terms in
[CONTEXT.md](../CONTEXT.md).

## 10. Known deferred enhancements

Surfaced during development, intentionally not built yet:

| Enhancement | Rationale |
|---|---|
| `ScanResult.oscap_version` field | Scanner version is captured into `host.detail`; a dedicated field + column would make it queryable audit metadata. |
| `ScanResult.stdout_path` / `stderr_path` fields | `oscap.stdout.txt` / `oscap.stderr.txt` are written as evidence but their paths aren't recorded on the contract. |
| `findings` table denormalization (`ip` / `run_id`) | Would enable rule-level cross-run trend; not needed by current features. |

## 11. Status & validation

Offline behavior is covered by the pytest suite and the shell harnesses in `tests/shell/`.
The live SSH→`oscap` scan leg was last validated end-to-end on 2026-11-17, against an Ubuntu
22.04.5 VM with oscap 1.2.17 and SCAP Security Guide v0.1.82, provisioned by
`grc-target-setup` with its exact-command sudoers rule. The VM was its own run host, which
[validation.md](validation.md) allows for an Ubuntu run host. That run covered:

- the happy path: the host ended `scanned`, and its 226 pass and 109 fail matched both
  `results.xml` and OpenSCAP's own per-host report;
- the negative paths in [validation.md](validation.md) §6: `no_credentials`,
  `host_key_mismatch`, `scanner_absent` for a missing binary and for missing content, missing
  sudo, which reports `scanner_absent` with the sudo reason, `unreachable` for a stopped
  sshd, and `non_ubuntu` for a non-Ubuntu host whose OpenSSH banner has no Ubuntu marker;
- drift: a second comparable run showed a fleet delta of 0.0 and `history` listed every run.

It did not cover a separate run host, `unsupported_version`, or Ubuntu 20.04 and 24.04
targets. An earlier run on 2026-06-30, against a cloud Ubuntu 22.04 host, covered the happy
path and the negative paths of that day's code. Re-run [validation.md](validation.md) against
a single VM in any new environment, including its negative-path checks, before trusting a
fleet run.
