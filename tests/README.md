# Test harness: GRC Fleet Auditor

Offline pytest suite over the **stable public surface** and pure functions of
`grc_auditor`. It needs **no nmap, no oscap, no live SSH, and no network**;
filesystem/DB work goes through pytest's `tmp_path`. It runs on the Windows /
Python 3.8 dev box even though the tool itself targets Linux / Python 3.10+
(the test code avoids 3.10-only syntax).

## Run it

Pytest config lives in the repo-root `pyproject.toml` (`[tool.pytest.ini_options]`
with `pythonpath = ["."]`), so from the **repo root** just run:

```bash
python -m pytest
```

Equivalently, with the import path wired explicitly (works from any directory):

```bash
# Windows PowerShell
$env:PYTHONPATH = "<path-to>\grc-fleet-scanner"; python -m pytest <path-to>\grc-fleet-scanner\tests

# bash / Linux
PYTHONPATH=/path/to/grc-fleet-scanner python -m pytest tests
```

Install the test dependencies first. `requirements-dev.txt` pulls in
`requirements.txt` and adds pytest, so the run-host venv the launchers build
from `requirements.txt` carries no test tools:

```bash
python -m pip install -r requirements-dev.txt
```

## Layout

| File | Covers |
|---|---|
| `conftest.py` | Shared fixtures: the smoketest nmap XML, `make_config`, `fabricate_scanned_host`, fixture-path helper |
| `test_cli.py` | `cli._run_id` timestamp-sortable with a unique suffix under rapid calls, `_scaffold_config`/`cmd_run` scaffold-or-refuse flow (starter config ships with an empty scope, `config.load_config` refuses a blind re-run on it), the console summary's `No verdict` line |
| `test_discovery.py` | `discovery.parse_nmap_xml`: ip/hostname/ports/banners, down host skipped, missing service fields, OS match, non-IP host skipped |
| `test_deps.py` | `deps.detect_package_manager` priority order, `wrapped_command` root/sudo/interactive matrix, `manual_command` text, `ensure_nmap` install flow (already present, install success, refresh-failure tolerated, no manager, install failure, no-tty `sudo -n`, binary still absent after install, sudo itself missing), `discovery.discover` wiring into `ensure_nmap` and its `DiscoveryError` surfacing |
| `test_classify.py` | `classify.classify`: Ubuntu+group -> DISCOVERED, non-Ubuntu -> NON_UBUNTU, Ubuntu no SSH -> UNREACHABLE, Ubuntu no group -> NO_CREDENTIALS |
| `test_config.py` | `config.load_config` validation, `credential_group_for` (CIDR + default fallthrough), `apply_overrides`, `hash()` stability |
| `test_scope_guard.py` | `nmap_extra_args` allowlist (script, target, output and prefix-abbreviated flags refused; the documented discovery, port and timing flags kept), and `cmd_run` dropping discovered hosts outside `scope.cidrs` before any SSH |
| `test_remote.py` | `remote.RemoteHost.run_argv` shell-quotes every token; connect-error classification into the `RemoteError` taxonomy |
| `test_detect.py` | `detect.detect` verdict decision table over a `FakeRemoteHost`: non-Ubuntu, unsupported version, os-release with no ID is SCAN_ERROR not NON_UBUNTU, sudo password required and missing oscap/profile map to SCANNER_ABSENT/UNSUPPORTED_VERSION, each returned as a `Verdict` with the host's status left untouched; happy-path plan with its ready line, a sudo:false group yields a no-sudo plan |
| `test_profiles.py` | `datastream_for_version`, `datastream_path`, `profile_id`, `supported_versions`, and that the README and `grc-target-setup`'s `ssg_release` name the same Ubuntu releases |
| `test_scan.py` | `scan.parse_xccdf_results` against namespaced XCCDF fixtures (counts, score, failed-rule ids/severities/titles; missing score); `scan_host` over a `FakeRemoteHost` (mktemp injection refused, oscap error and missing results.xml raise `ScanFailed` with their detail, host status never written); the `assess.scan_verdict` chokepoint (zero outcomes, all notselected and sub-floor confidence are SCAN_ERROR) |
| `test_assess.py` | `assess.assess_host` through its `connect` factory with a `FakeRemoteHost` and the real detect and scan code, no monkeypatching: reach, detect, scan order; a failure at each step stops the later ones; one end-to-end case per terminal status (SCANNED, SCAN_ERROR, NON_UBUNTU, UNSUPPORTED_VERSION, SCANNER_ABSENT, UNREACHABLE, HOST_KEY_MISMATCH, NO_CREDENTIALS) with the recorded detail; a refused scan keeps its evidence attached; a cleanup that fails after the scan, chained as the real `RemoteHost` raises it or as a bare reset `OSError`, keeps the first failure's detail and the parsed scan |
| `test_scap_xml.py` | `scap_xml.read_results`, the one reader of SCAP evidence: outcomes, rules, score and version; a repeated rule kept once at its most decision-critical verdict, through both `scan` and `rmf`; the size cap, hostile and malformed XML and an empty file through both consumers with their own error types; rule ids cleaned the same for both; `scan.py` and `rmf.py` hold no XML walk |
| `test_rmf.py` | `rmf.rollup_from_arf`, `_base_control`, `write_rollup_csv` against a synthetic ARF: control rollup and status (Implemented/Planned/Not Assessed), enhancement refs of the same base counted once, a duplicate rule-result never downgrades a fail or buries an error/notselected verdict, revision parsed from the reference href, malformed XML raises `RmfError` |
| `test_store.py` | `store.Store`: save/load round-trip incl. findings and the `dry_run` marker, `list_runs` ordering, output layout |
| `test_history_output_dir.py` | `history` reads runs from the configured `output_dir` (`-c FILE` or `./config.yaml`; `--output` overrides `-c`), creates nothing in an empty directory or when the configured dir is missing, and a missing explicit config is a config error |
| `test_history.py` | `history.RunHistory` over a real `Store`: drift baseline (most recent earlier run, unfinished runs skipped, `config_hash` match, scope changed), dry-run exclusion by marker and by structural signature, trend point order and `n` limit, live current point, one pass rate formula (`models.pass_rate`) |
| `test_report.py` | `report.compute_drift`, `top_failing_controls`, `write_reports` (artifacts on disk, HTML/JSON/CSV content, zero-scanned banner incl. a dry run) |
| `test_posture.py` | `posture.zero_scanned` (gaps only, nothing discovered, one scanned, dry run, missing dry-run marker, all `non_ubuntu`), `scan_candidates`, `assessed_share` (no candidates, `discovered` counts as unassessed), `fleet_posture` ladder boundaries (pass rate exactly 75 and 90, share exactly 50 and 90, zero candidates, all `non_ubuntu`, nothing evaluable) with the exact headline strings, the low-confidence cap on `strong` and the count of selected checks with no verdict |
| `test_sample_report.py` | the committed `docs/sample/report.html` equals a fresh `smoketest.render_sample`, the README links it and labels the data fabricated, and the README screenshot exists |
| `test_public_tree.py` | the public tree carries no private data: no tracked text file names a Windows home directory or the old private example range, no file outside `TRACKER_ID_EXCLUSIONS` carries a tracker id and each exclusion still matches a file, no doc carries stale grc-3 status text, the example config scopes a documentation range, the README lists only product docs, and the tree carries no handoffs; scratch-repo cases prove a file with a NUL byte is skipped and a cp1252 file is searched |
| `test_models.py` | `RunRecord.scanned_hosts`, `coverage_gaps`, `fleet_pass_rate` (the aggregates posture builds on) |
| `test_remediation_guidance.py` | SSG rationale and fix text per failed rule: shell fix preferred over Ansible, variables as named placeholders, capped length, control bytes dropped, passed-rule guidance not kept, no remediation command ever sent to a host, findings CSV columns (formula-safe), long rationale kept whole, HTML guidance shown only when hosts agree, escaped and labeled as unapplied |
| `test_target_setup_sudoers.py` | the sudoers drop-in `grc-target-setup` writes allows every sudo command the real scanner runs and nothing else; bad scan groups, scan users, `--ssg-dir` paths and datastream paths are refused, and the scan group and `--ssg-dir` checks run before the drop-in is written |
| `test_repo_hygiene.py` | the CLI's program name is `python -m grc_auditor`, every CI job runs on the same pinned runner, pytest lives in `requirements-dev.txt` and not in `requirements.txt`, and every `tests/test_*.py` has a row in this table |

## Fixtures

`fixtures/xccdf-results.xml` and `fixtures/xccdf-results-no-score.xml` are
namespaced XCCDF 1.2 documents shaped like real `oscap xccdf eval --results`
output (a `Benchmark` embedding `Rule` titles plus a `TestResult` of
`rule-result` elements and a `score`). The second omits `<score>` to prove the
parser returns `score=None` without erroring.

## Shell tests

The launchers, `install.sh` and `grc-target-setup` are bash, not Python.
Each `tests/shell/test_*.sh` harness covers one of them without a target
host, root or network:

- `test_target_setup_integrity.sh`: the pure functions `grc-target-setup`
  exposes, in isolation. `verify_sha512sum()` (matching digest, tampered
  content, and an empty or missing checksum file all resolve correctly),
  `validate_pubkey()` (a well-formed key passes; an unrecognized key type,
  non-base64 key data, and a plain path string mistakenly passed as
  `--pubkey` all die with a clear message), and the scan account's sudoers
  rule (`visudo -c`) and restricted `authorized_keys` line.
- `test_grc_common_venv.sh`: the launchers' virtualenv bootstrap.
- `test_grc_report.sh`: which run `grc-report` opens, and where it looks.
- `test_install_links.sh`: `install.sh` links the launchers, so a pull
  updates them.
- `test_run_all.sh`: `run-all.sh` itself, and that every check below calls it.
- `test_harness_skips.sh`: on a host with no `visudo` or where `ln -s`
  copies (Git for Windows), the two harnesses that need them print a `SKIP`
  line and exit 0, so the pre-commit hook does not block commits. With `CI`
  set they still fail.

`tests/shell/run-all.sh` runs them all and exits non-zero if any fails. CI,
the pre-commit hook and AGENTS.md all call it, so a new `test_*.sh` runs
everywhere with no other change. It is not part of `python -m pytest`:

```bash
bash tests/shell/run-all.sh
```

`tests/test_target_setup_sudoers.py` is the pytest side of the sudoers check:
it runs the scanner's real sudo calls against the rule `grc-target-setup`
writes.
