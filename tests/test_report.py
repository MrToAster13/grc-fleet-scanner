"""Tests for grc_auditor.report: drift, top controls, and report rendering."""

from __future__ import annotations

import json
import os

from grc_auditor.models import HostRecord, HostStatus, RuleResult, RunRecord, ScanResult
from grc_auditor.report import (
    Drift, compute_drift, executive_summary, fleet_trend, low_confidence_hosts,
    top_failing_controls, write_reports,
)
from grc_auditor.store import Store

from conftest import fabricate_scanned_host


def _scanned_host(ip, passed, failed, score, failed_rules=None):
    host = HostRecord(ip=ip, hostname=ip.replace(".", "-"), open_ports=[22])
    host.is_ubuntu = True
    host.ubuntu_version = "22.04"
    host.credential_group = "lab"
    host.status = HostStatus.SCANNED
    host.scan = ScanResult(
        profile_id="xccdf_org.ssgproject.content_profile_cis_level1_server",
        datastream="ssg-ubuntu2204-ds.xml",
        benchmark_version="0.1.70",
        passed=passed, failed=failed, error=0, score=score,
        failed_rules=failed_rules or [],
    )
    return host


def _run(run_id, started_at, hosts, config_hash="hash"):
    return RunRecord(
        run_id=run_id, started_at=started_at, finished_at=started_at,
        scope=["192.0.2.0/24"], config_hash=config_hash, hosts=hosts,
    )


# --- compute_drift --------------------------------------------------------- #

def test_compute_drift_per_host_and_fleet_delta(tmp_path):
    store = Store(str(tmp_path))
    try:
        # prior run: host at 90% (180/200)
        prev = _run("20260601T000000Z", "2026-06-01T00:00:00+00:00",
                    [_scanned_host("192.0.2.21", 180, 20, 90.0)])
        store.save_run(prev)

        # current run: same host improved to 95% (190/200)
        curr = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00",
                    [_scanned_host("192.0.2.21", 190, 10, 95.0)])
        store.save_run(curr)

        drift = compute_drift(curr, store)

        assert drift.prev_run_id == "20260601T000000Z"
        assert drift.prev_pass_rate == 90.0
        assert drift.curr_pass_rate == 95.0
        assert drift.fleet_delta == 5.0

        assert len(drift.per_host) == 1
        hd = drift.per_host[0]
        assert hd.ip == "192.0.2.21"
        assert hd.prev_score == 90.0
        assert hd.curr_score == 95.0
        assert hd.delta == 5.0
    finally:
        store.close()


def test_compute_drift_first_run_has_no_prior(tmp_path):
    store = Store(str(tmp_path))
    try:
        curr = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00",
                    [_scanned_host("192.0.2.21", 180, 20, 90.0)])
        store.save_run(curr)

        drift = compute_drift(curr, store)
        assert drift.prev_run_id is None
        assert drift.prev_pass_rate is None
        assert drift.curr_pass_rate == 90.0
        assert drift.fleet_delta is None
        assert drift.per_host == []
    finally:
        store.close()


def test_compute_drift_new_host_has_no_prev_score(tmp_path):
    store = Store(str(tmp_path))
    try:
        store.save_run(_run("20260601T000000Z", "2026-06-01T00:00:00+00:00",
                            [_scanned_host("192.0.2.21", 180, 20, 90.0)]))
        # current run adds a brand-new host not present before
        curr = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00",
                    [_scanned_host("192.0.2.21", 180, 20, 90.0),
                     _scanned_host("192.0.2.22", 100, 0, 100.0)])
        store.save_run(curr)

        drift = compute_drift(curr, store)
        by_ip = {hd.ip: hd for hd in drift.per_host}
        assert by_ip["192.0.2.22"].prev_score is None
        assert by_ip["192.0.2.22"].delta is None  # no prior -> no delta
    finally:
        store.close()


def test_compute_drift_matching_config_hash_produces_delta(tmp_path):
    # Two runs auditing the SAME scope/config (matching config_hash) are a
    # valid comparison: a delta must be produced.
    store = Store(str(tmp_path))
    try:
        prev = _run("20260601T000000Z", "2026-06-01T00:00:00+00:00",
                    [_scanned_host("192.0.2.21", 180, 20, 90.0)],
                    config_hash="scope-a")
        store.save_run(prev)

        curr = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00",
                    [_scanned_host("192.0.2.21", 190, 10, 95.0)],
                    config_hash="scope-a")
        store.save_run(curr)

        drift = compute_drift(curr, store)
        assert drift.prev_run_id == "20260601T000000Z"
        assert drift.fleet_delta == 5.0
        assert drift.scope_changed is False
    finally:
        store.close()


def test_compute_drift_differing_config_hash_produces_no_delta(tmp_path):
    # A prior run against a DIFFERENT scope/config (a narrowed CIDR, a
    # grc-dry pass, any other config change) must never be used as a
    # baseline, even though it is chronologically the immediately-prior run.
    store = Store(str(tmp_path))
    try:
        narrowed = _run("20260601T000000Z", "2026-06-01T00:00:00+00:00",
                        [_scanned_host("192.0.2.21", 180, 20, 90.0)],
                        config_hash="narrowed-cidr")
        store.save_run(narrowed)

        full = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00",
                    [_scanned_host("192.0.2.21", 190, 10, 95.0)],
                    config_hash="full-scope")
        store.save_run(full)

        drift = compute_drift(full, store)
        assert drift.prev_run_id is None
        assert drift.fleet_delta is None
        assert drift.per_host == []
        # A prior run DOES exist in history -- just not a comparable one.
        assert drift.scope_changed is True
    finally:
        store.close()


def test_executive_summary_labels_scope_change_when_no_comparable_run():
    # Rendered-sentence coverage for the scope-changed case: the report must
    # say plainly that an earlier run exists but wasn't used, not silently
    # fall back to "first recorded run" (which would misstate the history).
    drift = Drift(prev_run_id=None, prev_pass_rate=None,
                  curr_pass_rate=90.0, per_host=[], scope_changed=True)
    trend = executive_summary(RunRecord(run_id="r", started_at="t"),
                              drift, top=[], sev=_EMPTY_SEV)["trend"]
    assert "different scope" in trend
    assert "not used as a drift baseline" in trend
    assert "first recorded run" not in trend


_EMPTY_SEV = {"by_severity": {}, "order": [], "total_rules": 0, "total_findings": 0}


def _trend_sentence(prev_run_id, prev_rate, curr_rate):
    drift = Drift(prev_run_id=prev_run_id, prev_pass_rate=prev_rate,
                  curr_pass_rate=curr_rate, per_host=[])
    return executive_summary(RunRecord(run_id="r", started_at="t"),
                             drift, top=[], sev=_EMPTY_SEV)["trend"]


def test_trend_sentence_distinguishes_first_run_from_an_unscored_run():
    # fleet_delta is None in three different situations; the copy must not
    # collapse them all into "first recorded run" (that would misstate history).

    # 1) Genuinely the first recorded run -> may claim it.
    assert "first recorded run" in _trend_sentence(None, None, None)

    # 2) A prior run EXISTS but this run scored nothing (e.g. scanner_absent).
    #    Must NOT claim a first run -- this is the scanner_absent report bug.
    unscored = _trend_sentence("20260101T000000Z-abc", None, None)
    assert "first recorded run" not in unscored
    assert "compared against the prior run" in unscored

    # 3) The prior run had no pass rate but this run scored -> also not a first run.
    prior_unscored = _trend_sentence("20260101T000000Z-abc", None, 71.0)
    assert "first recorded run" not in prior_unscored
    assert "prior run produced no pass rate" in prior_unscored

    # A real delta still reads as improved / regressed.
    assert "improved" in _trend_sentence("prev", 60.0, 68.6)
    assert "regressed" in _trend_sentence("prev", 70.0, 68.6)


# --- fleet_trend ------------------------------------------------------------ #

def test_fleet_trend_excludes_runs_with_differing_config_hash(tmp_path):
    # The trend line is the same "blindness" the ticket describes for drift:
    # a run against a different scope/config must not chart alongside this
    # run's history, or a scope change reads as a compliance swing.
    store = Store(str(tmp_path))
    try:
        narrowed = _run("20260601T000000Z", "2026-06-01T00:00:00+00:00",
                        [_scanned_host("192.0.2.21", 180, 20, 90.0)],
                        config_hash="narrowed-cidr")
        store.save_run(narrowed)

        full = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00",
                    [_scanned_host("192.0.2.21", 190, 10, 95.0)],
                    config_hash="full-scope")
        store.save_run(full)

        trend = fleet_trend(full, store)
        ids = [p["run_id"] for p in trend["points"]]
        assert "20260601T000000Z" not in ids
        assert "20260627T000000Z" in ids
        assert trend["first_run"] is True
    finally:
        store.close()


# --- executive_summary posture vs coverage (ELI-166) ----------------------- #


_NO_DRIFT = Drift(prev_run_id=None, prev_pass_rate=None, curr_pass_rate=None,
                  per_host=[])


def _status_host(ip, status):
    host = HostRecord(ip=ip, hostname=ip.replace(".", "-"), open_ports=[22])
    host.status = status
    return host


def _fleet(scanned, gaps, non_ubuntu=0, passed=200, failed=0):
    """`scanned` hosts passing `passed`/`failed`, plus gap and non_ubuntu hosts."""
    hosts = [_scanned_host("10.0.1.%d" % i, passed, failed, 100.0)
             for i in range(scanned)]
    hosts += [_status_host("10.0.2.%d" % i, HostStatus.NO_CREDENTIALS)
              for i in range(gaps)]
    hosts += [_status_host("10.0.3.%d" % i, HostStatus.NON_UBUNTU)
              for i in range(non_ubuntu)]
    return _run("r", "t", hosts)


def _posture(run):
    return executive_summary(run, _NO_DRIFT, top=[], sev=_EMPTY_SEV)


def test_perfect_pass_rate_over_tiny_scanned_share_is_not_strong():
    # The audit reproduction: 50 hosts, 2 scanned and passing everything,
    # 40 coverage gaps, 8 non_ubuntu. Pass rate is 100% but 95% of the scan
    # candidates were never assessed, so posture must not read as clean.
    run = _fleet(scanned=2, gaps=40, non_ubuntu=8)
    es = _posture(run)
    assert es["fleet_pass_rate"] == 100.0
    assert es["posture"] == "incomplete"
    assert "strong" not in es["headline"]
    assert "4.8%" in es["headline"]          # 2 of 42 scan candidates
    # The headline names its own numerator/denominator and the exclusion, so
    # a reader can see why this differs from the coverage sentence below.
    assert "2 of 42" in es["headline"]
    assert "8 non-Ubuntu" in es["headline"]
    # The coverage sentence keeps len(run.hosts) as its denominator.
    assert es["coverage"].startswith("2 of 50 discovered hosts assessed (4.0%)")


def test_high_pass_rate_with_partial_coverage_is_capped_at_moderate():
    # 8 of 10 candidates scanned (80%): enough to rate, not enough for strong.
    es = _posture(_fleet(scanned=8, gaps=2))
    assert es["posture"] == "moderate"
    assert "80.0%" in es["headline"]
    # No non_ubuntu hosts in this fleet, so candidates == discovered hosts:
    # there is nothing to reconcile, and the headline stays terse.
    assert "excluded" not in es["headline"]


def test_moderate_headline_names_the_non_ubuntu_exclusion():
    # 8 of 10 scan candidates scanned, plus 5 non_ubuntu hosts out of scope:
    # the headline should spell out the candidate math it is quoting a
    # percentage of, so it reads consistently with the coverage sentence.
    es = _posture(_fleet(scanned=8, gaps=2, non_ubuntu=5))
    assert es["posture"] == "moderate"
    assert "80.0%" in es["headline"]
    assert "8 of 10" in es["headline"]
    assert "5 non-Ubuntu hosts excluded" in es["headline"]


def test_threshold_boundaries():
    # Exactly 90% of candidates scanned with a high pass rate reads strong.
    assert _posture(_fleet(scanned=9, gaps=1))["posture"] == "strong"
    # Exactly 50% is enough to rate (moderate cap), just under is not.
    assert _posture(_fleet(scanned=1, gaps=1))["posture"] == "moderate"
    assert _posture(_fleet(scanned=49, gaps=51))["posture"] == "incomplete"
    # Full coverage keeps the old headline unchanged.
    full = _posture(_fleet(scanned=3, gaps=0))
    assert full["posture"] == "strong"
    assert full["headline"] == (
        "Fleet compliance is strong, with only isolated gaps to close.")


def test_non_ubuntu_inventory_does_not_count_against_coverage():
    # 9 of 10 scan candidates scanned; 40 non_ubuntu hosts are out of scope.
    assert _posture(_fleet(scanned=9, gaps=1, non_ubuntu=40))["posture"] == "strong"


def test_small_fleet_one_gap_blocks_strong():
    # 2 candidates, 1 scanned: 50% -> rated but capped. 3 of 4 -> 75% capped.
    assert _posture(_fleet(scanned=1, gaps=1))["posture"] == "moderate"
    assert _posture(_fleet(scanned=3, gaps=1))["posture"] == "moderate"


def test_weak_pass_rate_stays_weak_at_low_coverage():
    # Low coverage never softens a weak verdict into "incomplete".
    es = _posture(_fleet(scanned=1, gaps=20, passed=100, failed=100))
    assert es["fleet_pass_rate"] == 50.0
    assert es["posture"] == "weak"


def test_moderate_pass_rate_at_low_coverage_is_incomplete():
    es = _posture(_fleet(scanned=1, gaps=9, passed=160, failed=40))
    assert es["fleet_pass_rate"] == 80.0
    assert es["posture"] == "incomplete"


def test_all_non_ubuntu_fleet_is_no_data_not_incomplete():
    # No scan candidates at all: nothing was scanned, so the existing no-data
    # branch owns it. The coverage gate never fires on an empty candidate set.
    es = _posture(_fleet(scanned=0, gaps=0, non_ubuntu=5))
    assert es["posture"] == "no-data"


def test_incomplete_posture_renders_bad_badge_and_border(tmp_path):
    store = Store(str(tmp_path))
    try:
        run = _fleet(scanned=2, gaps=40, non_ubuntu=8)
        store.save_run(run)
        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)
        html = open(write_reports(run, store, run_dir)["html"],
                    encoding="utf-8").read()
    finally:
        store.close()
    assert '<strong class="bad">INCOMPLETE</strong>' in html
    assert '<div class="card exec incomplete">' in html
    assert ".exec.incomplete" in html        # border colour rule exists


def test_fleet_pass_rate_card_label_says_what_it_measures(tmp_path):
    # ELI-341 item 8 / ELI-144: the label must name the measure, not just
    # restate "fleet pass rate" with no definition.
    store = Store(str(tmp_path))
    try:
        run = _fleet(scanned=2, gaps=40, non_ubuntu=8)
        store.save_run(run)
        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)
        html = open(write_reports(run, store, run_dir)["html"],
                    encoding="utf-8").read()
    finally:
        store.close()
    assert "Pass rate (checks on scanned hosts)" in html
    assert "Fleet pass rate" not in html


# --- top_failing_controls -------------------------------------------------- #

def test_top_failing_controls_aggregates_across_hosts():
    shared = RuleResult(
        "xccdf_org.ssgproject.content_rule_sshd_disable_root_login",
        "fail", "high", "Disable SSH root login")
    only_one = RuleResult(
        "xccdf_org.ssgproject.content_rule_audit_rules_time_change",
        "fail", "medium", "Record events that modify date/time")

    h1 = _scanned_host("192.0.2.21", 180, 20, 90.0, failed_rules=[shared, only_one])
    h2 = _scanned_host("192.0.2.22", 170, 30, 85.0, failed_rules=[shared])
    run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [h1, h2])

    top = top_failing_controls(run)
    by_id = {c["rule_id"]: c for c in top}

    shared_row = by_id["xccdf_org.ssgproject.content_rule_sshd_disable_root_login"]
    assert shared_row["count"] == 2          # failing on both hosts
    assert shared_row["severity"] == "high"
    assert shared_row["title"] == "Disable SSH root login"

    single_row = by_id["xccdf_org.ssgproject.content_rule_audit_rules_time_change"]
    assert single_row["count"] == 1

    # most_common ordering: the 2-host control comes first
    assert top[0]["rule_id"] == (
        "xccdf_org.ssgproject.content_rule_sshd_disable_root_login"
    )


def test_top_failing_controls_empty_when_no_scans():
    run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00",
               [HostRecord(ip="192.0.2.30", status=HostStatus.NON_UBUNTU)])
    assert top_failing_controls(run) == []


# --- write_reports --------------------------------------------------------- #

def test_write_reports_produces_all_artifacts(tmp_path):
    store = Store(str(tmp_path))
    try:
        host = fabricate_scanned_host(ip="192.0.2.21")
        gap = HostRecord(ip="192.0.2.40", status=HostStatus.NO_CREDENTIALS,
                         is_ubuntu=True, detail="no credential group")
        run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [host, gap])
        store.save_run(run)

        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)
        paths = write_reports(run, store, run_dir)

        # all four artifacts exist on disk
        for kind in ("html", "json", "hosts_csv", "findings_csv"):
            assert os.path.isfile(paths[kind]), kind
        assert os.path.isfile(os.path.join(run_dir, "report.html"))
        assert os.path.isfile(os.path.join(run_dir, "report.json"))
        assert os.path.isfile(os.path.join(run_dir, "hosts.csv"))
        assert os.path.isfile(os.path.join(run_dir, "findings.csv"))

        # HTML mentions a scanned host IP
        html = open(paths["html"], encoding="utf-8").read()
        assert "192.0.2.21" in html

        # JSON carries the run + computed summary
        payload = json.loads(open(paths["json"], encoding="utf-8").read())
        assert payload["run_id"] == "20260627T000000Z"
        assert payload["summary"]["scanned"] == 1
        assert payload["summary"]["fleet_pass_rate"] == 90.0
        assert "top_failing_controls" in payload

        # findings.csv has a row for each failed rule of the scanned host
        findings = open(paths["findings_csv"], encoding="utf-8").read()
        assert "sshd_disable_root_login" in findings
        assert "192.0.2.21" in findings

        # hosts.csv lists both hosts including the coverage gap
        hosts_csv = open(paths["hosts_csv"], encoding="utf-8").read()
        assert "192.0.2.21" in hosts_csv
        assert "192.0.2.40" in hosts_csv
        assert "no_credentials" in hosts_csv
    finally:
        store.close()


# --- zero-scanned banner (ELI-140) ------------------------------------------ #

def test_report_shows_zero_scanned_banner_when_nothing_scanned(tmp_path):
    store = Store(str(tmp_path))
    try:
        gaps = [
            HostRecord(ip="192.0.2.40", status=HostStatus.NO_CREDENTIALS,
                      is_ubuntu=True, detail="no credential group"),
            HostRecord(ip="192.0.2.41", status=HostStatus.UNREACHABLE,
                      is_ubuntu=True, detail="ssh refused"),
        ]
        run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", gaps)
        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)
        paths = write_reports(run, store, run_dir)

        html = open(paths["html"], encoding="utf-8").read()
        assert "ZERO HOSTS SCANNED" in html
    finally:
        store.close()


def test_report_omits_zero_scanned_banner_when_a_host_was_scanned(tmp_path):
    store = Store(str(tmp_path))
    try:
        host = fabricate_scanned_host(ip="192.0.2.21")
        run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [host])
        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)
        paths = write_reports(run, store, run_dir)

        html = open(paths["html"], encoding="utf-8").read()
        assert "ZERO HOSTS SCANNED" not in html
    finally:
        store.close()


def test_report_omits_zero_scanned_banner_for_a_dry_run(tmp_path):
    # write_reports takes no dry_run flag; the banner follows the run's own
    # marker through posture.zero_scanned.
    store = Store(str(tmp_path))
    try:
        hosts = [HostRecord(ip="192.0.2.40", status=HostStatus.DISCOVERED,
                            is_ubuntu=True)]
        run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", hosts)
        run.dry_run = True
        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)
        paths = write_reports(run, store, run_dir)

        html = open(paths["html"], encoding="utf-8").read()
        assert "ZERO HOSTS SCANNED" not in html
    finally:
        store.close()


# --- low-confidence (anti-false-pass) -------------------------------------- #

def test_low_confidence_host_is_flagged(tmp_path):
    store = Store(str(tmp_path))
    try:
        # 100% score, but 190 of 200 checks never ran -> must be flagged.
        host = _scanned_host("192.0.2.21", 10, 0, 100.0)
        host.scan.not_checked = 190
        run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [host])
        store.save_run(run)

        low = low_confidence_hosts(run)
        assert len(low) == 1
        assert low[0]["ip"] == "192.0.2.21"
        assert low[0]["confidence"] == 5.0

        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)
        paths = write_reports(run, store, run_dir)

        html = open(paths["html"], encoding="utf-8").read()
        assert "LOW" in html            # per-host badge
        assert "Low confidence" in html  # exec-summary callout

        payload = json.loads(open(paths["json"], encoding="utf-8").read())
        assert payload["executive_summary"]["low_confidence_count"] == 1

        # the not_checked count is exported for the analyst
        hosts_csv = open(paths["hosts_csv"], encoding="utf-8").read()
        assert "confidence" in hosts_csv  # header present
    finally:
        store.close()


def test_fully_assessed_host_not_flagged(tmp_path):
    store = Store(str(tmp_path))
    try:
        # 180/200 with nothing notchecked -> confidence high, no flag.
        host = _scanned_host("192.0.2.21", 180, 20, 90.0)
        run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [host])
        assert low_confidence_hosts(run) == []
    finally:
        store.close()


def test_low_confidence_threshold_is_configurable():
    # 80 of 100 checks ran -> 80% confidence.
    host = _scanned_host("192.0.2.21", 80, 0, 100.0)
    host.scan.not_checked = 20
    run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [host])

    # default 90% threshold flags it...
    assert len(low_confidence_hosts(run)) == 1
    # ...a lenient 75% threshold does not.
    assert low_confidence_hosts(run, threshold=75.0) == []


def test_write_reports_honors_threshold(tmp_path):
    # End-to-end pass-through: the same 80%-confidence host is flagged at the
    # default but NOT at a lenient threshold handed to write_reports (regression
    # guard for the CLI --low-confidence-threshold wiring).
    store = Store(str(tmp_path))
    try:
        host = _scanned_host("192.0.2.21", 80, 0, 100.0)
        host.scan.not_checked = 20
        run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [host])
        store.save_run(run)
        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)

        paths = write_reports(run, store, run_dir, low_confidence_threshold=75.0)
        payload = json.loads(open(paths["json"], encoding="utf-8").read())
        assert payload["executive_summary"]["low_confidence_count"] == 0

        paths = write_reports(run, store, run_dir)  # default 90.0
        payload = json.loads(open(paths["json"], encoding="utf-8").read())
        assert payload["executive_summary"]["low_confidence_count"] == 1
    finally:
        store.close()


def test_half_run_scan_reads_the_same_in_html_and_json(tmp_path):
    # ELI-1656: a 100% pass rate over half the selected checks must not read
    # strong anywhere, even when the operator turned the LOW badge off.
    host = _scanned_host("192.0.2.21", 50, 0, 100.0)
    host.scan.not_checked = 50
    run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [host])
    said = "50 of 100 selected checks on 1 host returned no verdict."
    store = Store(str(tmp_path))
    try:
        store.save_run(run)
        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)
        for threshold in (90.0, 10.0):
            paths = write_reports(run, store, run_dir,
                                  low_confidence_threshold=threshold)
            html = open(paths["html"], encoding="utf-8").read()
            assert '<div class="card exec moderate">' in html
            assert '<strong class="warn">MODERATE</strong>' in html
            assert said in html
            es = json.loads(open(paths["json"], encoding="utf-8").read())[
                "executive_summary"]
            assert es["posture"] == "moderate"
            assert said in es["headline"]
    finally:
        store.close()


def test_trend_names_the_pass_rate_when_checks_are_missing():
    # The rate rose 92 -> 100 because half the checks stopped running, and the
    # posture fell to moderate. "Posture improved" would contradict it.
    drift = Drift(prev_run_id="p", prev_pass_rate=92.0, curr_pass_rate=100.0,
                  per_host=[])
    half = _scanned_host("192.0.2.21", 50, 0, 100.0)
    half.scan.not_checked = 50
    es = executive_summary(_run("r", "t", [half]), drift, top=[], sev=_EMPTY_SEV)
    assert es["posture"] == "moderate"
    assert es["trend"] == "Pass rate improved 8.0 points versus the prior run."
    # A run with no missing checks keeps the sentence it had.
    full = _run("r", "t", [_scanned_host("192.0.2.21", 100, 0, 100.0)])
    assert executive_summary(full, drift, top=[], sev=_EMPTY_SEV)["trend"] == (
        "Posture improved 8.0 points versus the prior run.")


def _trend_after(tmp_path, prior_hosts, threshold=90.0, forget_coverage=False):
    """The report's trend sentence for a complete run at 92.0% that follows a
    run of ``prior_hosts``, read back through a real store."""
    store = Store(str(tmp_path))
    try:
        store.save_run(_run("20260601T000000Z", "2026-06-01T00:00:00+00:00",
                            prior_hosts))
        if forget_coverage:       # as in a row written before the column existed
            store._conn.execute("UPDATE hosts SET not_checked=NULL, other=NULL")
            store._conn.commit()
        run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00",
                   [_scanned_host("192.0.2.21", 92, 8, 92.0)])
        store.save_run(run)
        paths = write_reports(run, store, os.path.join(str(tmp_path), "runs", run.run_id),
                              low_confidence_threshold=threshold)
        es = json.loads(open(paths["json"], encoding="utf-8").read())["executive_summary"]
    finally:
        store.close()
    assert es["posture"] == "strong"
    return es["trend"]


def _partial_host(ip, passed, not_checked, status=HostStatus.SCANNED):
    host = _scanned_host(ip, passed, 0, 100.0)
    host.scan.not_checked = not_checked
    host.status = status
    return host


def test_trend_names_the_pass_rate_after_a_half_run_scan(tmp_path):
    # Posture rose from moderate to strong while the rate fell 100 -> 92.
    assert _trend_after(tmp_path, [_partial_host("192.0.2.21", 50, 50)]) == (
        "Pass rate regressed 8.0 points versus the prior run.")


def test_trend_names_the_pass_rate_after_a_scan_below_the_floor(tmp_path):
    # The prior run was capped by a host that ended scan_error at 49%.
    prior = [_scanned_host("192.0.2.%d" % i, 100, 0, 100.0) for i in range(30, 49)]
    prior.append(_partial_host("192.0.2.21", 49, 51, HostStatus.SCAN_ERROR))
    assert _trend_after(tmp_path, prior) == (
        "Pass rate regressed 8.0 points versus the prior run.")


def test_trend_names_the_pass_rate_when_the_prior_threshold_was_missed(tmp_path):
    assert _trend_after(tmp_path / "strict", [_partial_host("192.0.2.21", 95, 5)],
                        threshold=97.0) == (
        "Pass rate regressed 8.0 points versus the prior run.")
    assert _trend_after(tmp_path / "default", [_partial_host("192.0.2.21", 95, 5)]) == (
        "Posture regressed 8.0 points versus the prior run.")


def test_trend_names_the_pass_rate_when_prior_coverage_is_unknown(tmp_path):
    # An old row can't say whether checks were missing, so the sentence claims
    # only what the stored counts show.
    prior = [_scanned_host("192.0.2.21", 100, 0, 100.0)]
    assert _trend_after(tmp_path, prior, forget_coverage=True) == (
        "Pass rate regressed 8.0 points versus the prior run.")


def test_trend_between_two_complete_runs_is_unchanged(tmp_path):
    prior = [_scanned_host("192.0.2.21", 100, 0, 100.0)]
    assert _trend_after(tmp_path, prior) == (
        "Posture regressed 8.0 points versus the prior run.")


def test_a_host_flagged_low_never_sits_under_a_strong_headline(tmp_path):
    # 95% confidence is LOW under a 97% threshold. The callout says not to trust
    # the score, so the posture beside it must not say strong.
    host = _scanned_host("192.0.2.21", 95, 0, 100.0)
    host.scan.not_checked = 5
    run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [host])
    store = Store(str(tmp_path))
    try:
        store.save_run(run)
        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)
        paths = write_reports(run, store, run_dir, low_confidence_threshold=97.0)
        es = json.loads(open(paths["json"], encoding="utf-8").read())[
            "executive_summary"]
    finally:
        store.close()
    assert es["low_confidence_count"] == 1
    assert es["posture"] == "moderate"


def test_report_html_escapes_malicious_host_strings(tmp_path):
    # A hostile target controls its hostname (reverse DNS) and the os-release /
    # oscap strings that become host.detail. With autoescape forced on, those
    # must be HTML-escaped, not rendered as live markup (stored XSS).
    store = Store(str(tmp_path))
    try:
        host = _scanned_host("192.0.2.21", 180, 20, 90.0)
        host.hostname = "<script>alert('xss')</script>"
        host.detail = "<img src=x onerror=alert(1)>"
        run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [host])
        store.save_run(run)
        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)
        paths = write_reports(run, store, run_dir)

        html = open(paths["html"], encoding="utf-8").read()
        assert "<script>alert('xss')</script>" not in html
        assert "<img src=x onerror=alert(1)>" not in html
        assert "&lt;script&gt;" in html   # escaped form present
    finally:
        store.close()


def test_csv_formula_injection_is_neutralized(tmp_path):
    # Target-supplied rule id / title beginning with a formula trigger must be
    # quote-prefixed so a spreadsheet does not execute them.
    store = Store(str(tmp_path))
    try:
        host = _scanned_host("192.0.2.21", 180, 20, 90.0, failed_rules=[
            RuleResult("=cmd|'/c calc'!A1", "fail", "high",
                       "=HYPERLINK('http://evil','x')"),
        ])
        host.detail = "@SUM(1+1)"
        run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [host])
        store.save_run(run)
        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)
        paths = write_reports(run, store, run_dir)

        findings = open(paths["findings_csv"], encoding="utf-8").read()
        assert "'=cmd|" in findings              # rule_id neutralized
        assert "'=HYPERLINK" in findings         # title neutralized
        hosts_csv = open(paths["hosts_csv"], encoding="utf-8").read()
        assert "'@SUM(1+1)" in hosts_csv          # detail neutralized
    finally:
        store.close()


def test_manifest_seals_report_artifacts(tmp_path):
    # Each run writes a SHA-256 manifest over its artifacts (chain of custody);
    # the recorded digest must match the file on disk.
    import hashlib

    store = Store(str(tmp_path))
    try:
        host = fabricate_scanned_host(ip="192.0.2.21")
        run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [host])
        store.save_run(run)
        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)
        paths = write_reports(run, store, run_dir)

        assert os.path.isfile(paths["manifest"])
        manifest = json.loads(open(paths["manifest"], encoding="utf-8").read())
        assert manifest["run_id"] == run.run_id
        files = {e["file"]: e for e in manifest["artifacts"]}
        assert "report.json" in files
        actual = hashlib.sha256(open(paths["json"], "rb").read()).hexdigest()
        assert files["report.json"]["sha256"] == actual
        assert files["report.json"]["bytes"] > 0
    finally:
        store.close()


def test_json_export_carries_per_host_confidence(tmp_path):
    # asdict() omits @property values; to_dict must surface assessment_confidence
    # in the per-host scan object so JSON matches the CSV export.
    store = Store(str(tmp_path))
    try:
        host = _scanned_host("192.0.2.21", 80, 0, 100.0)
        host.scan.not_checked = 20
        run = _run("20260627T000000Z", "2026-06-27T00:00:00+00:00", [host])
        store.save_run(run)
        run_dir = os.path.join(str(tmp_path), "runs", run.run_id)

        paths = write_reports(run, store, run_dir)
        payload = json.loads(open(paths["json"], encoding="utf-8").read())
        scan = payload["hosts"][0]["scan"]
        assert scan["assessment_confidence"] == 80.0
        assert scan["total_outcomes"] == 100
    finally:
        store.close()


def test_write_reports_takes_no_dry_run_argument():
    import inspect
    assert "dry_run" not in inspect.signature(write_reports).parameters
