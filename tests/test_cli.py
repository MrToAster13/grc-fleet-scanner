"""Tests for grc_auditor.cli helpers: run-id collision resistance and the
config scaffold-or-refuse behavior of `run` when no config file exists."""

from __future__ import annotations

import os
import re
from types import SimpleNamespace

import pytest
import yaml

import grc_auditor.cli as cli_mod
from grc_auditor import discovery
from grc_auditor.cli import (
    _example_config_path, _exit_code_for_run, _print_summary, _run_id,
    _scaffold_config, _starter_config_text, cmd_run,
)
from grc_auditor.config import ConfigError, load_config
from grc_auditor.models import HostRecord, HostStatus, RunRecord

from conftest import fabricate_scanned_host


def test_run_id_is_timestamp_sortable_with_random_suffix():
    # 20260629T161000Z-ab12cd : a sortable UTC stamp (history ordering relies on
    # `run_id < ?` string comparison) plus a short random hex suffix.
    rid = _run_id()
    assert re.fullmatch(r"\d{8}T\d{6}Z-[0-9a-f]{6}", rid), rid


def test_run_ids_are_unique_within_the_same_second():
    # Two runs started back-to-back in the same wall-clock second must still mint
    # distinct ids, so one can never overwrite another's evidence dir / DB row.
    # Uniqueness rests on the 24-bit random suffix (the timestamp prefix is
    # identical across microsecond-apart calls); asserting >= len-1 proves the
    # suffix genuinely varies (a constant/low-entropy suffix would collapse this
    # toward 1) without flaking on the ~1-in-13k birthday collision of two equal
    # suffixes -- losing two pairs at once is ~1e-8, effectively never.
    ids = {_run_id() for _ in range(50)}
    assert len(ids) >= 49


# --------------------------------------------------------------------------- #
# `run` config scaffold-or-refuse
# --------------------------------------------------------------------------- #
def test_example_config_is_locatable():
    # The scaffold source must exist regardless of cwd (package-relative lookup).
    assert _example_config_path() is not None


def test_starter_config_empties_scope_but_keeps_the_rest():
    example = _example_config_path()
    with open(example, "r", encoding="utf-8") as fh:
        starter = _starter_config_text(fh.read())
    doc = yaml.safe_load(starter)
    # Authorization guard: the scaffold ships an EMPTY scope so a blind re-run is
    # refused rather than scanning the example's sample range.
    assert doc["scope"]["cidrs"] == []
    # ...while the rest of the template survives (comments + other sections).
    assert "credential_groups" in doc
    assert "# " in starter  # comments preserved, not a stripped yaml round-trip


def test_starter_config_is_refused_by_the_authorization_guard(tmp_path):
    example = _example_config_path()
    with open(example, "r", encoding="utf-8") as fh:
        starter = _starter_config_text(fh.read())
    dest = tmp_path / "config.yaml"
    dest.write_text(starter, encoding="utf-8")
    # It parses fine but is refused on the empty scope -- proving the guard, not
    # a YAML error, is what stops it.
    with pytest.raises(ConfigError) as ei:
        load_config(str(dest))
    assert "empty" in str(ei.value).lower()


def test_scaffold_writes_starter_and_returns_scaffolded_code(tmp_path, capsys):
    dest = tmp_path / "config.yaml"
    rc = _scaffold_config(str(dest))
    assert rc == cli_mod.EXIT_CONFIG_SCAFFOLDED
    assert dest.exists()
    assert yaml.safe_load(dest.read_text(encoding="utf-8"))["scope"]["cidrs"] == []
    assert "starter" in capsys.readouterr().out.lower()


def test_cmd_run_scaffolds_when_config_missing(tmp_path, capsys):
    dest = tmp_path / "config.yaml"
    rc = cmd_run(SimpleNamespace(config=str(dest)))
    # nothing scanned; operator must edit first. Distinct from a genuine
    # ConfigError (ELI-143) -- this is "we just wrote you a config".
    assert rc == cli_mod.EXIT_CONFIG_SCAFFOLDED
    assert dest.exists()
    # A blind re-run of the scaffolded config is still refused.
    with pytest.raises(ConfigError):
        load_config(str(dest))


def test_scaffold_with_no_example_is_a_config_error(tmp_path, monkeypatch, capsys):
    # No config.example.yaml anywhere to scaffold from: this is a genuine
    # ConfigError (nothing was written, the operator's config state is
    # unchanged and broken), not EXIT_CONFIG_SCAFFOLDED (ELI-341).
    monkeypatch.setattr(cli_mod, "_example_config_path", lambda: None)
    dest = tmp_path / "config.yaml"
    rc = _scaffold_config(str(dest))
    assert rc == cli_mod.EXIT_CONFIG_ERROR
    assert not dest.exists()
    assert "config error" in capsys.readouterr().err.lower()


def test_scaffold_oserror_while_writing_is_a_config_error(tmp_path, monkeypatch, capsys):
    # An OSError while writing the scaffold (e.g. disk full, permission
    # denied) is itself a genuine ConfigError, not EXIT_CONFIG_SCAFFOLDED
    # (ELI-341).
    dest = tmp_path / "config.yaml"

    import builtins
    real_open = builtins.open

    def _boom(path, mode="r", *args, **kwargs):
        if path == str(dest) and "w" in mode:
            raise OSError("disk full")
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(cli_mod, "open", _boom, raising=False)
    rc = _scaffold_config(str(dest))
    assert rc == cli_mod.EXIT_CONFIG_ERROR
    assert not dest.exists()
    assert "config error" in capsys.readouterr().err.lower()


# --------------------------------------------------------------------------- #
# zero-scanned signal: exit code + console summary (ELI-140)
# --------------------------------------------------------------------------- #
def _run(hosts):
    return RunRecord(run_id="20260627T000000Z", started_at="2026-06-27T00:00:00+00:00",
                     hosts=hosts)


def test_exit_code_is_zero_scanned_code_when_nothing_scanned():
    hosts = [
        HostRecord(ip="192.0.2.10", status=HostStatus.NO_CREDENTIALS),
        HostRecord(ip="192.0.2.11", status=HostStatus.UNREACHABLE),
    ]
    assert _exit_code_for_run(_run(hosts)) == 3


def test_exit_code_is_zero_when_at_least_one_host_scanned():
    hosts = [
        HostRecord(ip="192.0.2.10", status=HostStatus.NO_CREDENTIALS),
        fabricate_scanned_host(ip="192.0.2.11"),
    ]
    assert _exit_code_for_run(_run(hosts)) == 0


def test_exit_code_does_not_collide_with_config_scaffold_or_discovery_codes():
    # ELI-143: "scaffold written" (EXIT_CONFIG_SCAFFOLDED) and a real
    # ConfigError (EXIT_CONFIG_ERROR) now have distinct codes; discovery
    # failure returns 1. The zero-scanned signal must not reuse any of them.
    hosts = [HostRecord(ip="192.0.2.10", status=HostStatus.NO_CREDENTIALS)]
    rc = _exit_code_for_run(_run(hosts))
    assert rc not in (0, 1, cli_mod.EXIT_CONFIG_ERROR, cli_mod.EXIT_CONFIG_SCAFFOLDED)


def test_config_scaffolded_and_config_error_codes_are_distinct():
    # The whole point of ELI-143: a caller/CI step must be able to tell "we
    # just created your config for you" apart from "your config is broken".
    assert cli_mod.EXIT_CONFIG_SCAFFOLDED != cli_mod.EXIT_CONFIG_ERROR


def test_print_summary_warns_loudly_when_zero_scanned(capsys):
    hosts = [HostRecord(ip="192.0.2.10", status=HostStatus.NO_CREDENTIALS)]
    _print_summary(_run(hosts), {"html": "r.html", "json": "r.json"})
    out = capsys.readouterr().out
    assert "ZERO HOSTS SCANNED" in out


def test_print_summary_is_quiet_when_hosts_scanned(capsys):
    hosts = [fabricate_scanned_host(ip="192.0.2.11")]
    _print_summary(_run(hosts), {"html": "r.html", "json": "r.json"})
    out = capsys.readouterr().out
    assert "ZERO HOSTS SCANNED" not in out


def test_print_summary_says_how_many_checks_returned_no_verdict(capsys):
    # ELI-1656: the console must not print a bare 100.0% for a half-run scan.
    host = fabricate_scanned_host(ip="192.0.2.11")
    host.scan.passed, host.scan.failed, host.scan.not_applicable = 50, 0, 0
    host.scan.not_checked = 50
    run = _run([host])
    _print_summary(run, {"html": "r.html", "json": "r.json"})
    out = capsys.readouterr().out.splitlines()
    rate = out.index("  Fleet pass rate  : 100.0%")
    assert out[rate + 1] == (
        "  No verdict       : 50 of 100 selected checks on 1 host")
    assert _exit_code_for_run(run) == 0       # the exit code never rates posture


def test_print_summary_is_unchanged_for_a_fully_assessed_run(capsys):
    _print_summary(_run([fabricate_scanned_host(ip="192.0.2.11")]),
                   {"html": "r.html", "json": "r.json"})
    assert capsys.readouterr().out == (
        "\n"
        "Run 20260627T000000Z complete.\n"
        "  Hosts discovered : 1\n"
        "  Scanned          : 1\n"
        "  Coverage gaps    : 0\n"
        "  Fleet pass rate  : 90.0%\n"
        "  Report           : r.html\n"
        "  JSON / CSV       : r.json\n")


def test_exit_code_and_summary_read_the_dry_run_marker_on_the_run(capsys):
    # The helpers take no separate dry_run flag: posture.zero_scanned reads
    # run.dry_run, which cmd_run sets when it builds the RunRecord.
    hosts = [HostRecord(ip="192.0.2.10", status=HostStatus.DISCOVERED)]
    run = _run(hosts)
    run.dry_run = True
    assert _exit_code_for_run(run) == 0
    _print_summary(run, {"html": "r.html", "json": "r.json"})
    assert "ZERO HOSTS SCANNED" not in capsys.readouterr().out


def test_cmd_run_dry_run_never_alarms_even_when_the_only_host_would_gate(
    tmp_path, monkeypatch, capsys,
):
    """End-to-end through cmd_run with --dry-run. Adversary-review repro
    (ELI-140): --dry-run discovers + classifies only and never scans by
    design, so even a host that would have gated in a real run must not trip
    the zero-scanned alarm on any of the three surfaces."""
    cfg_path = tmp_path / "config.yaml"
    _scaffold_config(str(cfg_path))
    doc = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    doc["scope"]["cidrs"] = ["192.0.2.0/29"]
    doc["output_dir"] = str(tmp_path / "out")
    cfg_path.write_text(yaml.safe_dump(doc), encoding="utf-8")

    def fake_discover(scope, want_os=False):
        return [HostRecord(ip="192.0.2.10", status=HostStatus.DISCOVERED)]

    monkeypatch.setattr(discovery, "discover", fake_discover)
    monkeypatch.setattr(cli_mod.classify_mod, "classify", lambda hosts, cfg: None)

    args = SimpleNamespace(
        config=str(cfg_path), cidr=None, exclude=None, output=None, cis_level=None,
        concurrency=None, low_confidence_threshold=None, os_detect=False,
        dry_run=True, verbose=False,
    )
    rc = cmd_run(args)
    out = capsys.readouterr().out

    assert rc == 0
    assert "ZERO HOSTS SCANNED" not in out

    runs_dir = tmp_path / "out" / "runs"
    run_dirs = list(runs_dir.iterdir())
    assert len(run_dirs) == 1
    html = (run_dirs[0] / "report.html").read_text(encoding="utf-8")
    assert "ZERO HOSTS SCANNED" not in html
    assert 'class="zero-scanned-banner"' not in html


def test_cmd_run_real_run_that_scans_nothing_alarms_on_all_three_surfaces(
    tmp_path, monkeypatch, capsys,
):
    """The non-dry counterpart of the test above, end to end through cmd_run:
    the run is built with dry_run=False, its only host ends in a coverage gap,
    and the exit code, console summary and report banner all fire."""
    cfg_path = tmp_path / "config.yaml"
    _scaffold_config(str(cfg_path))
    doc = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    doc["scope"]["cidrs"] = ["192.0.2.0/29"]
    doc["output_dir"] = str(tmp_path / "out")
    cfg_path.write_text(yaml.safe_dump(doc), encoding="utf-8")

    def fake_discover(scope, want_os=False):
        return [HostRecord(ip="192.0.2.10", status=HostStatus.DISCOVERED)]

    def fake_assess(host, cfg, run_id, artifacts_root):
        host.status = HostStatus.UNREACHABLE
        host.detail = "ssh refused"
        return host

    monkeypatch.setattr(discovery, "discover", fake_discover)
    monkeypatch.setattr(cli_mod.classify_mod, "classify", lambda hosts, cfg: None)
    monkeypatch.setattr(cli_mod, "assess_host", fake_assess)

    args = SimpleNamespace(
        config=str(cfg_path), cidr=None, exclude=None, output=None, cis_level=None,
        concurrency=None, low_confidence_threshold=None, os_detect=False,
        dry_run=False, verbose=False,
    )
    rc = cmd_run(args)
    out = capsys.readouterr().out

    assert rc == cli_mod.EXIT_ZERO_SCANNED
    assert "ZERO HOSTS SCANNED" in out

    run_dirs = list((tmp_path / "out" / "runs").iterdir())
    assert len(run_dirs) == 1
    html = (run_dirs[0] / "report.html").read_text(encoding="utf-8")
    assert 'class="zero-scanned-banner"' in html


def test_cmd_run_console_and_report_use_the_same_confidence_threshold(
    tmp_path, monkeypatch, capsys,
):
    """End to end through cmd_run: a host at 95% confidence is LOW under the
    operator's 97% threshold, so the console line and the report agree."""
    cfg_path = tmp_path / "config.yaml"
    _scaffold_config(str(cfg_path))
    doc = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    doc["scope"]["cidrs"] = ["192.0.2.0/29"]
    doc["output_dir"] = str(tmp_path / "out")
    cfg_path.write_text(yaml.safe_dump(doc), encoding="utf-8")

    def fake_assess(host, cfg, run_id, artifacts_root):
        scanned = fabricate_scanned_host(ip=host.ip)
        host.status, host.scan = scanned.status, scanned.scan
        host.scan.passed, host.scan.failed, host.scan.not_applicable = 95, 0, 0
        host.scan.not_checked = 5
        return host

    monkeypatch.setattr(discovery, "discover", lambda scope, want_os=False: [
        HostRecord(ip="192.0.2.2", status=HostStatus.DISCOVERED)])
    monkeypatch.setattr(cli_mod.classify_mod, "classify", lambda hosts, cfg: None)
    monkeypatch.setattr(cli_mod, "assess_host", fake_assess)

    rc = cmd_run(SimpleNamespace(
        config=str(cfg_path), cidr=None, exclude=None, output=None, cis_level=None,
        concurrency=None, low_confidence_threshold=97.0, os_detect=False,
        dry_run=False, verbose=False,
    ))
    said = "5 of 100 selected checks on 1 host"
    assert rc == 0
    assert said in capsys.readouterr().out
    run_dir, = (tmp_path / "out" / "runs").iterdir()
    assert said in (run_dir / "report.html").read_text(encoding="utf-8")


def test_exit_code_and_summary_helpers_take_no_dry_run_argument():
    import inspect
    assert "dry_run" not in inspect.signature(_exit_code_for_run).parameters
    assert "dry_run" not in inspect.signature(_print_summary).parameters


# --------------------------------------------------------------------------- #
# `history` column layout (ELI-633 AC3)
# --------------------------------------------------------------------------- #
def test_history_scope_column_lines_up_with_a_25_char_timestamp(tmp_path, capsys):
    # The STARTED column must be wide enough for the ISO timestamp the store
    # writes (25 chars: 2026-06-29T16:10:00+00:00). The SCOPE column then starts
    # at offset 24 (RUN ID) + 2 + 25 (STARTED) + 2 = 53 in the header and in
    # every row. The expected offset is written out here, not read back from
    # the output, so a header and row that agree with each other but not with
    # the timestamp still fail.
    from grc_auditor.store import Store

    started = "2026-06-29T16:10:00+00:00"
    assert len(started) == 25
    store = Store(str(tmp_path))
    store.save_run(RunRecord(
        run_id="20260629T161000Z-ab12cd", started_at=started,
        finished_at=started, scope=["192.0.2.0/24"],
        config_hash="deadbeefcafef00d", hosts=[], dry_run=False,
    ))
    store.close()

    assert cli_mod.cmd_history(SimpleNamespace(output=str(tmp_path))) == 0
    header, row = capsys.readouterr().out.splitlines()[:2]
    assert header.index("SCOPE") == 53, header
    assert row.index("192.0.2.0/24") == 53, row


# --------------------------------------------------------------------------- #
# ELI-631: config errors exit 2 cleanly; --cidr fills an empty file scope
# --------------------------------------------------------------------------- #
def _run_args(cfg_path, cidr=None):
    return SimpleNamespace(
        config=str(cfg_path), cidr=cidr, exclude=None, output=None, cis_level=None,
        concurrency=None, low_confidence_threshold=None, os_detect=False,
        dry_run=True, verbose=False,
    )


# AC1 (cli seam): a typo'd value is exit 2 with a one-line error, no traceback.
@pytest.mark.parametrize("text", [
    "scope:\n  - 10.0.0.0/24\n",
    "scope:\n  cidrs: [10.0.0.0/24]\ncis_level: two\n",
    "scope:\n  cidrs: [10.0.0.0/24]\ncredential_groups:\n  - lab\n",
    "scope:\n  cidrs: [10.0.0.0/24]\noutput_dir:\n",
    "scope:\n  cidrs: [10.0.0.0/24]\ncredentail_groups: []\n",
], ids=["scope_is_list", "cis_level_word", "group_is_string", "output_dir_null",
        "unknown_key"])
def test_cmd_run_config_typo_exits_2_without_traceback(tmp_path, capsys, text):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(text, encoding="utf-8")
    rc = cmd_run(_run_args(cfg_path))
    err = capsys.readouterr().err
    assert rc == cli_mod.EXIT_CONFIG_ERROR
    assert err.startswith("config error:")
    assert "Traceback" not in err


# AC5 (cli seam): --cidr runs when the file's scope.cidrs is empty.
def test_cmd_run_cidr_override_fills_empty_file_scope(tmp_path, monkeypatch, capsys):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(
        "scope:\n  cidrs: []\noutput_dir: " + str(tmp_path / "out").replace("\\", "/")
        + "\n", encoding="utf-8")
    seen = {}

    def fake_discover(scope, want_os=False):
        seen["cidrs"] = list(scope.cidrs)
        return []

    monkeypatch.setattr(discovery, "discover", fake_discover)
    rc = cmd_run(_run_args(cfg_path, cidr=["10.0.5.0/24"]))
    assert rc == 0, capsys.readouterr().err
    assert seen["cidrs"] == ["10.0.5.0/24"]


# AC6 (cli seam): with neither, the refusal is unchanged.
def test_cmd_run_empty_scope_without_cidr_is_still_refused(tmp_path, capsys):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("scope:\n  cidrs: []\n", encoding="utf-8")
    rc = cmd_run(_run_args(cfg_path))
    err = capsys.readouterr().err
    assert rc == cli_mod.EXIT_CONFIG_ERROR
    assert "scope.cidrs is empty" in err


# --- ELI-929: a run is finished only once its report exists ---------------- #
def _one_host_run(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.yaml"
    _scaffold_config(str(cfg_path))
    doc = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    doc["scope"]["cidrs"] = ["192.0.2.0/29"]
    doc["output_dir"] = str(tmp_path / "out")
    cfg_path.write_text(yaml.safe_dump(doc), encoding="utf-8")

    def fake_discover(scope, want_os=False):
        return [HostRecord(ip="192.0.2.2", status=HostStatus.DISCOVERED)]

    monkeypatch.setattr(discovery, "discover", fake_discover)
    monkeypatch.setattr(cli_mod.classify_mod, "classify", lambda hosts, cfg: None)
    return _run_args(cfg_path)


def _recorded_runs(output_dir):
    from grc_auditor.store import Store
    store = Store.open_existing(str(output_dir))
    try:
        return store.list_runs()
    finally:
        store.close()


def test_run_whose_report_fails_is_not_recorded_as_finished(tmp_path, monkeypatch):
    args = _one_host_run(tmp_path, monkeypatch)

    def broken_reports(*a, **kw):
        raise RuntimeError("template exploded")

    monkeypatch.setattr(cli_mod, "write_reports", broken_reports)
    with pytest.raises(RuntimeError, match="template exploded"):
        cmd_run(args)

    runs = _recorded_runs(tmp_path / "out")
    assert len(runs) == 1
    assert runs[0]["finished_at"] is None


def test_report_that_fails_partway_leaves_no_report_html(tmp_path, monkeypatch):
    # write_reports writes report.html first. If a later step raises, a
    # leftover report.html would let grc-report open this unfinished run as
    # the newest one with no warning (review finding 4).
    args = _one_host_run(tmp_path, monkeypatch)

    def half_written(run, store, run_dir, **kw):
        with open(os.path.join(run_dir, "report.html"), "w", encoding="utf-8") as fh:
            fh.write("<html>partial")
        raise OSError("disk full")

    monkeypatch.setattr(cli_mod, "write_reports", half_written)
    with pytest.raises(OSError, match="disk full"):
        cmd_run(args)

    run_dirs = list((tmp_path / "out" / "runs").iterdir())
    assert len(run_dirs) == 1
    assert not (run_dirs[0] / "report.html").exists()
    assert (run_dirs[0] / "effective-config.json").exists()


def test_run_with_a_report_is_recorded_as_finished(tmp_path, monkeypatch):
    cmd_run(_one_host_run(tmp_path, monkeypatch))

    runs = _recorded_runs(tmp_path / "out")
    assert len(runs) == 1
    assert runs[0]["finished_at"] is not None


# --- ELI-929: rmf output is private like run output ------------------------- #
@pytest.fixture
def umask_022():
    old = os.umask(0o022)
    yield
    os.umask(old)


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_rmf_output_is_created_private(tmp_path, umask_022):
    from test_rmf import _ARF
    arf = tmp_path / "arf.xml"
    arf.write_text(_ARF, encoding="utf-8")
    out = tmp_path / "control-rollup.csv"

    assert cli_mod.main(["rmf", str(arf), "-o", str(out)]) == 0
    assert out.stat().st_mode & 0o077 == 0, oct(out.stat().st_mode)


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_rmf_output_that_already_exists_is_made_private(tmp_path, umask_022):
    # umask applies only when a file is created; the default output name is
    # reused across runs (review round 2).
    from test_rmf import _ARF
    arf = tmp_path / "arf.xml"
    arf.write_text(_ARF, encoding="utf-8")
    out = tmp_path / "control-rollup.csv"
    out.write_text("old")
    os.chmod(out, 0o644)

    assert cli_mod.main(["rmf", str(arf), "-o", str(out)]) == 0
    assert out.stat().st_mode & 0o077 == 0, oct(out.stat().st_mode)
