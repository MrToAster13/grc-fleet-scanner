"""Orchestration + CLI entrypoint.

Wires the pipeline end-to-end:
    discover -> classify -> (reach -> detect -> scan)* -> persist -> report

Per-host work (reach/detect/scan, in assess.assess_host) runs in a bounded
thread pool (IO-bound SSH), capped by scope.ssh_concurrency. Discovery and
reporting are single-shot.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from . import __version__, discovery, classify as classify_mod
from .assess import assess_host
from .config import (
    DEFAULT_OUTPUT_DIR, ConfigError, apply_overrides, ip_in_networks,
    load_config, read_output_dir,
)
from .logging_setup import setup_logging
from .models import DEFAULT_LOW_CONFIDENCE_THRESHOLD, HostStatus, RunRecord
from .posture import unanswered_checks, zero_scanned
from .report import write_reports
from .store import Store

# Exit codes for `run`. Kept together so the contract in docs/operating.md
# stays a one-to-one mirror of this block, not something that has to be
# reverse-engineered from scattered `return N` statements.
#
# 0 = success (at least one host `scanned`, or this was --dry-run)
# 1 = discovery failure
# 2 = genuine ConfigError: the config exists but failed to load/validate
#     (e.g. the authorization guard refused an empty scope), or the config
#     didn't exist and scaffolding it also failed (no config.example.yaml
#     to scaffold from, or an OSError while writing the starter).
# 4 = config scaffolded: no config existed, `run` wrote a starter one, and
#     stopped -- nothing ran, and there is nothing wrong to fix beyond filling
#     in scope.cidrs. Distinct from 2: a scaffold is an expected
#     first-run outcome, a ConfigError is a real failure; a caller/CI step
#     needs to tell them apart.
# 3 = zero-scanned: the run completed and wrote a report, but no host reached
#     `scanned` (see EXIT_ZERO_SCANNED below).
EXIT_CONFIG_ERROR = 2
EXIT_CONFIG_SCAFFOLDED = 4


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _run_id() -> str:
    # The timestamp prefix keeps run ids lexically sortable (history ordering and
    # history.RunHistory's "earlier run" test rely on string comparison). The short random
    # suffix makes a collision between two runs started in the same wall-clock
    # second effectively impossible, so one run can never overwrite or be confused
    # with another's on-disk evidence.
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{secrets.token_hex(3)}"


def _example_config_path() -> "str | None":
    """Locate config.example.yaml: at the repo root (one level above this
    package), falling back to the current directory. Independent of the caller's
    cwd so the scaffold works whether run from the repo or an operator's own dir."""
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(os.path.dirname(here), "config.example.yaml"),
                 os.path.join(os.getcwd(), "config.example.yaml")):
        if os.path.isfile(cand):
            return cand
    return None


def _starter_config_text(example: str) -> str:
    """Derive a starter config from the example text: identical content and
    comments, but with an EMPTY ``scope.cidrs``.

    The point is safety. A verbatim copy would carry the example's sample range
    (192.0.2.0/24), so a blind re-run would actively scan a network the operator
    never chose. Emptying the scope makes a blind re-run hit the existing
    authorization guard (empty cidrs -> refuse) instead. The operator must type
    their authorized range in by hand -- exactly the intended friction.
    """
    out: list[str] = []
    lines = example.splitlines()
    i, replaced = 0, False
    while i < len(lines):
        line = lines[i]
        if not replaced and line.strip().startswith("cidrs:"):
            indent = line[: len(line) - len(line.lstrip())]
            out.append(f"{indent}cidrs: []   # SET THIS to your AUTHORIZED range(s), "
                       f"e.g. [192.0.2.0/24]. Empty => refused (authorization guard).")
            # Drop the sample list items that belonged to this key (the
            # more-indented "- ..." lines immediately following it).
            item_floor = len(indent)
            i += 1
            while i < len(lines) and lines[i].strip().startswith("-") \
                    and (len(lines[i]) - len(lines[i].lstrip())) > item_floor:
                i += 1
            replaced = True
            continue
        out.append(line)
        i += 1
    banner = (
        "# ---------------------------------------------------------------------------\n"
        "# Starter config scaffolded by `grc-run` from config.example.yaml.\n"
        "# EDIT scope.cidrs below to the network range you are AUTHORIZED to scan,\n"
        "# then re-run. The tool refuses to run with an empty scope, by design.\n"
        "# ---------------------------------------------------------------------------\n"
    )
    return banner + "\n".join(out) + "\n"


def _scaffold_config(dest: str) -> int:
    """Write a starter config to ``dest`` and exit asking for an authorized
    scope. Returns EXIT_CONFIG_SCAFFOLDED when it actually writes a starter
    (nothing ran) -- so a scheduled job that finds no config stops cleanly
    instead of scanning a template scope. Distinct from EXIT_CONFIG_ERROR:
    that path means "we just created your config for you", not
    "your config is broken". The two failure paths below -- no
    config.example.yaml to scaffold from, or an OSError while writing the
    scaffold -- are themselves genuine ConfigErrors (nothing was written,
    the operator's config state is unchanged and broken), so they return
    EXIT_CONFIG_ERROR, not EXIT_CONFIG_SCAFFOLDED."""
    example = _example_config_path()
    if example is None:
        print(f"config error: {dest} not found, and no config.example.yaml was "
              f"available to scaffold one from. Create {dest} with an authorized "
              f"scope first.", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    try:
        parent = os.path.dirname(dest)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(example, "r", encoding="utf-8") as fh:
            starter = _starter_config_text(fh.read())
        with open(dest, "w", encoding="utf-8") as fh:
            fh.write(starter)
    except OSError as exc:
        print(f"config error: could not scaffold {dest} from {example}: {exc}",
              file=sys.stderr)
        return EXIT_CONFIG_ERROR
    print(f"No config found -- wrote a starter to {dest} (from "
          f"{os.path.basename(example)}).")
    print(f"  Next: set scope.cidrs in {dest} to the range you are AUTHORIZED to "
          f"scan, then re-run.")
    print("  It stays empty until you do, and an empty scope is refused -- the "
          "authorization guard, on purpose.")
    return EXIT_CONFIG_SCAFFOLDED


def cmd_run(args) -> int:
    if not os.path.exists(args.config):
        return _scaffold_config(args.config)
    try:
        # An empty scope.cidrs in the file is fine when --cidr supplies the
        # scope; apply_overrides validates that --cidr like a file scope.
        cfg = load_config(args.config, allow_empty_scope=bool(args.cidr))
        cfg = apply_overrides(
            cfg, cidrs=args.cidr, exclude=args.exclude, output_dir=args.output,
            cis_level=args.cis_level, ssh_concurrency=args.concurrency,
            low_confidence_threshold=args.low_confidence_threshold,
            os_detect=args.os_detect,
        )
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    run_id = _run_id()
    run_dir = os.path.join(cfg.output_dir, "runs", run_id)
    log = setup_logging(run_dir, verbose=args.verbose)
    log.info("grc-auditor %s | run %s", __version__, run_id)
    log.info("AUTHORIZATION: scanning scope %s - operator asserts authorization",
             ", ".join(cfg.scope.cidrs))
    run = RunRecord(run_id=run_id, started_at=_utcnow(),
                    scope=list(cfg.scope.cidrs), config_hash=cfg.hash(),
                    dry_run=bool(args.dry_run))

    # Seal the effective (override-applied) configuration as run provenance; the
    # manifest hashes it too, and config_hash is derived from the same canonical
    # form, so the run is reproducible and self-describing.
    with open(os.path.join(run_dir, "effective-config.json"), "w",
              encoding="utf-8") as fh:
        json.dump(cfg.canonical(), fh, indent=2, sort_keys=True)

    # Stage 1-2: discover
    try:
        hosts = discovery.discover(cfg.scope, want_os=cfg.os_detect)
    except discovery.DiscoveryError as exc:
        log.error("discovery failed: %s", exc)
        return 1

    # Re-enforce exclusions before any SSH (defense in depth): nmap already gets
    # --exclude, but the golden rule is too important to rely on a single layer --
    # an excluded IP must never be connected to even if discovery returns it.
    # The same rule for the scope itself: a host nmap returns from outside
    # scope.cidrs was never authorized, so it never reaches classify or SSH.
    kept = [h for h in hosts if ip_in_networks(h.ip, cfg.scope.cidrs)]
    if len(kept) != len(hosts):
        log.warning("dropped %d discovered host(s) outside scope.cidrs "
                    "before any SSH", len(hosts) - len(kept))
    hosts = kept
    if cfg.scope.exclude:
        kept = [h for h in hosts if not ip_in_networks(h.ip, cfg.scope.exclude)]
        if len(kept) != len(hosts):
            log.warning("dropped %d discovered host(s) matching scope.exclude "
                        "before any SSH", len(hosts) - len(kept))
        hosts = kept

    # Stage 3: classify
    classify_mod.classify(hosts, cfg)
    run.hosts = hosts

    candidates = [h for h in hosts if h.status is HostStatus.DISCOVERED]

    # Stage 7 persistence is now INCREMENTAL: the run row is written before any
    # SSH (so a crash leaves a visibly-incomplete run, not orphaned evidence), and
    # each host is persisted as it is finalized.
    store = Store(cfg.output_dir)
    try:
        store.begin_run(run)
        # Hosts already finalized by classify (non_ubuntu / no_credentials / ...)
        # are done -- persist them up front. The candidates (still DISCOVERED) are
        # persisted below as each finishes reach/detect/scan.
        for h in run.hosts:
            if h.status is not HostStatus.DISCOVERED:
                store.save_host(run.run_id, h)

        if args.dry_run:
            log.info("dry-run: %d host(s) would be deep-scanned; skipping SSH/scan",
                     len(candidates))
            for h in candidates:
                store.save_host(run.run_id, h)
        else:
            # Stage 4-6: reach + detect + scan, bounded concurrency. Workers do the
            # IO and return the host; the main thread persists each as it completes
            # (keeps the single SQLite connection thread-confined).
            log.info("processing %d candidate host(s) with concurrency %d",
                     len(candidates), cfg.scope.ssh_concurrency)
            with ThreadPoolExecutor(max_workers=cfg.scope.ssh_concurrency) as pool:
                futures = {
                    pool.submit(assess_host, h, cfg, run_id, store.artifacts_root): h
                    for h in candidates
                }
                for fut in as_completed(futures):
                    store.save_host(run.run_id, fut.result())  # never raises

        # Stage 8: report, then stamp the run finished. If reporting raises,
        # the run stays unfinished in history instead of finished with no
        # report. Drift and trend skip the current run's row, so they don't
        # need the stamp.
        run.finished_at = _utcnow()
        try:
            paths = write_reports(run, store, run_dir,
                                  low_confidence_threshold=cfg.low_confidence_threshold)
        except BaseException:
            # write_reports writes report.html first; left behind, it would
            # pass this unfinished run off as the latest report in grc-report.
            try:
                os.remove(os.path.join(run_dir, "report.html"))
            except OSError:
                pass
            raise
        store.finish_run(run.run_id, run.finished_at)
    finally:
        store.close()

    _print_summary(run, paths, cfg.low_confidence_threshold)
    return _exit_code_for_run(run)


# Exit code reserved for a run that completed but scanned zero hosts. 0, 1,
# 2, and 4 are already spoken for elsewhere in this module (success; discovery
# failure; genuine ConfigError; config scaffolded -- see the exit-code block
# near the top of this file) -- so this signal gets its own code rather than
# overloading a taken one.
EXIT_ZERO_SCANNED = 3


def _exit_code_for_run(run: RunRecord) -> int:
    """The single home for the run's exit code, so the console summary, the
    report banner, and the process exit status all read the same
    `posture.zero_scanned` predicate and can't disagree with each other.
    The predicate reads the dry-run marker from the run itself."""
    return EXIT_ZERO_SCANNED if zero_scanned(run) else 0


def _print_summary(
    run: RunRecord, paths: dict,
    low_confidence_threshold: float = DEFAULT_LOW_CONFIDENCE_THRESHOLD,
) -> None:
    counts = run.counts_by_status()
    pr = run.fleet_pass_rate()
    pr_str = f"{pr}%" if pr is not None else "n/a"
    print()
    print(f"Run {run.run_id} complete.")
    print(f"  Hosts discovered : {len(run.hosts)}")
    print(f"  Scanned          : {counts.get('scanned', 0)}")
    print(f"  Coverage gaps    : {len(run.coverage_gaps())}")
    print(f"  Fleet pass rate  : {pr_str}")
    unanswered = unanswered_checks(run, low_confidence_threshold)
    if unanswered:
        print(f"  No verdict       : {unanswered}")
    print(f"  Report           : {paths['html']}")
    print(f"  JSON / CSV       : {paths['json']}")
    if zero_scanned(run):
        print()
        print("  *** ZERO HOSTS SCANNED -- this report has no findings. ***")
        if not run.hosts:
            print("      No hosts were discovered in this run's scope. See the "
                  "banner at the top of the report for detail.")
        else:
            print("      No host reached `scanned` this run -- see the coverage "
                  "gaps above and the banner at the top of the report for why.")


def _history_output_dir(args) -> str:
    """Where `history` reads runs from: -o, else the config's output_dir, else
    ./grc-output. The config is -c when given (it must exist), or
    ./config.yaml when that file exists, the same file `run` reads by
    default. A relative output_dir resolves against the working directory,
    as it does for `run`."""
    if getattr(args, "output", None):
        return args.output
    config = getattr(args, "config", None)
    if config:
        return read_output_dir(config)
    if os.path.isfile("config.yaml"):
        return read_output_dir("config.yaml")
    return DEFAULT_OUTPUT_DIR


def cmd_history(args) -> int:
    try:
        output_dir = _history_output_dir(args)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    store = Store.open_existing(output_dir)
    if store is None:
        print(f"No runs recorded yet (no history.db under {output_dir}).")
        return 0
    try:
        runs = store.list_runs()
    finally:
        store.close()
    if not runs:
        print(f"No runs recorded yet in {output_dir}.")
        return 0
    print(f"{'RUN ID':<24}  {'STARTED':<25}  SCOPE")
    for r in runs:
        scope = ", ".join(json.loads(r["scope"] or "[]"))
        print(f"{r['run_id']:<24}  {r['started_at']:<25}  {scope}")
    return 0


def cmd_rmf(args) -> int:
    from . import rmf
    paths: list[str] = []
    for p in args.arf:
        if os.path.isdir(p):
            for dirpath, _dirs, files in os.walk(p):
                if "arf.xml" in files:
                    paths.append(os.path.join(dirpath, "arf.xml"))
        elif os.path.isfile(p):
            paths.append(p)
        else:
            print(f"rmf: not found: {p}", file=sys.stderr)
            return 2
    if not paths:
        print("rmf: no arf.xml found in the given path(s)", file=sys.stderr)
        return 2
    run_dirs = {os.path.dirname(os.path.dirname(p)) for p in paths}
    if len(run_dirs) > 1:
        print(f"rmf: note: merging {len(paths)} ARF file(s) across {len(run_dirs)} "
              f"directories into one rollup; pass a single run directory for a "
              f"per-run view.", file=sys.stderr)

    try:
        rows = rmf.rollup_from_arf(paths)
    except rmf.RmfError as exc:
        print(f"rmf error: {exc}", file=sys.stderr)
        return 1

    if not rows:
        print(f"rmf: no 800-53 control mappings found in {len(paths)} ARF file(s) -- is "
              f"this SSG content with 800-53 references? Nothing written.",
              file=sys.stderr)
        return 1

    out = args.output or "control-rollup.csv"
    rmf.write_rollup_csv(rows, out)
    revs = rmf.summarize_revisions(rows)
    impl = sum(1 for r in rows if r.status == "Implemented")
    planned = sum(1 for r in rows if r.status == "Planned")
    print(f"800-53 control rollup from {len(paths)} ARF file(s): {len(rows)} controls "
          f"({impl} Implemented, {planned} Planned)")
    print(f"  wrote {out}")
    print(f"  refs are NIST 800-53 {revs} (from the SSG datastream); a DoD SSP baseline is "
          f"Rev 5 -- most map 1:1, confirm each.")
    print("  status is a suggestion from automated CIS checks, not an ATO decision.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m grc_auditor",
        description="Discover network hosts and audit Ubuntu hosts against the "
                    "CIS Benchmark via OpenSCAP.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="run a fleet audit")
    r.add_argument("-c", "--config", default="config.yaml",
                   help="path to YAML config (default: ./config.yaml)")
    r.add_argument("--cidr", action="append", help="override scope CIDR (repeatable)")
    r.add_argument("--exclude", action="append", help="override exclusions (repeatable)")
    r.add_argument("-o", "--output", help="override output directory")
    r.add_argument("--cis-level", type=int, choices=(1, 2),
                   help="override global CIS level (default from config)")
    r.add_argument("--concurrency", type=int, help="override SSH concurrency")
    r.add_argument("--low-confidence-threshold", type=float, metavar="PCT",
                   help="flag a host's score LOW CONFIDENCE below this %% of the "
                        "benchmark producing a verdict (default 90)")
    r.add_argument("--os-detect", action="store_true",
                   help="enable nmap OS detection (-O, needs root on run host)")
    r.add_argument("--dry-run", action="store_true",
                   help="discover + classify only; no SSH, no scanning")
    r.add_argument("-v", "--verbose", action="store_true")
    r.set_defaults(func=cmd_run)

    h = sub.add_parser("history", help="list prior runs")
    h.add_argument("-c", "--config",
                   help="read output_dir from this YAML config "
                        "(default: ./config.yaml when it exists)")
    h.add_argument("-o", "--output",
                   help="output directory holding history.db (overrides the "
                        "config; default ./grc-output)")
    h.set_defaults(func=cmd_history)

    rmf_p = sub.add_parser(
        "rmf", help="export a NIST 800-53 control rollup (SSP evidence) from ARF")
    rmf_p.add_argument("arf", nargs="+",
                       help="arf.xml file(s), or a run/host directory to search for arf.xml")
    rmf_p.add_argument("-o", "--output", help="output CSV (default: control-rollup.csv)")
    rmf_p.set_defaults(func=cmd_rmf)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # Everything this tool writes is private (dirs 0700, files 0600): run
    # evidence, logs and reports, and rmf rollups, all of which encode the
    # fleet's internal posture and scope. On a shared jump host (the design's
    # stated run host) the default 0644/0755 would let any other local user
    # read them. umask is process-global and this is a one-shot CLI, so one
    # call covers makedirs, open and SFTP-written evidence for every command.
    os.umask(0o077)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
