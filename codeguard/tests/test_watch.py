# SPDX-License-Identifier: MPL-2.0
"""Comprehensive unit, incremental, debounce, memory-bound, and benchmark tests for CodeGuard watch mode."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from codeguard.cli import EXIT_OK, main
from codeguard.core import (
    SCHEMA_VERSION,
    CodeGuardError,
    ScanContext,
    Scanner,
    ScannerRegistry,
    create_context,
)
from codeguard.watch import (
    ChangeDebouncer,
    ChangeSet,
    FindingStore,
    IncrementalWatchEngine,
    ScannerDependencyMap,
    WatchTarget,
    default_dependency_map,
    normalize_rel_path,
    path_matches_pattern,
    take_snapshot,
)


def make_finding(
    finding_id: str,
    *,
    rule_id: str = "KLY-WATCH-001",
    path: str | None = None,
    line: int = 1,
    severity: str = "high",
    title: str = "Synthetic watch finding",
) -> dict[str, object]:
    record: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "finding_id": finding_id,
        "rule_id": rule_id,
        "rule_version": "0.1.0",
        "title": title,
        "severity": severity,
        "confidence": "confirmed",
        "scope": "codeguard",
        "evidence": [{"type": "synthetic", "summary": "Synthetic watch test fixture."}],
        "created_at": "2026-10-20T00:00:00Z",
    }
    if path is not None:
        record["location"] = {"path": path, "line": line}
    return record


class FakeClock:
    """Deterministic monotonic clock for sleep-free debounce and watch tests."""

    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


class SnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)

    def test_snapshot_detects_created_modified_deleted(self) -> None:
        (self.root / "src").mkdir()
        app_file = self.root / "src" / "app.py"
        old_file = self.root / "src" / "old.py"
        app_file.write_text("x = 1\n", encoding="utf-8")
        old_file.write_text("y = 2\n", encoding="utf-8")

        snap1 = take_snapshot(self.root)
        self.assertEqual(sorted(snap1.files), ["src/app.py", "src/old.py"])
        self.assertFalse(snap1.truncated)

        # Modify app.py (change size and bump mtime_ns), delete old.py, create new.py.
        app_file.write_text("x = 123456\n", encoding="utf-8")
        st = app_file.stat()
        os.utime(app_file, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
        old_file.unlink()
        (self.root / "src" / "new.py").write_text("z = 3\n", encoding="utf-8")

        snap2 = take_snapshot(self.root)
        diff = snap1.diff(snap2)
        self.assertEqual(diff.created, ("src/new.py",))
        self.assertEqual(diff.modified, ("src/app.py",))
        self.assertEqual(diff.deleted, ("src/old.py",))
        self.assertFalse(diff.truncated)

    def test_snapshot_skips_noise_dirs_and_git_objects_but_tracks_git_metadata(self) -> None:
        for ignored in (
            "node_modules/pkg/index.js",
            "vendor/lib/a.php",
            "__pycache__/mod.pyc",
            ".ruff_cache/cache.json",
            "dist/bundle.js",
            "build/out.o",
            ".git/objects/ab/cdef1234",
            ".git/logs/HEAD",
        ):
            target = self.root / ignored
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("ignored", encoding="utf-8")

        for tracked in (
            ".gitignore",
            ".klyvex.toml",
            ".git/index",
            ".git/HEAD",
            ".git/info/exclude",
            "src/main.py",
        ):
            target = self.root / tracked
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("tracked", encoding="utf-8")

        snap = take_snapshot(self.root)
        self.assertEqual(
            sorted(snap.files),
            [
                ".git/HEAD",
                ".git/index",
                ".git/info/exclude",
                ".gitignore",
                ".klyvex.toml",
                "src/main.py",
            ],
        )

    def test_snapshot_skips_symlinks_escaping_root(self) -> None:
        outside_dir = tempfile.TemporaryDirectory()
        self.addCleanup(outside_dir.cleanup)
        outside_file = Path(outside_dir.name) / "outside.txt"
        outside_file.write_text("outside", encoding="utf-8")
        (self.root / "inside.txt").write_text("inside", encoding="utf-8")

        escape_link = self.root / "escape.txt"
        try:
            escape_link.symlink_to(outside_file)
        except (OSError, NotImplementedError):
            # Still verify the escape-guard helper directly when OS forbids symlink creation.
            with mock.patch("codeguard.watch._symlink_escapes_root", return_value=True):
                snap = take_snapshot(self.root)
                self.assertEqual(sorted(snap.files), ["inside.txt"])
            self.skipTest("Symlink creation unavailable on this platform/user")

        snap = take_snapshot(self.root)
        self.assertEqual(sorted(snap.files), ["inside.txt"])
        self.assertGreaterEqual(snap.skipped_symlinks, 1)

    def test_symlink_escape_guard_unit(self) -> None:
        from codeguard.watch import _symlink_escapes_root

        resolved_root = self.root.resolve()
        inside = resolved_root / "nested" / "safe.py"
        outside = resolved_root.parent / "outside_secret.txt"
        self.assertFalse(_symlink_escapes_root(inside, resolved_root))
        self.assertTrue(_symlink_escapes_root(outside, resolved_root))

    def test_snapshot_fails_closed_on_invalid_root_and_enforces_file_cap(self) -> None:
        with self.assertRaises(CodeGuardError):
            take_snapshot(self.root / "missing-directory")

        for idx in range(10):
            (self.root / f"file_{idx:02d}.py").write_text(f"v = {idx}\n", encoding="utf-8")

        snap = take_snapshot(self.root, max_tracked_files=4)
        self.assertTrue(snap.truncated)
        self.assertEqual(len(snap.files), 4)
        # Deterministic alphabetical subset.
        self.assertEqual(
            sorted(snap.files),
            ["file_00.py", "file_01.py", "file_02.py", "file_03.py"],
        )

    def test_path_normalization_and_pattern_matching(self) -> None:
        self.assertEqual(normalize_rel_path("./src\\app.py"), "src/app.py")
        with self.assertRaises(CodeGuardError):
            normalize_rel_path("../escape.py")
        with self.assertRaises(CodeGuardError):
            normalize_rel_path("bad\x00path.py")

        self.assertTrue(path_matches_pattern(".gitignore", "**/.gitignore"))
        self.assertTrue(path_matches_pattern("app/.gitignore", "**/.gitignore"))
        self.assertTrue(path_matches_pattern("src/app.py", "*.py"))
        self.assertTrue(path_matches_pattern("app.py", "**/*.py"))
        self.assertTrue(path_matches_pattern("a/b/app.py", "**/*.py"))
        self.assertFalse(path_matches_pattern("sub/.klyvex.toml", ".klyvex.toml"))
        self.assertTrue(path_matches_pattern(".git/refs/heads/main", ".git/refs/**"))


class DependencyMapTests(unittest.TestCase):
    def test_default_dependency_map_routes_git_and_ignore_paths_precisely(self) -> None:
        dep_map = default_dependency_map()
        dep_map.register_matcher("py-lint", patterns=("*.py", "**/*.py"))
        dep_map.register_matcher("js-lint", patterns=("*.js", "**/*.js"))
        registered = ("git-path-metadata", "git-ignore-coverage", "py-lint", "js-lint")

        # Single Python edit runs ONLY py-lint.
        self.assertEqual(
            dep_map.affected_scanners({"src/app.py"}, registered),
            ("py-lint",),
        )
        # .gitignore or .git/info/exclude runs ONLY git-ignore-coverage.
        self.assertEqual(
            dep_map.affected_scanners({".gitignore"}, registered),
            ("git-ignore-coverage",),
        )
        self.assertEqual(
            dep_map.affected_scanners({".git/info/exclude"}, registered),
            ("git-ignore-coverage",),
        )
        self.assertEqual(
            dep_map.affected_scanners({"nested/.gitignore"}, registered),
            ("git-ignore-coverage",),
        )
        # .git/HEAD runs ONLY git-path-metadata.
        self.assertEqual(
            dep_map.affected_scanners({".git/HEAD"}, registered),
            ("git-path-metadata",),
        )
        # .git/index runs git-ignore-coverage + git-path-metadata, never py/js linters.
        self.assertEqual(
            dep_map.affected_scanners({".git/index"}, registered),
            ("git-ignore-coverage", "git-path-metadata"),
        )
        # .klyvex.toml reloads config and runs reload_on_config scanners.
        self.assertEqual(
            dep_map.affected_scanners({".klyvex.toml"}, registered),
            ("git-ignore-coverage", "git-path-metadata", "js-lint", "py-lint"),
        )

    def test_custom_predicate_and_fail_closed_fallbacks(self) -> None:
        dep_map = ScannerDependencyMap()
        dep_map.register(
            WatchTarget(
                "custom-env",
                affected_paths=lambda paths: any(p.endswith(".env") for p in paths),
                reload_on_config=False,
            )
        )
        registered = ("custom-env", "unmapped-scanner")

        # Unmapped scanner fails closed (always runs on non-empty changes).
        self.assertEqual(
            dep_map.affected_scanners({"README.md"}, registered),
            ("unmapped-scanner",),
        )
        self.assertEqual(
            dep_map.affected_scanners({"config/.env"}, registered),
            ("custom-env", "unmapped-scanner"),
        )
        # reload_on_config=False excludes custom-env on config-only edit.
        self.assertEqual(
            dep_map.affected_scanners({".klyvex.toml"}, registered),
            ("unmapped-scanner",),
        )
        # Truncated changes fail closed and run every registered scanner.
        self.assertEqual(
            dep_map.affected_scanners({"README.md"}, registered, truncated=True),
            ("custom-env", "unmapped-scanner"),
        )

        # Crashing predicate produces sanitized RuntimeError.
        bad_target = WatchTarget(
            "bad-pred",
            affected_paths=lambda _paths: (_ for _ in ()).throw(ValueError("SECRET_INTERNAL")),
        )
        with self.assertRaises(RuntimeError) as ctx:
            bad_target.matches({"a.py"})
        self.assertNotIn("SECRET_INTERNAL", str(ctx.exception))


class ChangeDebouncerTests(unittest.TestCase):
    def test_bursty_changes_coalesce_within_window(self) -> None:
        clock = FakeClock(10.0)
        debouncer = ChangeDebouncer(debounce_seconds=0.5, clock=clock)

        debouncer.record(ChangeSet(created=("a.py",)))
        clock.advance(0.2)
        self.assertFalse(debouncer.is_ready())
        self.assertIsNone(debouncer.flush())

        # Second burst resets debounce deadline and coalesces a.py created+modified -> created.
        debouncer.record(ChangeSet(modified=("a.py", "b.py")))
        clock.advance(0.4)
        self.assertFalse(debouncer.is_ready())

        # Empty changes must not reset the timer.
        debouncer.record(ChangeSet())
        clock.advance(0.15)
        self.assertTrue(debouncer.is_ready())

        flushed = debouncer.flush()
        self.assertIsNotNone(flushed)
        assert flushed is not None
        self.assertEqual(flushed.created, ("a.py",))
        self.assertEqual(flushed.modified, ("b.py",))
        self.assertEqual(flushed.deleted, ())
        self.assertFalse(flushed.truncated)
        self.assertFalse(debouncer.has_pending)

    def test_coalescing_create_then_delete_and_delete_then_create(self) -> None:
        clock = FakeClock(0.0)
        debouncer = ChangeDebouncer(debounce_seconds=0.1, clock=clock)

        # Created then deleted within same burst cancels out cleanly.
        debouncer.record(ChangeSet(created=("temp.swp",)))
        debouncer.record(ChangeSet(deleted=("temp.swp",)))
        self.assertFalse(debouncer.has_pending)
        self.assertIsNone(debouncer.flush(force=True))

        # Deleted then re-created becomes modified.
        debouncer.record(ChangeSet(deleted=("config.py",)))
        debouncer.record(ChangeSet(created=("config.py",)))
        flushed = debouncer.flush(force=True)
        assert flushed is not None
        self.assertEqual(flushed.modified, ("config.py",))
        self.assertEqual(flushed.created, ())
        self.assertEqual(flushed.deleted, ())

    def test_debouncer_enforces_max_pending_events_bound(self) -> None:
        clock = FakeClock(0.0)
        debouncer = ChangeDebouncer(debounce_seconds=0.0, max_pending_events=3, clock=clock)

        debouncer.record(
            ChangeSet(created=("f1.py", "f2.py", "f3.py", "f4.py", "f5.py"))
        )
        self.assertEqual(debouncer.pending_count, 3)
        self.assertTrue(debouncer.truncated)
        self.assertEqual(debouncer.dropped_events, 2)

        flushed = debouncer.flush()
        assert flushed is not None
        self.assertEqual(flushed.total_count, 3)
        self.assertTrue(flushed.truncated)

    def test_debouncer_validates_inputs(self) -> None:
        for bad in (-0.1, float("nan"), float("inf"), True):
            with self.assertRaises(CodeGuardError):
                ChangeDebouncer(debounce_seconds=bad)  # type: ignore[arg-type]
        for bad_cap in (0, -5, False):
            with self.assertRaises(CodeGuardError):
                ChangeDebouncer(max_pending_events=bad_cap)  # type: ignore[arg-type]


class IncrementalWatchEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)

    def _scan_marker_files(
        self, root: Path, suffix: str, rule_id: str, prefix: str, paths: list[str] | None = None
    ) -> list[dict[str, object]]:
        findings: list[dict[str, object]] = []
        if paths is None:
            candidates = sorted(
                p.relative_to(root).as_posix()
                for p in root.rglob(f"*{suffix}")
                if p.is_file()
            )
        else:
            candidates = sorted(p for p in paths if p.endswith(suffix))
        for rel in candidates:
            target = root / rel
            if not target.is_file():
                continue
            text = target.read_text(encoding="utf-8")
            if "ISSUE_MARKER" in text:
                findings.append(
                    make_finding(
                        f"{prefix}-{rel}",
                        rule_id=rule_id,
                        path=rel,
                        line=1,
                        title=f"Synthetic issue in {suffix}",
                    )
                )
        return findings

    def test_incremental_dispatch_preserves_unaffected_and_removes_stale_findings(self) -> None:
        (self.root / "bad.py").write_text("ISSUE_MARKER\n", encoding="utf-8")
        (self.root / "bad.js").write_text("ISSUE_MARKER\n", encoding="utf-8")

        calls = {"py": 0, "js": 0}

        def run_py(ctx: ScanContext):
            calls["py"] += 1
            return self._scan_marker_files(ctx.root, ".py", "KLY-PY-001", "py")

        def run_js(ctx: ScanContext):
            calls["js"] += 1
            return self._scan_marker_files(ctx.root, ".js", "KLY-JS-001", "js")

        registry = ScannerRegistry()
        registry.register(Scanner("py-scanner", run_py))
        registry.register(Scanner("js-scanner", run_js))

        dep_map = ScannerDependencyMap()
        dep_map.register_matcher("py-scanner", patterns=("*.py", "**/*.py"))
        dep_map.register_matcher("js-scanner", patterns=("*.js", "**/*.js"))

        clock = FakeClock(1.0)
        engine = IncrementalWatchEngine(
            create_context(self.root),
            registry,
            dependency_map=dep_map,
            debounce_seconds=0.2,
            clock=clock,
        )

        # Baseline runs both scanners.
        base = engine.run_baseline()
        self.assertEqual(calls, {"py": 1, "js": 1})
        self.assertEqual(base.report["finding_count"], 2)
        self.assertEqual(base.scanners_run, ("js-scanner", "py-scanner"))

        # Fix bad.py -> only py-scanner runs; stale py finding removed; js finding preserved!
        (self.root / "bad.py").write_text("clean = True\n", encoding="utf-8")
        st = (self.root / "bad.py").stat()
        os.utime(self.root / "bad.py", ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

        engine.poll_changes()
        self.assertIsNone(engine.flush_ready())
        clock.advance(0.25)
        inc1 = engine.flush_ready()
        assert inc1 is not None
        self.assertEqual(calls, {"py": 2, "js": 1})
        self.assertEqual(inc1.scanners_run, ("py-scanner",))
        self.assertEqual(inc1.scanners_skipped, ("js-scanner",))
        self.assertEqual(inc1.report["finding_count"], 1)
        self.assertEqual(inc1.report["findings"][0]["finding_id"], "js-bad.js")

        # Delete bad.js -> only js-scanner runs; stale js finding removed!
        (self.root / "bad.js").unlink()
        clock.advance(0.5)
        inc2 = engine.poll_once(force_flush=True)
        assert inc2 is not None
        self.assertEqual(calls, {"py": 2, "js": 2})
        self.assertEqual(inc2.scanners_run, ("js-scanner",))
        self.assertEqual(inc2.report["finding_count"], 0)

    def test_config_reload_updates_settings_and_fails_closed_on_invalid_toml(self) -> None:
        (self.root / ".klyvex.toml").write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
        runs = {"count": 0}
        registry = ScannerRegistry()
        registry.register(Scanner("cfg-aware", lambda _ctx: runs.__setitem__("count", runs["count"] + 1) or []))
        dep_map = ScannerDependencyMap()
        dep_map.register_matcher("cfg-aware", patterns=("*.py",), reload_on_config=True)

        engine = IncrementalWatchEngine(
            create_context(self.root),
            registry,
            dependency_map=dep_map,
            debounce_seconds=0.0,
        )
        engine.run_baseline()
        self.assertEqual(engine.context.settings.fail_on, "high")
        self.assertEqual(runs["count"], 1)

        (self.root / ".klyvex.toml").write_text(
            '[codeguard]\nfail_on = "critical"\n', encoding="utf-8"
        )
        st = (self.root / ".klyvex.toml").stat()
        os.utime(self.root / ".klyvex.toml", ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

        result = engine.poll_once(force_flush=True)
        assert result is not None
        self.assertTrue(result.config_reloaded)
        self.assertEqual(engine.context.settings.fail_on, "critical")
        self.assertEqual(runs["count"], 2)

        # Invalid config fails closed with CodeGuardError.
        (self.root / ".klyvex.toml").write_text('[codeguard]\nfail_on = "bogus"\n', encoding="utf-8")
        st = (self.root / ".klyvex.toml").stat()
        os.utime(self.root / ".klyvex.toml", ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000))
        with self.assertRaises(CodeGuardError):
            engine.poll_once(force_flush=True)

    def test_stale_path_pruning_even_when_scanner_not_triggered_and_atomic_duplicate_check(self) -> None:
        store = FindingStore(max_stored_findings=100)
        store.replace_scanner_findings("s1", [make_finding("dup-id", path="a.py")])
        # Cross-scanner duplicate ID fails without corrupting s1's state.
        with self.assertRaises(CodeGuardError):
            store.replace_scanner_findings("s2", [make_finding("dup-id", path="b.py")])
        self.assertEqual(len(store), 1)

        removed = store.prune_deleted_paths({"a.py"})
        self.assertEqual(removed, 1)
        self.assertEqual(len(store), 0)

    def test_watch_report_does_not_leak_secret_content_or_raw_changed_filenames(self) -> None:
        secret = "SYNTHETIC_SECRET_NEVER_PRINT_999"
        (self.root / "private_notes.env").write_text(f"TOKEN={secret}\n", encoding="utf-8")
        registry = ScannerRegistry()
        engine = IncrementalWatchEngine(create_context(self.root), registry, debounce_seconds=0.0)
        base = engine.run_baseline()
        (self.root / "another_secret_filename.pem").write_text(secret, encoding="utf-8")
        inc = engine.poll_once(force_flush=True)
        assert inc is not None

        rendered = json.dumps(base.report) + json.dumps(inc.report)
        self.assertNotIn(secret, rendered)
        self.assertNotIn("another_secret_filename.pem", rendered)
        self.assertNotIn("private_notes.env", rendered)

    def test_watch_engine_sanitizes_scanner_exceptions(self) -> None:
        def boom(_ctx: ScanContext):
            raise ValueError("LEAKED_INTERNAL_SECRET_TOKEN")

        registry = ScannerRegistry()
        registry.register(Scanner("boom", boom))
        engine = IncrementalWatchEngine(create_context(self.root), registry, debounce_seconds=0.0)
        with self.assertRaises(RuntimeError) as ctx:
            engine.run_baseline()
        self.assertNotIn("LEAKED_INTERNAL_SECRET_TOKEN", str(ctx.exception))
        self.assertIn("Scanner execution failed", str(ctx.exception))

    @unittest.skipUnless(shutil.which("git"), "Git is required for this test")
    def test_builtin_git_scanners_incremental_dispatch(self) -> None:
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        from codeguard.scanners.git_paths import run_git_path_checks
        from codeguard.scanners.ignore_coverage import run_ignore_coverage

        counts = {"git-path-metadata": 0, "git-ignore-coverage": 0}

        def wrapped_paths(ctx: ScanContext):
            counts["git-path-metadata"] += 1
            return run_git_path_checks(ctx, staged_only=False)

        def wrapped_ignore(ctx: ScanContext):
            counts["git-ignore-coverage"] += 1
            return run_ignore_coverage(ctx)

        registry = ScannerRegistry()
        registry.register(Scanner("git-path-metadata", wrapped_paths))
        registry.register(Scanner("git-ignore-coverage", wrapped_ignore))

        engine = IncrementalWatchEngine(
            create_context(self.root), registry, debounce_seconds=0.0
        )
        base = engine.run_baseline()
        self.assertEqual(counts, {"git-path-metadata": 1, "git-ignore-coverage": 1})
        # Uncovered .env probes should yield KLY-GIT-002 finding.
        self.assertEqual(base.report["finding_count"], 1)

        # Unrelated working-tree file edit triggers NEITHER Git scanner.
        (self.root / "notes.txt").write_text("hello\n", encoding="utf-8")
        inc1 = engine.poll_once(force_flush=True)
        assert inc1 is not None
        self.assertEqual(inc1.scanners_run, ())
        self.assertEqual(counts, {"git-path-metadata": 1, "git-ignore-coverage": 1})

        # Creating .gitignore triggers ONLY git-ignore-coverage.
        (self.root / ".gitignore").write_text(".env\n.env.*\n", encoding="utf-8")
        inc2 = engine.poll_once(force_flush=True)
        assert inc2 is not None
        self.assertEqual(inc2.scanners_run, ("git-ignore-coverage",))
        self.assertEqual(counts, {"git-path-metadata": 1, "git-ignore-coverage": 2})

        # Staging .gitignore updates .git/index -> triggers git scanners and resolves ignore finding.
        subprocess.run(["git", "-C", str(self.root), "add", ".gitignore"], check=True)
        inc3 = engine.poll_once(force_flush=True)
        assert inc3 is not None
        self.assertIn("git-path-metadata", inc3.scanners_run)
        self.assertIn("git-ignore-coverage", inc3.scanners_run)
        self.assertEqual(inc3.report["finding_count"], 0)


class MemoryBoundsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)

    def test_runaway_scanner_stops_at_max_stored_findings_and_marks_truncated(self) -> None:
        yielded = 0

        def runaway_generator(_ctx: ScanContext):
            nonlocal yielded
            for i in range(100_000):
                yielded += 1
                yield make_finding(f"runaway-{i:06d}", path=f"f{i}.py")

        registry = ScannerRegistry()
        registry.register(Scanner("runaway", runaway_generator))

        engine = IncrementalWatchEngine(
            create_context(self.root),
            registry,
            max_stored_findings=5,
            debounce_seconds=0.0,
        )
        result = engine.run_baseline()
        # Generator must stop consuming immediately at max_stored_findings + 1.
        self.assertEqual(yielded, 6)
        self.assertEqual(result.report["finding_count"], 5)
        self.assertTrue(result.findings_truncated)
        self.assertTrue(result.report["watch"]["truncated"]["stored_findings"])
        self.assertTrue(result.report["watch"]["truncated"]["any"])
        self.assertIn("truncated", str(result.report["coverage_notice"]).lower())

    def test_global_finding_cap_retains_truncation_until_evicted_scanner_reruns(self) -> None:
        store = FindingStore(max_stored_findings=3)
        store.replace_scanner_findings(
            "scanner-a",
            [make_finding("a1", rule_id="KLY-AAA-001"), make_finding("a2", rule_id="KLY-AAA-001")],
        )
        store.replace_scanner_findings(
            "scanner-b",
            [make_finding("b1", rule_id="KLY-BBB-001"), make_finding("b2", rule_id="KLY-BBB-001")],
        )
        self.assertEqual(len(store), 3)
        self.assertTrue(store.truncated)

        # Clearing scanner-a must NOT falsely clear truncation while scanner-b still lost b2.
        store.replace_scanner_findings("scanner-a", [])
        self.assertTrue(store.truncated)

        # Re-running scanner-b cleanly clears truncation.
        store.replace_scanner_findings("scanner-b", [make_finding("b1", rule_id="KLY-BBB-001")])
        self.assertFalse(store.truncated)

    def test_snapshot_and_pending_event_bounds_emit_truncation_metadata(self) -> None:
        for i in range(8):
            (self.root / f"f{i:02d}.py").write_text("x = 1\n", encoding="utf-8")

        registry = ScannerRegistry()
        registry.register(Scanner("noop", lambda _ctx: []))
        engine = IncrementalWatchEngine(
            create_context(self.root),
            registry,
            max_tracked_files=5,
            max_pending_events=2,
            debounce_seconds=0.0,
        )
        base = engine.run_baseline()
        self.assertTrue(base.snapshot_truncated)
        self.assertTrue(base.report["watch"]["truncated"]["tracked_files"])
        self.assertEqual(base.tracked_file_count, 5)


class LargeRepoBenchmarkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)

    def test_large_repo_single_file_edit_triggers_only_affected_scanner_fast(self) -> None:
        # Build synthetic 600-file repository across 3 ecosystems + ignored noise dirs.
        for idx in range(200):
            pkg = self.root / "py_pkg" / f"mod_{idx // 25}"
            pkg.mkdir(parents=True, exist_ok=True)
            (pkg / f"file_{idx:03d}.py").write_text(f"VAL = {idx}\n", encoding="utf-8")

            js_pkg = self.root / "js_pkg" / f"mod_{idx // 25}"
            js_pkg.mkdir(parents=True, exist_ok=True)
            (js_pkg / f"file_{idx:03d}.js").write_text(f"export const v = {idx};\n", encoding="utf-8")

            cfg_dir = self.root / "configs" / f"env_{idx // 25}"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            (cfg_dir / f"cfg_{idx:03d}.json").write_text(f'{{"id": {idx}}}\n', encoding="utf-8")

        # Noise directories that must be skipped.
        nm = self.root / "node_modules" / "dep"
        nm.mkdir(parents=True)
        for idx in range(100):
            (nm / f"ignored_{idx}.js").write_text("module.exports = {};\n", encoding="utf-8")

        run_counts = {"py-scanner": 0, "js-scanner": 0, "cfg-scanner": 0}
        incremental_inspected: list[str] = []

        def scan_py_full(ctx: ScanContext):
            run_counts["py-scanner"] += 1
            findings = []
            for p in ctx.root.rglob("*.py"):
                rel = p.relative_to(ctx.root).as_posix()
                if "ISSUE_MARKER" in p.read_text(encoding="utf-8"):
                    findings.append(make_finding(f"py-{rel}", rule_id="KLY-PY-001", path=rel))
            return findings

        def scan_py_incremental(ctx: ScanContext, changes: ChangeSet):
            run_counts["py-scanner"] += 1
            findings = []
            for rel in sorted(changes.created + changes.modified):
                if not rel.endswith(".py"):
                    continue
                incremental_inspected.append(rel)
                target = ctx.root / rel
                if target.is_file() and "ISSUE_MARKER" in target.read_text(encoding="utf-8"):
                    findings.append(make_finding(f"py-{rel}", rule_id="KLY-PY-001", path=rel))
            return findings

        def scan_js(ctx: ScanContext):
            run_counts["js-scanner"] += 1
            return []

        def scan_cfg(ctx: ScanContext):
            run_counts["cfg-scanner"] += 1
            return []

        registry = ScannerRegistry()
        registry.register(Scanner("py-scanner", scan_py_full))
        registry.register(Scanner("js-scanner", scan_js))
        registry.register(Scanner("cfg-scanner", scan_cfg))

        dep_map = ScannerDependencyMap()
        dep_map.register_matcher(
            "py-scanner",
            patterns=("*.py", "**/*.py"),
            incremental_run=scan_py_incremental,
        )
        dep_map.register_matcher("js-scanner", patterns=("*.js", "**/*.js"))
        dep_map.register_matcher("cfg-scanner", patterns=("*.json", "**/*.json"))

        engine = IncrementalWatchEngine(
            create_context(self.root),
            registry,
            dependency_map=dep_map,
            debounce_seconds=0.0,
        )
        base = engine.run_baseline()
        self.assertEqual(base.tracked_file_count, 600)
        self.assertFalse(base.snapshot_truncated)
        self.assertEqual(run_counts, {"py-scanner": 1, "js-scanner": 1, "cfg-scanner": 1})

        # Modify a single Python file and measure incremental cycle latency.
        edited = self.root / "py_pkg" / "mod_0" / "file_000.py"
        edited.write_text("ISSUE_MARKER = 1\n", encoding="utf-8")
        st = edited.stat()
        os.utime(edited, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

        t0 = time.monotonic()
        inc = engine.poll_once(force_flush=True)
        elapsed = time.monotonic() - t0
        assert inc is not None

        self.assertEqual(inc.scanners_run, ("py-scanner",))
        self.assertEqual(inc.scanners_skipped, ("cfg-scanner", "js-scanner"))
        self.assertEqual(run_counts, {"py-scanner": 2, "js-scanner": 1, "cfg-scanner": 1})
        self.assertEqual(incremental_inspected, ["py_pkg/mod_0/file_000.py"])
        self.assertEqual(inc.report["finding_count"], 1)
        self.assertEqual(inc.report["findings"][0]["finding_id"], "py-py_pkg/mod_0/file_000.py")
        # Bounded time verification (generous upper bound for slow CI VMs; typically <100ms).
        self.assertLess(elapsed, 2.0)


class WatchCLIIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)

    def test_cli_dev_live_cycle_with_max_cycles_emits_baseline_and_incremental(self) -> None:
        target = self.root / "demo.py"
        target.write_text("clean = 1\n", encoding="utf-8")

        registry = ScannerRegistry()
        registry.register(
            Scanner(
                "py-demo",
                lambda ctx: [
                    make_finding("demo-1", path="demo.py")
                ]
                if "ISSUE_MARKER" in (ctx.root / "demo.py").read_text(encoding="utf-8")
                else [],
            )
        )
        dep_map = ScannerDependencyMap()
        dep_map.register_matcher("py-demo", patterns=("*.py",))

        sleep_calls = 0

        def fake_sleep(_seconds: float) -> None:
            nonlocal sleep_calls
            sleep_calls += 1
            if sleep_calls == 1:
                target.write_text("ISSUE_MARKER = True\n", encoding="utf-8")
                st = target.stat()
                os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

        output, errors = io.StringIO(), io.StringIO()
        with mock.patch("codeguard.watch.time.sleep", side_effect=fake_sleep):
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                status = main(
                    [
                        "dev",
                        "--project",
                        str(self.root),
                        "--max-cycles",
                        "2",
                        "--interval",
                        "0",
                        "--debounce",
                        "0",
                        "--format",
                        "text",
                    ],
                    registry=registry,
                    dependency_map=dep_map,
                )

        self.assertEqual(status, EXIT_OK)
        self.assertEqual(errors.getvalue(), "")
        rendered = output.getvalue()
        self.assertIn("Watch cycle: 1 (baseline)", rendered)
        self.assertIn("Watch cycle: 2 (incremental)", rendered)
        self.assertIn("KLY-WATCH-001", rendered)


if __name__ == "__main__":
    unittest.main()
