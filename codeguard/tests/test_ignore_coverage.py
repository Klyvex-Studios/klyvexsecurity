"""Synthetic local Git ignore policy regression tests."""
import subprocess
import contextlib
import io
import json
from codeguard.cli import EXIT_OK, main
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from codeguard.core import CodeGuardError, create_context
from codeguard.scanners.ignore_coverage import _bounded_check_ignore, run_ignore_coverage

class IgnoreCoverageTests(unittest.TestCase):
    @staticmethod
    def _track_policy(root, *paths):
        subprocess.run(
            ["git", "-C", str(root), "add", "--", *paths],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    def test_untracked_gitignore_cannot_claim_portable_coverage(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / ".gitignore").write_text(".env*\n", encoding="utf-8")
            # Effective working-tree ignores are not necessarily shared in Git.
            first = run_ignore_coverage(create_context(root))
            self.assertEqual(first[0]["metadata"], {
                "uncovered_probe_count": 8, "probe_count": 8,
            })
            self._track_policy(root, ".gitignore")
            self.assertEqual(run_ignore_coverage(create_context(root)), [])

    def test_mid_probe_local_edit_cannot_mask_shared_policy_gap(self):
        """A working-tree ignore edit between provenance and probes is untrusted."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            policy = root / ".gitignore"
            policy.write_text(".env\\n", encoding="utf-8")
            self._track_policy(root, ".gitignore")
            original = _bounded_check_ignore
            changed = False

            def mutate_then_probe(check_root, probe):
                nonlocal changed
                if not changed:
                    policy.write_text(".env*\\n", encoding="utf-8")
                    changed = True
                return original(check_root, probe)

            with mock.patch(
                "codeguard.scanners.ignore_coverage._bounded_check_ignore",
                side_effect=mutate_then_probe,
            ):
                findings = run_ignore_coverage(create_context(root))
            self.assertTrue(changed)
            self.assertEqual(findings[0]["metadata"], {
                "uncovered_probe_count": 8, "probe_count": 8,
            })
            self.assertNotIn(".gitignore", json.dumps(findings, sort_keys=True))
            self._track_policy(root, ".gitignore")
            self.assertEqual(run_ignore_coverage(create_context(root)), [])

    def test_unstaged_root_policy_cannot_claim_index_coverage(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            policy = root / ".gitignore"
            policy.write_text(".env\n", encoding="utf-8")
            self._track_policy(root, ".gitignore")
            self.assertEqual(
                run_ignore_coverage(create_context(root))[0]["metadata"]["uncovered_probe_count"], 6
            )
            # A local-only edit must not mask missing shared ignore rules.
            policy.write_text(".env*\n", encoding="utf-8")
            finding = run_ignore_coverage(create_context(root))[0]
            self.assertEqual(finding["metadata"], {
                "uncovered_probe_count": 8, "probe_count": 8,
            })
            self.assertNotIn(".gitignore", json.dumps(finding, sort_keys=True))
            self._track_policy(root, ".gitignore")
            self.assertEqual(run_ignore_coverage(create_context(root)), [])

    def test_unstaged_nested_policy_cannot_mask_shared_gap(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "app").mkdir()
            (root / ".gitignore").write_text("/.env*\n", encoding="utf-8")
            nested = root / "app" / ".gitignore"
            nested.write_text(".env\n", encoding="utf-8")
            self._track_policy(root, ".gitignore", "app/.gitignore")
            self.assertEqual(
                run_ignore_coverage(create_context(root))[0]["metadata"]["uncovered_probe_count"], 3
            )
            nested.write_text(".env*\n", encoding="utf-8")
            self.assertEqual(
                run_ignore_coverage(create_context(root))[0]["metadata"]["uncovered_probe_count"], 4
            )
            self._track_policy(root, "app/.gitignore")
            self.assertEqual(run_ignore_coverage(create_context(root)), [])

    def test_policy_probes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            result = run_ignore_coverage(create_context(root))
            self.assertEqual(result[0]["metadata"]["uncovered_probe_count"], 8)
            (root / ".gitignore").write_text(".env\n", encoding="utf-8")
            self._track_policy(root, ".gitignore")
            result = run_ignore_coverage(create_context(root))
            self.assertEqual(result[0]["metadata"]["uncovered_probe_count"], 6)
            (root / ".gitignore").write_text(".env*\n", encoding="utf-8")
            self._track_policy(root, ".gitignore")
            self.assertEqual(run_ignore_coverage(create_context(root)), [])

    def test_negation_and_determinism(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / ".gitignore").write_text(
                ".env*\n!.env.production\n", encoding="utf-8"
            )
            self._track_policy(root, ".gitignore")
            first = run_ignore_coverage(create_context(root))
            self.assertEqual(first[0]["metadata"]["uncovered_probe_count"], 2)
            self.assertEqual(first, run_ignore_coverage(create_context(root)))
            self.assertEqual(first[0]["confidence"], "possible")
            self.assertEqual(first[0]["severity"], "low")


    def test_personal_excludes_do_not_mask_missing_project_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            excludes = root / "personal-excludes"
            excludes.write_text(".env*\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(root), "config", "--local",
                 "core.excludesFile", str(excludes)], check=True
            )
            finding = run_ignore_coverage(create_context(root))[0]
            self.assertEqual(finding["metadata"]["uncovered_probe_count"], 8)

    def test_local_suffix_gaps_and_negation_precedence(self):
        """Explicit .env rules need not cover local variants; Git negations win."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / ".gitignore").write_text(
                ".env\n.env.production\n", encoding="utf-8"
            )
            self._track_policy(root, ".gitignore")
            partial = run_ignore_coverage(create_context(root))
            self.assertEqual(len(partial), 1)
            self.assertEqual(partial[0]["metadata"], {
                "uncovered_probe_count": 4, "probe_count": 8,
            })
            (root / ".gitignore").write_text(
                ".env*\n!.env.local\n!.env.production.local\n",
                encoding="utf-8",
            )
            self._track_policy(root, ".gitignore")
            negated = run_ignore_coverage(create_context(root))
            self.assertEqual(negated[0]["metadata"]["uncovered_probe_count"], 4)
            self.assertEqual(negated, run_ignore_coverage(create_context(root)))
            for finding in (partial[0], negated[0]):
                serialized = json.dumps(finding, sort_keys=True)
                for probe in (".env.local", ".env.production.local"):
                    self.assertNotIn(probe, serialized)
                self.assertEqual(finding["severity"], "low")
                self.assertEqual(finding["confidence"], "possible")

    def test_root_anchored_patterns_do_not_cover_nested_env_files(self):
        """Root-only ignores must not imply nested environment-file protection."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / ".gitignore").write_text("/.env*\n", encoding="utf-8")
            self._track_policy(root, ".gitignore")
            first = run_ignore_coverage(create_context(root))
            self.assertEqual(len(first), 1)
            self.assertEqual(first[0]["metadata"], {
                "uncovered_probe_count": 4, "probe_count": 8,
            })
            self.assertEqual(first, run_ignore_coverage(create_context(root)))
            serialized = json.dumps(first, sort_keys=True)
            for probe in ("app/.env", "app/.env.production", "app/.env.local", "app/.env.production.local"):
                self.assertNotIn(probe, serialized)
            (root / ".gitignore").write_text(
                "/.env*\napp/.env*\n", encoding="utf-8"
            )
            self._track_policy(root, ".gitignore")
            self.assertEqual(run_ignore_coverage(create_context(root)), [])
            (root / ".gitignore").write_text(
                ".env*\n!app/.env.production.local\n", encoding="utf-8"
            )
            self._track_policy(root, ".gitignore")
            negated = run_ignore_coverage(create_context(root))
            self.assertEqual(negated[0]["metadata"], {
                "uncovered_probe_count": 1, "probe_count": 8,
            })
            self.assertNotIn("app/.env.production.local",
                             json.dumps(negated, sort_keys=True))

    def test_nested_gitignore_rules_and_local_negation(self):
        """Nested policy is evaluated for every representative env variant."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "app").mkdir()
            (root / ".gitignore").write_text("/.env*\n", encoding="utf-8")
            self._track_policy(root, ".gitignore")
            nested = root / "app" / ".gitignore"
            nested.write_text(".env*\n", encoding="utf-8")
            self._track_policy(root, "app/.gitignore")
            self.assertEqual(run_ignore_coverage(create_context(root)), [])
            nested.write_text(".env*\n!.env.local\n", encoding="utf-8")
            self._track_policy(root, "app/.gitignore")
            findings = run_ignore_coverage(create_context(root))
            self.assertEqual(findings[0]["metadata"], {
                "uncovered_probe_count": 1, "probe_count": 8,
            })
            self.assertEqual(findings, run_ignore_coverage(create_context(root)))
            rendered = json.dumps(findings, sort_keys=True)
            self.assertNotIn("app/.env.local", rendered)
            self.assertNotIn(".gitignore", rendered)

    def test_cli_mode_boundaries(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            for mode in ("scan", "ci", "staged"):
                output, errors = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    status = main([mode, "--project", str(root), "--format", "json"])
                self.assertEqual(status, EXIT_OK)
                self.assertEqual(errors.getvalue(), "")
                document = json.loads(output.getvalue())
                ids = [item["rule_id"] for item in document["findings"]]
                self.assertEqual(ids, [] if mode == "staged" else ["KLY-GIT-002"])
                for probe in (".env.production", ".env.local", ".env.production.local", "app/.env", "app/.env.production", "app/.env.local", "app/.env.production.local"):
                    self.assertNotIn(probe, output.getvalue())
                if mode != "staged":
                    self.assertEqual(
                        document["findings"][0]["metadata"]["probe_count"], 8
                    )

    def test_git_info_exclude_is_not_shared_policy(self):
        """Machine-local Git exclusions must not hide missing .gitignore rules."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / ".git" / "info" / "exclude").write_text(
                ".env*\n", encoding="utf-8"
            )
            finding = run_ignore_coverage(create_context(root))[0]
            self.assertEqual(finding["metadata"], {
                "uncovered_probe_count": 8, "probe_count": 8,
            })
            self.assertNotIn("info/exclude", json.dumps(finding, sort_keys=True))
            (root / ".gitignore").write_text(".env*\n", encoding="utf-8")
            self._track_policy(root, ".gitignore")
            self.assertEqual(run_ignore_coverage(create_context(root)), [])
            (root / ".gitignore").write_text(
                ".env*\n!.env.local\n", encoding="utf-8"
            )
            self._track_policy(root, ".gitignore")
            self.assertEqual(
                run_ignore_coverage(create_context(root))[0]["metadata"]["uncovered_probe_count"], 2
            )

    def test_unexpected_verbose_git_output_fails_closed(self):
        """Malformed or oversized Git output must not be reflected in findings."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            for payload in (b"malformed", b"secret-like-pattern" * 500):
                with mock.patch(
                    "codeguard.scanners.ignore_coverage._bounded_check_ignore",
                    return_value=(0, payload),
                ):
                    with self.assertRaisesRegex(
                        CodeGuardError, "Unable to evaluate local Git ignore coverage"
                    ):
                        run_ignore_coverage(create_context(root))

    def test_verbose_output_is_bounded_before_buffering(self):
        """The reader requests only 4097 bytes, never an unlimited capture."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            process = mock.Mock()
            process.stdout.read.return_value = b"SYNTHETIC_PATTERN_NOT_SECRET" * 200
            process.poll.return_value = 0
            process.returncode = 0
            with mock.patch(
                "codeguard.scanners.ignore_coverage.subprocess.Popen",
                return_value=process,
            ):
                with self.assertRaisesRegex(
                    CodeGuardError, "Unable to evaluate local Git ignore coverage"
                ) as raised:
                    _bounded_check_ignore(root, ".env")
            process.stdout.read.assert_called_once_with(4097)
            process.stdout.close.assert_called_once()
            self.assertNotIn("SYNTHETIC_PATTERN_NOT_SECRET", str(raised.exception))

    def test_verbose_reader_sanitizes_git_spawn_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            with mock.patch(
                "codeguard.scanners.ignore_coverage.subprocess.Popen",
                side_effect=OSError("SYNTHETIC_PRIVATE_PATH"),
            ):
                with self.assertRaises(CodeGuardError) as raised:
                    _bounded_check_ignore(root, ".env")
            self.assertNotIn("SYNTHETIC_PRIVATE_PATH", str(raised.exception))

    def test_index_flags_cannot_hide_unstaged_policy_edits(self):
        """Assume-unchanged and skip-worktree suppress Git diff, not Git ignore."""
        for flag, clear in (
            ("--assume-unchanged", "--no-assume-unchanged"),
            ("--skip-worktree", "--no-skip-worktree"),
        ):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                subprocess.run(["git", "init", "-q", str(root)], check=True)
                policy = root / ".gitignore"
                policy.write_text(".env\n", encoding="utf-8")
                self._track_policy(root, ".gitignore")
                subprocess.run(
                    ["git", "-C", str(root), "update-index", flag, ".gitignore"],
                    check=True,
                )
                policy.write_text(".env*\n", encoding="utf-8")
                # Git diff --quiet reports clean when either index bit is set.
                diff = subprocess.run(
                    ["git", "-C", str(root), "diff", "--quiet", "--", ".gitignore"],
                    check=False,
                )
                self.assertEqual(diff.returncode, 0)
                hidden = run_ignore_coverage(create_context(root))
                self.assertEqual(hidden[0]["metadata"], {
                    "uncovered_probe_count": 8, "probe_count": 8,
                })
                self.assertNotIn(".gitignore", json.dumps(hidden, sort_keys=True))
                subprocess.run(
                    ["git", "-C", str(root), "update-index", clear, ".gitignore"],
                    check=True,
                )
                self.assertEqual(
                    run_ignore_coverage(create_context(root))[0]["metadata"]["uncovered_probe_count"],
                    8,
                )
                self._track_policy(root, ".gitignore")
                self.assertEqual(run_ignore_coverage(create_context(root)), [])

    def test_nested_skip_worktree_cannot_mask_missing_policy(self):
        """Nested .gitignore index flags cannot claim portable nested coverage."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "app").mkdir()
            (root / ".gitignore").write_text("/.env*\n", encoding="utf-8")
            nested = root / "app" / ".gitignore"
            nested.write_text(".env\n", encoding="utf-8")
            self._track_policy(root, ".gitignore", "app/.gitignore")
            self.assertEqual(
                run_ignore_coverage(create_context(root))[0]["metadata"]["uncovered_probe_count"],
                3,
            )
            subprocess.run(
                ["git", "-C", str(root), "update-index", "--skip-worktree", "app/.gitignore"],
                check=True,
            )
            nested.write_text(".env*\n", encoding="utf-8")
            hidden = run_ignore_coverage(create_context(root))
            self.assertEqual(hidden[0]["metadata"], {
                "uncovered_probe_count": 4, "probe_count": 8,
            })
            self.assertNotIn("app/.gitignore", json.dumps(hidden, sort_keys=True))
