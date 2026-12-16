"""Curated synthetic classification matrix for KLY-GIT-001.

These fixtures contain no credentials and are not a real-world precision/recall
estimate. They pin existing path-only classifications and negative boundaries.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


# Representative existing rule families; no new detections are enabled here.
POSITIVE = {
    ".env": ("high", "configuration-or-key filename"),
    ".env.production": ("high", "configuration-or-key filename"),
    "id_rsa": ("high", "configuration-or-key filename"),
    "id_ed25519": ("high", "configuration-or-key filename"),
    ".netrc": ("high", "possible-credential-dotfile filename"),
    ".pgpass": ("high", "possible-credential-dotfile filename"),
    ".npmrc": ("high", "possible-credential-dotfile filename"),
    ".pypirc": ("high", "possible-credential-dotfile filename"),
    ".git-credentials": ("high", "possible-git-credential-store filename"),
    ".vault-token": ("high", "possible-vault-cli-token filename"),
    "terraform.tfstate": ("high", "possible-terraform-state filename"),
    "terraform.tfstate.backup": ("high", "possible-terraform-state filename"),
    "prod.auto.tfvars": ("medium", "possible-terraform-variable-values filename"),
    "prod.tfplan": ("medium", "possible-terraform-plan filename"),
    ".terraformrc": ("medium", "possible-terraform-cli-config filename"),
    "terraform.rc": ("medium", "possible-terraform-cli-config filename"),
    ".aws/credentials": ("high", "possible-aws-credentials filename"),
    ".kube/config": ("high", "possible-kubeconfig filename"),
    ".docker/config.json": ("high", "possible-docker-registry-config filename"),
    "gcloud/application_default_credentials.json": ("high", "possible-gcloud-adc filename"),
    "gcloud/credentials.db": ("high", "possible-gcloud-sdk-credential-db filename"),
    "gcloud/access_tokens.db": ("high", "possible-gcloud-sdk-credential-db filename"),
    "gh/hosts.yml": ("high", "possible-gh-cli-hosts filename"),
    ".azure/msal_token_cache.json": ("high", "possible-azure-cli-token-cache filename"),
    ".azure/accesstokens.json": ("high", "possible-azure-cli-token-cache filename"),
    "private-key.pem": ("high", "private-key-or-keystore filename"),
    "server.pfx": ("high", "private-key-or-keystore filename"),
    "prod.sqlite3-wal": ("medium", "possible-database-sidecar filename"),
    "prod.sqlite3-shm": ("medium", "possible-database-sidecar filename"),
    "data.sql.gz": ("medium", "data-export-or-backup filename"),
    "customers_export.csv": ("medium", "potential-personal-data-export filename"),
    "backup.tar.gz": ("medium", "potential-backup-archive filename"),
    "backup.7z": ("medium", "potential-backup-archive filename"),
    "audit.log": ("low", "log filename"),
}

NEGATIVE = (
    ".env.sample",
    "example.tfvars",
    "example.tfplan",
    ".terraformrc.sample",
    "terraform.rc.template",
    ".aws/credentials.example",
    ".kube/config.template",
    ".docker/config.json.sample",
    "gcloud/application_default_credentials.json.example",
    "gh/hosts.yml.example",
    ".azure/msal_token_cache.json.sample",
    ".vault-token.sample",
    ".git-credentials.template",
    ".npmrc.example",
    ".pypirc.sample",
    ".netrc.template",
    ".pgpass.dist",
    "terraform.tfstate.sample",
    "backup.zip.sample",
    "server.pfx.sample",
    "id_rsa.pub",
    "public-key.pem",
    "terraform.rcx",
    "my.terraformrc",
    "README.md",
    "customer_report.csv",
    "fixture.tar.gz",
    ".aws/config",
    ".kube/settings",
    "secrets.yaml",
)


class GitPathSyntheticMatrixTests(unittest.TestCase):
    def test_positive_corpus_preserves_severity_and_pattern(self):
        for path, expected in POSITIVE.items():
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), expected)

    def test_negative_corpus_remains_unclassified(self):
        for path in NEGATIVE:
            with self.subTest(path=path):
                self.assertIsNone(_classify(path.encode("utf-8")))

    def test_curated_confusion_matrix_has_no_unexpected_classifications(self):
        # This is a fixture regression metric, NOT real-world sensitivity or FPR.
        tp = sum(_classify(p.encode("utf-8")) is not None for p in POSITIVE)
        fn = len(POSITIVE) - tp
        fp = sum(_classify(p.encode("utf-8")) is not None for p in NEGATIVE)
        tn = len(NEGATIVE) - fp
        self.assertEqual((tp, fn, fp, tn), (len(POSITIVE), 0, 0, len(NEGATIVE)))

    def test_casefolded_nested_paths_do_not_change_cue(self):
        for path, expected in (
            ("NESTED/.AWS/CREDENTIALS", POSITIVE[".aws/credentials"]),
            ("nested/TFPLAN.TFPLAN", POSITIVE["prod.tfplan"]),
            ("nested/GH/HOSTS.YML", POSITIVE["gh/hosts.yml"]),
        ):
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode("utf-8")), expected)

    def test_staged_and_tracked_output_remains_redacted(self):
        marker = "SYNTHETIC_PLACEHOLDER_NO_REAL_SECRET"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(["git", "init", "-q", str(root)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            paths = (".aws/credentials", ".vault-token", "nested/.terraformrc",
                     "example.tfvars", "README.md")
            for relative in paths:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(marker, encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--", *paths],
                           check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            staged = run_git_path_checks(create_context(root, staged=True),
                                         staged_only=True)
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(len(staged), 3)
            self.assertEqual(staged, tracked)
            self.assertEqual(staged, run_git_path_checks(
                create_context(root, staged=True), staged_only=True))
            encoded = json.dumps(staged, sort_keys=True)
            self.assertNotIn(marker, encoded)
            for relative in paths:
                self.assertNotIn(relative, encoded)
            for finding in staged:
                self.assertEqual(finding["rule_id"], "KLY-GIT-001")
                self.assertEqual(finding["confidence"], "possible")
                self.assertTrue(all("value" not in evidence
                                    for evidence in finding["evidence"]))
            expected_hashes = {
                hashlib.sha256(path.encode("utf-8")).hexdigest()
                for path in paths[:3]
            }
            self.assertEqual(
                {finding["metadata"]["path_sha256"] for finding in staged},
                expected_hashes,
            )



    def test_entire_curated_corpus_through_staged_and_tracked_git(self):
        """Pin the real Git-inventory path, not just the classifier helper."""
        marker = "SYNTHETIC_NO_CREDENTIAL_CONTENT"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(
                ["git", "init", "-q", str(root)], check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            for relative in (*POSITIVE, *NEGATIVE):
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(marker, encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(root), "add", "--all"], check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )

            staged = run_git_path_checks(
                create_context(root, staged=True), staged_only=True
            )
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(staged, tracked)
            self.assertEqual(
                staged,
                run_git_path_checks(create_context(root, staged=True),
                                    staged_only=True),
            )
            expected = {
                hashlib.sha256(path.encode("utf-8")).hexdigest(): classification
                for path, classification in POSITIVE.items()
            }
            actual = {
                finding["metadata"]["path_sha256"]:
                    (finding["severity"], finding["metadata"]["pattern"])
                for finding in staged
            }
            self.assertEqual(len(staged), len(POSITIVE))
            self.assertEqual(actual, expected)
            encoded = json.dumps(staged, sort_keys=True)
            self.assertNotIn(marker, encoded)
            for relative in (*POSITIVE, *NEGATIVE):
                self.assertNotIn(relative, encoded)
            for finding in staged:
                self.assertEqual(finding["rule_id"], "KLY-GIT-001")
                self.assertEqual(finding["confidence"], "possible")
                self.assertTrue(all("value" not in evidence
                                    for evidence in finding["evidence"]))


    @unittest.skipIf(os.name == "nt", "Raw POSIX filename bytes are unavailable on Windows.")
    def test_non_utf8_and_control_character_git_paths_remain_redacted(self):
        """Git -z inventories must preserve raw path identity without exposing it."""
        marker = b"SYNTHETIC_NO_SECRET"
        positive = (b"nested_\xff/.env.production", b"newline\ncontrol/.vault-token")
        negative = b"ordinary_\xfe/README.txt"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(
                ["git", "init", "-q", str(root)], check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            for relative in (*positive, negative):
                target = os.fsencode(root) + b"/" + relative
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "wb") as handle:
                    handle.write(marker)
            subprocess.run(
                ["git", "-C", str(root), "add", "--all"], check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            staged = run_git_path_checks(
                create_context(root, staged=True), staged_only=True,
            )
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(staged, tracked)
            self.assertEqual(
                staged, run_git_path_checks(create_context(root, staged=True),
                                            staged_only=True),
            )
            self.assertEqual(len(staged), len(positive))
            self.assertEqual(
                {finding["metadata"]["path_sha256"] for finding in staged},
                {hashlib.sha256(path).hexdigest() for path in positive},
            )
            encoded = json.dumps(staged, sort_keys=True, ensure_ascii=True)
            self.assertNotIn(marker.decode("ascii"), encoded)
            for forbidden in (".env.production", ".vault-token", "newline",
                              "nested_", "ordinary_", "\\udcff", "\\udcfe"):
                self.assertNotIn(forbidden, encoded)
            for finding in staged:
                self.assertEqual(finding["confidence"], "possible")
                self.assertTrue(all("value" not in evidence
                                    for evidence in finding["evidence"]))


    @unittest.skipIf(os.name == "nt", "Symlink creation is not reliably available on Windows.")
    def test_git_symlink_entries_are_filename_only_without_target_reads(self):
        """Tracked/staged symlinks are classified by Git name, never dereferenced."""
        marker = "SYNTHETIC_EXTERNAL_TARGET_MUST_NOT_APPEAR"
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            root = parent / "repo"
            root.mkdir()
            outside = parent / "outside-synthetic-target.txt"
            outside.write_text(marker, encoding="utf-8")
            subprocess.run(
                ["git", "init", "-q", str(root)], check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            (root / ".env.production").symlink_to(outside)
            (root / "README.md").symlink_to(outside)
            subprocess.run(
                ["git", "-C", str(root), "add", "--", ".env.production", "README.md"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )

            def assert_metadata_only():
                staged = run_git_path_checks(
                    create_context(root, staged=True), staged_only=True,
                )
                tracked = run_git_path_checks(create_context(root))
                self.assertEqual(staged, tracked)
                self.assertEqual(len(staged), 1)
                self.assertEqual(staged[0]["severity"], "high")
                self.assertEqual(staged[0]["confidence"], "possible")
                self.assertEqual(
                    staged[0]["metadata"]["path_sha256"],
                    hashlib.sha256(b".env.production").hexdigest(),
                )
                encoded = json.dumps(staged, sort_keys=True)
                for forbidden in (
                    marker, ".env.production", "outside-synthetic-target.txt",
                    str(outside),
                ):
                    self.assertNotIn(forbidden, encoded)
                self.assertTrue(all(
                    "value" not in evidence for evidence in staged[0]["evidence"]
                ))
                return staged

            original = assert_metadata_only()
            outside.unlink()  # Dangling symlinks must not affect Git metadata scans.
            self.assertEqual(assert_metadata_only(), original)


    def test_staged_rename_and_index_removal_do_not_report_deleted_sensitive_name(self):
        """Git-index metadata must reflect the current staged name, not old paths."""
        marker = "SYNTHETIC_PLACEHOLDER_ONLY"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(
                ["git", "init", "-q", str(root)], check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )

            def git(*args):
                subprocess.run(
                    ["git", "-C", str(root), *args], check=True,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )

            original = root / ".env.production"
            original.write_text(marker, encoding="utf-8")
            git("add", "--", ".env.production")
            git("-c", "user.name=Fixture", "-c",
                "user.email=fixture@example.invalid",
                "commit", "-qm", "synthetic baseline")
            # A committed sensitive path is visible to a tracked scan, but is
            # not a staged change until the index is modified.
            self.assertEqual(len(run_git_path_checks(create_context(root))), 1)
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True),
                                    staged_only=True), [],
            )

            # A rename to an explicit sample name must not re-report the old
            # sensitive filename from the staged diff or the tracked index.
            git("mv", "--", ".env.production", ".env.example")
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True),
                                    staged_only=True), [],
            )
            self.assertEqual(run_git_path_checks(create_context(root)), [])

            # Restore the original name, then remove it only from the index.
            # The sensitive-looking worktree file remains present; metadata
            # scanners must not inspect it or report a deleted index entry.
            git("mv", "--", ".env.example", ".env.production")
            git("rm", "--cached", "--", ".env.production")
            self.assertTrue(original.is_file())
            self.assertEqual(original.read_text(encoding="utf-8"), marker)
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True),
                                    staged_only=True), [],
            )
            self.assertEqual(run_git_path_checks(create_context(root)), [])


    @unittest.skipIf(os.name == "nt", "Unicode path normalization varies across Windows filesystems.")
    def test_distinct_unicode_normalizations_preserve_git_byte_identities(self):
        """Composed and decomposed Unicode names must not collapse or leak."""
        marker = "SYNTHETIC_UNICODE_PATH_ONLY"
        paths = ("caf\u00e9/.env.production", "cafe\u0301/.env.production")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(
                ["git", "init", "-q", str(root)], check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            for relative in paths:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(marker, encoding="utf-8")
            # Filesystems that normalize these to one path cannot exercise
            # distinct Git byte identities, so skip instead of asserting
            # platform-dependent behavior.
            if sum(entry.name != ".git" for entry in root.iterdir()) != 2:
                self.skipTest("Filesystem normalizes Unicode path components.")
            subprocess.run(
                ["git", "-C", str(root), "add", "--all"], check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            staged = run_git_path_checks(
                create_context(root, staged=True), staged_only=True,
            )
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(staged, tracked)
            self.assertEqual(len(staged), 2)
            self.assertEqual(
                {finding["metadata"]["path_sha256"] for finding in staged},
                {hashlib.sha256(path.encode("utf-8")).hexdigest()
                 for path in paths},
            )
            self.assertEqual(
                staged,
                run_git_path_checks(create_context(root, staged=True),
                                    staged_only=True),
            )
            for encoded in (
                json.dumps(staged, sort_keys=True, ensure_ascii=False),
                json.dumps(staged, sort_keys=True, ensure_ascii=True),
            ):
                self.assertNotIn(marker, encoded)
                self.assertNotIn(".env.production", encoded)
                for relative in paths:
                    self.assertNotIn(relative, encoded)
            for finding in staged:
                self.assertEqual(finding["rule_id"], "KLY-GIT-001")
                self.assertEqual(finding["severity"], "high")
                self.assertEqual(finding["confidence"], "possible")
                self.assertTrue(all("value" not in evidence
                                    for evidence in finding["evidence"]))


if __name__ == "__main__":
    unittest.main()
