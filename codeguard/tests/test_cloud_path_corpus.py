"""Synthetic cross-provider Git-path acceptance corpus for Issue #5.

These cases use invented filenames and placeholder file contents only. They
measure deterministic fixture agreement, not real-world detection accuracy.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


CUES = {
    "aws": ("possible-aws-credentials filename", (
        ".aws/credentials",
        "nested/.aws/credentials",
        ".AWS/CREDENTIALS",
        "project/sub/.aws/credentials",
        "dir.with.dots/.aws/credentials",
    ), (
        "credentials", "aws/credentials", ".aws/config",
        ".aws/credentials.example", ".aws/credentials.sample",
        ".aws/credentialsx", ".aws/sub/credentials",
        ".aws/credentials.template", "aws/.aws_credentials",
        "examples/.aws/config",
    )),
    "kube": ("possible-kubeconfig filename", (
        ".kube/config",
        "nested/.kube/config",
        ".KUBE/CONFIG",
        "project/sub/.kube/config",
        "dir.with.dots/.kube/config",
    ), (
        "config", "kube/config", ".kube/config.example",
        ".kube/config.sample", ".kube/configx", ".kube/sub/config",
        ".kube/config.json", "examples/kube/config",
        ".kube/.config", ".kube/config.template",
    )),
    "docker": ("possible-docker-registry-config filename", (
        ".docker/config.json",
        "nested/.docker/config.json",
        ".DOCKER/CONFIG.JSON",
        "project/sub/.docker/config.json",
        "dir.with.dots/.docker/config.json",
    ), (
        "config.json", "docker/config.json", ".docker/config.example.json",
        ".docker/config.sample.json", ".docker/config.json.sample",
        ".docker/config.jsonx", ".docker/sub/config.json",
        ".docker/config.yml", "examples/docker/config.json",
        ".docker/config.json.bak",
    )),
    "gcloud": ("possible-gcloud-adc filename", (
        "gcloud/application_default_credentials.json",
        ".config/gcloud/application_default_credentials.json",
        ".CONFIG/GCLOUD/APPLICATION_DEFAULT_CREDENTIALS.JSON",
        "project/.config/gcloud/application_default_credentials.json",
        "nested/gcloud/application_default_credentials.json",
    ), (
        "application_default_credentials.json", "gcloud/other.json",
        ".config/application_default_credentials.json",
        "google/application_default_credentials.json",
        "gcloud/application-default-credentials.json",
        "gcloud/application_default_credentials.jsonx",
        "gcloud/sub/application_default_credentials.json",
        "gcloud/application_default_credentials.example.json",
        "gcloud/application_default_credentials.json.sample",
        "gcloud/application_default_credentials.json.bak",
    )),
}
ALL_CUES = {entry[0] for entry in CUES.values()}


class CloudPathCorpusTests(unittest.TestCase):
    def test_sixty_positive_and_negative_path_expectations(self):
        positives = negatives = 0
        for provider, (cue, accepted, rejected) in CUES.items():
            self.assertEqual((len(accepted), len(rejected)), (5, 10))
            for path in accepted:
                with self.subTest(provider=provider, expected="positive", path=path):
                    self.assertEqual(_classify(path.encode("utf-8")), ("high", cue))
                positives += 1
            for path in rejected:
                with self.subTest(provider=provider, expected="negative", path=path):
                    result = _classify(path.encode("utf-8"))
                    # A generic backup rule may still match, but must never
                    # masquerade as an exact cloud credential-path cue.
                    self.assertNotIn(result[1] if result else None, ALL_CUES)
                negatives += 1
        self.assertEqual((positives, negatives), (20, 40))


@unittest.skipUnless(shutil.which("git"), "Git required for synthetic index fixtures")
class CloudPathGitIntegrationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args],
            check=True, capture_output=True,
        )

    def test_staged_index_redaction_and_deterministic_cloud_patterns(self):
        selected = [
            ".aws/credentials", ".kube/config", ".docker/config.json",
            ".config/gcloud/application_default_credentials.json",
        ]
        decoys = [
            "aws/credentials", "kube/config", "docker/config.json",
            "gcloud/application_default_credentials.example.json",
        ]
        marker = "SYNTHETIC_CLOUD_PATH_CORPUS_NOT_A_CREDENTIAL"
        for name in selected + decoys:
            file = self.root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(marker, encoding="utf-8")
        self.git("add", "--", *selected, *decoys)
        # The staged scanner must not depend on the working-tree file.
        (self.root / ".aws" / "credentials").unlink()
        staged = run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        )
        self.assertEqual(len(staged), 4)
        self.assertEqual(
            {finding["metadata"]["pattern"] for finding in staged}, ALL_CUES,
        )
        self.assertEqual(
            {finding["metadata"]["path_sha256"] for finding in staged},
            {hashlib.sha256(name.encode("utf-8")).hexdigest() for name in selected},
        )
        self.assertTrue(all(
            finding["confidence"] == "possible" and finding["severity"] == "high"
            for finding in staged
        ))
        serialized = json.dumps(staged, sort_keys=True)
        self.assertNotIn(marker, serialized)
        for name in selected + decoys:
            self.assertNotIn(name, serialized)
        self.assertEqual(staged, run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        ))

    def test_committed_paths_remain_tracked_but_not_newly_staged(self):
        path = self.root / ".docker" / "config.json"
        path.parent.mkdir(parents=True)
        path.write_text("SYNTHETIC_ONLY", encoding="utf-8")
        self.git("add", "--", ".docker/config.json")
        self.git(
            "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "synthetic cloud metadata fixture",
        )
        self.assertEqual(run_git_path_checks(
            create_context(self.root, staged=True), staged_only=True,
        ), [])
        tracked = run_git_path_checks(create_context(self.root))
        self.assertEqual(len(tracked), 1)
        self.assertEqual(
            tracked[0]["metadata"]["pattern"],
            "possible-docker-registry-config filename",
        )


if __name__ == "__main__":
    unittest.main()
