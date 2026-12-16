"""Bounded synthetic confusion-matrix acceptance for the exact Docker CLI path cue.

These are filename labels, not proof of secrets or an empirical field sample.
"""
from __future__ import annotations

import unittest

from codeguard.scanners.git_paths import _classify

DOCKER_CUE = ("high", "possible-docker-registry-config filename")

# Deliberately varied root/nested/case spelling of the exact Docker CLI path.
POSITIVE_PATHS = (
    ".docker/config.json",
    "project/.docker/config.json",
    "nested/child/.docker/config.json",
    ".DOCKER/CONFIG.JSON",
    "app/.Docker/Config.Json",
    "my app/.docker/config.json",
    "dir.with.dots/.docker/config.json",
    "dir_with_underscores/.docker/config.json",
    "root/sub/.DOCKER/config.json",
    "workspace/.docker/CONFIG.json",
)

# Negative for *this cue*. A few filenames can still match a separate,
# established generic backup/log rule; they must not become Docker auth hits.
NEGATIVE_PATHS = (
    "config.json",
    "docker/config.json",
    ".docker/config.yaml",
    ".docker/config.example.json",
    ".docker/config.sample.json",
    ".docker/config.template.json",
    ".docker/config.dist.json",
    ".docker/config.json.example",
    ".docker/config.json.sample",
    ".docker/nested/config.json",
    "app-docker/config.json",
    ".docker/README.md",
    ".docker/configuration.json",
    ".docker/config.json.txt",
    ".docker_config.json",
    ".dockers/config.json",
    ".docker/configs.json",
    ".docker/config.json.old",
    ".docker/config.json/extra",
    "nested/.docker/CONFIG.JSON.example",
    "nested/docker/config.json",
    "nested/.docker/.config.json",
    "nested/.docker/config",
    "nested/.docker/config.js",
    "nested/.docker/config.json.dist",
    "nested/.docker/config.json.template",
    "nested/.docker/config.json.sample",
    "nested/.docker/config.json.bak",
)


class DockerPathSyntheticCorpusTests(unittest.TestCase):
    def test_exact_path_confusion_matrix(self):
        counts = {"tp": 0, "fn": 0, "fp": 0, "tn": 0}
        for expected, paths in ((True, POSITIVE_PATHS), (False, NEGATIVE_PATHS)):
            for path in paths:
                with self.subTest(path=path, expected=expected):
                    predicted = _classify(path.encode("utf-8")) == DOCKER_CUE
                    if expected and predicted:
                        counts["tp"] += 1
                    elif expected:
                        counts["fn"] += 1
                    elif predicted:
                        counts["fp"] += 1
                    else:
                        counts["tn"] += 1
        self.assertEqual(counts, {"tp": 10, "fn": 0, "fp": 0, "tn": 28})

    def test_unrelated_sensitive_path_cues_are_not_docker_hits(self):
        for path in (".aws/credentials", ".kube/config", ".netrc", ".env"):
            with self.subTest(path=path):
                classification = _classify(path.encode("utf-8"))
                self.assertIsNotNone(classification)
                self.assertNotEqual(classification, DOCKER_CUE)


if __name__ == "__main__":
    unittest.main()
