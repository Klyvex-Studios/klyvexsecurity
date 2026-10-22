"""Synthetic dotenv template boundary regressions."""
import unittest

from codeguard.scanners.secret_assignments import _candidate, _live_dotenv


class TemplateSuffixTests(unittest.TestCase):
    def test_template_components_after_environment_name(self):
        for name in (b".env.production.example", b".env.local.sample",
                     b".env.production.template.local", b".env.prod.dist"):
            with self.subTest(name=name):
                self.assertFalse(_candidate(name))
                self.assertFalse(_live_dotenv(name))

    def test_similar_names_are_not_exempt(self):
        for name in (b".env.production.examplex", b".env.local.sampled"):
            with self.subTest(name=name):
                self.assertTrue(_candidate(name))
                self.assertTrue(_live_dotenv(name))


if __name__ == "__main__":
    unittest.main()
