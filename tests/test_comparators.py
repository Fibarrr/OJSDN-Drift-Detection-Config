import unittest

from drift_detection.evaluation.comparators import blind_gitops_changed, text_diff


class ComparatorTests(unittest.TestCase):
    def test_identical_text_is_unchanged(self):
        self.assertEqual(text_diff("a\nb", "a\nb"), [])
        self.assertFalse(blind_gitops_changed("a\nb", "a\nb"))

    def test_both_baselines_detect_serialized_change(self):
        before, after = "a\nb", "a\nc"
        self.assertTrue(text_diff(before, after))
        self.assertTrue(blind_gitops_changed(before, after))


if __name__ == "__main__":
    unittest.main()
