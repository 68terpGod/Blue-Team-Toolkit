import os
import sys
import unittest

# Let the test find password_auditor.py in the main project folder
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from password_auditor import estimate_entropy   # change the name if yours is different


class TestEstimateEntropy(unittest.TestCase):

    # --- The checkpoint passwords ---
    def test_password(self):
        self.assertEqual(estimate_entropy("password"), 37.6)

    def test_leetspeak_password(self):
        self.assertEqual(estimate_entropy("P@ssw0rd"), 52.6)

    def test_passphrase(self):
        self.assertEqual(estimate_entropy("correct-horse-battery-staple"), 164.7)

    # --- One character type at a time ---
    def test_only_lowercase(self):
        self.assertEqual(estimate_entropy("abc"), 14.1)

    def test_only_uppercase(self):
        self.assertEqual(estimate_entropy("ABC"), 14.1)

    def test_only_digits(self):
        self.assertEqual(estimate_entropy("123"), 10.0)

    def test_only_symbols(self):
        self.assertEqual(estimate_entropy("!@#"), 15.1)

    # --- Mixing types ---
    def test_lower_and_upper(self):
        self.assertEqual(estimate_entropy("aA"), 11.4)

    def test_lower_and_digit(self):
        self.assertEqual(estimate_entropy("a1"), 10.3)

    def test_all_four_types(self):
        self.assertEqual(estimate_entropy("aA1!"), 26.3)

    # --- Edge cases ---
    def test_empty_password_is_zero(self):
        self.assertEqual(estimate_entropy(""), 0)

    def test_order_does_not_matter(self):
        self.assertEqual(estimate_entropy("aA1!"), estimate_entropy("!1Aa"))

    def test_repeated_types_count_once(self):
        # 100 lowercase letters still only adds 26 to the pool, not 2,600
        self.assertEqual(estimate_entropy("aaaa"), estimate_entropy("abcd"))

    # --- The big idea: length beats complexity ---
    def test_longer_beats_more_complex(self):
        long_simple = estimate_entropy("abcdefghijklmnop")   # 16 lowercase letters
        short_complex = estimate_entropy("aA1!aA1!")          # 8 chars, all four types
        self.assertGreater(long_simple, short_complex)


if __name__ == "__main__":
    unittest.main()