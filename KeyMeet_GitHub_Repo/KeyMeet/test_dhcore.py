"""Run:  python -m unittest test_dhcore -v"""

import unittest

import dhcore as dc


class Maths(unittest.TestCase):
    def test_primes(self):
        self.assertTrue(dc.is_prime(23) and dc.is_prime(dc.BIG_P))
        self.assertFalse(dc.is_prime(1) or dc.is_prime(21))

    def test_generators(self):
        self.assertEqual(sum(dc.is_primitive_root(g, 23) for g in range(2, 22)), 10)
        self.assertTrue(dc.is_primitive_root(dc.BIG_G, dc.BIG_P))
        self.assertEqual(dc.find_generator(23), 5)


class Exchange(unittest.TestCase):
    def test_textbook(self):
        r = dc.run(23, 5, 6, 15)
        self.assertEqual((r["A"], r["B"]), (8, 19))
        self.assertEqual((r["alice_K"], r["bob_K"]), (2, 2))
        self.assertTrue(r["same"])

    def test_random_always_agree(self):
        for _ in range(100):
            r = dc.run(dc.BIG_P, dc.BIG_G, dc.random_key(dc.BIG_P), dc.random_key(dc.BIG_P))
            self.assertTrue(r["same"])

    def test_bad_inputs(self):
        for args in [(21, 5, 3, 4), (23, 2, 3, 4), (23, 5, 1, 4), (23, 5, 3, 22), (3, 2, 2, 2)]:
            with self.assertRaises(ValueError):
                dc.run(*args)


class Attack(unittest.TestCase):
    def test_mitm_splits_the_secret(self):
        r = dc.run(23, 5, 6, 15, eve=9)
        self.assertEqual(r["alice_K"], r["eve_with_alice"])
        self.assertEqual(r["bob_K"], r["eve_with_bob"])
        self.assertFalse(r["same"])

    def test_brute_force_small_p(self):
        self.assertEqual(dc.crack(5, 8, 23), 6)
        a = 123456
        p, g = 1000003, dc.find_generator(1000003)
        self.assertEqual(dc.crack(g, pow(g, a, p), p), a)

    def test_brute_force_gives_up_on_big_p(self):
        p = dc.BIG_P
        self.assertIsNone(dc.crack(dc.BIG_G, pow(dc.BIG_G, 2_000_000_000, p), p, max_tries=1000))


class Messages(unittest.TestCase):
    def test_roundtrip(self):
        for t in ["Hello Bob", "", "Data Security 123 !", "नमस्ते"]:
            self.assertEqual(dc.decrypt(dc.encrypt(t, 777), 777), t)

    def test_wrong_secret_is_unreadable(self):
        self.assertNotEqual(dc.decrypt(dc.encrypt("top secret", 777), 778), "top secret")


if __name__ == "__main__":
    unittest.main()
