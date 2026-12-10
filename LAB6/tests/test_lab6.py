"""Checks for Laboratory Work No. 6.

Run from the LAB6 directory with:  python3 -m unittest discover -s tests
"""

import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
sys.path.insert(0, LAB)

import elgamal_signature as elgamal  # noqa: E402
import main  # noqa: E402
import numtheory  # noqa: E402
import rsa_signature as rsa  # noqa: E402
from ripemd import digest_int, ripemd128, ripemd160  # noqa: E402

# The test vectors published with RIPEMD-160 and RIPEMD-128 by its authors.
VECTORS = [
    (b"", "cdf26213a150dc3ecb610f18f6b38b46",
     "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
    (b"a", "86be7afa339d0fc7cfc785e72f578d33",
     "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
    (b"abc", "c14a12199c66e4ba84636b0f69144c77",
     "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
    (b"message digest", "9e327b3d6e523062afc1132d7df9d1b8",
     "5d0689ef49d2fae572b881b123a85ffa21595f36"),
    (b"abcdefghijklmnopqrstuvwxyz", "fd2aa607f71dc8f510714922b371834e",
     "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "a1aa0689d0fafa2ddc22e88b49133a06",
     "12a053384a9c0c88e405a06c27dcf49ada62eb2b"),
    (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
     "d1e959eb179c911faea4624c60c5c702",
     "b0e20b6e3116640286ed3a87a5713079b21f5189"),
    (b"1234567890" * 8, "3f45ef194732c2dbb2c4a2c769795fa3",
     "9b752e45573d4b39f4dbd3323cab82bf63326bfb"),
    (b"a" * 1000000, "4a7f5723f954eba1216c9d8f6320431f",
     "52783243c1697bdbe16d37f97f68f08325dc1528"),
]


class TestRipemd(unittest.TestCase):
    def test_ripemd128_official_vectors(self):
        for message, expected, _ in VECTORS:
            with self.subTest(message=message[:20]):
                self.assertEqual(ripemd128(message).hex(), expected)

    def test_ripemd160_official_vectors(self):
        for message, _, expected in VECTORS:
            with self.subTest(message=message[:20]):
                self.assertEqual(ripemd160(message).hex(), expected)

    def test_block_boundaries(self):
        # Lengths around the 55/56/64-byte padding limits, against the
        # 160-bit vectors' structure: every length must hash, and differently.
        digests = {ripemd160(b"x" * n) for n in range(50, 130)}
        self.assertEqual(len(digests), 80)

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_ripemd160_of_the_message_matches_openssl(self):
        result = subprocess.run(
            ["openssl", "dgst", "-ripemd160", "-r", main.MESSAGE_FILE],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
        )
        if result.returncode != 0:
            self.skipTest("this openssl has no RIPEMD-160")
        self.assertEqual(result.stdout.split()[0], ripemd160(main.read_message()).hex())

    def test_decimal_value_is_the_hex_read_as_a_number(self):
        self.assertEqual(digest_int("RIPEMD-160", b"abc"),
                         0x8eb208f7e05d987a9b044a8e98c6b087f15a0bfc)


class TestVariant(unittest.TestCase):
    def test_hash_choice(self):
        self.assertEqual(main.HASH_INDEX, 17)
        self.assertEqual(main.RSA_HASH, "RIPEMD-160")
        self.assertEqual(main.ELGAMAL_HASH, "RIPEMD-128")

    def test_lists_as_in_the_assignment(self):
        self.assertEqual(len(main.RSA_HASH_LIST), 24)
        self.assertEqual(len(main.ELGAMAL_HASH_LIST), 24)
        self.assertEqual(main.ELGAMAL_HASH_LIST[0], "NTLM")
        self.assertEqual(main.ELGAMAL_HASH_LIST[20], "Whirlpool")
        self.assertEqual(main.RSA_HASH_LIST[20], "NTLM")

    def test_message_is_the_plaintext_of_lab2(self):
        with open(os.path.join(LAB, "..", "LAB2", "plaintext.txt"), "rb") as f:
            self.assertEqual(main.read_message(), f.read())

    def test_forgery_changes_one_byte(self):
        message = main.read_message()
        forged = main.forged(message)
        self.assertEqual(len(forged), len(message))
        self.assertEqual(sum(a != b for a, b in zip(message, forged)), 1)


class TestNumberTheory(unittest.TestCase):
    def test_primality(self):
        primes = [2, 3, 5, 97, 7919, 2 ** 127 - 1, 2 ** 521 - 1]
        composites = [1, 4, 561, 1105, 7917, 2 ** 128 + 1, (2 ** 61 - 1) * (2 ** 89 - 1)]
        for n in primes:
            self.assertTrue(numtheory.is_probable_prime(n), n)
        for n in composites:
            self.assertFalse(numtheory.is_probable_prime(n), n)

    def test_inverse(self):
        self.assertEqual(numtheory.inverse(3, 40), 27)
        self.assertEqual(numtheory.inverse(65537, 2 ** 100 + 1) * 65537 % (2 ** 100 + 1), 1)
        with self.assertRaises(ValueError):
            numtheory.inverse(4, 40)

    def test_random_prime_has_exact_size(self):
        p = numtheory.random_prime(256)
        self.assertEqual(p.bit_length(), 256)
        self.assertEqual(p >> 254, 0b11)
        self.assertTrue(numtheory.is_probable_prime(p))


class TestRsa(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        keys = main.load_keys()["rsa"]
        cls.public, cls.private = rsa.make_keys(keys["p"], keys["q"], keys["e"])
        cls.h = digest_int("RIPEMD-160", main.read_message())
        cls.s = rsa.sign(cls.h, cls.private)

    def test_small_example(self):
        # p = 5, q = 11: n = 55, phi = 40, e = 3, d = 27; h = 4 signs to 49.
        public, private = rsa.make_keys(5, 11, 3)
        self.assertEqual((public.n, private.phi, private.d), (55, 40, 27))
        self.assertEqual(rsa.sign(4, private), 49)
        self.assertTrue(rsa.verify(4, 49, public))

    def test_key_requirements(self):
        p, q = self.private.p, self.private.q
        self.assertTrue(numtheory.is_probable_prime(p))
        self.assertTrue(numtheory.is_probable_prime(q))
        self.assertNotEqual(p, q)
        self.assertEqual(self.public.n, p * q)
        self.assertGreaterEqual(self.public.n.bit_length(), 3072)
        self.assertEqual(numtheory.gcd(self.public.e, self.private.phi), 1)
        self.assertEqual(self.public.e * self.private.d % self.private.phi, 1)

    def test_signature_verifies(self):
        self.assertTrue(rsa.verify(self.h, self.s, self.public))

    def test_forged_message_fails(self):
        h_forged = digest_int("RIPEMD-160", main.forged(main.read_message()))
        self.assertFalse(rsa.verify(h_forged, self.s, self.public))

    def test_altered_signature_fails(self):
        self.assertFalse(rsa.verify(self.h, self.s + 1, self.public))
        self.assertFalse(rsa.verify(self.h, self.s + self.public.n, self.public))

    def test_other_key_fails(self):
        other_public, _ = rsa.make_keys(*rsa.draw_primes(1024))
        self.assertFalse(rsa.verify(self.h, self.s, other_public))

    def test_fresh_keys_round_trip(self):
        public, private = rsa.make_keys(*rsa.draw_primes())
        self.assertEqual(public.n.bit_length(), 3072)
        self.assertTrue(rsa.verify(self.h, rsa.sign(self.h, private), public))


class TestElGamal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        keys = main.load_keys()["elgamal"]
        cls.x, cls.k = keys["x"], keys["k"]
        cls.y = elgamal.public_key(cls.x)
        cls.h = digest_int("RIPEMD-128", main.read_message())
        cls.signature = elgamal.sign(cls.h, cls.x, cls.k)

    def test_parameters_of_the_assignment(self):
        p = elgamal.P
        self.assertEqual(p.bit_length(), 2048)
        self.assertTrue(str(p).startswith("3231700607131100730015351347782516"))
        self.assertTrue(str(p).endswith("6248629032338072839127039"))
        self.assertTrue(numtheory.is_probable_prime(p))
        self.assertTrue(numtheory.is_probable_prime((p - 1) // 2))
        self.assertEqual(pow(elgamal.G, (p - 1) // 2, p), 1)  # 2 has order (p-1)/2
        self.assertNotEqual(pow(elgamal.G, 2, p), 1)

    def test_key_choices(self):
        self.assertTrue(1 < self.x < elgamal.P - 1)
        self.assertTrue(1 < self.k < elgamal.P - 1)
        self.assertEqual(numtheory.gcd(self.k, elgamal.P - 1), 1)

    def test_signature_verifies(self):
        self.assertTrue(elgamal.verify(self.h, self.signature, self.y))

    def test_forged_message_fails(self):
        h_forged = digest_int("RIPEMD-128", main.forged(main.read_message()))
        self.assertFalse(elgamal.verify(h_forged, self.signature, self.y))

    def test_altered_signature_fails(self):
        r, s = self.signature
        self.assertFalse(elgamal.verify(self.h, (r, s + 1), self.y))
        self.assertFalse(elgamal.verify(self.h, (r + 1, s), self.y))
        self.assertFalse(elgamal.verify(self.h, (0, s), self.y))
        self.assertFalse(elgamal.verify(self.h, (r + elgamal.P, s), self.y))

    def test_other_key_fails(self):
        other_y = elgamal.public_key(elgamal.draw_private_key())
        self.assertFalse(elgamal.verify(self.h, self.signature, other_y))

    def test_k_must_be_invertible(self):
        with self.assertRaises(ValueError):
            elgamal.sign(self.h, self.x, 2)

    def test_fresh_keys_round_trip(self):
        x = elgamal.draw_private_key()
        signature = elgamal.sign(self.h, x, elgamal.draw_k())
        self.assertTrue(elgamal.verify(self.h, signature, elgamal.public_key(x)))


class TestWolframScripts(unittest.TestCase):
    def test_scripts_match_keys_json(self):
        keys = main.load_keys()
        message = main.read_message()
        for name, expected in (("task2_rsa.wl", main.wolfram_rsa(keys["rsa"], message)),
                               ("task3_elgamal.wl", main.wolfram_elgamal(keys["elgamal"], message))):
            with self.subTest(script=name):
                with open(os.path.join(main.WOLFRAM_DIR, name)) as f:
                    self.assertEqual(f.read(), expected,
                                     "run  python3 main.py wolfram  to refresh it")

    def test_scripts_are_balanced(self):
        for name in ("task2_rsa.wl", "task3_elgamal.wl"):
            with open(os.path.join(main.WOLFRAM_DIR, name)) as f:
                text = f.read()
            with self.subTest(script=name):
                self.assertEqual(text.count("(*"), text.count("*)"))
                code = text
                while "(*" in code:
                    start = code.index("(*")
                    code = code[:start] + code[code.index("*)", start) + 2:]
                for open_, close in ("[]", "{}", "()"):
                    self.assertEqual(code.count(open_), code.count(close), open_ + close)
                self.assertNotIn("{{", code)
                self.assertEqual(code.count('"') % 2, 0)


if __name__ == "__main__":
    unittest.main()
