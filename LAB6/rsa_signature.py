"""Task 2: the RSA signature, with a modulus n of at least 3072 bits.

    keys        n = p*q,  phi = (p-1)(q-1),  e*d = 1 (mod phi)
    signing     s = h^d mod n          (with the private key d)
    verifying   s^e mod n == h         (with the public key e, n)

h is the hash of the message read as a number (decimal), as the lab asks.
This is "textbook" RSA applied to the hash; real standards (PKCS#1, PSS)
first pad h to the size of n.
"""

from collections import namedtuple

import numtheory

MODULUS_BITS = 3072
PUBLIC_EXPONENT = 65537

PublicKey = namedtuple("PublicKey", "n e")
PrivateKey = namedtuple("PrivateKey", "p q n phi e d")


def draw_primes(bits=MODULUS_BITS):
    """Two distinct primes of bits/2 bits each, so that n has `bits` bits."""
    p = numtheory.random_prime(bits // 2)
    while True:
        q = numtheory.random_prime(bits // 2)
        if q != p:
            return p, q


def make_keys(p, q, e=PUBLIC_EXPONENT):
    """The key pair built from the primes p and q."""
    n = p * q
    phi = (p - 1) * (q - 1)
    if numtheory.gcd(e, phi) != 1:
        raise ValueError("e = %d is not invertible modulo phi(n); draw other primes" % e)
    d = numtheory.inverse(e, phi)
    return PublicKey(n, e), PrivateKey(p, q, n, phi, e, d)


def sign(h, private):
    if not 0 <= h < private.n:
        raise ValueError("the hash must be smaller than n")
    return pow(h, private.d, private.n)


def recover(s, public):
    """What the signature turns back into under the public key."""
    return pow(s, public.e, public.n)


def verify(h, s, public):
    return 0 <= s < public.n and recover(s, public) == h
