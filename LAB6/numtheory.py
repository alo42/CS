"""The number theory both signatures need: primality, random primes, inverses."""

import random

_SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]

_rng = random.SystemRandom()


def is_probable_prime(n, rounds=40):
    """Miller-Rabin with `rounds` random bases: a composite passes with
    probability at most 4**-rounds."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = _rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    """A random prime of exactly `bits` bits whose top two bits are set.

    With the top two bits set, the product of two such primes always has
    exactly 2*bits bits: it is at least (3 * 2**(bits-2))**2 > 2**(2*bits-1).
    """
    while True:
        candidate = _rng.getrandbits(bits) | (0b11 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


def random_below(upper, lower=2):
    """A random integer in [lower, upper]."""
    return _rng.randint(lower, upper)


def gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def inverse(a, m):
    """a**-1 mod m, by the extended Euclidean algorithm."""
    old_r, r = a % m, m
    old_s, s = 1, 0
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    if old_r != 1:
        raise ValueError("%d has no inverse modulo %d" % (a, m))
    return old_s % m
