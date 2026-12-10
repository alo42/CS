"""Task 3: the ElGamal signature, over the prime p and generator g of the lab.

    keys        private x, 1 < x < p-1;   public y = g^x mod p
    signing     k random with gcd(k, p-1) = 1
                r = g^k mod p
                s = (h - x*r) * k^-1 mod (p-1)
    verifying   0 < r < p  and  g^h == y^r * r^s (mod p)

Why it works: y^r * r^s = g^(x*r) * g^(k*s) = g^(x*r + k*s), and
k*s = h - x*r (mod p-1), so the exponent is h (mod p-1), and g^(p-1) = 1.

k must be secret and new for every signature: two signatures made with the
same k give away x.
"""

from collections import namedtuple

import numtheory

# p and g as given in the assignment: p has 2048 bits.
P = int(
    "323170060713110073001535134778251633624880571334890751745884"
    "34139269806834136210002792056362640164685458556357935330816928"
    "82902308057347262527355474246124574102620252791657297286270630"
    "03252634282131457669314142236542209411113486299916574782680342"
    "30553086349050635557712219187890332729569696129743856241741236"
    "23722519734640269185579776797682301462539793305801522685873076"
    "11975324364674758554607150438968449403661304976978128542959586"
    "59597567051283852132784468522925504568272879113720098931873959"
    "14337417583782600027803497319855206060753323412260325468408812"
    "0031105907484281003994966956119696956248629032338072839127039"
)
G = 2

Signature = namedtuple("Signature", "r s")


def draw_private_key(p=P):
    return numtheory.random_below(p - 2, 2)


def public_key(x, p=P, g=G):
    return pow(g, x, p)


def draw_k(p=P):
    """A fresh k, 1 < k < p-1, invertible modulo p-1."""
    while True:
        k = numtheory.random_below(p - 2, 2)
        if numtheory.gcd(k, p - 1) == 1:
            return k


def sign(h, x, k, p=P, g=G):
    if numtheory.gcd(k, p - 1) != 1:
        raise ValueError("k must be invertible modulo p-1")
    r = pow(g, k, p)
    s = (h - x * r) * numtheory.inverse(k, p - 1) % (p - 1)
    return Signature(r, s)


def verify(h, signature, y, p=P, g=G):
    r, s = signature
    if not (0 < r < p and 0 <= s < p - 1):
        return False
    return pow(g, h, p) == pow(y, r, p) * pow(r, s, p) % p
