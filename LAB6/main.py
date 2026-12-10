"""Laboratory Work No. 6 - hash functions and digital signatures.

Student number k = 16 in the group list, so i = (16 mod 24) + 1 = 17:
    task 2  RSA signature,     hash no. 17 of its list:  RIPEMD-160
    task 3  ElGamal signature, hash no. 17 of its list:  RIPEMD-128

The message m is the plaintext recovered in laboratory work No. 2
(message.txt, a byte-for-byte copy of ../LAB2/plaintext.txt).

Usage:
    python3 main.py             the hashes, then both signatures, step by step
    python3 main.py hash        only the hashes of the message
    python3 main.py rsa         task 2
    python3 main.py elgamal     task 3
    python3 main.py wolfram     rewrite wolfram/*.wl from keys.json
    python3 main.py new-keys    draw new random keys into keys.json

The random choices (the RSA primes p and q, the ElGamal x and k) are kept in
keys.json, so every run, this report and the Wolfram scripts show the same
numbers.  They are teaching keys, published in the report: never use them
for anything real.
"""

import base64
import json
import os
import sys
import textwrap

import elgamal_signature as elgamal
import numtheory
import rsa_signature as rsa
from ripemd import digest_hex

HERE = os.path.dirname(os.path.abspath(__file__))
MESSAGE_FILE = os.path.join(HERE, "message.txt")
KEYS_FILE = os.path.join(HERE, "keys.json")
WOLFRAM_DIR = os.path.join(HERE, "wolfram")

STUDENT_NUMBER = 16
RSA_HASH_LIST = [
    "MD4", "MD5", "MD2", "MD6-128", "MD6-256", "MD6-512", "SHA-1", "SHA-224",
    "SHA-256", "SHA-384", "SHA-512", "SHA3-224", "SHA3-256", "SHA3-384",
    "SHA3-512", "RIPEMD-128", "RIPEMD-160", "RIPEMD-256", "RIPEMD-320",
    "Whirlpool", "NTLM", "Haval192,3", "Haval224,4", "Haval256,4",
]
ELGAMAL_HASH_LIST = ["NTLM"] + RSA_HASH_LIST[:20] + RSA_HASH_LIST[21:]
HASH_INDEX = STUDENT_NUMBER % 24 + 1
RSA_HASH = RSA_HASH_LIST[HASH_INDEX - 1]
ELGAMAL_HASH = ELGAMAL_HASH_LIST[HASH_INDEX - 1]

# The forged message used to show that a signature does not carry over:
# one digit of the year changed.
FORGERY = (b"in 1863,", b"in 1864,")

RULE = "=" * 76
THIN = "-" * 76


def read_message():
    with open(MESSAGE_FILE, "rb") as f:
        return f.read()


def forged(message):
    old, new = FORGERY
    assert message.count(old) == 1
    return message.replace(old, new)


def load_keys():
    try:
        with open(KEYS_FILE) as f:
            return json.load(f)
    except FileNotFoundError:
        sys.exit("keys.json is missing: run  python3 main.py new-keys  first")


def heading(text):
    print("\n" + RULE + "\n" + text + "\n" + RULE)


def step(text):
    print("\n" + text + "\n" + THIN)


def show(name, value):
    """Print a value; long numbers are wrapped, with their size in bits."""
    if isinstance(value, int) and value >= 10 ** 12:
        digits = str(value)
        print("  %s  (%d bits, %d digits) =" % (name, value.bit_length(), len(digits)))
        for line in textwrap.wrap(digits, 72):
            print("      " + line)
    else:
        print("  %s = %s" % (name, value))


def hash_values(name, message):
    hex_digest = digest_hex(name, message)
    return hex_digest, int(hex_digest, 16)


# ---------------------------------------------------------------- the hashes


def cmd_hash():
    message = read_message()
    heading("The message m and its hashes")
    print("  m = message.txt, the plaintext of laboratory work No. 2")
    print("  %d bytes of UTF-8 text, %d lines" % (len(message), message.count(b"\n") + 1))
    print("  begins: %r" % message[:39].decode())
    print("  ends:   %r" % message[-30:].decode())
    print("\n  variant: k = %d,  i = (k mod 24) + 1 = %d" % (STUDENT_NUMBER, HASH_INDEX))
    for task, name in (("task 2 (RSA)", RSA_HASH), ("task 3 (ElGamal)", ELGAMAL_HASH)):
        hex_digest, value = hash_values(name, message)
        print("\n  %s: %s" % (task, name))
        print("    hexadecimal  %s" % hex_digest)
        print("    decimal      %d" % value)


# -------------------------------------------------------------------- task 2


def cmd_rsa():
    keys = load_keys()["rsa"]
    message = read_message()
    heading("Task 2 - RSA signature, hash %s" % RSA_HASH)

    step("1. Hash the message: %s, read as a decimal number" % RSA_HASH)
    hex_digest, h = hash_values(RSA_HASH, message)
    show("hash (hex)", hex_digest)
    show("h", h)

    step("2. Two random primes of 1536 bits each (top two bits set)")
    p, q = keys["p"], keys["q"]
    show("p", p)
    print("      prime: %s" % numtheory.is_probable_prime(p))
    show("q", q)
    print("      prime: %s" % numtheory.is_probable_prime(q))

    step("3. The modulus n = p*q - it must have at least 3072 bits")
    public, private = rsa.make_keys(p, q, keys["e"])
    show("n", public.n)
    print("      bits of n: %d  (>= 3072: %s)" % (public.n.bit_length(), public.n.bit_length() >= 3072))

    step("4. Euler's function phi(n) = (p-1)(q-1)")
    show("phi", private.phi)

    step("5. The public exponent e, coprime with phi(n)")
    show("e", public.e)
    print("      gcd(e, phi) = %d" % numtheory.gcd(public.e, private.phi))

    step("6. The private exponent d = e^-1 mod phi(n)")
    show("d", private.d)
    print("      e*d mod phi = %d" % (public.e * private.d % private.phi))
    print("\n  public key  (n, e)      private key  (n, d)")

    step("7. Signing: s = h^d mod n")
    s = rsa.sign(h, private)
    show("s", s)

    step("8. Verifying: compute h' = s^e mod n and compare with the hash of m")
    recovered = rsa.recover(s, public)
    show("h'", recovered)
    show("h ", h)
    ok = rsa.verify(h, s, public)
    print("\n  h' == h : %s  ->  the signature is %s" % (ok, "VALID" if ok else "INVALID"))

    step("9. The same signature on a forged message (%s -> %s)" % tuple(x.decode() for x in FORGERY))
    _, h_forged = hash_values(RSA_HASH, forged(message))
    show("h of the forged message", h_forged)
    ok_forged = rsa.verify(h_forged, s, public)
    print("\n  s^e mod n == h_forged : %s  ->  %s" % (ok_forged, "VALID" if ok_forged else "INVALID"))
    return ok and not ok_forged


# -------------------------------------------------------------------- task 3


def cmd_elgamal():
    keys = load_keys()["elgamal"]
    message = read_message()
    p, g = elgamal.P, elgamal.G
    heading("Task 3 - ElGamal signature, hash %s" % ELGAMAL_HASH)

    step("1. The public parameters given in the assignment")
    show("p", p)
    print("      prime: %s" % numtheory.is_probable_prime(p))
    q = (p - 1) // 2
    print("      (p-1)/2 is prime too: %s  - p is a safe prime" % numtheory.is_probable_prime(q))
    show("g", g)
    print("      g^((p-1)/2) mod p = %d  - so g = 2 has order (p-1)/2" % pow(g, q, p))

    step("2. Hash the message: %s, read as a decimal number" % ELGAMAL_HASH)
    hex_digest, h = hash_values(ELGAMAL_HASH, message)
    show("hash (hex)", hex_digest)
    show("h", h)

    step("3. Keys: a random private x, 1 < x < p-1, and the public y = g^x mod p")
    x = keys["x"]
    y = elgamal.public_key(x)
    show("x", x)
    show("y", y)

    step("4. A random k, 1 < k < p-1, with gcd(k, p-1) = 1 (new for every signature)")
    k = keys["k"]
    show("k", k)
    print("      gcd(k, p-1) = %d" % numtheory.gcd(k, p - 1))
    k_inv = numtheory.inverse(k, p - 1)
    show("k^-1 mod (p-1)", k_inv)
    print("      k * k^-1 mod (p-1) = %d" % (k * k_inv % (p - 1)))

    step("5. Signing: r = g^k mod p,  s = (h - x*r) * k^-1 mod (p-1)")
    signature = elgamal.sign(h, x, k)
    show("r", signature.r)
    show("s", signature.s)
    print("\n  the signature is the pair (r, s)")

    step("6. Verifying: g^h mod p must equal y^r * r^s mod p")
    left = pow(g, h, p)
    right = pow(y, signature.r, p) * pow(signature.r, signature.s, p) % p
    show("g^h mod p", left)
    show("y^r * r^s mod p", right)
    ok = elgamal.verify(h, signature, y)
    print("\n  equal : %s  ->  the signature is %s" % (ok, "VALID" if ok else "INVALID"))

    step("7. The same signature on a forged message (%s -> %s)" % tuple(x.decode() for x in FORGERY))
    _, h_forged = hash_values(ELGAMAL_HASH, forged(message))
    show("h of the forged message", h_forged)
    ok_forged = elgamal.verify(h_forged, signature, y)
    print("\n  g^h_forged == y^r * r^s : %s  ->  %s" % (ok_forged, "VALID" if ok_forged else "INVALID"))
    return ok and not ok_forged


# ------------------------------------------------------------ keys, Wolfram


def cmd_new_keys():
    print("Drawing two 1536-bit primes for RSA and x, k for ElGamal ...")
    p, q = rsa.draw_primes()
    keys = {
        "rsa": {"p": p, "q": q, "e": rsa.PUBLIC_EXPONENT},
        "elgamal": {"x": elgamal.draw_private_key(), "k": elgamal.draw_k()},
    }
    rsa.make_keys(p, q)  # fails now, rather than later, if e is not invertible
    with open(KEYS_FILE, "w") as f:
        json.dump(keys, f, indent=2)
        f.write("\n")
    print("Written to keys.json.  Run  python3 main.py wolfram  to update the Wolfram scripts.")


def wolfram_rsa(keys, message):
    hex_digest, h = hash_values(RSA_HASH, message)
    public, private = rsa.make_keys(keys["p"], keys["q"], keys["e"])
    s = rsa.sign(h, private)
    return WOLFRAM_RSA.format(
        base64=base64.b64encode(message).decode(), length=len(message),
        hex=hex_digest, h=h, p=keys["p"], q=keys["q"], e=keys["e"], s=s,
    )


def wolfram_elgamal(keys, message):
    hex_digest, h = hash_values(ELGAMAL_HASH, message)
    signature = elgamal.sign(h, keys["x"], keys["k"])
    return WOLFRAM_ELGAMAL.format(
        base64=base64.b64encode(message).decode(), length=len(message),
        hex=hex_digest, h=h, p=elgamal.P, g=elgamal.G, x=keys["x"], k=keys["k"],
        r=signature.r, s=signature.s,
        hex_forged=digest_hex(ELGAMAL_HASH, forged(message)),
    )


def cmd_wolfram():
    keys = load_keys()
    message = read_message()
    os.makedirs(WOLFRAM_DIR, exist_ok=True)
    for name, text in (("task2_rsa.wl", wolfram_rsa(keys["rsa"], message)),
                       ("task3_elgamal.wl", wolfram_elgamal(keys["elgamal"], message))):
        with open(os.path.join(WOLFRAM_DIR, name), "w") as f:
            f.write(text)
        print("wrote wolfram/%s" % name)


WOLFRAM_RSA = """\
(* Laboratory Work No. 6, task 2 - RSA signature with RIPEMD-160.
   Mutu Adrian, FAF-242.  k = 16, so i = (16 mod 24) + 1 = 17: RIPEMD-160.

   Run it in Mathematica or in the Wolfram Cloud (wolframcloud.com): paste
   it into a notebook and evaluate.  Lines ending in ";" print nothing; the
   others print their value. *)

(* 1. The message m: the plaintext of laboratory work No. 2, {length} bytes of
      UTF-8 text, written here in Base64 so that every byte is exact. *)
mBytes = ByteArray["{base64}"];
Length[mBytes]
m = ByteArrayToString[mBytes, "UTF-8"];
StringTake[m, 39]

(* 2. The hash of m with RIPEMD-160, in hexadecimal and in decimal. *)
hHex = Hash[mBytes, "RIPEMD160", "HexString"]
hHex == "{hex}"
h = FromDigits[hHex, 16]

(* 3. Two primes of 1536 bits.  They were drawn with
         RandomPrime[{{3*2^1534, 2^1536 - 1}}]
      (top two bits set, so that n = p q has exactly 3072 bits) and are
      written out so that the results match the report.  To draw new ones,
      evaluate the RandomPrime call instead. *)
p = {p};
q = {q};
{{PrimeQ[p], PrimeQ[q], BitLength[p], BitLength[q]}}

(* 4. The modulus and Euler's function. *)
n = p q;
BitLength[n]
phi = (p - 1) (q - 1);

(* 5. The public exponent e must be coprime with phi. *)
e = {e};
GCD[e, phi]

(* 6. The private exponent d = e^-1 mod phi. *)
d = PowerMod[e, -1, phi];
Mod[e d, phi]
d

(* 7. Signing with the private key: s = h^d mod n. *)
s = PowerMod[h, d, n]

(* 8. Verifying with the public key: s^e mod n must give back h. *)
hRecovered = PowerMod[s, e, n]
hRecovered == h

(* 9. The same signature does not fit a forged message (1863 -> 1864). *)
mForged = StringReplace[m, "in 1863," -> "in 1864,"];
hForged = FromDigits[Hash[StringToByteArray[mForged, "UTF-8"], "RIPEMD160", "HexString"], 16]
PowerMod[s, e, n] == hForged

(* The signature is the one in the report: *)
s == {s}
"""

WOLFRAM_ELGAMAL = """\
(* Laboratory Work No. 6, task 3 - ElGamal signature with RIPEMD-128.
   Mutu Adrian, FAF-242.  k = 16, so i = (16 mod 24) + 1 = 17: RIPEMD-128.

   Run it in Mathematica or in the Wolfram Cloud (wolframcloud.com): paste
   it into a notebook and evaluate.  Lines ending in ";" print nothing; the
   others print their value. *)

(* 1. The public parameters from the assignment: p of 2048 bits, g = 2. *)
p = {p};
g = {g};
{{PrimeQ[p], BitLength[p]}}
(* p is a safe prime: (p-1)/2 is prime as well, and g = 2 has order (p-1)/2. *)
PrimeQ[(p - 1)/2]
PowerMod[g, (p - 1)/2, p]

(* 2. The message m: the plaintext of laboratory work No. 2 ({length} bytes). *)
mBytes = ByteArray["{base64}"];
Length[mBytes]

(* 3. The hash of m with RIPEMD-128.  Wolfram's Hash has "RIPEMD160" but no
      RIPEMD-128, so the digest was computed with ripemd.py (checked against
      the official test vectors of RIPEMD-128) and is entered here in
      hexadecimal; FromDigits turns it into the decimal number h. *)
hHex = "{hex}";
h = FromDigits[hHex, 16]

(* 4. The private key x, 1 < x < p-1, drawn with RandomInteger[{{2, p - 2}}],
      and the public key y = g^x mod p. *)
x = {x};
y = PowerMod[g, x, p]

(* 5. The per-signature secret k, drawn with RandomInteger[{{2, p - 2}}] until
      GCD[k, p - 1] == 1, and its inverse modulo p-1. *)
k = {k};
GCD[k, p - 1]
kInv = PowerMod[k, -1, p - 1];
Mod[k kInv, p - 1]

(* 6. Signing: r = g^k mod p,  s = (h - x r) k^-1 mod (p-1). *)
r = PowerMod[g, k, p]
s = Mod[(h - x r) kInv, p - 1]

(* 7. Verifying: g^h mod p must equal y^r r^s mod p. *)
lhs = PowerMod[g, h, p]
rhs = Mod[PowerMod[y, r, p] PowerMod[r, s, p], p]
lhs == rhs

(* 8. A forged message (1863 -> 1864) has a different hash, and the check fails.
      Its RIPEMD-128 digest, also computed with ripemd.py: *)
hForged = FromDigits["{hex_forged}", 16];
PowerMod[g, hForged, p] == rhs

(* The signature is the one in the report: *)
{{r, s}} == {{{r}, {s}}}
"""


def main(argv):
    command = argv[1] if len(argv) > 1 else "all"
    if command == "all":
        cmd_hash()
        ok = cmd_rsa() & cmd_elgamal()
        return 0 if ok else 1
    if command == "hash":
        cmd_hash()
        return 0
    if command == "rsa":
        return 0 if cmd_rsa() else 1
    if command == "elgamal":
        return 0 if cmd_elgamal() else 1
    if command == "wolfram":
        cmd_wolfram()
        return 0
    if command == "new-keys":
        cmd_new_keys()
        return 0
    print(__doc__)
    return 0 if command in ("help", "-h", "--help") else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
