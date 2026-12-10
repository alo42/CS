# Laboratory Work No. 6 — Hash Functions and Digital Signatures

The message recovered in laboratory work No. 2 is signed and verified twice:
with RSA and with ElGamal.

| Task | Signature | Hash (k = 16, i = 17) | Parameters |
| --- | --- | --- | --- |
| 2 | RSA | RIPEMD-160 | n = p·q of 3072 bits, e = 65537 |
| 3 | ElGamal | RIPEMD-128 | p of 2048 bits and g = 2, from the assignment |

The digests are used as decimal numbers, as the assignment asks.

## Wolfram

`wolfram/task2_rsa.wl` and `wolfram/task3_elgamal.wl` carry out every step in
the Wolfram Language. Paste one into a Mathematica or Wolfram Cloud notebook
and evaluate it. Each script ends by comparing its signature with the one in
the report, which should give `True`.

Wolfram's `Hash` has RIPEMD-160 but no RIPEMD-128, so the ElGamal script takes
the RIPEMD-128 digest as input, computed by `ripemd.py`.

## Python

The same steps in Python 3.6+, standard library only:

```bash
python3 main.py              # the hashes, then both signatures, step by step
python3 main.py rsa          # task 2 only
python3 main.py elgamal      # task 3 only
python3 -m unittest discover -s tests    # 29 checks
```

The random choices (the RSA primes p and q, the ElGamal x and k) are kept in
`keys.json`, so the program, the report and the Wolfram scripts all show the
same numbers. They are teaching keys, published in the report. To draw new
ones:

```bash
python3 main.py new-keys && python3 main.py wolfram
```

## Files

| File | Contents |
| --- | --- |
| `message.txt` | m: a byte-for-byte copy of `../LAB2/plaintext.txt` (3991 bytes, UTF-8) |
| `ripemd.py` | RIPEMD-128 and RIPEMD-160, from the specification |
| `rsa_signature.py` | RSA keys, signing, verifying |
| `elgamal_signature.py` | ElGamal over the given p and g |
| `numtheory.py` | Miller–Rabin, random primes, modular inverse |
| `main.py` | the command-line program; writes the Wolfram scripts |
| `keys.json` | the random values used |
| `wolfram/` | both tasks in the Wolfram Language |
| `tests/test_lab6.py` | official RIPEMD test vectors, key requirements, valid and forged signatures |
| `report.html` | the report, printed to the PDF |

## Results

| | Digest of m (hex) | Verification |
| --- | --- | --- |
| RSA | `ff54ed0b821b884213aef3b2849d12e8ed00d473` | valid; invalid for a forged copy |
| ElGamal | `4a4ed2696dadfd07be6c03bc55bc5aa1` | valid; invalid for a forged copy |

The forged copy changes one character of m ("in 1863," becomes "in 1864,").
