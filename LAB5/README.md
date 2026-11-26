# Laboratory Work No. 5 — Public Key Infrastructure and Digital Signatures

An internal PKI built on the OpenSSL tool: a root certification authority,
user certificates that can be issued and revoked, and signing and verifying
files with them. One Bash script, `pki.sh`, runs the whole PKI and prints every
OpenSSL command it executes.

| Requirement | How it is met |
| --- | --- |
| RSA for every private key | `openssl genpkey -algorithm RSA` |
| CA key of 4096 bits | `rsa_keygen_bits:4096` |
| self-signed CA certificate, 10 years | `openssl req -x509 -days 3650` |
| user keys of at least 2048 bits | 2048 by default; `PKI_USER_BITS` may raise it, never lower it |
| user certificates valid 365 days | `openssl ca -days 365` |
| issue and revoke users' keys | `pki.sh issue` / `pki.sh revoke`, with a revocation list (CRL) |
| each user can sign a file and verify the signature | `pki.sh sign` / `pki.sh verify` |

## Requirements

OpenSSL 3 and Bash (the 3.2 that macOS ships is enough). On macOS
`/usr/bin/openssl` is LibreSSL; the script refuses it and says so. With
Homebrew's OpenSSL first on the `PATH` nothing needs setting; otherwise point
`OPENSSL` at it:

```bash
export OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl
```

## Running

```bash
./pki.sh init                         # the CA
./pki.sh issue alice                  # a key and a certificate for alice
./pki.sh sign alice contract.txt      # contract.txt.sig + contract.txt.signer.pem
./pki.sh verify contract.txt          # certificate first, then signature
./pki.sh revoke alice keyCompromise   # revoke, and publish a new CRL
./pki.sh list                         # every certificate the CA has issued
./pki.sh show ca | crl | alice        # inspect a certificate or the CRL
```

Every private key is encrypted with AES-256. OpenSSL asks for the passphrases
on the terminal; to run without prompts, put them in environment variables —
the script passes them to OpenSSL by name (`-passin env:PKI_CA_PASS`), so they
never appear on a command line:

```bash
export PKI_CA_PASS=...  PKI_USER_PASS=...
```

The PKI is created in `./pki` (set `PKI_DIR` to put it elsewhere). It holds
private keys, so `.gitignore` keeps it out of the repository.

## Checks

```bash
bash tests/test_pki.sh                # 75 checks, passphrases from variables
expect tests/test_interactive.exp     # 8 checks, passphrases typed at prompts
```

`test_pki.sh` builds a throw-away PKI and takes it through its whole life —
the CA, issuing, signing, a forged file, an impostor's certificate, revocation,
re-issue — checking every requirement against what OpenSSL reports about the
keys and certificates. `test_interactive.exp` runs the script in a
pseudo-terminal and types the passphrases, as a person would.

## Files

| File | Contents |
| --- | --- |
| `pki.sh` | the PKI: init, issue, revoke, sign, verify, list, show |
| `openssl.cnf` | the CA's policy and the certificate profiles (`v3_ca`, `v3_user`) |
| `tests/test_pki.sh` | the full life of a PKI, checked step by step |
| `tests/test_interactive.exp` | the same commands with passphrases typed at the prompt |
| `report.html` | the report, ready to be printed to PDF |

## What verification checks

`pki.sh verify` trusts nothing that came with the signature until the CA vouches
for it:

1. the certificate attached to the signature: who claims to have signed;
2. that certificate against the CA and the CRL — signed by the CA, in date,
   not revoked (`openssl verify -crl_check`);
3. that its key usage allows signing;
4. the digest sealed inside the signature, recovered with the public key,
   against the digest of the file as it is now;
5. OpenSSL's own check, `openssl dgst -verify`.

The file is accepted only if all five hold. After a revocation the signature is
still mathematically correct — step 5 still says `Verified OK` — but step 2
rejects the certificate, and with it the signature.

## A note on stdin

`pki.sh` runs OpenSSL with stdin from `/dev/null`. OpenSSL 3 opens a console
session even when `-passin` supplies the passphrase, and when stdin is a socket
— `ssh` without a terminal, CI runners, process supervisors — `tcgetattr` fails
with `EOPNOTSUPP`, which OpenSSL treats as fatal: no encrypted key can be read.
None of the commands read stdin, and prompts are unaffected, because OpenSSL
asks on `/dev/tty`. `test_pki.sh` runs issuing and signing with a socket as
stdin; without the redirection both checks fail.
