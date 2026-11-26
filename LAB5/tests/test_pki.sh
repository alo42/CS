#!/usr/bin/env bash
#
# Checks for Laboratory Work No. 5.
#
# Run from the LAB5 directory with:  bash tests/test_pki.sh
#
# Builds a throw-away PKI in a temporary directory and takes it through its
# whole life: the CA, issuing, signing, tampering, an impostor, revocation
# and re-issue.  Every requirement of the assignment is checked against what
# OpenSSL itself reports about the keys and certificates, never against the
# script's own output.

set -uo pipefail

LAB_DIR=$(cd "$(dirname "$0")/.." && pwd)
PKI=$LAB_DIR/pki.sh
OPENSSL=${OPENSSL:-openssl}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export PKI_DIR=$WORK/pki
export PKI_CA_PASS=test-ca-passphrase
export PKI_USER_PASS=test-user-passphrase
unset PKI_USER_BITS

CA_KEY=$PKI_DIR/ca/private/ca.key
CA_CRT=$PKI_DIR/ca/ca.crt
CA_CRL=$PKI_DIR/ca/crl/ca.crl
DAY=86400

passed=0
failed=0
ok()      { passed=$((passed + 1)); printf '  ok    %s\n' "$1"; }
bad()     { failed=$((failed + 1)); printf '  FAIL  %s\n' "$1"; }
section() { printf '\n%s\n' "$1"; }

# check DESCRIPTION COMMAND...       passes when the command succeeds
# check_fails DESCRIPTION COMMAND... passes when the command fails
# (stdin is /dev/null throughout - see the comment on run() in pki.sh)
check()       { local d=$1; shift; if "$@" </dev/null >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
check_fails() { local d=$1; shift; if "$@" </dev/null >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }

pki() { "$PKI" "$@" </dev/null; }

# --- facts about keys and certificates, as OpenSSL reports them -----------

key_bits() {          # key_bits KEY PASSPHRASE_VARIABLE
    "$OPENSSL" pkey -in "$1" -passin "env:$2" -noout -text </dev/null 2>/dev/null |
        sed -n '1s/.*(\([0-9]*\) bit.*/\1/p'
}
is_encrypted()      { [ "$(head -1 "$1")" = "-----BEGIN ENCRYPTED PRIVATE KEY-----" ]; }
mode_of()           { ls -ld "$1" | cut -c1-10; }
cert_bits()         { "$OPENSSL" x509 -in "$1" -noout -text | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p'; }
serial_of()         { "$OPENSSL" x509 -in "$1" -noout -serial | cut -d= -f2; }
# -checkend N succeeds when the certificate is still valid N seconds from now
valid_for_days()    { "$OPENSSL" x509 -in "$2" -noout -checkend $(( $1 * DAY )); }
expires_by_day()    { ! "$OPENSSL" x509 -in "$2" -noout -checkend $(( $1 * DAY )); }
ext_has()           { "$OPENSSL" x509 -in "$1" -noout -ext "$2" 2>/dev/null | grep -q "$3"; }
self_signed()       { [ "$("$OPENSSL" x509 -in "$1" -noout -subject)" = \
                        "subject=$("$OPENSSL" x509 -in "$1" -noout -issuer | cut -d= -f2-)" ]; }
chain_ok()          { "$OPENSSL" verify -CAfile "$CA_CRT" -crl_check -CRLfile "$CA_CRL" "$1"; }
crl_lists()         { "$OPENSSL" crl -in "$CA_CRL" -noout -text | grep -q "Serial Number: $1"; }
output_of()         { "$PKI" "$@" </dev/null 2>&1; }
# Run a command with one end of a socket pair as its stdin - what a program
# gets under ssh without a terminal, in CI runners and under supervisors.
with_socket_stdin() {
    python3 -c 'import socket, subprocess, sys
a, b = socket.socketpair()
sys.exit(subprocess.call(sys.argv[1:], stdin=a))' "$@"
}
equals()            { [ "$1" = "$2" ]; }
# contains TEXT PATTERN - the text is an argument, because check() gives every
# command /dev/null as stdin (a here-string would be silently replaced)
contains()          { printf '%s\n' "$1" | grep -q -- "$2"; }
differs()           { [ "$1" != "$2" ]; }


section "The certification authority"
check "init creates the CA"                          pki init
check "CA private key exists"                        test -f "$CA_KEY"
check "CA private key is encrypted"                  is_encrypted "$CA_KEY"
check "CA private key is readable by its owner only" equals "$(mode_of "$CA_KEY")" "-rw-------"
check "CA private key directory is closed to others" equals "$(mode_of "$PKI_DIR/ca/private")" "drwx------"
check "CA key is RSA 4096 bits"                      equals "$(key_bits "$CA_KEY" PKI_CA_PASS)" 4096
check "CA certificate carries the 4096-bit key"      equals "$(cert_bits "$CA_CRT")" 4096
check "CA certificate is self-signed"                self_signed "$CA_CRT"
check "CA certificate verifies against itself"       "$OPENSSL" verify -CAfile "$CA_CRT" "$CA_CRT"
check "CA certificate is still valid in 3649 days"   valid_for_days 3649 "$CA_CRT"
check "CA certificate has expired after 3651 days"   expires_by_day 3651 "$CA_CRT"
check "CA certificate says CA:TRUE"                  ext_has "$CA_CRT" basicConstraints "CA:TRUE"
check "CA certificate may sign certificates"         ext_has "$CA_CRT" keyUsage "Certificate Sign"
check "CA certificate may sign CRLs"                 ext_has "$CA_CRT" keyUsage "CRL Sign"
check "an empty CRL is published, signed by the CA"  "$OPENSSL" crl -in "$CA_CRL" -CAfile "$CA_CRT" -noout
check_fails "init refuses to replace an existing CA" pki init


section "Issuing certificates"
ALICE=$PKI_DIR/users/alice
check "alice is issued a key and a certificate"      pki issue alice
check "alice's key is encrypted"                     is_encrypted "$ALICE/alice.key"
check "alice's key is readable by her only"          equals "$(mode_of "$ALICE/alice.key")" "-rw-------"
check "alice's key is RSA 2048 bits"                 equals "$(key_bits "$ALICE/alice.key" PKI_USER_PASS)" 2048
check "alice's certificate is signed by the CA"      chain_ok "$ALICE/alice.crt"
check "alice's certificate is valid in 364 days"     valid_for_days 364 "$ALICE/alice.crt"
check "alice's certificate has expired after 366"    expires_by_day 366 "$ALICE/alice.crt"
check "alice's certificate says CA:FALSE"            ext_has "$ALICE/alice.crt" basicConstraints "CA:FALSE"
check "alice's key may sign documents"               ext_has "$ALICE/alice.crt" keyUsage "Digital Signature"
check "alice's certificate is not self-signed"       test "$(self_signed "$ALICE/alice.crt"; echo $?)" != 0
check_fails "alice cannot hold two valid certificates" pki issue alice
check "bob is issued a key and a certificate"        pki issue bob
check "a larger key (3072 bits) is accepted"         env PKI_USER_BITS=3072 "$PKI" issue carol
check "...and carol's key really is 3072 bits"       equals "$(key_bits "$PKI_DIR/users/carol/carol.key" PKI_USER_PASS)" 3072
check_fails "a key under 2048 bits is refused"       env PKI_USER_BITS=1024 "$PKI" issue weak
check "...and leaves nothing behind"                 test ! -e "$PKI_DIR/users/weak"
check_fails "a wrong CA passphrase cannot issue"     env PKI_CA_PASS=not-the-passphrase "$PKI" issue mallory
check "...and leaves no half-issued user behind"     test ! -e "$PKI_DIR/users/mallory"
check_fails "a user passphrase under 4 characters is refused" env PKI_USER_PASS=abc "$PKI" issue dave
check_fails "a name with a path in it is refused"    pki issue ../evil
check_fails "an empty name is refused"               pki issue ""
check_fails "the reserved name 'crl' is refused"     pki issue crl


section "Signing and verifying"
DOC=$WORK/contract.txt
printf 'Contract: Alice pays Bob 100 lei.\n' > "$DOC"
check "alice signs the contract"                     pki sign alice "$DOC"
check "the signature is written next to the file"    test -f "$DOC.sig"
check "the signer's certificate travels with it"     test -f "$DOC.signer.pem"
check "a 2048-bit RSA signature is 256 bytes"        equals "$(wc -c < "$DOC.sig" | tr -d ' ')" 256
check "the signature verifies"                       pki verify "$DOC"
check "the verdict names alice as the signer"        contains "$(output_of verify "$DOC")" "signed by alice"

cp "$DOC" "$WORK/tampered.txt"; cp "$DOC.sig" "$WORK/tampered.txt.sig"
cp "$DOC.signer.pem" "$WORK/tampered.txt.signer.pem"
printf 'Contract: Alice pays Bob 900 lei.\n' > "$WORK/tampered.txt"
check_fails "one changed character breaks the signature" pki verify "$WORK/tampered.txt"
check "...and the digest in the signature differs"   contains "$(output_of verify "$WORK/tampered.txt")" "they DIFFER"

BOBDOC=$WORK/note.txt
printf 'Note from Bob.\n' > "$BOBDOC"
check "bob signs his own note"                       pki sign bob "$BOBDOC"
check "bob's signature verifies"                     pki verify "$BOBDOC"
check_fails "bob's signature does not pass as alice's" pki verify "$BOBDOC" "$BOBDOC.sig" "$DOC.signer.pem"

# An impostor makes a key and a certificate of their own, in alice's name,
# signs with it and attaches it: everything is self-consistent except that the
# CA never signed that certificate.
EVE=$WORK/eve.txt
printf 'Contract: Alice pays Eve 100 lei.\n' > "$EVE"
"$OPENSSL" req -x509 -newkey rsa:2048 -noenc -keyout "$WORK/eve.key" -days 365 \
    -subj "/C=MD/O=FAF-242 Cryptography Lab/OU=Users/CN=alice" \
    -out "$EVE.signer.pem" </dev/null >/dev/null 2>&1
"$OPENSSL" dgst -sha256 -sign "$WORK/eve.key" -out "$EVE.sig" "$EVE" </dev/null
check_fails "an impostor's certificate in alice's name is rejected" pki verify "$EVE"
check "...even though the signature itself is mathematically fine" \
    contains "$(output_of verify "$EVE")" "Verified OK"


section "Running without a terminal"
# OpenSSL 3 cannot read an encrypted key when stdin is a socket unless pki.sh
# redirects it (see run() in pki.sh); these two checks fail without that fix.
if command -v python3 >/dev/null 2>&1; then
    check "issuing works with a socket as stdin"     with_socket_stdin "$PKI" issue erin
    check "signing works with a socket as stdin"     with_socket_stdin "$PKI" sign alice "$DOC"
else
    printf '  skip  the socket checks need python3\n'
fi


section "Revocation"
OLD_SERIAL=$(serial_of "$ALICE/alice.crt")
check "alice's certificate is revoked (key compromise)" pki revoke alice keyCompromise
check "the CRL lists alice's serial number"          crl_lists "$OLD_SERIAL"
check "the CRL gives the reason"                     contains "$("$OPENSSL" crl -in "$CA_CRL" -noout -text)" "Key Compromise"
check "the new CRL is signed by the CA"              "$OPENSSL" crl -in "$CA_CRL" -CAfile "$CA_CRT" -noout
check "alice's key and certificate are archived"     test -f "$ALICE/revoked-$OLD_SERIAL/alice.crt"
check_fails "alice's old signature no longer verifies" pki verify "$DOC"
check "...and the reason given is the revocation"    contains "$(output_of verify "$DOC")" "certificate revoked"
check_fails "alice can no longer sign"               pki sign alice "$DOC"
check "bob is not affected"                          pki verify "$BOBDOC"
check_fails "revoking a user with no certificate fails" pki revoke nobody
check_fails "an unknown revocation reason is refused" pki revoke bob because
check_fails "revoking alice twice fails"             pki revoke alice


section "Re-issue after revocation"
check "alice can be issued a new certificate"        pki issue alice
NEW_SERIAL=$(serial_of "$ALICE/alice.crt")
check "...with a new serial number"                  differs "$NEW_SERIAL" "$OLD_SERIAL"
check "...that is not on the CRL"                    chain_ok "$ALICE/alice.crt"
check "alice signs again"                            pki sign alice "$DOC"
check "the new signature verifies"                   pki verify "$DOC"


section "Listing and inspection"
LIST=$(output_of list)
check "the list shows the revoked certificate"       contains "$LIST" "$OLD_SERIAL *REVOKED"
check "the list shows the new one as valid"          contains "$LIST" "$NEW_SERIAL *valid"
check "show ca works"                                pki show ca
check "show crl works"                               pki show crl
check "show <user> works"                            pki show bob


printf '\n%d passed, %d failed\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
