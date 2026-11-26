#!/usr/bin/env bash
#
# Laboratory Work No. 5 - an internal Public Key Infrastructure on OpenSSL.
#
#   ./pki.sh init                        create the CA: an RSA-4096 key and a
#                                        self-signed certificate valid 3650
#                                        days, plus an empty revocation list
#   ./pki.sh issue  <user>               an RSA-2048 key and a certificate
#                                        signed by the CA, valid 365 days
#   ./pki.sh revoke <user> [reason]      revoke the user's certificate and
#                                        publish a new revocation list
#   ./pki.sh sign   <user> <file>        sign a file with the user's key
#   ./pki.sh verify <file> [sig] [cert]  check the signer's certificate,
#                                        then the signature
#   ./pki.sh list                        every certificate the CA issued
#   ./pki.sh show   ca | crl | <user>    print a certificate or the CRL
#
# Environment:
#   PKI_DIR        where the PKI lives (default: ./pki next to this script)
#   PKI_CA_PASS    passphrase of the CA key       } when unset, OpenSSL
#   PKI_USER_PASS  passphrase of the user's key   } asks on the terminal
#   PKI_USER_BITS  size of new user keys (default 2048, never less)
#   OPENSSL        the openssl binary to use (OpenSSL 3 is required)

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
OPENSSL=${OPENSSL:-openssl}

CA_KEY_BITS=4096
CA_DAYS=3650
MIN_USER_KEY_BITS=2048
USER_KEY_BITS=${PKI_USER_BITS:-$MIN_USER_KEY_BITS}
USER_DAYS=365
CRL_DAYS=30
DIGEST=sha256
KEY_CIPHER=aes-256-cbc

SUBJECT_BASE="/C=MD/O=FAF-242 Cryptography Lab"
CA_SUBJECT="$SUBJECT_BASE/OU=Certification Authority/CN=FAF-242 Lab Root CA"
USER_OU="Users"

REVOCATION_REASONS="unspecified keyCompromise CACompromise affiliationChanged
superseded cessationOfOperation certificateHold"

# Passphrases are handed to OpenSSL by the *name* of the environment variable
# ("env:PKI_CA_PASS"), so they never appear on a command line.  When a
# variable is unset the array stays empty and OpenSSL prompts instead.
# Expanding as ${a[@]+"${a[@]}"} keeps an empty array safe under set -u in
# bash 3.2, the version macOS ships.
CA_PASS_IN=();   CA_PASS_OUT=()
USER_PASS_IN=(); USER_PASS_OUT=()
if [ -n "${PKI_CA_PASS:-}" ]; then
    CA_PASS_IN=(-passin env:PKI_CA_PASS);   CA_PASS_OUT=(-pass env:PKI_CA_PASS)
fi
if [ -n "${PKI_USER_PASS:-}" ]; then
    USER_PASS_IN=(-passin env:PKI_USER_PASS); USER_PASS_OUT=(-pass env:PKI_USER_PASS)
fi


# The public key extracted during "verify"; global so that the EXIT trap can
# still see it once cmd_verify has returned.
PUBKEY_TMP=""
trap 'rm -f "${PUBKEY_TMP:-}"' EXIT


# ------------------------------------------------------------------ helpers

die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }

# A command as it should read on screen: the PKI directory and the path of
# the openssl binary are dropped, and arguments containing spaces are quoted.
show_cmd() {
    local out="" arg prefix="$PKI_DIR/"
    for arg in "$@"; do
        arg=${arg#"$prefix"}
        [ "$arg" = "$OPENSSL" ] && arg=openssl
        case $arg in *" "*) arg="\"$arg\"" ;; esac
        out="$out $arg"
    done
    printf '    $%s\n' "$out"
}

# Print a command, then run it.
#
# OpenSSL never reads stdin here (every input is a file), so stdin is
# /dev/null.  This matters: OpenSSL 3 opens a console session even when
# -passin supplies the passphrase, and when stdin is a socket (ssh without a
# tty, CI runners, process supervisors) tcgetattr fails with EOPNOTSUPP,
# which OpenSSL treats as fatal - the key cannot be read at all.  Prompts
# still work: OpenSSL asks on /dev/tty, not on stdin.
run() { show_cmd "$@"; "$@" </dev/null; }

# "openssl ca" resolves the relative paths of openssl.cnf against the current
# directory, so it always runs from inside the PKI.
openssl_ca() {
    (cd "$PKI_DIR" && run "$OPENSSL" ca -config openssl.cnf "$@")
}

require_openssl() {
    local version
    version=$("$OPENSSL" version 2>/dev/null) ||
        die "cannot run '$OPENSSL'; set OPENSSL to the path of OpenSSL 3"
    case $version in
        "OpenSSL 3."*) ;;
        *) die "OpenSSL 3 is required, '$OPENSSL' is: $version
       (on macOS /usr/bin/openssl is LibreSSL; install OpenSSL 3 and set
       OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl)" ;;
    esac
}

resolve_pki_dir() {
    PKI_DIR=${PKI_DIR:-$SCRIPT_DIR/pki}
    mkdir -p "$PKI_DIR"
    PKI_DIR=$(cd "$PKI_DIR" && pwd)
    CNF=$PKI_DIR/openssl.cnf
    CA_DIR=$PKI_DIR/ca
    CA_KEY=$CA_DIR/private/ca.key
    CA_CRT=$CA_DIR/ca.crt
    CA_CRL=$CA_DIR/crl/ca.crl
    USERS_DIR=$PKI_DIR/users
}

require_ca() {
    [ -f "$CA_CRT" ] || die "no CA in $PKI_DIR - run '$0 init' first"
}

validate_name() {
    local re='^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
    [ -n "${1:-}" ] || die "a user name is required"
    [[ $1 =~ $re ]] ||
        die "'$1' is not a valid user name: use up to 64 letters, digits, '.', '_' or '-', starting with a letter or digit"
    case $1 in
        ca|crl) die "'$1' is reserved" ;;
    esac
}

passphrase_length_ok() {
    local name=$1 value=${!1:-}
    if [ -n "$value" ] && [ ${#value} -lt 4 ]; then
        die "$name must be at least 4 characters long"
    fi
}

# Days since 1970-01-01 of a calendar date (H. Hinnant's days_from_civil), so
# that validity periods can be measured without relying on GNU or BSD date.
civil_days() {
    local y=$1 m=$((10#$2)) d=$((10#$3))
    if [ "$m" -le 2 ]; then y=$((y - 1)); fi
    local era=$(( (y >= 0 ? y : y - 399) / 400 ))
    local yoe=$(( y - era * 400 ))
    local doy=$(( (153 * ((m + 9) % 12) + 2) / 5 + d - 1 ))
    local doe=$(( yoe * 365 + yoe / 4 - yoe / 100 + doy ))
    echo $(( era * 146097 + doe - 719468 ))
}

# Number of days between notBefore and notAfter of a certificate.
validity_days() {
    local start end
    start=$("$OPENSSL" x509 -in "$1" -noout -startdate -dateopt iso_8601)
    end=$("$OPENSSL" x509 -in "$1" -noout -enddate -dateopt iso_8601)
    start=${start#*=}; end=${end#*=}       # "2026-11-26 10:00:00Z"
    echo $(( $(civil_days "${end:0:4}" "${end:5:2}" "${end:8:2}") -
             $(civil_days "${start:0:4}" "${start:5:2}" "${start:8:2}") ))
}

key_bits_of_cert() {
    "$OPENSSL" x509 -in "$1" -noout -text |
        sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p'
}

serial_of() {
    local serial
    serial=$("$OPENSSL" x509 -in "$1" -noout -serial)
    echo "${serial#serial=}"
}

common_name_of() {
    local subject
    subject=$("$OPENSSL" x509 -in "$1" -noout -subject -nameopt multiline)
    echo "$subject" | sed -n 's/^ *commonName *= *//p'
}

describe_cert() {
    local crt=$1
    "$OPENSSL" x509 -in "$crt" -noout -subject -issuer -serial \
        -startdate -enddate | sed 's/^/    /'
    note "validity: $(validity_days "$crt") days"
    note "key: RSA $(key_bits_of_cert "$crt") bits"
    "$OPENSSL" x509 -in "$crt" -noout -ext basicConstraints,keyUsage |
        sed 's/^/    /'
    "$OPENSSL" x509 -in "$crt" -noout -fingerprint -sha256 | sed 's/^/    /'
}

describe_crl() {
    "$OPENSSL" crl -in "$CA_CRL" -noout -text |
        awk '/Signature Value/ { exit } { print "    " $0 }'
}

gencrl() {
    openssl_ca -gencrl -crldays "$CRL_DAYS" -out "$CA_CRL" \
        ${CA_PASS_IN[@]+"${CA_PASS_IN[@]}"}
}


# ----------------------------------------------------------------- commands

cmd_init() {
    [ -f "$CA_CRT" ] && die "a CA already exists in $PKI_DIR; delete that directory to start over"
    passphrase_length_ok PKI_CA_PASS

    mkdir -p "$CA_DIR/private" "$CA_DIR/newcerts" "$CA_DIR/crl" "$USERS_DIR"
    chmod 700 "$CA_DIR/private"
    cp "$SCRIPT_DIR/openssl.cnf" "$CNF"
    : > "$CA_DIR/index.txt"
    echo 1000 > "$CA_DIR/serial"
    echo 1000 > "$CA_DIR/crlnumber"

    step "1/3  CA private key: RSA $CA_KEY_BITS bits, encrypted with $KEY_CIPHER"
    run "$OPENSSL" genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:$CA_KEY_BITS \
        -$KEY_CIPHER ${CA_PASS_OUT[@]+"${CA_PASS_OUT[@]}"} -out "$CA_KEY"
    chmod 600 "$CA_KEY"

    step "2/3  self-signed CA certificate, valid $CA_DAYS days"
    run "$OPENSSL" req -config "$CNF" -new -x509 -key "$CA_KEY" \
        ${CA_PASS_IN[@]+"${CA_PASS_IN[@]}"} -$DIGEST -days $CA_DAYS \
        -extensions v3_ca -subj "$CA_SUBJECT" -out "$CA_CRT"

    step "3/3  certificate revocation list (empty for now), valid $CRL_DAYS days"
    gencrl

    local shown=$PKI_DIR here="$PWD/"
    case $PKI_DIR in "$here"*) shown="./${PKI_DIR#"$here"}" ;; esac
    step "CA ready in $shown"
    describe_cert "$CA_CRT"
}

cmd_issue() {
    local name=${1:-}
    validate_name "$name"
    require_ca
    passphrase_length_ok PKI_USER_PASS
    case $USER_KEY_BITS in
        ''|*[!0-9]*) die "PKI_USER_BITS must be a number" ;;
    esac
    [ "$USER_KEY_BITS" -ge "$MIN_USER_KEY_BITS" ] ||
        die "user keys must have at least $MIN_USER_KEY_BITS bits, $USER_KEY_BITS requested"

    local dir=$USERS_DIR/$name
    local key=$dir/$name.key csr=$dir/$name.csr crt=$dir/$name.crt
    [ -f "$crt" ] &&
        die "$name already holds certificate $(serial_of "$crt"); revoke it before issuing a new one"

    mkdir -p "$dir"
    chmod 700 "$dir"

    step "1/4  $name's private key: RSA $USER_KEY_BITS bits, encrypted with $KEY_CIPHER"
    run "$OPENSSL" genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:$USER_KEY_BITS \
        -$KEY_CIPHER ${USER_PASS_OUT[@]+"${USER_PASS_OUT[@]}"} -out "$key"
    chmod 600 "$key"

    step "2/4  certificate signing request: the public key and the name, signed by $name"
    run "$OPENSSL" req -config "$CNF" -new -key "$key" \
        ${USER_PASS_IN[@]+"${USER_PASS_IN[@]}"} -$DIGEST \
        -subj "$SUBJECT_BASE/OU=$USER_OU/CN=$name" -out "$csr"

    step "3/4  the CA signs the request: certificate valid $USER_DAYS days"
    if ! openssl_ca -batch -notext -extensions v3_user -days $USER_DAYS \
            ${CA_PASS_IN[@]+"${CA_PASS_IN[@]}"} -in "$csr" -out "$crt"; then
        rm -f "$key" "$csr" "$crt"
        rmdir "$dir" 2>/dev/null || true
        die "the CA refused to sign; nothing was issued to $name"
    fi

    step "4/4  check the new certificate against the CA and the CRL"
    show_cmd "$OPENSSL" verify -CAfile "$CA_CRT" -crl_check -CRLfile "$CA_CRL" "$crt"
    (cd "$PKI_DIR" && "$OPENSSL" verify -CAfile ca/ca.crt -crl_check \
        -CRLfile ca/crl/ca.crl "users/$name/$name.crt") | sed 's/^/    /'

    step "issued to $name"
    describe_cert "$crt"
}

cmd_revoke() {
    local name=${1:-} reason=${2:-unspecified}
    validate_name "$name"
    require_ca
    local dir=$USERS_DIR/$name
    local crt=$dir/$name.crt
    [ -f "$crt" ] || die "$name has no valid certificate to revoke"
    case " $(echo $REVOCATION_REASONS) " in
        *" $reason "*) ;;
        *) die "unknown reason '$reason'; use one of: $(echo $REVOCATION_REASONS)" ;;
    esac

    local serial
    serial=$(serial_of "$crt")

    step "1/3  mark certificate $serial ($name) as revoked: $reason"
    openssl_ca -revoke "$crt" -crl_reason "$reason" \
        ${CA_PASS_IN[@]+"${CA_PASS_IN[@]}"}

    step "2/3  publish a new CRL, signed by the CA"
    gencrl

    step "3/3  archive $name's key and certificate"
    local archive=$dir/revoked-$serial
    mkdir -p "$archive"
    mv "$dir/$name.key" "$dir/$name.csr" "$crt" "$archive/"
    local prefix="$PKI_DIR/"
    note "moved to ${archive#"$prefix"}/"

    step "certificate $serial of $name is revoked"
    describe_crl
}

cmd_sign() {
    local name=${1:-} file=${2:-}
    validate_name "$name"
    require_ca
    [ -n "$file" ] || die "usage: $0 sign <user> <file>"
    [ -f "$file" ] || die "no such file: $file"
    local key=$USERS_DIR/$name/$name.key crt=$USERS_DIR/$name/$name.crt
    [ -f "$crt" ] || die "$name has no valid certificate, so cannot sign"
    "$OPENSSL" x509 -in "$crt" -noout -checkend 0 >/dev/null ||
        die "$name's certificate has expired"

    local sig=$file.sig signer=$file.signer.pem

    step "1/3  $DIGEST digest of the file"
    show_cmd "$OPENSSL" dgst -$DIGEST "$file"
    "$OPENSSL" dgst -$DIGEST "$file" | sed 's/^/    /'

    step "2/3  sign the digest with $name's private key (RSA, PKCS#1 v1.5)"
    run "$OPENSSL" dgst -$DIGEST -sign "$key" \
        ${USER_PASS_IN[@]+"${USER_PASS_IN[@]}"} -out "$sig" "$file"
    note "$(wc -c < "$sig" | tr -d ' ') bytes written to $sig"

    step "3/3  attach $name's certificate, so a verifier knows whose key to use"
    cp "$crt" "$signer"
    note "$signer  (serial $(serial_of "$crt"))"
}

cmd_verify() {
    local file=${1:-}
    [ -n "$file" ] || die "usage: $0 verify <file> [signature] [certificate]"
    local sig=${2:-$file.sig} cert=${3:-$file.signer.pem}
    require_ca
    local f
    for f in "$file" "$sig" "$cert"; do
        [ -f "$f" ] || die "no such file: $f"
    done

    PUBKEY_TMP=$(mktemp)
    local pub=$PUBKEY_TMP

    local cert_ok=yes usage_ok=yes digest_ok=yes sig_ok=yes out

    step "1/5  who signed: the certificate that came with the signature"
    "$OPENSSL" x509 -in "$cert" -noout -subject -issuer -serial -startdate \
        -enddate | sed 's/^/    /'

    step "2/5  is the certificate trustworthy? (signed by the CA, in date, not on the CRL)"
    show_cmd "$OPENSSL" verify -CAfile "$CA_CRT" -crl_check -CRLfile "$CA_CRL" "$cert"
    if out=$("$OPENSSL" verify -CAfile "$CA_CRT" -crl_check -CRLfile "$CA_CRL" "$cert" 2>&1); then
        note "$out"
    else
        cert_ok=no
        echo "$out" | sed 's/^/    /'
        note "-> certificate REJECTED"
    fi

    step "3/5  may this key sign documents? (key usage of the certificate)"
    out=$("$OPENSSL" x509 -in "$cert" -noout -ext keyUsage 2>/dev/null || true)
    echo "$out" | sed 's/^/    /'
    case $out in
        *"Digital Signature"*) note "-> yes" ;;
        *) usage_ok=no; note "-> NO: the certificate does not allow signing" ;;
    esac

    step "4/5  what the signature contains: the RSA public-key operation undoes the signing"
    "$OPENSSL" x509 -in "$cert" -noout -pubkey > "$pub"
    local computed recovered
    computed=$("$OPENSSL" dgst -$DIGEST -r "$file" | cut -d' ' -f1)
    recovered=$("$OPENSSL" pkeyutl -verifyrecover -pubin -inkey "$pub" -in "$sig" 2>/dev/null |
        "$OPENSSL" asn1parse -inform DER 2>/dev/null |
        sed -n 's/.*OCTET STRING *\[HEX DUMP\]://p' | tr 'A-F' 'a-f') || true
    note "$DIGEST of the file now:       $computed"
    note "digest found in the signature: ${recovered:-(none - not made with this key)}"
    if [ "$computed" = "$recovered" ]; then
        note "-> they match"
    else
        digest_ok=no
        note "-> they DIFFER"
    fi

    step "5/5  OpenSSL's own signature check, with the public key from the certificate"
    show_cmd "$OPENSSL" dgst -$DIGEST -verify "<public key of ${cert##*/}>" -signature "$sig" "$file"
    if out=$("$OPENSSL" dgst -$DIGEST -verify "$pub" -signature "$sig" "$file" 2>&1); then
        note "$out"
    else
        sig_ok=no
        case $out in
            *"Verification failure"*) note "Verification failure" ;;
            *) note "$(echo "$out" | head -1)" ;;
        esac
    fi

    local signer
    signer=$(common_name_of "$cert")
    printf '\n'
    if [ $cert_ok = yes ] && [ $usage_ok = yes ] && [ $digest_ok = yes ] && [ $sig_ok = yes ]; then
        printf 'RESULT: VALID - %s was signed by %s, and the file is unchanged\n' "$file" "$signer"
        return 0
    fi
    printf 'RESULT: INVALID'
    [ $cert_ok = yes ]   || printf ' - the certificate of %s is not trusted' "$signer"
    [ $usage_ok = yes ]  || printf ' - the key may not sign'
    [ $sig_ok = yes ]    || printf ' - the signature does not match this file and key'
    printf '\n'
    return 1
}

cmd_list() {
    require_ca
    if [ ! -s "$CA_DIR/index.txt" ]; then
        note "the CA has not issued any certificate yet"
        return 0
    fi
    printf '\n    %-6s  %-8s  %-10s  %-28s  %s\n' SERIAL STATUS EXPIRES REVOKED USER
    awk -F'\t' '
        function day(s) { return "20" substr(s, 1, 2) "-" substr(s, 3, 2) "-" substr(s, 5, 2) }
        {
            status = ($1 == "V") ? "valid" : ($1 == "R") ? "REVOKED" : ($1 == "E") ? "expired" : $1
            revoked = ""
            if ($3 != "") {
                split($3, r, ",")
                revoked = day(r[1]) (r[2] != "" ? " " r[2] : "")
            }
            cn = $6; sub(/.*CN=/, "", cn)
            printf "    %-6s  %-8s  %-10s  %-28s  %s\n", $4, status, day($2), revoked, cn
        }' "$CA_DIR/index.txt"
}

cmd_show() {
    local what=${1:-}
    require_ca
    case $what in
        ca)
            step "the root CA certificate"
            describe_cert "$CA_CRT"
            ;;
        crl)
            step "the certificate revocation list"
            "$OPENSSL" crl -in "$CA_CRL" -CAfile "$CA_CRT" -noout 2>&1 | sed 's/^/    /'
            describe_crl
            ;;
        "")
            die "usage: $0 show ca | crl | <user>"
            ;;
        *)
            validate_name "$what"
            local crt=$USERS_DIR/$what/$what.crt
            [ -f "$crt" ] || die "$what has no valid certificate"
            step "certificate of $what"
            describe_cert "$crt"
            ;;
    esac
}

usage() {
    sed -n '3,25p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}


# --------------------------------------------------------------------- main

main() {
    local command=${1:-}
    [ -n "$command" ] || usage 1
    shift
    case $command in
        -h|--help|help) usage 0 ;;
    esac
    require_openssl
    resolve_pki_dir
    case $command in
        init)   cmd_init "$@" ;;
        issue)  cmd_issue "$@" ;;
        revoke) cmd_revoke "$@" ;;
        sign)   cmd_sign "$@" ;;
        verify) cmd_verify "$@" ;;
        list)   cmd_list "$@" ;;
        show)   cmd_show "$@" ;;
        *)      printf 'unknown command: %s\n\n' "$command" >&2; usage 1 ;;
    esac
}

main "$@"
