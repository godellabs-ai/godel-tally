#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tally_host="${TALLY_URL:-https://localhost}"
tally_host="${tally_host#https://}"
tally_host="${tally_host%%:*}"
case "$tally_host" in ''|*[!A-Za-z0-9.-]*) echo "Invalid TALLY_URL hostname" >&2; exit 1 ;; esac

key_matches() {
    local cert_pub key_pub
    cert_pub="$(openssl x509 -in "$1" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256)" || return 1
    key_pub="$(openssl pkey -in "$2" -passin pass: -pubout -outform DER 2>/dev/null | openssl dgst -sha256)" || return 1
    [ "$cert_pub" = "$key_pub" ]
}

if [ -n "${TALLY_TLS_CERT_FILE:-}" ] || [ -n "${TALLY_TLS_KEY_FILE:-}" ]; then
    [ -f "${TALLY_TLS_CERT_FILE:-}" ] && [ -r "${TALLY_TLS_CERT_FILE:-}" ] \
        && [ -f "${TALLY_TLS_KEY_FILE:-}" ] && [ -r "${TALLY_TLS_KEY_FILE:-}" ] \
        || { echo "TALLY_TLS_CERT_FILE and TALLY_TLS_KEY_FILE must both be readable" >&2; exit 1; }
    key_matches "$TALLY_TLS_CERT_FILE" "$TALLY_TLS_KEY_FILE" || { echo "Tally certificate and key do not match" >&2; exit 1; }
    bash "$repo_dir/scripts/check-tls-host.sh" "$TALLY_TLS_CERT_FILE" "$tally_host" || { echo "Tally certificate does not cover $tally_host" >&2; exit 1; }
    openssl x509 -in "$TALLY_TLS_CERT_FILE" -noout -checkend 0 >/dev/null 2>&1 || { echo "Tally certificate has expired" >&2; exit 1; }
    echo "Using the supplied Tally TLS certificate: $TALLY_TLS_CERT_FILE"
    exit 0
fi

tls_dir="${TALLY_TLS_DIR:-$repo_dir/.local/tls}"
mkdir -p "$tls_dir"

# macOS and iOS (and the CLI that uses the platform verifier there) reject server
# certificates that are valid for more than 398 days, so Tally issues 397-day ones
# and replaces them before they run out. The marker in the subject tells a
# certificate Tally made from one the operator placed here.
leaf_days=397
max_leaf_days=398
renew_before_days=30
generated_marker="Godel Tally local certificate"

# "Nov  6 10:00:00 2026 GMT" (OpenSSL / LibreSSL) to epoch seconds; GNU date first, then BSD date.
to_epoch() {
    date -u -d "$1" +%s 2>/dev/null || date -u -j -f '%b %e %H:%M:%S %Y %Z' "$1" +%s 2>/dev/null
}
cert_date() { openssl x509 -in "$1" -noout "$2" 2>/dev/null | sed 's/^[^=]*=//'; }
# A self-signed certificate valid for longer than 398 days (older Tally versions issued 10-year ones).
overlong_self_signed() {
    local start end issuer subject
    start="$(to_epoch "$(cert_date "$1" -startdate)")" || return 1
    end="$(to_epoch "$(cert_date "$1" -enddate)")" || return 1
    [ "$((end - start))" -gt "$((max_leaf_days * 86400))" ] || return 1
    issuer="$(openssl x509 -in "$1" -noout -issuer 2>/dev/null | sed 's/^[^=]*=//')"
    subject="$(openssl x509 -in "$1" -noout -subject 2>/dev/null | sed 's/^[^=]*=//')"
    [ -n "$issuer" ] && [ "$issuer" = "$subject" ]
}
generated_by_tally() { openssl x509 -in "$1" -noout -subject 2>/dev/null | grep -q "$generated_marker"; }

renew_reason=""
certificate_valid() {
    [ -s "$tls_dir/tally.crt" ] && [ -s "$tls_dir/tally.key" ] || return 1
    # Browser exceptions are tied to the certificate fingerprint. Reuse any
    # valid pair, regardless of how it was issued, until it actually expires.
    openssl x509 -in "$tls_dir/tally.crt" -noout -checkend 0 >/dev/null 2>&1 || return 1
    key_matches "$tls_dir/tally.crt" "$tls_dir/tally.key" || return 1
    bash "$repo_dir/scripts/check-tls-host.sh" "$tls_dir/tally.crt" "$tally_host" >/dev/null 2>&1 || return 1
    if overlong_self_signed "$tls_dir/tally.crt"; then
        renew_reason="the previous certificate was valid for more than $max_leaf_days days, which macOS and the Tally command line reject"
        return 1
    fi
    if generated_by_tally "$tls_dir/tally.crt" \
        && ! openssl x509 -in "$tls_dir/tally.crt" -noout -checkend "$((renew_before_days * 86400))" >/dev/null 2>&1; then
        renew_reason="the previous certificate expires within $renew_before_days days"
        return 1
    fi
}

if ! certificate_valid; then
    command -v openssl >/dev/null || { echo "openssl is required for a development certificate" >&2; exit 1; }
    # Validate both files before replacing them. Write into the existing files:
    # Preserve existing certificate paths when renewing local TLS.
    staging="$(mktemp -d "$tls_dir/.generate.XXXXXX")"
    trap 'rm -rf "$staging"' EXIT
    alt_name="DNS:localhost,IP:127.0.0.1,IP:::1"
    case "$tally_host" in
        localhost|127.0.0.1) ;;
        *[!0-9.]*) alt_name="$alt_name,DNS:$tally_host" ;;
        *) alt_name="$alt_name,IP:$tally_host" ;;
    esac
    (umask 077; openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days "$leaf_days" \
        -subj "/CN=$tally_host/O=$generated_marker" -addext "subjectAltName=$alt_name" \
        -addext "basicConstraints=critical,CA:FALSE" \
        -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
        -addext "extendedKeyUsage=serverAuth" \
        -keyout "$staging/tally.key" -out "$staging/tally.crt" >/dev/null 2>&1)
    key_matches "$staging/tally.crt" "$staging/tally.key"
    (umask 077; cat "$staging/tally.key" > "$tls_dir/tally.key"; cat "$staging/tally.crt" > "$tls_dir/tally.crt")
    chmod 600 "$tls_dir/tally.key"
    chmod 644 "$tls_dir/tally.crt"
    echo "Created Tally's local browser certificate in $tls_dir."
    echo "It is valid for $leaf_days days and is renewed automatically each time Tally starts."
    if [ -n "$renew_reason" ]; then
        echo "It replaced the previous certificate because $renew_reason."
        echo "Your browser will ask you to accept the new certificate once."
    fi
fi

echo "Your browser will show a certificate warning because this certificate was created on your computer."
echo "Check that you opened your Tally address before accepting the warning."
