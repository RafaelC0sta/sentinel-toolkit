"""T2 - TLS and service auditor for the web interfaces of the Phase 1 platforms."""

import http.client
import re
import socket
import ssl
import time

EXPIRY_WARNING_DAYS = 30
VERSIONS = {
    "TLSv1": ssl.TLSVersion.TLSv1,
    "TLSv1_1": ssl.TLSVersion.TLSv1_1,
    "TLSv1_2": ssl.TLSVersion.TLSv1_2,
    "TLSv1_3": ssl.TLSVersion.TLSv1_3,
}
OBSOLETE = ("TLSv1", "TLSv1_1")
MODERN = ("TLSv1_2", "TLSv1_3")
# OpenSSL verification codes (see "man openssl-verify")
CODE_EXPIRED = 10
CODE_SELF_SIGNED = 18
CODE_SELF_SIGNED_IN_CHAIN = 19
CODE_HOSTNAME_MISMATCH = 62
CODE_IP_MISMATCH = 64


def probe_tls_version(host, port, version, timeout=5.0):
    """Try a handshake using only one TLS version.

    version is a key of VERSIONS. Return:
    - 'accepted' if the handshake succeeds;
    - 'rejected' if the server refuses that version;
    - 'untestable' if this client cannot offer that version (local OpenSSL
      policy), so the result says nothing about the server;
    - 'error' if the server cannot be reached.
    The certificate is not verified in this test.
    Hint: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT) with minimum_version and
    maximum_version set to the same version; for TLSv1/TLSv1_1 also call
    set_ciphers("DEFAULT:@SECLEVEL=0"). If OpenSSL refuses to configure or
    offer the version, the error mentions NO_PROTOCOLS_AVAILABLE.
    """
    raise NotImplementedError("TODO: probe_tls_version")


def check_tls_versions(host, port, timeout=5.0):
    """Return {version: result of probe_tls_version} for every key of VERSIONS."""
    raise NotImplementedError("TODO: check_tls_versions")


def _name_field(name, field="commonName"):
    """Extract one field (e.g. commonName) from a getpeercert() subject/issuer."""
    for rdn in name:
        for key, value in rdn:
            if key == field:
                return value
    return None


def check_certificate(host, port, cafile=None, timeout=5.0, now=None):
    """Verify the server certificate and return its details.

    cafile is the internal CA certificate (PEM); None uses the system CAs.
    Return a dictionary with:
    - 'trusted': True if the chain is valid for cafile;
    - 'self_signed': True if verification failed because of a self-signed
      certificate;
    - 'hostname_match': True/False, or None if it could not be checked;
    - 'error': verification message, or None;
    - 'subject', 'issuer': common names, or None;
    - 'not_after': expiry date as text, or None;
    - 'days_left': whole days until expiry (negative if expired), or None.
    Details are only available when the chain is trusted (with or without a
    host name match). Raise OSError if the server cannot be reached.
    Hint: use ssl.create_default_context(cafile=cafile) and catch
    ssl.SSLCertVerificationError; exc.verify_code tells why it failed (see the
    CODE_* constants). When only the host name fails, connect again with
    check_hostname = False to read the details with getpeercert().
    """
    raise NotImplementedError("TODO: check_certificate")


def get_server_header(host, port, timeout=5.0):
    """Send 'GET /' over HTTPS and return the Server header, or None if absent.

    The certificate is not verified (this check is only about the header).
    Raise OSError if the server cannot be reached.
    """
    raise NotImplementedError("TODO: get_server_header")


def discloses_version(server_header):
    """Return True if the Server header contains a version number.

    'Apache/2.4.58 (Ubuntu)' -> True; 'Apache' -> False; None -> False.
    """
    raise NotImplementedError("TODO: discloses_version")


def evaluate(versions, cert, server_header):
    """Turn the raw results into a list of checks.

    versions: result of check_tls_versions; cert: result of check_certificate;
    server_header: result of get_server_header.
    Return a list of dictionaries {'check', 'status', 'detail'}, in this order:
    'TLSv1', 'TLSv1_1', 'modern_tls', 'certificate_trusted', 'hostname_match',
    'certificate_expiry', 'server_header'. status is 'PASS', 'FAIL' or
    'INCONCLUSIVE'. Rules:
    - TLSv1 / TLSv1_1: accepted -> FAIL; rejected -> PASS; otherwise INCONCLUSIVE;
    - modern_tls: PASS if TLSv1_2 or TLSv1_3 is accepted, otherwise FAIL;
    - certificate_trusted: PASS if trusted, otherwise FAIL;
    - hostname_match: True -> PASS; False -> FAIL; None -> INCONCLUSIVE;
    - certificate_expiry: days_left None -> INCONCLUSIVE; below 0 -> FAIL;
      below EXPIRY_WARNING_DAYS -> FAIL; otherwise PASS;
    - server_header: FAIL if it discloses a version, otherwise PASS.
    """
    raise NotImplementedError("TODO: evaluate")


def audit(host, port=443, cafile=None, timeout=5.0):
    """Run every check against host:port and return the list from evaluate().

    Raise OSError if the server cannot be reached.
    """
    raise NotImplementedError("TODO: audit")
