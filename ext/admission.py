"""LAB reference: supplemental certificate admission after verified TLS.
Not standalone authentication. Never expose the authorizer directly.
"""
from datetime import datetime, timezone
from urllib.parse import unquote_to_bytes
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

EXPECTED_SAN = 'mtls.prod.connectors.openai.com'

def admit(escaped_pem: str, trusted_intermediate: x509.Certificate, now=None) -> bool:
    """Requires Nginx successful mTLS and trusted local IPC. No certificate logs."""
    try:
        if not isinstance(escaped_pem, str) or not 1 <= len(escaped_pem) <= 16384:
            return False
        raw = unquote_to_bytes(escaped_pem)
        if raw.count(b'-----BEGIN CERTIFICATE-----') != 1 or raw.count(b'-----END CERTIFICATE-----') != 1:
            return False
        leaf = x509.load_pem_x509_certificate(raw)
        leaf.verify_directly_issued_by(trusted_intermediate)
        now = datetime.now(timezone.utc) if now is None else now
        if not leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc:
            return False
        if not trusted_intermediate.not_valid_before_utc <= now < trusted_intermediate.not_valid_after_utc:
            return False
        if not trusted_intermediate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            return False
        if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            return False
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        return ExtendedKeyUsageOID.CLIENT_AUTH in eku and EXPECTED_SAN in sans
    except (ValueError, TypeError, x509.ExtensionNotFound, x509.DuplicateExtension, InvalidSignature, UnsupportedAlgorithm):
        return False
