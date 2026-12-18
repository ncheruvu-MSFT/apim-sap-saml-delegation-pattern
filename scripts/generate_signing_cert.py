"""
Generates a self-signed RSA certificate/key pair used to sign and verify
SAML 2.0 assertions for this pattern's SAML Bearer Assertion Flow.

In production, replace this with a certificate issued/stored in Azure Key
Vault, rotated on a schedule, and loaded by the signer service at runtime
(e.g. via a Key Vault reference or managed identity + Key Vault SDK)
rather than a file on disk.

Usage:
    python generate_signing_cert.py [output_dir]

Produces:
    signing-key.pem   (private key - keep secret, used ONLY by the signer service)
    signing-cert.pem  (public certificate - used by the signer AND the backend
                       service to verify the signature; safe to distribute)
"""
import datetime
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

output_dir = sys.argv[1] if len(sys.argv) > 1 else "."
os.makedirs(output_dir, exist_ok=True)

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

subject = issuer = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, u"saml-assertion-signer.example.internal"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"APIM SAP SAML Delegation Pattern"),
])

cert = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))
    .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
    .add_extension(
        x509.SubjectAlternativeName([x509.DNSName(u"saml-assertion-signer.example.internal")]),
        critical=False,
    )
    .sign(key, hashes.SHA256())
)

key_path = os.path.join(output_dir, "signing-key.pem")
cert_path = os.path.join(output_dir, "signing-cert.pem")

with open(key_path, "wb") as f:
    f.write(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ))

with open(cert_path, "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))

print(f"Wrote private key to:  {key_path}")
print(f"Wrote public cert to:  {cert_path}")
print(f"Certificate subject:   {cert.subject}")
print(f"Certificate serial:    {cert.serial_number}")
print()
print("IMPORTANT: signing-key.pem must be kept secret and mounted only into the")
print("saml-assertion-signer service. signing-cert.pem is distributed to the")
print("backend (SAP/synthetic) service to verify signatures - it is not secret.")
