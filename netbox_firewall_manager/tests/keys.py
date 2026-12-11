"""
SSH private keys for tests, generated when the tests run: no key is stored
in the repository.

OpenSSH keys with a passphrase cannot be written by the cryptography package
without bcrypt; the plugin reads only the unencrypted header of such keys,
so the tests build that header around random bytes in place of the
encrypted part.
"""

import base64
import hashlib
import os
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

__all__ = (
    'encrypted_pkcs8_key',
    'encrypted_rsa_pem_key',
    'fingerprint_of',
    'openssh_key',
    'public_blob',
    'rsa_key',
    'unencrypted_openssh_key',
)


def _string(value):
    return struct.pack('>I', len(value)) + value


def _armor(label, data):
    body = base64.b64encode(data).decode()
    lines = [body[i:i + 70] for i in range(0, len(body), 70)]
    return f'-----BEGIN {label}-----\n' + '\n'.join(lines) + f'\n-----END {label}-----\n'


def public_blob(key):
    """
    The public key blob (SSH wire format) of a cryptography private key.
    """
    line = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    return base64.b64decode(line.split()[1])


def fingerprint_of(blob):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


def openssh_key(blob, cipher=b'aes256-ctr', count=1):
    """
    An OpenSSH private key file with the public key `blob` and a random
    "encrypted" part.
    """
    kdf, kdf_options = (b'bcrypt', _string(os.urandom(16)) + struct.pack('>I', 16)) if cipher != b'none' else (
        b'none', b''
    )
    data = (
        b'openssh-key-v1\x00'
        + _string(cipher)
        + _string(kdf)
        + _string(kdf_options)
        + struct.pack('>I', count)
        + _string(blob) * count
        + _string(os.urandom(160))
    )
    return _armor('OPENSSH PRIVATE KEY', data)


def unencrypted_openssh_key():
    key = ed25519.Ed25519PrivateKey.generate()
    text = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
    ).decode()
    return text, public_blob(key)


def rsa_key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def encrypted_rsa_pem_key(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.BestAvailableEncryption(b'test passphrase'),
    ).decode()


def encrypted_pkcs8_key():
    key = ed25519.Ed25519PrivateKey.generate()
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b'test passphrase'),
    ).decode()
