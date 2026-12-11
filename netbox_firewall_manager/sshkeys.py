"""
Checks of SSH private keys uploaded as access methods.

The key itself is never decrypted here: its passphrase is not known to the
plugin. What can be read without the passphrase is read:

- OpenSSH format (`BEGIN OPENSSH PRIVATE KEY`, the default of ssh-keygen):
  the public key is stored unencrypted in the file, so the key type, size,
  public key and fingerprint are always known, and the cipher tells whether
  the key has a passphrase;
- PEM formats (`BEGIN RSA PRIVATE KEY`, `BEGIN EC PRIVATE KEY`,
  `BEGIN ENCRYPTED PRIVATE KEY`, `BEGIN PRIVATE KEY`): the headers tell
  whether the key has a passphrase; the public key is known only for keys
  without one.
"""

import base64
import binascii
import hashlib
import re
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from django.core.exceptions import ValidationError
from django.utils.translation import gettext_lazy as _

__all__ = (
    'MAX_KEY_LENGTH',
    'MIN_RSA_BITS',
    'SSHKeyInfo',
    'normalize_private_key',
    'parse_private_key',
)

MAX_KEY_LENGTH = 16384
MIN_RSA_BITS = 2048

OPENSSH_MAGIC = b'openssh-key-v1\x00'
PEM_BLOCK = re.compile(
    r'^-----BEGIN (?P<label>[A-Z0-9 ]+)-----\n(?P<body>.*?)\n-----END (?P=label)-----\n?$',
    re.DOTALL,
)
SUPPORTED_KEY_TYPES = {
    'ssh-ed25519': 'ED25519',
    'ssh-rsa': 'RSA',
    'ecdsa-sha2-nistp256': 'ECDSA',
    'ecdsa-sha2-nistp384': 'ECDSA',
    'ecdsa-sha2-nistp521': 'ECDSA',
}
ECDSA_BITS = {
    'ecdsa-sha2-nistp256': 256,
    'ecdsa-sha2-nistp384': 384,
    'ecdsa-sha2-nistp521': 521,
}
CONVERT_HINT = _('Convert the key with: ssh-keygen -p -f <key file>')


@dataclass
class SSHKeyInfo:
    """
    What is known about a private key without its passphrase.

    key_type: SSH key type, for example ssh-ed25519 (empty if unknown)
    bits: key size (None if unknown)
    public_key: the public key in authorized_keys format (empty if unknown)
    fingerprint: SHA256 fingerprint as shown by ssh-keygen -l (empty if unknown)
    has_passphrase: the key is encrypted with a passphrase
    """

    key_type: str
    bits: int | None
    public_key: str
    fingerprint: str
    has_passphrase: bool


class _Reader:
    """
    Reader of the SSH wire format (RFC 4251): uint32 and length-prefixed
    strings.
    """

    def __init__(self, data):
        self.data = data
        self.pos = 0

    def uint32(self):
        if self.pos + 4 > len(self.data):
            raise ValueError('truncated')
        value = struct.unpack('>I', self.data[self.pos:self.pos + 4])[0]
        self.pos += 4
        return value

    def string(self):
        length = self.uint32()
        if self.pos + length > len(self.data):
            raise ValueError('truncated')
        value = self.data[self.pos:self.pos + length]
        self.pos += length
        return value


def normalize_private_key(text):
    """
    A private key as pasted into a form, with Unix line ends and one final
    line end (OpenSSH requires it).
    """
    return text.replace('\r\n', '\n').replace('\r', '\n').strip() + '\n'


def _fingerprint(blob):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


def _public_key_info(blob):
    """
    Key type, size, public key line and fingerprint of a public key blob.
    """
    reader = _Reader(blob)
    key_type = reader.string().decode('ascii', errors='replace')
    bits = None
    if key_type == 'ssh-rsa':
        reader.string()  # public exponent
        bits = int.from_bytes(reader.string(), 'big').bit_length()
    elif key_type == 'ssh-ed25519':
        bits = 256
    elif key_type in ECDSA_BITS:
        bits = ECDSA_BITS[key_type]
    public_key = f'{key_type} {base64.b64encode(blob).decode()}'
    return key_type, bits, public_key, _fingerprint(blob)


def _check_key_type(key_type, bits):
    if key_type == 'ssh-dss':
        raise ValidationError(_('DSA keys are not supported by current OpenSSH versions. Use an Ed25519 key.'))
    if key_type.startswith('sk-'):
        raise ValidationError(
            _(
                'Security key (FIDO) keys need the hardware token for every connection and cannot be used '
                'by the NetBox server. Use an Ed25519 key.'
            )
        )
    if key_type not in SUPPORTED_KEY_TYPES:
        raise ValidationError(
            _('The key type {key_type} is not supported. Use an Ed25519, ECDSA or RSA key.').format(
                key_type=key_type
            )
        )
    if key_type == 'ssh-rsa' and bits is not None and bits < MIN_RSA_BITS:
        raise ValidationError(
            _('The RSA key has {bits} bits; at least {min} bits are required. Use an Ed25519 key.').format(
                bits=bits, min=MIN_RSA_BITS
            )
        )


def _parse_openssh(body):
    try:
        data = base64.b64decode(''.join(body.split()), validate=True)
    except (binascii.Error, ValueError):
        raise ValidationError(_('The key is damaged: its content is not valid base64.'))
    if not data.startswith(OPENSSH_MAGIC):
        raise ValidationError(_('The key is damaged: it is not an OpenSSH private key.'))
    try:
        reader = _Reader(data[len(OPENSSH_MAGIC):])
        cipher = reader.string()
        reader.string()  # KDF name
        reader.string()  # KDF options
        count = reader.uint32()
        if count != 1:
            raise ValidationError(_('The file must contain exactly one key.'))
        key_type, bits, public_key, fingerprint = _public_key_info(reader.string())
    except ValueError:
        raise ValidationError(_('The key is damaged: it ends too early.'))
    _check_key_type(key_type, bits)
    return SSHKeyInfo(
        key_type=key_type,
        bits=bits,
        public_key=public_key,
        fingerprint=fingerprint,
        has_passphrase=cipher != b'none',
    )


def _parse_pem(label, text):
    if label == 'DSA PRIVATE KEY':
        _check_key_type('ssh-dss', None)
    encrypted = label == 'ENCRYPTED PRIVATE KEY' or 'Proc-Type: 4,ENCRYPTED' in text
    if encrypted:
        # The public key cannot be read without the passphrase
        key_type = 'ssh-rsa' if label == 'RSA PRIVATE KEY' else ''
        return SSHKeyInfo(key_type=key_type, bits=None, public_key='', fingerprint='', has_passphrase=True)
    try:
        key = serialization.load_pem_private_key(text.encode(), password=None)
    except (ValueError, TypeError):
        raise ValidationError(_('The key is damaged or in a format that is not supported.'))
    if isinstance(key, dsa.DSAPrivateKey):
        _check_key_type('ssh-dss', None)
    if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey)):
        raise ValidationError(_('The key type is not supported. Use an Ed25519, ECDSA or RSA key.'))
    try:
        line = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    except ValueError:
        raise ValidationError(_('The key type is not supported. Use an Ed25519, ECDSA or RSA key.'))
    blob = base64.b64decode(line.split()[1])
    key_type, bits, public_key, fingerprint = _public_key_info(blob)
    _check_key_type(key_type, bits)
    return SSHKeyInfo(
        key_type=key_type,
        bits=bits,
        public_key=public_key,
        fingerprint=fingerprint,
        has_passphrase=False,
    )


def parse_private_key(text):
    """
    Check a private key (text, as pasted) and return an SSHKeyInfo. Raises
    a ValidationError with a hint if the text is not a usable private key.
    """
    if len(text) > MAX_KEY_LENGTH:
        raise ValidationError(
            _('The key is too long (more than {length} characters).').format(length=MAX_KEY_LENGTH)
        )
    text = normalize_private_key(text)
    first_line = text.split('\n', 1)[0]

    if first_line.startswith('PuTTY-User-Key-File'):
        raise ValidationError(
            _('PuTTY keys are not supported. In PuTTYgen, export the key in the OpenSSH format.')
        )
    if first_line.startswith(('ssh-', 'ecdsa-', 'sk-')) or 'PUBLIC KEY' in first_line:
        raise ValidationError(_('This is a public key. Paste the private key (the file without .pub).'))

    match = PEM_BLOCK.match(text)
    if not match:
        raise ValidationError(
            _(
                'This is not a private key. Paste the whole key file, from "-----BEGIN" to the '
                '"-----END ... PRIVATE KEY-----" line.'
            )
        )
    label = match.group('label')
    if label == 'OPENSSH PRIVATE KEY':
        return _parse_openssh(match.group('body'))
    if label in ('RSA PRIVATE KEY', 'EC PRIVATE KEY', 'DSA PRIVATE KEY', 'PRIVATE KEY', 'ENCRYPTED PRIVATE KEY'):
        return _parse_pem(label, text)
    raise ValidationError(
        _('Keys of the kind "{label}" are not supported. {hint}').format(label=label, hint=CONVERT_HINT)
    )
