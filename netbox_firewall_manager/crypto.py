"""
Encryption of secrets at rest: the SSH private keys and API tokens of access
methods.

Secrets are encrypted with Fernet (AES-128-CBC and HMAC-SHA256, from the
cryptography package). The Fernet key is derived with HKDF-SHA256 from the
plugin setting `encryption_key`. Keys listed in `previous_encryption_keys`
are used for decryption only, so that the key can be changed:

1. set the new key as `encryption_key` and move the old one to
   `previous_encryption_keys`;
2. run `manage.py firewall_manager_reencrypt`;
3. remove the old key from `previous_encryption_keys`.

The key is not stored in the database: a database dump alone does not reveal
the secrets.
"""

import base64

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.utils.translation import gettext_lazy as _

from netbox.plugins import get_plugin_config

__all__ = (
    'DecryptionError',
    'EncryptionNotConfigured',
    'MIN_KEY_LENGTH',
    'decrypt',
    'encrypt',
    'encryption_error',
    'is_current_key',
    'reencrypt',
)

PLUGIN = 'netbox_firewall_manager'
MIN_KEY_LENGTH = 32
# Context of the key derivation: a key derived for another purpose from the
# same setting is different
HKDF_INFO = b'netbox-firewall-manager/access-methods/v1'


class EncryptionNotConfigured(Exception):
    pass


class DecryptionError(Exception):
    pass


def _check_key(key, setting):
    if not isinstance(key, str) or len(key) < MIN_KEY_LENGTH:
        raise EncryptionNotConfigured(
            _('The plugin setting {setting} must be a string of at least {length} characters.').format(
                setting=setting, length=MIN_KEY_LENGTH
            )
        )
    return key


def _configured_keys():
    """
    The configured keys, the current key first.
    """
    key = get_plugin_config(PLUGIN, 'encryption_key')
    if not key:
        raise EncryptionNotConfigured(
            _(
                'Access methods are not available: set encryption_key in the settings of the plugin '
                '(PLUGINS_CONFIG). See the README, section Settings.'
            )
        )
    previous = get_plugin_config(PLUGIN, 'previous_encryption_keys') or []
    if isinstance(previous, str) or not isinstance(previous, (list, tuple)):
        raise EncryptionNotConfigured(_('The plugin setting previous_encryption_keys must be a list.'))
    return [
        _check_key(key, 'encryption_key'),
        *(_check_key(k, 'previous_encryption_keys') for k in previous),
    ]


def _fernet(key):
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=HKDF_INFO).derive(key.encode())
    return Fernet(base64.urlsafe_b64encode(derived))


def _multi_fernet():
    return MultiFernet([_fernet(key) for key in _configured_keys()])


def encryption_error():
    """
    The reason why secrets cannot be encrypted (a message), or None if the
    encryption key is configured.
    """
    try:
        _configured_keys()
    except EncryptionNotConfigured as e:
        return str(e)
    return None


def encrypt(plaintext):
    """
    Encrypt a text with the current key. Returns a text (a Fernet token).
    """
    return _multi_fernet().encrypt(plaintext.encode()).decode()


def decrypt(token):
    """
    Decrypt a token made by encrypt(), with the current or a previous key.
    """
    try:
        return _multi_fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        raise DecryptionError(
            _('The secret cannot be decrypted: it was encrypted with a key that is not configured.')
        )


def is_current_key(token):
    """
    True if the token was encrypted with the current key.
    """
    try:
        _fernet(_configured_keys()[0]).decrypt(token.encode())
    except InvalidToken:
        return False
    return True


def reencrypt(token):
    """
    Encrypt the content of a token again with the current key.
    """
    try:
        return _multi_fernet().rotate(token.encode()).decode()
    except InvalidToken:
        raise DecryptionError(
            _('The secret cannot be decrypted: it was encrypted with a key that is not configured.')
        )
