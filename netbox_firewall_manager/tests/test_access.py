import base64

import netaddr
from django.conf import settings
from django.core.exceptions import ValidationError
from django.test import Client, SimpleTestCase, override_settings
from django.urls import reverse

from core.models import ObjectChange
from users.models import User
from utilities.testing import TestCase

from .helpers import make_address, make_object
from .keys import (
    encrypted_pkcs8_key,
    encrypted_rsa_pem_key,
    fingerprint_of,
    openssh_key,
    public_blob,
    rsa_key,
    unencrypted_openssh_key,
)
from netbox_firewall_manager import crypto
from netbox_firewall_manager.models import AccessMethod, TargetAccess, get_access_method
from netbox_firewall_manager.sshkeys import parse_private_key

PLUGIN = 'netbox_firewall_manager'


def plugin_settings(**values):
    """
    override_settings() for some settings of the plugin.
    """
    config = {**settings.PLUGINS_CONFIG, PLUGIN: {**settings.PLUGINS_CONFIG[PLUGIN], **values}}
    return override_settings(PLUGINS_CONFIG=config)


def url(name, **kwargs):
    return reverse(f'plugins:netbox_firewall_manager:{name}', kwargs=kwargs or None)


def ed25519_key():
    """
    An OpenSSH Ed25519 key with a passphrase, and its public key blob.
    """
    _text, blob = unencrypted_openssh_key()
    return openssh_key(blob), blob


def make_access_method(user, name='Key', key=None, **kwargs):
    kwargs.setdefault('username', 'fwm-deploy-user')
    method = AccessMethod(user=user, name=name, type='ssh-key', **kwargs)
    method.set_private_key(key or ed25519_key()[0])
    method.full_clean()
    method.save()
    return method


def make_target(name='Target 1'):
    host = make_address(f'{name} address', netaddr.IPNetwork('192.0.2.10/32'))
    return make_object(name=name, type='target', technology='ufw', address_object=host)


class CryptoTestCase(SimpleTestCase):

    def test_round_trip(self):
        token = crypto.encrypt('secret text')
        self.assertNotIn('secret text', token)
        self.assertNotEqual(token, crypto.encrypt('secret text'))
        self.assertEqual(crypto.decrypt(token), 'secret text')
        self.assertTrue(crypto.is_current_key(token))

    def test_key_change(self):
        old_key = 'old-key-0123456789abcdefghijklmnopqrstuvwxyz'
        new_key = 'new-key-0123456789abcdefghijklmnopqrstuvwxyz'
        with plugin_settings(encryption_key=old_key):
            token = crypto.encrypt('secret text')
        with plugin_settings(encryption_key=new_key):
            with self.assertRaises(crypto.DecryptionError):
                crypto.decrypt(token)
        with plugin_settings(encryption_key=new_key, previous_encryption_keys=[old_key]):
            self.assertEqual(crypto.decrypt(token), 'secret text')
            self.assertFalse(crypto.is_current_key(token))
            token = crypto.reencrypt(token)
            self.assertTrue(crypto.is_current_key(token))
        with plugin_settings(encryption_key=new_key):
            self.assertEqual(crypto.decrypt(token), 'secret text')

    def test_not_configured(self):
        with plugin_settings(encryption_key=None):
            self.assertIn('encryption_key', crypto.encryption_error())
            with self.assertRaises(crypto.EncryptionNotConfigured):
                crypto.encrypt('secret text')
        with plugin_settings(encryption_key='too short'):
            self.assertIn('32', crypto.encryption_error())
        with plugin_settings(previous_encryption_keys='not a list'):
            self.assertIsNotNone(crypto.encryption_error())


class SSHKeyTestCase(SimpleTestCase):

    def test_openssh_with_passphrase(self):
        text, blob = ed25519_key()
        info = parse_private_key(text.replace('\n', '\r\n'))
        self.assertTrue(info.has_passphrase)
        self.assertEqual(info.key_type, 'ssh-ed25519')
        self.assertEqual(info.bits, 256)
        self.assertEqual(info.fingerprint, fingerprint_of(blob))
        self.assertTrue(info.public_key.startswith('ssh-ed25519 AAAA'))

    def test_openssh_without_passphrase(self):
        text, blob = unencrypted_openssh_key()
        info = parse_private_key(text)
        self.assertFalse(info.has_passphrase)
        self.assertEqual(info.fingerprint, fingerprint_of(blob))

    def test_rsa_size(self):
        info = parse_private_key(openssh_key(public_blob(rsa_key(2048))))
        self.assertEqual((info.key_type, info.bits), ('ssh-rsa', 2048))
        with self.assertRaisesMessage(ValidationError, '1024 bits'):
            parse_private_key(openssh_key(public_blob(rsa_key(1024))))

    def test_pem_with_passphrase(self):
        info = parse_private_key(encrypted_rsa_pem_key(rsa_key(2048)))
        self.assertTrue(info.has_passphrase)
        self.assertEqual(info.key_type, 'ssh-rsa')
        self.assertEqual(info.fingerprint, '')
        info = parse_private_key(encrypted_pkcs8_key())
        self.assertTrue(info.has_passphrase)

    def test_rejected(self):
        _text, blob = unencrypted_openssh_key()
        public_key = 'ssh-ed25519 ' + base64.b64encode(blob).decode()
        fido_blob = b'\x00\x00\x00\x1ask-ssh-ed25519@openssh.com' + blob[15:]
        cases = {
            'public key': public_key,
            'PuTTY': 'PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n',
            'not a key': 'hello',
            'DSA': '-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----\n',
            'FIDO': openssh_key(fido_blob),
            'two keys': openssh_key(blob, count=2),
            'damaged': '-----BEGIN OPENSSH PRIVATE KEY-----\n!!!!\n-----END OPENSSH PRIVATE KEY-----\n',
            'too long': 'x' * 20000,
        }
        for name, text in cases.items():
            with self.subTest(name), self.assertRaises(ValidationError):
                parse_private_key(text)


class AccessMethodModelTestCase(TestCase):

    def test_secret_encrypted(self):
        key, blob = ed25519_key()
        method = make_access_method(self.user, key=key)
        method.refresh_from_db()
        self.assertNotIn('PRIVATE KEY', method.secret)
        self.assertEqual(method.decrypt_secret(), key)

    def test_unique_name_per_user(self):
        make_access_method(self.user, name='Key')
        with self.assertRaises(ValidationError):
            make_access_method(self.user, name='KEY')
        other = User.objects.create_user(username='other')
        make_access_method(other, name='Key')

    def test_one_default(self):
        first = make_access_method(self.user, name='First', is_default=True)
        second = make_access_method(self.user, name='Second', is_default=True)
        first.refresh_from_db()
        self.assertFalse(first.is_default)
        self.assertTrue(second.is_default)

    def test_ssh_user_required(self):
        method = AccessMethod(user=self.user, name='Key', type='ssh-key')
        method.set_secret(ed25519_key()[0])
        with self.assertRaises(ValidationError):
            method.full_clean()

    def test_privilege_escalation(self):
        self.assertEqual(make_access_method(self.user).privilege_escalation, 'sudo')
        with self.assertRaises(ValidationError) as cm:
            make_access_method(self.user, name='Not root', privilege_escalation='root')
        self.assertIn('privilege_escalation', cm.exception.message_dict)
        method = make_access_method(self.user, name='Root', username='root', privilege_escalation='root')
        self.assertEqual(method.get_privilege_escalation_display(), 'None: the SSH user is root')

        token = AccessMethod(user=self.user, name='Token', type='api-token', privilege_escalation='sudo')
        token.set_secret('abc123')
        token.full_clean()
        self.assertEqual(token.privilege_escalation, '')

    def test_get_access_method(self):
        target = make_target()
        self.assertEqual(get_access_method(self.user, target), (None, False))
        default = make_access_method(self.user, name='Default', is_default=True)
        self.assertEqual(get_access_method(self.user, target), (default, False))
        selected = make_access_method(self.user, name='Selected')
        TargetAccess.objects.create(user=self.user, target=target, access_method=selected)
        self.assertEqual(get_access_method(self.user, target), (selected, True))
        # Other users have their own
        other = User.objects.create_user(username='other')
        self.assertEqual(get_access_method(other, target), (None, False))

    def test_target_access_of_own_method_only(self):
        other = User.objects.create_user(username='other')
        method = make_access_method(other)
        access = TargetAccess(user=self.user, target=make_target(), access_method=method)
        with self.assertRaises(ValidationError):
            access.full_clean()

    def test_deleted_with_user(self):
        other = User.objects.create_user(username='other')
        method = make_access_method(other)
        TargetAccess.objects.create(user=other, target=make_target(), access_method=method)
        other.delete()
        self.assertFalse(AccessMethod.objects.exists())
        self.assertFalse(TargetAccess.objects.exists())


class AccessMethodViewTestCase(TestCase):
    """
    Access methods are managed by their owner without any NetBox permission.
    Superusers see that they exist, nothing more.
    """

    def setUp(self):
        super().setUp()
        self.other = User.objects.create_user(username='other')
        self.admin = User.objects.create_user(username='admin', is_superuser=True)
        self.admin_client = Client()
        self.admin_client.force_login(self.admin)

    def _post_key(self, client=None, **data):
        key, blob = ed25519_key()
        data = {'type': 'ssh-key', 'name': 'My key', 'username': 'deploy', 'private_key': key, **data}
        response = (client or self.client).post(url('accessmethod_add'), data)
        return response, key, blob

    def test_add_ssh_key(self):
        response, key, blob = self._post_key()
        self.assertHttpStatus(response, 302)
        method = AccessMethod.objects.get(name='My key')
        self.assertEqual(method.user, self.user)
        self.assertEqual(method.decrypt_secret(), key)
        self.assertEqual(method.fingerprint, fingerprint_of(blob))
        self.assertTrue(method.has_passphrase)

        # The change log does not contain the secret nor the key details
        change = ObjectChange.objects.get(changed_object_id=method.pk, changed_object_type__model='accessmethod')
        self.assertEqual(change.user, self.user)
        for field in AccessMethod.PRIVATE_FIELDS:
            self.assertNotIn(field, change.postchange_data)

    def test_privilege_escalation(self):
        response = self.client.get(url('accessmethod_add'))
        self.assertContains(response, '<option value="sudo" selected>sudo without password</option>', html=True)

        response, _key, _blob = self._post_key(privilege_escalation='sudo-password')
        self.assertHttpStatus(response, 302)
        method = AccessMethod.objects.get(name='My key')
        self.assertEqual(method.privilege_escalation, 'sudo-password')
        self.assertContains(self.client.get(url('accessmethod', pk=method.pk)), 'sudo with password')

        response, _key, _blob = self._post_key(name='Root key', privilege_escalation='root')
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Without sudo, the SSH user must be root.')

    def test_key_without_passphrase(self):
        key, _blob = unencrypted_openssh_key()
        data = {'type': 'ssh-key', 'name': 'Plain key', 'username': 'deploy', 'private_key': key}
        response = self.client.post(url('accessmethod_add'), data)
        self.assertHttpStatus(response, 200)
        self.assertFalse(AccessMethod.objects.exists())
        # The key is not sent back to the browser
        self.assertNotIn(key.splitlines()[1], response.content.decode())

        with plugin_settings(require_ssh_key_passphrase=False):
            response = self.client.post(url('accessmethod_add'), data)
        self.assertHttpStatus(response, 302)
        self.assertFalse(AccessMethod.objects.get(name='Plain key').has_passphrase)

    def test_add_api_token(self):
        data = {'type': 'api-token', 'name': 'Token', 'token': 'abc123'}
        response = self.client.post(url('accessmethod_add'), data)
        self.assertHttpStatus(response, 302)
        method = AccessMethod.objects.get(name='Token')
        self.assertEqual(method.decrypt_secret(), 'abc123')
        self.assertEqual(method.fingerprint, '')

    def test_add_without_encryption_key(self):
        with plugin_settings(encryption_key=None):
            response, _key, _blob = self._post_key()
            self.assertHttpStatus(response, 200)
            self.assertHttpStatus(self.client.get(url('accessmethod_list')), 200)
        self.assertFalse(AccessMethod.objects.exists())

    def test_edit_keeps_secret(self):
        method = make_access_method(self.user, name='Key')
        secret = method.secret
        data = {'type': 'ssh-key', 'name': 'Renamed', 'username': 'root', 'private_key': ''}
        response = self.client.post(url('accessmethod_edit', pk=method.pk), data)
        self.assertHttpStatus(response, 302)
        method.refresh_from_db()
        self.assertEqual((method.name, method.username, method.secret), ('Renamed', 'root', secret))

    def test_select_targets(self):
        self.add_permissions('netbox_firewall_manager.view_firewallobject')
        target = make_target()
        first = make_access_method(self.user, name='First')
        TargetAccess.objects.create(user=self.user, target=target, access_method=first)
        second = make_access_method(self.user, name='Second')

        # Selecting the target for the second key moves it from the first
        data = {'type': 'ssh-key', 'name': 'Second', 'username': 'deploy', 'targets': [target.pk]}
        response = self.client.post(url('accessmethod_edit', pk=second.pk), data)
        self.assertHttpStatus(response, 302)
        self.assertEqual(TargetAccess.objects.get(user=self.user, target=target).access_method, second)

        data['targets'] = []
        self.client.post(url('accessmethod_edit', pk=second.pk), data)
        self.assertFalse(TargetAccess.objects.exists())

    def test_list_shows_own_only(self):
        make_access_method(self.user, name='Mine')
        make_access_method(self.other, name='Theirs')
        response = self.client.get(url('accessmethod_list'))
        self.assertHttpStatus(response, 200)
        content = response.content.decode()
        self.assertIn('Mine', content)
        self.assertNotIn('Theirs', content)

    def test_superuser_list_hides_details(self):
        method = make_access_method(self.other, name='Theirs')
        response = self.admin_client.get(url('accessmethod_list'))
        self.assertHttpStatus(response, 200)
        content = response.content.decode()
        self.assertIn('Theirs', content)
        self.assertNotIn(method.fingerprint, content)

    def test_other_users_get_404(self):
        method = make_access_method(self.other)
        for name in ('accessmethod', 'accessmethod_edit', 'accessmethod_delete'):
            with self.subTest(name):
                self.assertHttpStatus(self.client.get(url(name, pk=method.pk)), 404)
        response = self.client.post(url('accessmethod_delete', pk=method.pk), {'confirm': True})
        self.assertHttpStatus(response, 404)
        self.assertTrue(AccessMethod.objects.filter(pk=method.pk).exists())

    def test_owner_sees_details(self):
        method = make_access_method(self.user)
        response = self.client.get(url('accessmethod', pk=method.pk))
        self.assertHttpStatus(response, 200)
        content = response.content.decode()
        self.assertIn(method.fingerprint, content)
        self.assertIn(url('accessmethod_edit', pk=method.pk), content)

    def test_superuser_cannot_see_or_change(self):
        method = make_access_method(self.other)
        response = self.admin_client.get(url('accessmethod', pk=method.pk))
        self.assertHttpStatus(response, 200)
        content = response.content.decode()
        self.assertNotIn(method.fingerprint, content)
        self.assertNotIn(method.public_key.split()[1], content)
        self.assertNotIn(method.username, content)
        self.assertNotIn('sudo without password', content)
        self.assertNotIn(url('accessmethod_edit', pk=method.pk), content)
        self.assertHttpStatus(self.admin_client.get(url('accessmethod_edit', pk=method.pk)), 404)
        data = {'type': 'ssh-key', 'name': 'Changed', 'username': 'root'}
        self.assertHttpStatus(self.admin_client.post(url('accessmethod_edit', pk=method.pk), data), 404)
        method.refresh_from_db()
        self.assertEqual(method.name, 'Key')

    def test_superuser_cannot_revoke(self):
        method = make_access_method(self.other)
        response = self.admin_client.get(url('accessmethod', pk=method.pk))
        self.assertNotIn(url('accessmethod_delete', pk=method.pk), response.content.decode())
        self.assertHttpStatus(self.admin_client.get(url('accessmethod_delete', pk=method.pk)), 404)
        response = self.admin_client.post(url('accessmethod_delete', pk=method.pk), {'confirm': True})
        self.assertHttpStatus(response, 404)
        self.assertTrue(AccessMethod.objects.filter(pk=method.pk).exists())

    def test_owner_deletes(self):
        method = make_access_method(self.user)
        response = self.client.post(url('accessmethod_delete', pk=method.pk), {'confirm': True})
        self.assertHttpStatus(response, 302)
        self.assertFalse(AccessMethod.objects.exists())

    def test_anonymous(self):
        self.client.logout()
        response = self.client.get(url('accessmethod_list'))
        self.assertHttpStatus(response, 302)


class TargetAccessViewTestCase(TestCase):
    user_permissions = ('netbox_firewall_manager.view_firewallobject',)

    def test_target_page(self):
        target = make_target()
        response = self.client.get(target.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertIn('You have no SSH key for this target', response.content.decode())

        make_access_method(self.user, name='My default', is_default=True)
        response = self.client.get(target.get_absolute_url())
        self.assertIn('My default', response.content.decode())

    def test_select(self):
        target = make_target()
        method = make_access_method(self.user, name='Mine')
        other_method = make_access_method(User.objects.create_user(username='other'), name='Theirs')

        response = self.client.get(url('firewallobject_access', pk=target.pk))
        self.assertHttpStatus(response, 200)
        self.assertNotIn('Theirs', response.content.decode())

        # Another user's access method cannot be selected
        response = self.client.post(url('firewallobject_access', pk=target.pk), {'access_method': other_method.pk})
        self.assertHttpStatus(response, 200)
        self.assertFalse(TargetAccess.objects.exists())

        response = self.client.post(url('firewallobject_access', pk=target.pk), {'access_method': method.pk})
        self.assertHttpStatus(response, 302)
        self.assertEqual(TargetAccess.objects.get(user=self.user, target=target).access_method, method)

        response = self.client.post(url('firewallobject_access', pk=target.pk), {'access_method': ''})
        self.assertHttpStatus(response, 302)
        self.assertFalse(TargetAccess.objects.exists())

    def test_target_not_visible(self):
        self.user.object_permissions.all().delete()
        target = make_target()
        self.client.force_login(User.objects.create_user(username='nobody'))
        self.assertHttpStatus(self.client.get(url('firewallobject_access', pk=target.pk)), 404)

    def test_not_a_target(self):
        host = make_address('Host', netaddr.IPNetwork('192.0.2.1/32'))
        self.assertHttpStatus(self.client.get(url('firewallobject_access', pk=host.pk)), 404)
