from django.db.models.signals import post_migrate

from netbox.plugins import PluginConfig

from .version import __version__


class FirewallManagerConfig(PluginConfig):
    name = 'netbox_firewall_manager'
    verbose_name = 'Firewall Manager'
    version = __version__
    description = (
        'Central management of host firewall policies (UFW, nftables) in NetBox.'
    )
    author = 'Maksym Ototiuk'
    author_email = 'pypi@masik.slmail.me'
    base_url = 'firewall-manager'
    min_version = '4.7.7'
    max_version = '4.7.99'
    default_settings = {
        # Key that encrypts the secrets of access methods (at least 32
        # characters). Access methods cannot be used without it.
        'encryption_key': None,
        # Former keys, used to decrypt secrets until they are encrypted
        # again with manage.py firewall_manager_reencrypt
        'previous_encryption_keys': [],
        # SSH keys of access methods must be protected by a passphrase
        'require_ssh_key_passphrase': True,
        # Superusers may delete (revoke) the access methods of other users.
        # They can never see or change them.
        'superusers_can_revoke_access_methods': True,
        # Create the default objects and groups (the group "Internet") when
        # the plugin tables are created
        'create_default_objects': True,
    }

    def ready(self):
        super().ready()
        from . import signals  # noqa: F401
        from .defaults import create_defaults_after_migrate

        post_migrate.connect(create_defaults_after_migrate, sender=self)


config = FirewallManagerConfig
