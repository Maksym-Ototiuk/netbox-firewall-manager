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
    default_settings = {}

    def ready(self):
        super().ready()
        from . import signals  # noqa: F401


config = FirewallManagerConfig
