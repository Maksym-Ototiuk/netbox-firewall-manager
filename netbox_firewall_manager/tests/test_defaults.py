from types import SimpleNamespace

from django.test import TestCase

from .test_access import plugin_settings
from netbox_firewall_manager.defaults import (
    ANY_NETWORKS,
    NON_INTERNET_NETWORKS,
    create_default_objects,
    create_defaults_after_migrate,
)
from netbox_firewall_manager.models import FirewallGroup, FirewallObject
from netbox_firewall_manager.resolve import resolve_group


def migration(app_label, name):
    return SimpleNamespace(app_label=app_label, name=name)


class DefaultObjectsTestCase(TestCase):

    def test_internet_group(self):
        with self.captureOnCommitCallbacks(execute=True):
            group = create_default_objects()
        group.refresh_from_db()
        self.assertEqual(group.name, 'Internet')
        self.assertEqual(group.members.filter(excluded=False).count(), len(ANY_NETWORKS))
        self.assertEqual(group.members.filter(excluded=True).count(), len(NON_INTERNET_NETWORKS))

        included = sorted(m.member_object.address_display for m in group.members.filter(excluded=False))
        self.assertEqual(included, ['0.0.0.0/0', '::/0'])
        excluded = {m.member_object.address_display for m in group.members.filter(excluded=True)}
        for network in ('10.0.0.0/8', '100.64.0.0/10', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7', 'fe80::/10'):
            self.assertIn(network, excluded)

        # Excluded members: nftables only
        self.assertFalse(group.compliant_ufw)
        self.assertTrue(group.compliant_nftables)
        self.assertFalse(group.has_duplicates)
        self.assertEqual(len(resolve_group(group).include_entries), 2)

    def test_existing_objects_kept(self):
        create_default_objects()
        FirewallGroup.objects.get(name='Internet').delete()
        create_default_objects()
        self.assertEqual(FirewallGroup.objects.count(), 1)
        self.assertEqual(FirewallObject.objects.count(), len(ANY_NETWORKS) + len(NON_INTERNET_NETWORKS))

    def test_created_after_initial_migration(self):
        initial = [(migration('netbox_firewall_manager', '0001_initial'), False)]
        create_defaults_after_migrate(sender=None, plan=[(migration('dcim', '0001_initial'), False)])
        self.assertFalse(FirewallGroup.objects.exists())
        create_defaults_after_migrate(sender=None, plan=[(initial[0][0], True)])
        self.assertFalse(FirewallGroup.objects.exists())
        with plugin_settings(create_default_objects=False):
            create_defaults_after_migrate(sender=None, plan=initial)
        self.assertFalse(FirewallGroup.objects.exists())
        with plugin_settings(create_default_objects=True):
            create_defaults_after_migrate(sender=None, plan=initial)
        self.assertTrue(FirewallGroup.objects.filter(name='Internet').exists())
