from django.test import SimpleTestCase
from django.urls import reverse

from .custom import APITestCase
from netbox_firewall_manager import __version__
from netbox_firewall_manager.navigation import menu


class VersionTestCase(SimpleTestCase):
    """
    The release workflow checks that this version matches the release tag
    """

    def test_version(self):
        assert __version__ == '0.3.0'


class NavigationTestCase(SimpleTestCase):

    def test_menu(self):
        self.assertEqual(menu.label, 'Firewall Manager (beta)')
        links = [item.link for group in menu.groups for item in group.items]
        self.assertEqual(
            links,
            [
                'plugins:netbox_firewall_manager:firewallobject_list',
                'plugins:netbox_firewall_manager:firewallgroup_list',
                'plugins:netbox_firewall_manager:firewallpolicy_list',
                'plugins:netbox_firewall_manager:firewallrule_list',
                'plugins:netbox_firewall_manager:firewallpolicyassignment_list',
                'plugins:netbox_firewall_manager:natpolicy_list',
                'plugins:netbox_firewall_manager:natrule_list',
                'plugins:netbox_firewall_manager:natpolicyassignment_list',
                'plugins:netbox_firewall_manager:accessmethod_list',
                'plugins:netbox_firewall_manager:firewallrole_list',
            ],
        )
        self.assertEqual(
            [str(group.label) for group in menu.groups],
            ['Objects & Groups', 'Policies', 'NAT Policies', 'Access', 'Settings'],
        )

    def test_object_buttons(self):
        """
        Objects have Add and Import, as NetBox menus; Bulk Create is a tab of
        the add form.
        """
        item = menu.groups[0].items[0]
        self.assertEqual(
            [button.link for button in item.buttons],
            [
                'plugins:netbox_firewall_manager:firewallobject_add',
                'plugins:netbox_firewall_manager:firewallobject_bulk_import',
            ],
        )


class AppTest(APITestCase):
    """
    The plugin API root is available
    """

    def test_root(self):
        url = reverse('plugins-api:netbox_firewall_manager-api:api-root')
        response = self.client.get(f'{url}?format=api', **self.header)
        self.assertEqual(response.status_code, 200)
