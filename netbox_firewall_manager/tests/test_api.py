import netaddr
from django.urls import reverse
from rest_framework import status

from dcim.models import Interface
from ipam.models import IPAddress, Prefix
from utilities.testing import (
    APIViewTestCases,
    create_test_device,
    create_test_virtualmachine,
)
from virtualization.models import VirtualMachine, VMInterface

from .custom import APITestCase
from .helpers import add_member, make_address, make_group, make_service
from netbox_firewall_manager.models import (
    FirewallGroup,
    FirewallGroupMember,
    FirewallObject,
    FirewallRole,
)


class FirewallRoleAPITestCase(APITestCase, APIViewTestCases.APIViewTestCase):
    model = FirewallRole
    graphql_base_name = 'firewall_role'
    brief_fields = ['color', 'description', 'display', 'id', 'name', 'slug', 'url']
    create_data = [
        {'name': 'Role 4', 'slug': 'role-4', 'color': 'ff0000'},
        {'name': 'Role 5', 'slug': 'role-5', 'color': '00ff00'},
        {'name': 'Role 6', 'slug': 'role-6', 'color': '0000ff'},
    ]
    bulk_update_data = {
        'description': 'New description',
    }
    bulk_update_invalid_data = {
        'color': 'not-a-color',
    }

    @classmethod
    def setUpTestData(cls):
        FirewallRole.objects.create(name='Role 1', slug='role-1')
        FirewallRole.objects.create(name='Role 2', slug='role-2')
        FirewallRole.objects.create(name='Role 3', slug='role-3')


class FirewallObjectAPITestCase(APITestCase, APIViewTestCases.APIViewTestCase):
    model = FirewallObject
    graphql_base_name = 'firewall_object'
    brief_fields = ['description', 'display', 'id', 'name', 'type', 'url', 'value']
    create_data = [
        {'name': 'Host 4', 'type': 'address', 'address_type': 'host', 'address': '10.0.0.4/32'},
        {'name': 'Network 5', 'type': 'address', 'address_type': 'network', 'address': '10.5.0.0/16'},
        {'name': 'Web 6', 'type': 'service', 'service_type': 'tcp', 'ports': [[80, 80], [443, 443]]},
    ]
    update_data = {
        'description': 'Updated',
    }
    bulk_update_data = {
        'description': 'New description',
    }
    bulk_update_invalid_data = {
        'address': 'not-an-address',
    }

    @classmethod
    def setUpTestData(cls):
        make_address('Host 1', netaddr.IPNetwork('10.0.0.1/32'))
        make_address('Host 2', netaddr.IPNetwork('10.0.0.2/32'))
        make_service('Service 3', service_type='ip', ip_protocol=47)

    def test_host_normalized(self):
        self.add_permissions('netbox_firewall_manager.add_firewallobject')
        data = {'name': 'Range 7', 'type': 'address', 'address_type': 'range',
                'address': '10.0.0.10/24', 'end_address': '10.0.0.20/24', 'ports': [[22, 22]]}
        response = self.client.post(self._get_list_url(), data, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_201_CREATED)
        obj = FirewallObject.objects.get(name='Range 7')
        # model.clean() normalizations reach the database
        self.assertEqual(str(obj.address), '10.0.0.10/32')
        self.assertEqual(str(obj.end_address), '10.0.0.20/32')
        self.assertIsNone(obj.ports)

    def test_interface_without_name(self):
        self.add_permissions('netbox_firewall_manager.add_firewallobject')
        data = {'type': 'interface', 'interface_name': ' wg0 '}
        response = self.client.post(self._get_list_url(), data, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_201_CREATED)
        self.assertEqual((response.data['name'], response.data['display']), ('', 'wg0'))
        self.assertEqual(FirewallObject.objects.get(pk=response.data['id']).interface_name, 'wg0')

        data = {'type': 'interface', 'interface_name': 'GigabitEthernet0/1'}
        response = self.client.post(self._get_list_url(), data, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_201_CREATED)

        data = {'name': 'Bad', 'type': 'interface', 'interface_name': 'a' * 65}
        response = self.client.post(self._get_list_url(), data, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)

    def test_type_cannot_change(self):
        self.add_permissions('netbox_firewall_manager.change_firewallobject')
        obj = FirewallObject.objects.get(name='Host 1')
        response = self.client.patch(
            self._get_detail_url(obj), {'type': 'service', 'service_type': 'ip', 'ip_protocol': 47},
            format='json', **self.header,
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)


class FirewallGroupAPITestCase(APITestCase, APIViewTestCases.APIViewTestCase):
    model = FirewallGroup
    graphql_base_name = 'firewall_group'
    brief_fields = ['description', 'display', 'id', 'name', 'type', 'url']
    create_data = [
        {'name': 'Group 4', 'type': 'address'},
        {'name': 'Group 5', 'type': 'service'},
        {'name': 'Group 6', 'type': 'address', 'ipv6': False},
    ]
    update_data = {
        'description': 'Updated',
    }
    bulk_update_data = {
        'description': 'New description',
    }
    bulk_update_invalid_data = {
        'ipv4': False,
        'ipv6': False,
    }

    @classmethod
    def setUpTestData(cls):
        make_group('Group 1')
        make_group('Group 2', type='service')
        make_group('Group 3', type='target')

    def test_calculated_fields_read_only(self):
        self.add_permissions('netbox_firewall_manager.change_firewallgroup')
        group = FirewallGroup.objects.get(name='Group 1')
        self.client.patch(
            self._get_detail_url(group), {'has_duplicates': True, 'content_hash': 'x'}, format='json', **self.header
        )
        group.refresh_from_db()
        self.assertFalse(group.has_duplicates)
        self.assertNotEqual(group.content_hash, 'x')


class FirewallGroupMemberAPITestCase(APITestCase, APIViewTestCases.APIViewTestCase):
    model = FirewallGroupMember
    graphql_base_name = 'firewall_group_member'
    brief_fields = ['display', 'excluded', 'group', 'id', 'member_type', 'url']
    bulk_update_data = {
        'excluded': True,
    }
    bulk_update_invalid_data = {
        'group': 999999,
    }
    # GraphQL returns the related group and object only if the user may view them (as in NetBox core)
    user_permissions = (
        'netbox_firewall_manager.view_firewallgroup',
        'netbox_firewall_manager.view_firewallobject',
    )

    @classmethod
    def setUpTestData(cls):
        groups = [make_group(f'Group {i}') for i in range(1, 4)]
        hosts = [make_address(f'Host {i}', netaddr.IPNetwork(f'10.0.0.{i}/32')) for i in range(1, 7)]
        for i in range(3):
            add_member(groups[i], member_object=hosts[i])

        cls.create_data = [
            {'group': groups[0].pk, 'member_object': hosts[3].pk},
            {'group': groups[1].pk, 'member_object': hosts[4].pk, 'excluded': True},
            {'group': groups[2].pk, 'member_group': groups[0].pk},
        ]

    def test_netbox_interface_in_interface_group(self):
        self.add_permissions('netbox_firewall_manager.add_firewallgroupmember', 'dcim.view_device')
        group = make_group('Uplinks', type='interface')
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        response = self.client.post(
            self._get_list_url(), {'group': group.pk, 'interface': eth0.pk}, format='json', **self.header
        )
        self.assertHttpStatus(response, status.HTTP_201_CREATED)
        response = self.client.post(
            self._get_list_url(), {'group': group.pk, 'device': device.pk}, format='json', **self.header
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)

    def test_netbox_member_deletion_refused(self):
        self.add_permissions('ipam.delete_ipaddress', 'ipam.delete_prefix')
        ip = IPAddress.objects.create(address='192.0.2.1/24')
        prefix = Prefix.objects.create(prefix='10.0.0.0/8')
        group = make_group('Addresses')
        add_member(group, ip_address=ip)
        add_member(group, prefix=prefix)
        for url in (reverse('ipam-api:ipaddress-detail', kwargs={'pk': ip.pk}),
                    reverse('ipam-api:prefix-detail', kwargs={'pk': prefix.pk})):
            with self.subTest(url):
                self.assertHttpStatus(self.client.delete(url, **self.header), status.HTTP_409_CONFLICT)
        self.assertEqual(group.members.count(), 2)

    def test_netbox_interface_deletion_refused(self):
        self.add_permissions('virtualization.delete_virtualmachine')
        machine = create_test_virtualmachine('VM 1')
        add_member(make_group('Uplinks', type='interface'),
                   vm_interface=VMInterface.objects.create(virtual_machine=machine, name='eth0'))
        response = self.client.delete(
            reverse('virtualization-api:virtualmachine-detail', kwargs={'pk': machine.pk}), **self.header
        )
        self.assertHttpStatus(response, status.HTTP_409_CONFLICT)
        self.assertTrue(VirtualMachine.objects.filter(pk=machine.pk).exists())

    def test_cycle_rejected(self):
        self.add_permissions('netbox_firewall_manager.add_firewallgroupmember')
        a = FirewallGroup.objects.get(name='Group 1')
        b = FirewallGroup.objects.get(name='Group 2')
        add_member(a, member_group=b)
        response = self.client.post(
            self._get_list_url(), {'group': b.pk, 'member_group': a.pk}, format='json', **self.header
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
