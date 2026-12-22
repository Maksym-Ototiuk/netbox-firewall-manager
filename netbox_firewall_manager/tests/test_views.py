import netaddr
from django.test import override_settings
from django.urls import reverse

from dcim.models import Interface
from ipam.models import IPAddress, Prefix
from netbox.choices import CSVDelimiterChoices, ImportFormatChoices
from utilities.testing import (
    ViewTestCases,
    create_tags,
    create_test_device,
    create_test_virtualmachine,
    post_data,
)
from virtualization.models import VMInterface

from .custom import ModelViewTestCase
from .helpers import add_member, make_address, make_group, make_interface, make_service
from netbox_firewall_manager.models import FirewallGroup, FirewallObject, FirewallRole


class FirewallRoleViewTestCase(ModelViewTestCase, ViewTestCases.OrganizationalObjectViewTestCase):
    model = FirewallRole

    @classmethod
    def setUpTestData(cls):
        roles = [
            FirewallRole.objects.create(name='Role 1', slug='role-1'),
            FirewallRole.objects.create(name='Role 2', slug='role-2'),
            FirewallRole.objects.create(name='Role 3', slug='role-3'),
        ]
        tags = create_tags('Alpha', 'Bravo', 'Charlie')

        cls.form_data = {
            'name': 'Role X',
            'slug': 'role-x',
            'color': 'c0c0c0',
            'description': 'New role',
            'tags': [t.pk for t in tags],
        }
        cls.csv_data = (
            'name,slug,color',
            'Role 4,role-4,ff0000',
            'Role 5,role-5,00ff00',
            'Role 6,role-6,0000ff',
        )
        cls.csv_update_data = (
            'id,name,description',
            f'{roles[0].pk},Role 7,New description 7',
            f'{roles[1].pk},Role 8,New description 8',
            f'{roles[2].pk},Role 9,New description 9',
        )
        cls.bulk_edit_data = {
            'color': '00ff00',
            'description': 'New description',
        }


class FirewallObjectViewTestCase(ModelViewTestCase, ViewTestCases.PrimaryObjectViewTestCase):
    model = FirewallObject

    @classmethod
    def setUpTestData(cls):
        objects = [
            make_address('Host 1', netaddr.IPNetwork('10.0.0.1/32')),
            make_address('Network 1', netaddr.IPNetwork('10.1.0.0/16'), address_type='network'),
            make_service('Service 1', service_type='ip', ip_protocol=47),
        ]
        tags = create_tags('Alpha', 'Bravo', 'Charlie')

        cls.form_data = {
            'name': 'Object X',
            'type': 'address',
            'address_type': 'host',
            'address': netaddr.IPNetwork('10.9.9.9/32'),
            'description': 'New object',
            'tags': [t.pk for t in tags],
        }
        cls.csv_data = (
            'name,type,address_type,address,service_type,ports',
            'Host 4,address,host,10.0.0.4,,',
            'Network 5,address,network,10.5.0.0/16,,',
            'Web 6,service,,,tcp-udp,"80,443"',
        )
        cls.csv_update_data = (
            'id,name,description',
            f'{objects[0].pk},Host 7,New description 7',
            f'{objects[1].pk},Network 8,New description 8',
            f'{objects[2].pk},Service 9,New description 9',
        )
        cls.bulk_edit_data = {
            'description': 'New description',
        }

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_bulk_add_addresses(self):
        self.add_permissions('netbox_firewall_manager.add_firewallobject')
        data = {
            'pattern': '10.7.[1-3].1',
            'type': 'address',
            'address_type': 'host',
            'name': 'host-{value}',
        }
        response = self.client.post(reverse('plugins:netbox_firewall_manager:firewallobject_bulk_add'), data)
        self.assertHttpStatus(response, 302)
        names = sorted(FirewallObject.objects.filter(name__startswith='host-10.7.').values_list('name', flat=True))
        self.assertEqual(names, ['host-10.7.1.1', 'host-10.7.2.1', 'host-10.7.3.1'])

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_bulk_add_services(self):
        self.add_permissions('netbox_firewall_manager.add_firewallobject')
        data = {
            'pattern': '6[1-2]00',
            'type': 'service',
            'service_type': 'udp',
            'name': '{protocol}-{value}',
        }
        url = reverse('plugins:netbox_firewall_manager:firewallobject_bulk_add')
        response = self.client.post(url, data)
        self.assertHttpStatus(response, 302)
        self.assertHttpStatus(self.client.post(url, {**data, 'pattern': '8000-8100'}), 302)
        created = FirewallObject.objects.filter(name__startswith='udp-').order_by('name')
        self.assertEqual([o.name for o in created], ['udp-6100', 'udp-6200', 'udp-8000-8100'])
        self.assertEqual(created[2].service_entries, ['udp/8000-8100'])

        # One pattern, as in NetBox: a list is refused
        response = self.client.post(url, {**data, 'pattern': '80, 443'})
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'is not a port or a port range')

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_bulk_add_without_name(self):
        self.add_permissions('netbox_firewall_manager.add_firewallobject', 'netbox_firewall_manager.view_firewallobject')
        data = {
            'pattern': '10.7.[1-3].1',
            'type': 'address',
            'address_type': 'host',
            'name': '',
        }
        response = self.client.post(reverse('plugins:netbox_firewall_manager:firewallobject_bulk_add'), data)
        self.assertHttpStatus(response, 302)
        created = FirewallObject.objects.filter(name='', address__net_host_contained='10.7.0.0/16')
        self.assertEqual(sorted(str(obj) for obj in created), ['10.7.1.1', '10.7.2.1', '10.7.3.1'])

        # The list shows objects without a name by their value, linked to the object
        response = self.client.get(reverse('plugins:netbox_firewall_manager:firewallobject_list'))
        self.assertContains(response, f'<a href="{created[0].get_absolute_url()}">{created[0]}</a>', html=True)
        # Bulk Create is a tab of the add form: neither the list nor the menu has a button for it
        self.assertNotContains(response, reverse('plugins:netbox_firewall_manager:firewallobject_bulk_add'))

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_add_interface_objects(self):
        self.add_permissions('netbox_firewall_manager.add_firewallobject')
        url = reverse('plugins:netbox_firewall_manager:firewallobject_add')
        response = self.client.get(f'{url}?type=interface')
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Interface name')

        self.assertHttpStatus(self.client.post(url, post_data({'name': 'Tunnel', 'type': 'interface',
                                                               'interface_name': 'wg0'})), 302)
        self.assertHttpStatus(self.client.post(url, post_data({'type': 'interface', 'interface_name': 'tun0'})), 302)
        created = dict(FirewallObject.objects.filter(type='interface').values_list('interface_name', 'name'))
        self.assertEqual(created, {'wg0': 'Tunnel', 'tun0': ''})

        # Names of network devices are accepted: Linux rules are not checked
        data = post_data({'type': 'interface', 'interface_name': 'GigabitEthernet0/1'})
        self.assertHttpStatus(self.client.post(url, data), 302)

        response = self.client.post(url, post_data({'name': 'Bad', 'type': 'interface', 'interface_name': 'a' * 65}))
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Ensure this value has at most 64 characters')

    def test_interface_detail(self):
        self.add_permissions('netbox_firewall_manager.view_firewallobject')
        obj = make_interface('', 'wg0')
        response = self.client.get(obj.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'wg0')

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_bulk_add_interfaces(self):
        self.add_permissions('netbox_firewall_manager.add_firewallobject')
        url = reverse('plugins:netbox_firewall_manager:firewallobject_bulk_add')
        data = {'pattern': 'Gi0/[1-2]', 'type': 'interface', 'name': 'if-{value}'}
        self.assertHttpStatus(self.client.post(url, data), 302)
        created = dict(FirewallObject.objects.filter(name__startswith='if-').values_list('name', 'interface_name'))
        self.assertEqual(created, {'if-Gi0/1': 'Gi0/1', 'if-Gi0/2': 'Gi0/2'})

        response = self.client.post(url, {'pattern': f'veth[0-1]-{"a" * 64}', 'type': 'interface'})
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'at most 64 characters')

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_import_without_names(self):
        self.add_permissions('netbox_firewall_manager.add_firewallobject')
        host = make_address('', netaddr.IPNetwork('192.0.2.10/32'))
        csv = '\n'.join((
            'name,type,interface_name,technology,address_object',
            ',interface,wg0,,',
            f',target,,ufw,{host.pk}',
        ))
        response = self.client.post(
            reverse('plugins:netbox_firewall_manager:firewallobject_bulk_import'),
            {'data': csv, 'format': ImportFormatChoices.CSV, 'csv_delimiter': CSVDelimiterChoices.AUTO},
        )
        self.assertHttpStatus(response, 302)
        self.assertTrue(FirewallObject.objects.filter(name='', interface_name='wg0').exists())
        # Address objects are referred to by ID: their names are optional and not unique
        self.assertEqual(FirewallObject.objects.get(type='target').address_object, host)


class FirewallGroupViewTestCase(ModelViewTestCase, ViewTestCases.PrimaryObjectViewTestCase):
    model = FirewallGroup

    @classmethod
    def setUpTestData(cls):
        groups = [
            make_group('Group 1'),
            make_group('Group 2'),
            make_group('Group 3', type='service'),
        ]
        cls.host = make_address('Host 1', netaddr.IPNetwork('10.0.0.1/32'))
        cls.other = make_address('Host 2', netaddr.IPNetwork('10.0.0.2/32'))
        add_member(groups[1], member_object=cls.host)
        tags = create_tags('Alpha', 'Bravo', 'Charlie')

        cls.form_data = {
            'name': 'Group X',
            'type': 'address',
            'ipv4': True,
            'ipv6': False,
            'description': 'New group',
            'tags': [t.pk for t in tags],
            'member_objects': [cls.host.pk],
            'excluded_member_objects': [cls.other.pk],
        }
        cls.csv_data = (
            'name,type,ipv6',
            'Group 4,address,false',
            'Group 5,service,',
            'Group 6,target,',
        )
        cls.csv_update_data = (
            'id,name,description',
            f'{groups[0].pk},Group 7,New description 7',
            f'{groups[1].pk},Group 8,New description 8',
            f'{groups[2].pk},Group 9,New description 9',
        )
        cls.bulk_edit_data = {
            'description': 'New description',
        }

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_members_saved_from_form(self):
        self.add_permissions('netbox_firewall_manager.add_firewallgroup')
        response = self.client.post(
            reverse('plugins:netbox_firewall_manager:firewallgroup_add'), post_data(self.form_data)
        )
        self.assertHttpStatus(response, 302)
        group = FirewallGroup.objects.get(name='Group X')
        members = {(m.member_object_id, m.excluded) for m in group.members.all()}
        self.assertEqual(members, {(self.host.pk, False), (self.other.pk, True)})

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_interface_group_form(self):
        self.add_permissions('netbox_firewall_manager.add_firewallgroup')
        url = reverse('plugins:netbox_firewall_manager:firewallgroup_add')
        response = self.client.get(f'{url}?type=interface')
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'A policy applies each one only on the target of its device.')
        self.assertNotContains(response, 'IP addresses')

        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        vm_eth0 = VMInterface.objects.create(virtual_machine=create_test_virtualmachine('VM 1'), name='eth0')
        tunnel = make_interface('Tunnel', 'wg0')
        data = {
            'name': 'Uplinks', 'type': 'interface', 'member_objects': [tunnel.pk], 'interfaces': [eth0.pk],
            'vm_interfaces': [vm_eth0.pk],
        }
        self.assertHttpStatus(self.client.post(url, post_data(data)), 302)
        group = FirewallGroup.objects.get(name='Uplinks')
        members = {(m.member_object_id, m.interface_id, m.vm_interface_id) for m in group.members.all()}
        self.assertEqual(members, {(tunnel.pk, None, None), (None, eth0.pk, None), (None, None, vm_eth0.pk)})

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_netbox_interface_deletion_refused(self):
        self.add_permissions('dcim.delete_device', 'dcim.delete_interface')
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        add_member(make_group('Uplinks', type='interface'), interface=eth0)
        for url in (reverse('dcim:interface_delete', kwargs={'pk': eth0.pk}),
                    reverse('dcim:device_delete', kwargs={'pk': device.pk})):
            with self.subTest(url):
                response = self.client.post(url, {'confirm': True}, follow=True)
                # NetBox lists the group memberships that keep the interface
                self.assertContains(response, 'dependent objects were found')
                self.assertContains(response, 'Uplinks')
        self.assertTrue(Interface.objects.filter(pk=eth0.pk).exists())

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_netbox_member_deletion_refused(self):
        self.add_permissions(
            'ipam.delete_ipaddress', 'ipam.delete_prefix', 'dcim.delete_device',
            'virtualization.delete_virtualmachine',
        )
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        ip = IPAddress.objects.create(address='192.0.2.1/24', assigned_object=eth0)
        prefix = Prefix.objects.create(prefix='10.0.0.0/8')
        machine = create_test_virtualmachine('VM 1')
        group = make_group('Servers')
        add_member(group, ip_address=ip)
        add_member(group, prefix=prefix)
        add_member(group, virtual_machine=machine)
        for url in (reverse('ipam:ipaddress_delete', kwargs={'pk': ip.pk}),
                    reverse('ipam:prefix_delete', kwargs={'pk': prefix.pk}),
                    # The device would delete its IP address with it
                    reverse('dcim:device_delete', kwargs={'pk': device.pk}),
                    reverse('virtualization:virtualmachine_delete', kwargs={'pk': machine.pk})):
            with self.subTest(url):
                response = self.client.post(url, {'confirm': True}, follow=True)
                # NetBox lists the group memberships that keep the object
                self.assertContains(response, 'dependent objects were found')
                self.assertContains(response, 'Servers')
        self.assertEqual(group.members.count(), 3)
        self.assertTrue(IPAddress.objects.filter(pk=ip.pk).exists())

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_member_both_included_and_excluded(self):
        self.add_permissions('netbox_firewall_manager.add_firewallgroup')
        data = {**self.form_data, 'name': 'Group Y', 'excluded_member_objects': [self.host.pk]}
        response = self.client.post(reverse('plugins:netbox_firewall_manager:firewallgroup_add'), post_data(data))
        self.assertHttpStatus(response, 200)
        self.assertFalse(FirewallGroup.objects.filter(name='Group Y').exists())

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_cycle_rejected_in_form(self):
        parent = FirewallGroup.objects.get(name='Group 1')
        child = FirewallGroup.objects.get(name='Group 2')
        add_member(parent, member_group=child)
        self.add_permissions(
            'netbox_firewall_manager.view_firewallgroup', 'netbox_firewall_manager.change_firewallgroup'
        )
        data = {
            'name': child.name,
            'type': 'address',
            'ipv4': True,
            'ipv6': True,
            'member_objects': [self.host.pk],
            'member_groups': [parent.pk],
        }
        response = self.client.post(child.get_absolute_url() + 'edit/', post_data(data))
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Groups cannot contain each other')
        self.assertFalse(child.members.filter(member_group=parent).exists())

    def test_detail_view_nested_exceptions(self):
        inner = make_group('Inner')
        add_member(inner, member_object=make_address('Any', netaddr.IPNetwork('0.0.0.0/0'), address_type='network'))
        add_member(inner, excluded=True, member_object=make_address('Ten', netaddr.IPNetwork('10.0.0.0/8'),
                                                                    address_type='network'))
        parent = make_group('Parent')
        add_member(parent, member_group=inner)
        self.add_permissions('netbox_firewall_manager.view_firewallgroup')
        response = self.client.get(parent.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Excluded in nested groups')
        self.assertContains(response, '1 excluded')

    def test_duplicates(self):
        group = make_group('Doubles')
        with self.captureOnCommitCallbacks(execute=True):
            add_member(group, member_object=make_address('A', netaddr.IPNetwork('192.0.2.1/32')))
        self.add_permissions('netbox_firewall_manager.view_firewallgroup')

        # The card always has a Duplicates row: "None" without duplicates...
        response = self.client.get(group.get_absolute_url())
        self.assertContains(response, '<span id="attr_no_duplicates">None</span>', html=True)
        self.assertNotContains(response, 'included more than once')

        # ...the highlighted notice with them, and the list marks the group
        with self.captureOnCommitCallbacks(execute=True):
            add_member(group, member_object=make_address('B', netaddr.IPNetwork('192.0.2.1/32')))
        response = self.client.get(group.get_absolute_url())
        self.assertNotContains(response, 'attr_no_duplicates')
        self.assertContains(response, '1 value included more than once')
        response = self.client.get(self._get_url('list'))
        self.assertContains(response, 'mdi-content-duplicate')

    def test_detail_view_interface_group(self):
        group = make_group('Uplinks', type='interface')
        add_member(group, member_object=make_interface('eth0', 'eth0'))
        unnamed = make_interface('', 'wg7', description='Tunnel to the branch office')
        add_member(group, member_object=unnamed)
        self.add_permissions('netbox_firewall_manager.view_firewallgroup')
        response = self.client.get(group.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Interface objects')
        self.assertContains(response, 'eth0')
        # A member without a name is shown by its value, with its description
        self.assertContains(response, f'<a href="{unnamed.get_absolute_url()}">wg7</a>', html=True)
        self.assertContains(response, 'Tunnel to the branch office')

        eth1 = Interface.objects.create(device=create_test_device('Device 1'), name='eth1', type='1000base-t')
        add_member(group, interface=eth1)
        response = self.client.get(group.get_absolute_url())
        self.assertContains(response, 'eth1 (Device 1)')

    def test_detail_view_with_members(self):
        group = FirewallGroup.objects.get(name='Group 2')
        add_member(group, excluded=True, member_object=self.other)
        self.add_permissions('netbox_firewall_manager.view_firewallgroup')
        response = self.client.get(group.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, '10.0.0.1')
        self.assertContains(response, '10.0.0.2')
        # The summary has a row per member kind, without a total
        self.assertContains(response, 'Summary')
        self.assertNotContains(response, '>Total<')

        # The member table can be sorted and searched in the browser
        self.assertContains(response, 'netbox_firewall_manager/members.js')
        self.assertContains(response, 'data-fwm-members-search')
        self.assertContains(response, 'data-fwm-members-sort', count=5)
        self.assertContains(response, 'No matching members.')
        self.assertContains(response, 'data-search="Host 1 10.0.0.1"')

    def test_detail_view_without_members(self):
        group = make_group('Empty')
        self.add_permissions('netbox_firewall_manager.view_firewallgroup')
        response = self.client.get(group.get_absolute_url())
        self.assertContains(response, 'This group has no members.')
        # Nothing to sort or search
        self.assertNotContains(response, 'members.js')
        self.assertNotContains(response, 'data-fwm-members-search')
