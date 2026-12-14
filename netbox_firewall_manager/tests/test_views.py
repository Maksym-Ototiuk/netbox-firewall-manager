import netaddr
from django.test import override_settings
from django.urls import reverse

from dcim.models import Interface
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
            'pattern': '6[1-2]00, 8000-8100',
            'type': 'service',
            'service_type': 'udp',
            'name': '{protocol}-{value}',
        }
        response = self.client.post(reverse('plugins:netbox_firewall_manager:firewallobject_bulk_add'), data)
        self.assertHttpStatus(response, 302)
        created = FirewallObject.objects.filter(name__startswith='udp-').order_by('name')
        self.assertEqual([o.name for o in created], ['udp-6100', 'udp-6200', 'udp-8000-8100'])
        self.assertEqual(created[2].service_entries, ['udp/8000-8100'])

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_bulk_add_requires_value_placeholder(self):
        self.add_permissions('netbox_firewall_manager.add_firewallobject')
        data = {
            'pattern': '10.7.[1-3].1',
            'type': 'address',
            'address_type': 'host',
            'name': 'host',
        }
        response = self.client.post(reverse('plugins:netbox_firewall_manager:firewallobject_bulk_add'), data)
        self.assertHttpStatus(response, 200)
        self.assertFalse(FirewallObject.objects.filter(name='host').exists())

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_add_interface_objects(self):
        self.add_permissions('netbox_firewall_manager.add_firewallobject')
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        machine = create_test_virtualmachine('VM 1')
        vm_eth1 = VMInterface.objects.create(virtual_machine=machine, name='eth1')
        url = reverse('plugins:netbox_firewall_manager:firewallobject_add')

        for interface_type in ('device', 'virtual-machine', 'name'):
            with self.subTest(interface_type):
                response = self.client.get(f'{url}?type=interface&interface_type={interface_type}')
                self.assertHttpStatus(response, 200)
                self.assertContains(response, 'Interface type')

        for data in (
            {'interface_type': 'name', 'interface_name': 'wg0'},
            {'interface_type': 'device', 'device': device.pk, 'interface': eth0.pk},
            {'interface_type': 'virtual-machine', 'virtual_machine': machine.pk, 'vm_interface': vm_eth1.pk},
        ):
            with self.subTest(data['interface_type']):
                data = {'name': f'By {data["interface_type"]}', 'type': 'interface', **data}
                self.assertHttpStatus(self.client.post(url, post_data(data)), 302)
        created = dict(FirewallObject.objects.filter(type='interface').values_list('name', 'interface_name'))
        self.assertEqual(created, {'By name': 'wg0', 'By device': 'eth0', 'By virtual-machine': 'eth1'})

        response = self.client.post(url, post_data({'name': 'Bad', 'type': 'interface', 'interface_type': 'name',
                                                     'interface_name': 'eth 0'}))
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'not a valid Linux interface name')

    def test_interface_detail(self):
        self.add_permissions('netbox_firewall_manager.view_firewallobject')
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        obj = make_interface('Uplink', interface=eth0)
        response = self.client.get(obj.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Device 1')
        self.assertNotContains(response, 'Not a valid Linux interface name')

        # Renamed in NetBox to a name Linux does not accept
        FirewallObject.objects.filter(pk=obj.pk).update(interface_name='Gi1/0/1')
        response = self.client.get(obj.get_absolute_url())
        self.assertContains(response, 'Not a valid Linux interface name')

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_bulk_add_interfaces(self):
        self.add_permissions('netbox_firewall_manager.add_firewallobject')
        url = reverse('plugins:netbox_firewall_manager:firewallobject_bulk_add')
        data = {'pattern': 'eth[0-1], wg0', 'type': 'interface', 'interface_type': 'name', 'name': 'if-{value}'}
        self.assertHttpStatus(self.client.post(url, data), 302)
        created = dict(FirewallObject.objects.filter(name__startswith='if-').values_list('name', 'interface_name'))
        self.assertEqual(created, {'if-eth0': 'eth0', 'if-eth1': 'eth1', 'if-wg0': 'wg0'})

        device = create_test_device('Device 1')
        interfaces = [
            Interface.objects.create(device=device, name=f'ens{n}', type='1000base-t') for n in (3, 4)
        ]
        other = create_test_device('Device 2')
        Interface.objects.create(device=other, name='ens5', type='1000base-t')

        # Every interface of the pattern must exist on the device
        data = {'pattern': 'ens[3-5]', 'type': 'interface', 'interface_type': 'device', 'device': device.pk,
                'name': 'dev-{value}'}
        response = self.client.post(url, data)
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Not found on the selected device in NetBox: ens5')
        self.assertFalse(FirewallObject.objects.filter(name__startswith='dev-').exists())

        data['pattern'] = 'ens[3-4]'
        self.assertHttpStatus(self.client.post(url, data), 302)
        created = FirewallObject.objects.filter(name__startswith='dev-').order_by('name')
        self.assertEqual([obj.interface for obj in created], interfaces)

        data = {'pattern': 'ens3', 'type': 'interface', 'interface_type': 'device', 'name': 'no-device'}
        response = self.client.post(url, data)
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Select the device of the interfaces.')

    # Related objects offered in the forms are limited to those the user may view
    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_import_interfaces(self):
        self.add_permissions('netbox_firewall_manager.add_firewallobject')
        devices = [create_test_device('Device 1'), create_test_device('Device 2')]
        interfaces = [Interface.objects.create(device=d, name='eth0', type='1000base-t') for d in devices]
        machine = create_test_virtualmachine('VM 1')
        vm_interface = VMInterface.objects.create(virtual_machine=machine, name='eth0')
        csv = '\n'.join((
            'name,type,interface_type,device,interface,virtual_machine,vm_interface,interface_name',
            'Imported 1,interface,device,Device 2,eth0,,,',
            'Imported 2,interface,virtual-machine,,,VM 1,eth0,',
            'Imported 3,interface,name,,,,,wg0',
        ))
        response = self.client.post(
            reverse('plugins:netbox_firewall_manager:firewallobject_bulk_import'),
            {'data': csv, 'format': ImportFormatChoices.CSV, 'csv_delimiter': CSVDelimiterChoices.AUTO},
        )
        self.assertHttpStatus(response, 302)
        self.assertEqual(FirewallObject.objects.get(name='Imported 1').interface, interfaces[1])
        self.assertEqual(FirewallObject.objects.get(name='Imported 2').vm_interface, vm_interface)
        self.assertEqual(FirewallObject.objects.get(name='Imported 3').interface_name, 'wg0')

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_netbox_interface_deletion_refused(self):
        self.add_permissions('dcim.delete_interface')
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        make_interface('Uplink', interface=eth0)
        response = self.client.post(reverse('dcim:interface_delete', kwargs={'pk': eth0.pk}), {'confirm': True},
                                    follow=True)
        self.assertContains(response, 'dependent objects were found')
        self.assertContains(response, 'Uplink')
        self.assertTrue(Interface.objects.filter(pk=eth0.pk).exists())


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

    def test_detail_view_interface_group(self):
        group = make_group('Uplinks', type='interface')
        add_member(group, member_object=make_interface('eth0', 'eth0'))
        self.add_permissions('netbox_firewall_manager.view_firewallgroup')
        response = self.client.get(group.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Interface objects')
        self.assertContains(response, 'eth0')

    def test_detail_view_with_members(self):
        group = FirewallGroup.objects.get(name='Group 2')
        add_member(group, excluded=True, member_object=self.other)
        self.add_permissions('netbox_firewall_manager.view_firewallgroup')
        response = self.client.get(group.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, '10.0.0.1')
        self.assertContains(response, '10.0.0.2')
