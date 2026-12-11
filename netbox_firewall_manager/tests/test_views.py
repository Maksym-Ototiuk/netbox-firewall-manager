import netaddr
from django.test import override_settings
from django.urls import reverse

from utilities.testing import ViewTestCases, create_tags, post_data

from .custom import ModelViewTestCase
from .helpers import add_member, make_address, make_group, make_service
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
            'name,type,address_type,address,service_type,tcp_ports',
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
            'protocol': 'udp',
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

    def test_detail_view_with_members(self):
        group = FirewallGroup.objects.get(name='Group 2')
        add_member(group, excluded=True, member_object=self.other)
        self.add_permissions('netbox_firewall_manager.view_firewallgroup')
        response = self.client.get(group.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, '10.0.0.1')
        self.assertContains(response, '10.0.0.2')
