import uuid
from unittest import mock

import netaddr
from django.db import connection
from django.test import RequestFactory, TestCase
from django.test.utils import CaptureQueriesContext

from core.models import ObjectChange
from dcim.models import Interface
from ipam.models import IPAddress, Prefix
from netbox.context_managers import event_tracking
from users.models import User
from utilities.testing import create_test_device, create_test_virtualmachine
from virtualization.models import VMInterface

from .helpers import (
    add_member,
    make_address,
    make_group,
    make_interface,
    make_object,
    make_service,
)
from netbox_firewall_manager.models import FirewallGroup, FirewallObject
from netbox_firewall_manager.resolve import resolve_group
from netbox_firewall_manager.utils import parse_port_ranges


def labels(entries):
    return sorted(entry.label for entry in entries)


class ResolveTestCase(TestCase):

    def test_objects_and_netbox_members(self):
        group = make_group('Mixed')
        add_member(group, member_object=make_address('Host', netaddr.IPNetwork('10.0.0.1/32')))
        add_member(group, prefix=Prefix.objects.create(prefix='10.1.0.0/16'))
        add_member(group, ip_address=IPAddress.objects.create(address='10.2.0.1/24'))

        result = resolve_group(group)
        self.assertEqual(labels(result.include_entries), ['10.0.0.1', '10.1.0.0/16', '10.2.0.1'])
        self.assertEqual(len(result.members), 3)

    def test_interface_and_device_members(self):
        device = create_test_device('Device 1')
        interface = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        ip4 = IPAddress.objects.create(address='192.0.2.1/24', assigned_object=interface)
        ip6 = IPAddress.objects.create(address='2001:db8::1/64', assigned_object=interface)
        device.primary_ip4 = ip4
        device.save()

        group = make_group('Interfaces')
        add_member(group, interface=interface)
        self.assertEqual(labels(resolve_group(group).include_entries), ['192.0.2.1', '2001:db8::1'])

        group = make_group('Devices')
        add_member(group, device=device)
        self.assertEqual(labels(resolve_group(group).include_entries), ['192.0.2.1'])
        device.primary_ip6 = ip6
        device.save()
        self.assertEqual(labels(resolve_group(group).include_entries), ['192.0.2.1', '2001:db8::1'])

    def test_ip_versions_intersect_along_nesting(self):
        child = make_group('Child')
        add_member(child, member_object=make_address('Host 4', netaddr.IPNetwork('10.0.0.1/32')))
        add_member(child, member_object=make_address('Host 6', netaddr.IPNetwork('2001:db8::1/128')))
        only6 = make_group('Only 6')
        add_member(only6, member_object=make_address('Other 6', netaddr.IPNetwork('2001:db8::2/128')))

        parent = make_group('Parent', ipv6=False)
        add_member(parent, member_group=child)
        add_member(parent, member_group=only6)

        result = resolve_group(parent)
        self.assertEqual(labels(result.include_entries), ['10.0.0.1'])
        by_name = {m.name: m for m in result.members}
        self.assertFalse(by_name['Child'].filtered)
        # Every address of this member is filtered out: shown red with a warning
        self.assertTrue(by_name['Only 6'].filtered)
        self.assertTrue(by_name['Only 6'].warning)

        # A child group can only narrow what the parent passes on
        child.ipv4 = False
        child.save()
        self.assertEqual(labels(resolve_group(parent).include_entries), [])

    def test_excluded_members(self):
        group = make_group('Except')
        add_member(group, member_object=make_address('Net', netaddr.IPNetwork('10.0.0.0/24'), address_type='network'))
        add_member(group, excluded=True, member_object=make_address('Host', netaddr.IPNetwork('10.0.0.1/32')))
        result = resolve_group(group)
        self.assertTrue(result.has_except)
        self.assertEqual(labels(result.exclude_entries), ['10.0.0.1'])
        rows = {row['label']: row for row in result.summary}
        self.assertEqual(rows['Excluded']['direct'], 1)

    def test_duplicates(self):
        group = make_group('Dup')
        add_member(group, member_object=make_address('Host', netaddr.IPNetwork('10.0.0.1/32')))
        add_member(group, ip_address=IPAddress.objects.create(address='10.0.0.1/24'))
        nested = make_group('Nested')
        add_member(nested, member_object=make_address('Host 2', netaddr.IPNetwork('10.0.0.1/32')))
        add_member(group, member_group=nested)
        self.assertEqual(resolve_group(group).duplicates, {'10.0.0.1': 3})

    def test_hash(self):
        a = make_group('A')
        b = make_group('B')
        host = make_address('Host', netaddr.IPNetwork('10.0.0.1/32'))
        add_member(a, member_object=host)
        add_member(b, member_object=host)
        hash_a = resolve_group(a).hash
        # The hash depends on the content, not on the name of the group
        self.assertEqual(hash_a, resolve_group(b).hash)

        host.address = netaddr.IPNetwork('10.0.0.2/32')
        host.save()
        self.assertNotEqual(hash_a, resolve_group(a).hash)

        b.ipv6 = False
        b.save()
        self.assertNotEqual(resolve_group(a).hash, resolve_group(b).hash)


class RecalculationTestCase(TestCase):
    """
    Calculated fields are updated when the transaction is committed.
    """

    def refresh(self, group):
        return FirewallGroup.objects.get(pk=group.pk)

    def test_address_group_compliance(self):
        with self.captureOnCommitCallbacks(execute=True):
            group = make_group('Group')
            add_member(group, member_object=make_address('Host', netaddr.IPNetwork('10.0.0.1/32')))
        group = self.refresh(group)
        self.assertTrue(group.compliant_ufw)
        self.assertTrue(group.compliant_nftables)
        self.assertEqual(len(group.content_hash), 64)

        with self.captureOnCommitCallbacks(execute=True):
            add_member(
                group,
                member_object=make_address(
                    'Wildcard', netaddr.IPNetwork('10.0.0.1/32'), address_type='wildcard', wildcard_mask='0.0.255.0'
                ),
            )
        group = self.refresh(group)
        self.assertFalse(group.compliant_ufw)
        self.assertTrue(group.compliant_nftables)

    def test_parent_groups_recalculated(self):
        with self.captureOnCommitCallbacks(execute=True):
            child = make_group('Child')
            parent = make_group('Parent')
            add_member(parent, member_group=child)
        self.assertTrue(self.refresh(parent).compliant_ufw)

        with self.captureOnCommitCallbacks(execute=True):
            add_member(child, excluded=True, member_object=make_address('Host', netaddr.IPNetwork('10.0.0.1/32')))
        self.assertFalse(self.refresh(child).compliant_ufw)
        self.assertFalse(self.refresh(parent).compliant_ufw)

    def test_duplicates_flag(self):
        with self.captureOnCommitCallbacks(execute=True):
            group = make_group('Group')
            add_member(group, member_object=make_address('Host', netaddr.IPNetwork('10.0.0.1/32')))
            add_member(group, member_object=make_address('Same', netaddr.IPNetwork('10.0.0.1/32')))
        self.assertTrue(self.refresh(group).has_duplicates)

    def test_service_group_compliance(self):
        with self.captureOnCommitCallbacks(execute=True):
            group = make_group('Services', type='service')
            add_member(group, member_object=make_service('Web', ports=parse_port_ranges('80,443')))
            add_member(
                group,
                member_object=make_service('DNS', service_type='tcp-udp', ports=parse_port_ranges('53')),
            )
            add_member(group, member_object=make_service('GRE', service_type='ip', ip_protocol=47))
        self.assertTrue(self.refresh(group).compliant_ufw)

        with self.captureOnCommitCallbacks(execute=True):
            add_member(group, member_object=make_service('Ping', service_type='icmp', icmp_type=8))
        group = self.refresh(group)
        self.assertFalse(group.compliant_ufw)
        self.assertTrue(group.compliant_nftables)

    def test_target_group_compliance(self):
        def target(name, technology, address):
            host = make_address(f'{name} mgmt', netaddr.IPNetwork(address))
            return make_object(name=name, type='target', technology=technology, address_object=host)

        with self.captureOnCommitCallbacks(execute=True):
            group = make_group('Targets', type='target')
            add_member(group, member_object=target('A', 'ufw', '192.0.2.1/32'))
        group = self.refresh(group)
        self.assertTrue(group.compliant_ufw)
        self.assertFalse(group.compliant_nftables)

        with self.captureOnCommitCallbacks(execute=True):
            add_member(group, member_object=target('B', 'nftables', '192.0.2.2/32'))
        group = self.refresh(group)
        self.assertFalse(group.compliant_ufw)
        self.assertFalse(group.compliant_nftables)


class SignalTestCase(TestCase):
    """
    Changes of NetBox objects recalculate the groups that use them.
    """

    def test_ip_address_moved_to_another_interface(self):
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        eth1 = Interface.objects.create(device=device, name='eth1', type='1000base-t')
        with self.captureOnCommitCallbacks(execute=True):
            group = make_group('Group')
            add_member(group, interface=eth0)
        empty_hash = FirewallGroup.objects.get(pk=group.pk).content_hash

        with self.captureOnCommitCallbacks(execute=True):
            ip = IPAddress.objects.create(address='192.0.2.1/24', assigned_object=eth0)
        full_hash = FirewallGroup.objects.get(pk=group.pk).content_hash
        self.assertNotEqual(empty_hash, full_hash)

        with self.captureOnCommitCallbacks(execute=True):
            ip.assigned_object = eth1
            ip.save()
        self.assertEqual(FirewallGroup.objects.get(pk=group.pk).content_hash, empty_hash)

    def test_ip_address_deleted(self):
        ip = IPAddress.objects.create(address='192.0.2.1/24')
        with self.captureOnCommitCallbacks(execute=True):
            group = make_group('Group')
            add_member(group, member_object=make_address('Host', netaddr.IPNetwork('192.0.2.1/32')))
            add_member(group, ip_address=ip)
        self.assertTrue(FirewallGroup.objects.get(pk=group.pk).has_duplicates)

        with self.captureOnCommitCallbacks(execute=True):
            ip.delete()
        self.assertFalse(FirewallGroup.objects.get(pk=group.pk).has_duplicates)

    def test_device_primary_ip_changed(self):
        device = create_test_device('Device 1')
        interface = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        ip = IPAddress.objects.create(address='192.0.2.1/24', assigned_object=interface)
        with self.captureOnCommitCallbacks(execute=True):
            group = make_group('Group')
            add_member(group, device=device)
        before = FirewallGroup.objects.get(pk=group.pk).content_hash

        with self.captureOnCommitCallbacks(execute=True):
            device.primary_ip4 = ip
            device.save()
        self.assertNotEqual(FirewallGroup.objects.get(pk=group.pk).content_hash, before)


def net(value):
    return netaddr.IPNetwork(value)


class InterfaceGroupTestCase(TestCase):

    def test_entries_and_duplicates(self):
        device = create_test_device('Device 1')
        eth0 = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        group = make_group('Uplinks', type='interface')
        add_member(group, member_object=make_interface('Name eth0', 'eth0'))
        add_member(group, member_object=make_interface('Also eth0', 'eth0'))
        add_member(group, member_object=make_interface('Device eth0', interface=eth0))

        result = resolve_group(group)
        self.assertEqual(labels(result.include_entries), ['eth0', 'eth0', 'eth0 (Device 1)'])
        # The same name on a device is another interface
        self.assertEqual(result.duplicates, {'eth0': 2})

    def test_compliance(self):
        with self.captureOnCommitCallbacks(execute=True):
            group = make_group('Uplinks', type='interface')
            add_member(group, member_object=make_interface('eth0', 'eth0'))
        group = FirewallGroup.objects.get(pk=group.pk)
        self.assertTrue(group.compliant_ufw)
        self.assertTrue(group.compliant_nftables)


class NestedExceptTestCase(TestCase):
    """
    The excluded members of nested groups are counted on the groups that contain them.
    """

    def test_counts(self):
        inner = make_group('Inner')
        add_member(inner, member_object=make_address('Any', net('0.0.0.0/0'), address_type='network'))
        add_member(inner, excluded=True, member_object=make_address('Ten', net('10.0.0.0/8'), address_type='network'))
        add_member(inner, excluded=True, member_object=make_address('Host 1', net('192.0.2.1/32')))
        middle = make_group('Middle')
        add_member(middle, member_group=inner)
        excluded = make_group('Excluded')
        add_member(excluded, member_object=make_address('Net 172', net('172.16.0.0/12'), address_type='network'))
        add_member(
            excluded, excluded=True, member_object=make_address('Net 172.16', net('172.16.0.0/16'), address_type='network')
        )
        parent = make_group('Parent')
        add_member(parent, member_group=middle)
        add_member(parent, member_object=make_address('Host 2', net('198.51.100.1/32')))
        add_member(parent, excluded=True, member_group=excluded)

        result = resolve_group(parent)
        self.assertEqual(labels(result.include_entries), ['0.0.0.0/0', '198.51.100.1'])
        self.assertEqual(labels(result.exclude_entries), ['172.16.0.0/12'])
        self.assertEqual((result.nested_except_members, result.nested_except_entries), (3, 3))
        self.assertEqual((result.except_member_count, result.except_entry_count), (4, 4))

        middle_result = next(m for m in result.members if m.obj == middle)
        self.assertEqual(middle_result.nested.except_entry_count, 2)
        rows = {row['label']: row for row in result.summary}
        self.assertEqual((rows['Excluded']['direct'], rows['Excluded']['resolved']), (1, 1))
        nested = rows['Excluded in nested groups']
        self.assertEqual((nested['direct'], nested['resolved'], nested['excluded']), (3, 3, True))

    def test_no_row_without_nested_exceptions(self):
        child = make_group('Child')
        add_member(child, member_object=make_address('Host', net('192.0.2.1/32')))
        parent = make_group('Parent')
        add_member(parent, member_group=child)
        result = resolve_group(parent)
        self.assertEqual(result.nested_except_members, 0)
        self.assertNotIn('Excluded in nested groups', [row['label'] for row in result.summary])


def _request(user):
    request = RequestFactory().get('/')
    request.id = uuid.uuid4()
    request.user = user
    return request


class InterfaceSignalTestCase(TestCase):
    """
    Interface objects follow the NetBox interfaces they use.
    """

    def setUp(self):
        self.device = create_test_device('Device 1')
        self.eth0 = Interface.objects.create(device=self.device, name='eth0', type='1000base-t')
        with self.captureOnCommitCallbacks(execute=True):
            self.obj = make_interface('Uplink', interface=self.eth0)
            self.group = make_group('Uplinks', type='interface')
            add_member(self.group, member_object=self.obj)

    def group_hash(self):
        return FirewallGroup.objects.get(pk=self.group.pk).content_hash

    def test_renamed(self):
        before = self.group_hash()
        user = User.objects.create_user(username='renamer')
        with self.captureOnCommitCallbacks(execute=True), event_tracking(_request(user)):
            self.eth0.snapshot()
            self.eth0.name = 'ens3'
            self.eth0.save()

        self.assertEqual(FirewallObject.objects.get(pk=self.obj.pk).interface_name, 'ens3')
        self.assertNotEqual(self.group_hash(), before)
        change = ObjectChange.objects.get(changed_object_id=self.obj.pk, changed_object_type__model='firewallobject')
        self.assertEqual(change.user, user)
        self.assertEqual(change.message, 'Interface renamed in NetBox: eth0 → ens3')
        self.assertEqual(change.postchange_data['interface_name'], 'ens3')

    def test_moved(self):
        before = self.group_hash()
        with self.captureOnCommitCallbacks(execute=True):
            self.eth0.device = create_test_device('Device 2')
            self.eth0.save()
        self.assertEqual(FirewallObject.objects.get(pk=self.obj.pk).interface_name, 'eth0')
        self.assertNotEqual(self.group_hash(), before)

    def test_other_changes(self):
        last_updated = FirewallObject.objects.get(pk=self.obj.pk).last_updated
        with mock.patch('netbox_firewall_manager.signals.schedule_objects') as schedule:
            self.eth0.description = 'Uplink'
            self.eth0.save()
        schedule.assert_not_called()
        self.assertEqual(FirewallObject.objects.get(pk=self.obj.pk).last_updated, last_updated)

    def test_unused_interface(self):
        eth1 = Interface.objects.create(device=self.device, name='eth1', type='1000base-t')
        with CaptureQueriesContext(connection) as queries:
            eth1.name = 'eth2'
            eth1.save()
        # One query finds that no interface object uses the interface
        plugin_queries = [q for q in queries.captured_queries if 'netbox_firewall_manager' in q['sql']]
        self.assertEqual(len(plugin_queries), 1)

    def test_vm_interface_renamed(self):
        machine = create_test_virtualmachine('VM 1')
        interface = VMInterface.objects.create(virtual_machine=machine, name='eth0')
        with self.captureOnCommitCallbacks(execute=True):
            obj = make_interface('VM uplink', vm_interface=interface)
            add_member(self.group, member_object=obj)
        before = self.group_hash()
        with self.captureOnCommitCallbacks(execute=True):
            interface.name = 'eth1'
            interface.save()
        self.assertEqual(FirewallObject.objects.get(pk=obj.pk).interface_name, 'eth1')
        self.assertNotEqual(self.group_hash(), before)
