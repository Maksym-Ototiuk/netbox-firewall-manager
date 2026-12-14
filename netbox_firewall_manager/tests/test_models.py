import netaddr
from django.core.exceptions import ValidationError
from django.db.backends.postgresql.psycopg_any import NumericRange
from django.db.models import ProtectedError
from django.test import TestCase

from dcim.models import Interface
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
from netbox_firewall_manager.models import FirewallGroupMember, FirewallObject
from netbox_firewall_manager.utils import parse_port_ranges


class AddressObjectTestCase(TestCase):

    def test_host_normalized(self):
        obj = make_address('Host', netaddr.IPNetwork('10.0.0.1/32'))
        self.assertEqual(obj.address_display, '10.0.0.1')
        self.assertIsNone(obj.end_address)
        self.assertIsNone(obj.wildcard_mask)

    def test_host_with_prefix_rejected(self):
        with self.assertRaises(ValidationError):
            make_address('Host', netaddr.IPNetwork('10.0.0.1/24'))

    def test_network_host_bits(self):
        with self.assertRaisesMessage(ValidationError, 'Did you mean 10.0.0.0/24?'):
            make_address('Net', netaddr.IPNetwork('10.0.0.1/24'), address_type='network')

    def test_range(self):
        obj = make_address(
            'Range', netaddr.IPNetwork('10.0.0.10/32'), address_type='range',
            end_address=netaddr.IPNetwork('10.0.0.20/32'),
        )
        self.assertEqual(obj.address_display, '10.0.0.10-10.0.0.20')
        with self.assertRaises(ValidationError):
            make_address(
                'Range 2', netaddr.IPNetwork('10.0.0.20/32'), address_type='range',
                end_address=netaddr.IPNetwork('10.0.0.10/32'),
            )

    def test_wildcard(self):
        obj = make_address(
            'Wildcard', netaddr.IPNetwork('10.1.2.3/32'), address_type='wildcard', wildcard_mask='0.0.255.0',
        )
        # The "don't care" bits are cleared
        self.assertEqual(str(obj.address.ip), '10.1.0.3')
        with self.assertRaises(ValidationError):
            make_address(
                'Wildcard 6', netaddr.IPNetwork('2001:db8::1/128'), address_type='wildcard',
                wildcard_mask='0.0.255.0',
            )

    def test_fields_of_other_types_cleared(self):
        obj = make_address(
            'Host', netaddr.IPNetwork('10.0.0.1/32'), ports=parse_port_ranges('80'), technology='ufw',
        )
        self.assertIsNone(obj.ports)
        self.assertEqual(obj.technology, '')

    def test_unique_name_case_insensitive(self):
        make_address('Host', netaddr.IPNetwork('10.0.0.1/32'))
        with self.assertRaises(ValidationError):
            make_address('HOST', netaddr.IPNetwork('10.0.0.2/32'))


class ServiceObjectTestCase(TestCase):

    def test_tcp(self):
        obj = make_service('Web', ports=parse_port_ranges('80,443'))
        self.assertEqual(obj.service_entries, ['tcp/80', 'tcp/443'])
        self.assertEqual(obj.service_display, 'TCP 80,443')
        self.assertTrue(obj.is_multi_entry_service)

    def test_udp(self):
        obj = make_service('DNS', service_type='udp', ports=parse_port_ranges('53'))
        self.assertEqual(obj.service_entries, ['udp/53'])
        self.assertEqual(obj.service_display, 'UDP 53')
        self.assertFalse(obj.is_multi_entry_service)

    def test_tcp_udp(self):
        obj = make_service('DNS both', service_type='tcp-udp', ports=parse_port_ranges('53,8000-8100'))
        self.assertEqual(obj.service_entries, ['tcp/53', 'tcp/8000-8100', 'udp/53', 'udp/8000-8100'])
        self.assertEqual(obj.service_display, 'TCP/UDP 53,8000-8100')
        self.assertTrue(obj.is_multi_entry_service)

    def test_ports_out_of_range(self):
        with self.assertRaises(ValidationError):
            make_service('Too high', ports=[NumericRange(80, 70000, bounds='[)')])

    def test_ports_required(self):
        with self.assertRaises(ValidationError):
            make_service('Empty')

    def test_icmp(self):
        obj = make_service('Echo', service_type='icmp', icmp_type=8, icmp_code=0, ports=parse_port_ranges('80'))
        self.assertEqual(obj.service_entries, ['icmp/8/0'])
        self.assertIsNone(obj.ports)
        with self.assertRaises(ValidationError):
            make_service('Code only', service_type='icmp', icmp_code=0)

    def test_ip_protocol(self):
        obj = make_service('GRE', service_type='ip', ip_protocol=47)
        self.assertEqual(obj.service_entries, ['ip/47'])
        for number in (1, 6, 17, 58):
            with self.subTest(number=number), self.assertRaises(ValidationError):
                make_service(f'Proto {number}', service_type='ip', ip_protocol=number)


class TargetObjectTestCase(TestCase):

    def test_management_address(self):
        host = make_address('Mgmt', netaddr.IPNetwork('192.0.2.10/32'))
        target = make_object(name='Server', type='target', technology='ufw', address_object=host)
        self.assertEqual(target.management_port, 22)
        self.assertEqual(str(target.management_address), '192.0.2.10')

    def test_technology_required(self):
        with self.assertRaises(ValidationError):
            make_object(name='Server', type='target')

    def test_address_object_must_be_host(self):
        net = make_address('Net', netaddr.IPNetwork('192.0.2.0/24'), address_type='network')
        with self.assertRaises(ValidationError):
            make_object(name='Server', type='target', technology='ufw', address_object=net)

    def test_device_and_vm_exclusive(self):
        from utilities.testing import create_test_virtualmachine

        device = create_test_device('Device 1')
        vm = create_test_virtualmachine('VM 1')
        with self.assertRaises(ValidationError):
            make_object(name='Server', type='target', technology='ufw', device=device, virtual_machine=vm)


class GroupTestCase(TestCase):

    def test_type_mismatch(self):
        group = make_group('Services', type='service')
        host = make_address('Host', netaddr.IPNetwork('10.0.0.1/32'))
        with self.assertRaises(ValidationError):
            add_member(group, member_object=host)

    def test_excluded_only_in_address_groups(self):
        group = make_group('Services', type='service')
        service = make_service('Web', ports=parse_port_ranges('80'))
        with self.assertRaises(ValidationError):
            add_member(group, excluded=True, member_object=service)

    def test_netbox_members_only_in_address_groups(self):
        group = make_group('Services', type='service')
        device = create_test_device('Device 1')
        with self.assertRaises(ValidationError):
            add_member(group, device=device)

    def test_cycle(self):
        a = make_group('A')
        b = make_group('B')
        c = make_group('C')
        add_member(a, member_group=b)
        add_member(b, member_group=c)
        message = 'The group "A" cannot be added to "C": "C" is already a member of "A" (A → B → C)'
        with self.assertRaisesMessage(ValidationError, message):
            add_member(c, member_group=a)
        with self.assertRaises(ValidationError):
            add_member(a, member_group=a)

    def test_exactly_one_member(self):
        group = make_group('A')
        host = make_address('Host', netaddr.IPNetwork('10.0.0.1/32'))
        other = make_group('B')
        with self.assertRaises(ValidationError):
            add_member(group, member_object=host, member_group=other)
        with self.assertRaises(ValidationError):
            add_member(group)

    def test_ip_version_required(self):
        with self.assertRaises(ValidationError):
            make_group('None', ipv4=False, ipv6=False)

    def test_non_address_group_has_both_versions(self):
        group = make_group('Services', type='service', ipv4=False)
        self.assertTrue(group.ipv4)
        self.assertTrue(group.ipv6)

    def test_type_locked_with_members(self):
        group = make_group('A')
        add_member(group, member_object=make_address('Host', netaddr.IPNetwork('10.0.0.1/32')))
        group.type = 'service'
        with self.assertRaises(ValidationError):
            group.full_clean()

    def test_member_deletion_protected(self):
        group = make_group('A')
        host = make_address('Host', netaddr.IPNetwork('10.0.0.1/32'))
        add_member(group, member_object=host)
        with self.assertRaises(ProtectedError):
            host.delete()
        group.delete()
        self.assertFalse(FirewallGroupMember.objects.exists())
        host.delete()
        self.assertFalse(FirewallObject.objects.exists())

    def test_netbox_member_deleted_with_object(self):
        group = make_group('A')
        device = create_test_device('Device 1')
        add_member(group, device=device)
        device.delete()
        self.assertFalse(group.members.exists())


class InterfaceObjectTestCase(TestCase):

    def test_name(self):
        obj = make_interface('Uplink', ' wg0 ')
        self.assertEqual(obj.interface_name, 'wg0')
        self.assertEqual(obj.value_display, 'wg0')
        self.assertIsNone(obj.interface_parent)

    def test_invalid_name(self):
        for name in ('', 'a' * 16, 'eth 0', 'eth0:1', 'a/b'):
            with self.subTest(name):
                with self.assertRaises(ValidationError) as cm:
                    make_interface(f'Interface {name}', name)
                self.assertIn('interface_name', cm.exception.message_dict)

    def test_device_interface(self):
        device = create_test_device('Device 1')
        interface = Interface.objects.create(device=device, name='ens3', type='1000base-t')
        obj = make_interface('Server ens3', interface=interface, interface_name='ignored', device=device)
        self.assertEqual(obj.interface_name, 'ens3')
        self.assertEqual(obj.value_display, 'ens3 (Device 1)')
        self.assertEqual(obj.interface_parent, device)
        # The device of the form only narrows the choice of interfaces
        self.assertIsNone(obj.device)

    def test_vm_interface(self):
        machine = create_test_virtualmachine('VM 1')
        interface = VMInterface.objects.create(virtual_machine=machine, name='eth1')
        obj = make_interface('VM eth1', vm_interface=interface)
        self.assertEqual(obj.interface_name, 'eth1')
        self.assertEqual(obj.value_display, 'eth1 (VM 1)')
        self.assertIsNone(obj.interface)

    def test_interface_required(self):
        with self.assertRaises(ValidationError) as cm:
            make_object(name='No interface', type='interface', interface_type='device')
        self.assertIn('interface', cm.exception.message_dict)
        with self.assertRaises(ValidationError) as cm:
            make_object(name='No type', type='interface', interface_name='eth0')
        self.assertIn('interface_type', cm.exception.message_dict)

    def test_netbox_name_must_be_a_linux_name(self):
        device = create_test_device('Switch 1')
        interface = Interface.objects.create(device=device, name='GigabitEthernet1/0/1', type='1000base-t')
        with self.assertRaises(ValidationError) as cm:
            make_interface('Switch port', interface=interface)
        self.assertIn('interface', cm.exception.message_dict)

    def test_fields_of_other_types_cleared(self):
        obj = make_object(
            name='eth0', type='interface', interface_type='name', interface_name='eth0',
            address_type='host', service_type='tcp', technology='ufw', management_port=22,
        )
        self.assertEqual((obj.address_type, obj.service_type, obj.technology), ('', '', ''))
        self.assertIsNone(obj.management_port)
        host = make_address('Host', netaddr.IPNetwork('10.0.0.1/32'), interface_type='name', interface_name='eth0')
        self.assertEqual((host.interface_type, host.interface_name), ('', ''))

    def test_netbox_objects_protected(self):
        device = create_test_device('Device 1')
        interface = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        machine = create_test_virtualmachine('VM 1')
        vm_interface = VMInterface.objects.create(virtual_machine=machine, name='eth0')
        objects = [make_interface('Device eth0', interface=interface), make_interface('VM eth0', vm_interface=vm_interface)]
        for netbox_object in (interface, device, vm_interface, machine):
            with self.subTest(str(netbox_object)):
                with self.assertRaises(ProtectedError):
                    netbox_object.delete()
        for obj in objects:
            obj.delete()
        device.delete()
        machine.delete()

    def test_interface_groups(self):
        eth0 = make_interface('eth0', 'eth0')
        host = make_address('Host', netaddr.IPNetwork('10.0.0.1/32'))
        interfaces = make_group('Uplinks', type='interface')
        add_member(interfaces, member_object=eth0)
        with self.assertRaises(ValidationError):
            add_member(interfaces, member_object=host)
        with self.assertRaises(ValidationError):
            add_member(make_group('Addresses'), member_object=eth0)
        with self.assertRaises(ValidationError):
            add_member(interfaces, excluded=True, member_object=make_interface('eth1', 'eth1'))
