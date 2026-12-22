import netaddr
from django.core.exceptions import ValidationError
from django.db.backends.postgresql.psycopg_any import NumericRange
from django.db.models import ProtectedError
from django.test import TestCase

from dcim.models import Interface
from ipam.models import IPAddress, Prefix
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

    def test_name_optional_and_not_unique(self):
        make_address('Host', netaddr.IPNetwork('10.0.0.1/32'))
        make_address('HOST', netaddr.IPNetwork('10.0.0.2/32'))
        first = make_address('', netaddr.IPNetwork('10.0.0.0/24'), address_type='network')
        second = make_address('', netaddr.IPNetwork('10.0.0.0/24'), address_type='network')
        self.assertEqual((str(first), str(second)), ('10.0.0.0/24', '10.0.0.0/24'))
        self.assertEqual(FirewallObject.objects.filter(name__iexact='host').count(), 2)

    def test_str_without_name(self):
        host = make_address('Management', netaddr.IPNetwork('192.0.2.10/32'))
        cases = (
            (make_object(name='', type='target', technology='ufw', address_object=host,
                         device=create_test_device('srv1')), 'srv1'),
            (make_object(name='', type='target', technology='nftables', address_object=host),
             'nftables 192.0.2.10:22'),
            (make_address('', netaddr.IPNetwork('10.0.0.1/32')), '10.0.0.1'),
            (make_address('', netaddr.IPNetwork('10.0.0.10/32'), address_type='range',
                          end_address=netaddr.IPNetwork('10.0.0.20/32')), '10.0.0.10-10.0.0.20'),
            (make_service('', ports=parse_port_ranges('443')), 'TCP 443'),
            (make_service('', ports=parse_port_ranges('80,443,8000-8100')), 'TCP 80,...'),
            (make_service('', service_type='tcp-udp', ports=parse_port_ranges('53')), 'TCP/UDP 53'),
            (make_service('', service_type='icmp', icmp_type=8), 'ICMP type 8'),
            (make_interface('', 'wg0'), 'wg0'),
            (make_address('Named', netaddr.IPNetwork('10.0.0.2/32')), 'Named'),
        )
        for obj, expected in cases:
            with self.subTest(expected):
                self.assertEqual(str(obj), expected)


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

    def test_netbox_members_by_group_type(self):
        device = create_test_device('Device 1')
        interface = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        vm_interface = VMInterface.objects.create(virtual_machine=create_test_virtualmachine('VM 1'), name='eth0')
        services = make_group('Services', type='service')
        for member in ({'device': device}, {'interface': interface}):
            with self.subTest(member), self.assertRaises(ValidationError):
                add_member(services, **member)

        # Interface groups take interfaces (the interfaces themselves), nothing else of NetBox
        interfaces = make_group('Uplinks', type='interface')
        add_member(interfaces, interface=interface)
        add_member(interfaces, vm_interface=vm_interface)
        with self.assertRaises(ValidationError) as cm:
            add_member(interfaces, device=device)
        self.assertIn('Interface groups accept NetBox interfaces and VM interfaces only.', cm.exception.messages)
        with self.assertRaises(ValidationError):
            add_member(interfaces, excluded=True, interface=Interface.objects.create(
                device=device, name='eth1', type='1000base-t'
            ))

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

    def test_netbox_members_protected(self):
        """
        IP addresses, prefixes, devices and virtual machines that are members of a group cannot be deleted. A device
        whose IP address is a member cannot be deleted either: NetBox would delete the IP address with it.
        """
        device = create_test_device('Device 1')
        interface = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        ip = IPAddress.objects.create(address='192.0.2.1/24', assigned_object=interface)
        prefix = Prefix.objects.create(prefix='10.0.0.0/8')
        other_device = create_test_device('Device 2')
        machine = create_test_virtualmachine('VM 1')
        group = make_group('A')
        members = [
            add_member(group, ip_address=ip),
            add_member(group, prefix=prefix),
            add_member(group, device=other_device),
            add_member(group, virtual_machine=machine),
        ]
        for netbox_object in (ip, device, prefix, other_device, machine):
            with self.subTest(str(netbox_object)), self.assertRaises(ProtectedError):
                netbox_object.delete()
        self.assertEqual(group.members.count(), 4)

        # Removed from the group, they can be deleted
        for member in members:
            member.delete()
        for netbox_object in (device, prefix, other_device, machine):
            netbox_object.delete()
        self.assertFalse(IPAddress.objects.filter(pk=ip.pk).exists())

    def test_interface_members_protected(self):
        """
        An interface that is a member of a group (of any type) cannot be deleted, nor its device or virtual machine.
        """
        device = create_test_device('Device 1')
        interface = Interface.objects.create(device=device, name='eth0', type='1000base-t')
        machine = create_test_virtualmachine('VM 1')
        vm_interface = VMInterface.objects.create(virtual_machine=machine, name='eth0')
        members = [
            add_member(make_group('Uplinks', type='interface'), interface=interface),
            add_member(make_group('Addresses'), vm_interface=vm_interface),
        ]
        for netbox_object in (interface, device, vm_interface, machine):
            with self.subTest(str(netbox_object)), self.assertRaises(ProtectedError):
                netbox_object.delete()

        # Removed from the groups, they can be deleted
        for member in members:
            member.delete()
        device.delete()
        machine.delete()


class InterfaceObjectTestCase(TestCase):

    def test_name(self):
        obj = make_interface('Uplink', ' wg0 ')
        self.assertEqual(obj.interface_name, 'wg0')
        self.assertEqual(obj.value_display, 'wg0')

    def test_names_of_network_devices(self):
        # As in NetBox: Linux rules are not checked
        for name in ('GigabitEthernet0/1', 'eth0:1', 'Ethernet 1/1', 'a' * 64):
            with self.subTest(name):
                self.assertEqual(make_interface('', name).interface_name, name)

    def test_invalid_name(self):
        for name in ('', '  ', 'a' * 65):
            with self.subTest(name):
                with self.assertRaises(ValidationError) as cm:
                    make_interface(f'Interface {name}', name)
                self.assertIn('interface_name', cm.exception.message_dict)

    def test_fields_of_other_types_cleared(self):
        obj = make_object(
            name='eth0', type='interface', interface_name='eth0',
            address_type='host', service_type='tcp', technology='ufw', management_port=22,
        )
        self.assertEqual((obj.address_type, obj.service_type, obj.technology), ('', '', ''))
        self.assertIsNone(obj.management_port)
        host = make_address('Host', netaddr.IPNetwork('10.0.0.1/32'), interface_name='eth0')
        self.assertEqual(host.interface_name, '')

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
