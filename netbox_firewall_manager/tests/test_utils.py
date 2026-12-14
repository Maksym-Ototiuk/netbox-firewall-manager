from django.core.exceptions import ValidationError
from django.test import SimpleTestCase

from netbox_firewall_manager.utils import (
    expand_address_patterns,
    expand_interface_patterns,
    expand_port_patterns,
    format_port_ranges,
    parse_host,
    parse_network,
    parse_port_ranges,
    parse_wildcard_mask,
    port_range_bounds,
    split_items,
    validate_interface_name,
)


class SplitItemsTestCase(SimpleTestCase):

    def test_commas_and_whitespace(self):
        self.assertEqual(split_items('80, 443 8080,,'), ['80', '443', '8080'])

    def test_commas_inside_brackets(self):
        self.assertEqual(split_items('6[1,3]00, 22'), ['6[1,3]00', '22'])


class PortTestCase(SimpleTestCase):

    def test_patterns(self):
        self.assertEqual(expand_port_patterns('6[1-3]00, 22'), ['6100', '6200', '6300', '22'])

    def test_parse_and_merge(self):
        ranges = parse_port_ranges('443, 80, 81, 8000-8100, 8050, 9000:9010')
        self.assertEqual(port_range_bounds(ranges), [(80, 81), (443, 443), (8000, 8100), (9000, 9010)])
        self.assertEqual(format_port_ranges(ranges), '80-81,443,8000-8100,9000-9010')

    def test_empty(self):
        self.assertEqual(parse_port_ranges(''), [])
        self.assertEqual(format_port_ranges(None), '')

    def test_invalid(self):
        for value in ('0', '65536', 'http', '100-90', '1-2-3'):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                parse_port_ranges(value)


class AddressTestCase(SimpleTestCase):

    def test_host(self):
        self.assertEqual(str(parse_host('10.0.0.1')), '10.0.0.1/32')
        self.assertEqual(str(parse_host('10.0.0.1/32')), '10.0.0.1/32')
        self.assertEqual(str(parse_host('2001:db8::1')), '2001:db8::1/128')
        with self.assertRaises(ValidationError):
            parse_host('10.0.0.0/24')

    def test_network(self):
        self.assertEqual(str(parse_network('10.0.0.0/24')), '10.0.0.0/24')
        with self.assertRaises(ValidationError):
            parse_network('10.0.0.0')
        with self.assertRaisesMessage(ValidationError, 'Did you mean 10.0.0.0/24?'):
            parse_network('10.0.0.1/24')

    def test_wildcard_mask(self):
        self.assertEqual(str(parse_wildcard_mask('0.0.255.0')), '0.0.255.0')
        with self.assertRaises(ValidationError):
            parse_wildcard_mask('::ff')

    def test_address_patterns(self):
        self.assertEqual(
            expand_address_patterns('10.0.[1-3].0/24'),
            ['10.0.1.0/24', '10.0.2.0/24', '10.0.3.0/24'],
        )
        self.assertEqual(expand_address_patterns('2001:db8::[a-b]'), ['2001:db8::a', '2001:db8::b'])


class InterfaceNameTestCase(SimpleTestCase):

    def test_patterns(self):
        self.assertEqual(expand_interface_patterns('eth[0-2], wg0'), ['eth0', 'eth1', 'eth2', 'wg0'])
        self.assertEqual(expand_interface_patterns('[ge,xe]-[0-1]'), ['ge-0', 'ge-1', 'xe-0', 'xe-1'])
        self.assertEqual(expand_interface_patterns('ens[3,5] bond0'), ['ens3', 'ens5', 'bond0'])

    def test_valid_names(self):
        for name in ('eth0', 'ens3', 'wg0', 'br-0a1b2c3d4e5f', 'eth0.100', 'veth_1@if2', 'a' * 15):
            with self.subTest(name):
                validate_interface_name(name)

    def test_invalid_names(self):
        for name in ('', 'a' * 16, 'eth 0', 'eth0:1', 'Gi1/0/1', '.', '..', 'eth"0', "eth'0", 'eth\\0', 'ethé'):
            with self.subTest(name):
                with self.assertRaises(ValidationError):
                    validate_interface_name(name)
