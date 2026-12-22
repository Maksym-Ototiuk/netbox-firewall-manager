"""
Parsing and formatting of addresses, ports and interface names.

Patterns use the NetBox syntax for bulk creation: `6[1-3]00` expands to
6100, 6200 and 6300, `10.0.[1-3].0/24` to three networks, `eth[0-3]` to
four interface names. As in NetBox, Bulk Create takes one pattern; only the
port list of a service is a list (`80, 443`).
"""

import re

import netaddr
from django.core.exceptions import ValidationError
from django.db.backends.postgresql.psycopg_any import NumericRange
from django.utils.translation import gettext as _

from utilities.data import get_inclusive_integer_range_bounds, ranges_to_string
from utilities.forms.constants import (
    ALPHANUMERIC_EXPANSION_PATTERN,
    IP4_EXPANSION_PATTERN,
    IP6_EXPANSION_PATTERN,
)
from utilities.forms.utils import expand_alphanumeric_pattern, expand_ipnetwork_pattern

__all__ = (
    'INTERFACE_NAME_MAX_LENGTH',
    'MAX_EXPANDED_ITEMS',
    'PORT_MAX',
    'PORT_MIN',
    'expand_address_pattern',
    'expand_interface_pattern',
    'expand_port_pattern',
    'expand_port_patterns',
    'format_port_ranges',
    'max_prefixlen',
    'parse_host',
    'parse_ip',
    'parse_network',
    'parse_port_ranges',
    'parse_wildcard_mask',
    'port_range_bounds',
    'split_items',
    'validate_interface_name',
)

PORT_MIN = 1
PORT_MAX = 65535

# Upper limit for the number of values that one input may expand to
MAX_EXPANDED_ITEMS = 10000


def split_items(text):
    """
    Split a list of values separated by commas or whitespace. Commas inside
    square brackets belong to a pattern (`[1,3-5]`) and do not split.
    """
    items = []
    current = []
    depth = 0
    for char in text or '':
        if char == '[':
            depth += 1
        elif char == ']':
            depth = max(depth - 1, 0)
        if depth == 0 and (char == ',' or char.isspace()):
            if current:
                items.append(''.join(current))
                current = []
            continue
        current.append(char)
    if current:
        items.append(''.join(current))
    return items


def _check_size(values):
    if len(values) > MAX_EXPANDED_ITEMS:
        raise ValidationError(
            _('The input expands to more than {limit} values.').format(
                limit=MAX_EXPANDED_ITEMS
            )
        )


def _expand_alphanumeric(text):
    """
    Expand one pattern as NetBox expands the names of new interfaces:
    `eth[0-1]` gives ['eth0', 'eth1'], `[ge,xe]-0/0/[0-1]` four names. Text
    without a pattern is one value, commas and spaces included.
    """
    text = (text or '').strip()
    if not text:
        return []
    if re.search(ALPHANUMERIC_EXPANSION_PATTERN, text):
        values = [str(value) for value in expand_alphanumeric_pattern(text)]
    else:
        values = [text]
    _check_size(values)
    return values


#
# Ports
#


def expand_port_patterns(text):
    """
    Expand the port list of a service (ports, port ranges and patterns) into
    a list of strings, one port or range per item: `80, 6[1-3]00, 8000-8100`
    gives ['80', '6100', '6200', '6300', '8000-8100'].
    """
    values = []
    for item in split_items(text):
        if re.search(ALPHANUMERIC_EXPANSION_PATTERN, item):
            values.extend(str(value) for value in expand_alphanumeric_pattern(item))
        else:
            values.append(item)
        _check_size(values)
    return values


def _parse_port(value, item):
    if not value.isdigit():
        raise ValidationError(
            _('"{item}" is not a port or a port range.').format(item=item)
        )
    port = int(value)
    if not PORT_MIN <= port <= PORT_MAX:
        raise ValidationError(
            _('Port {port} is out of range ({min}-{max}).').format(
                port=port, min=PORT_MIN, max=PORT_MAX
            )
        )
    return port


def parse_port_range(item):
    """
    Parse one port (`80`) or port range (`8000-8100` or `8000:8100`) into an
    inclusive (lower, upper) tuple.
    """
    parts = re.split(r'[-:]', item.strip())
    if len(parts) == 1:
        port = _parse_port(parts[0], item)
        return port, port
    if len(parts) == 2:
        lower = _parse_port(parts[0], item)
        upper = _parse_port(parts[1], item)
        if lower > upper:
            raise ValidationError(
                _('Invalid port range "{item}": the first port is greater than the last.').format(
                    item=item
                )
            )
        return lower, upper
    raise ValidationError(
        _('"{item}" is not a port or a port range.').format(item=item)
    )


def merge_port_ranges(bounds):
    """
    Sort inclusive (lower, upper) tuples and merge overlapping and adjacent
    ones: 80, 81, 443, 8000-8100, 8050 gives 80-81, 443, 8000-8100.
    """
    merged = []
    for lower, upper in sorted(bounds):
        if merged and lower <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], upper))
        else:
            merged.append((lower, upper))
    return merged


def expand_port_pattern(text):
    """
    Expand one port pattern of Bulk Create into ports or port ranges, one
    service each: `6[1-3]00` gives ['6100', '6200', '6300'], `8000-8100` one
    range. Lists (`80, 443`) are not accepted.
    """
    values = _expand_alphanumeric(text)
    for value in values:
        parse_port_range(value)
    return values


def parse_port_ranges(text):
    """
    Parse a port list with ranges and patterns into a sorted list of merged
    NumericRanges (half-open, as PostgreSQL stores integer ranges). An empty
    input gives an empty list.
    """
    bounds = [parse_port_range(item) for item in expand_port_patterns(text)]
    return [
        NumericRange(lower, upper + 1, bounds='[)')
        for lower, upper in merge_port_ranges(bounds)
    ]


def port_range_bounds(ranges):
    """
    Inclusive (lower, upper) tuples of a list of NumericRanges.
    """
    return [get_inclusive_integer_range_bounds(r) for r in ranges or []]


def format_port_ranges(ranges):
    """
    `80,443,8000-8100` for a list of NumericRanges.
    """
    return ranges_to_string(ranges or [])


#
# Addresses
#


def max_prefixlen(ip):
    """
    The prefix length of a single address: 32 for IPv4, 128 for IPv6.
    """
    return 32 if ip.version == 4 else 128


def parse_ip(text):
    """
    Parse a single IP address without a prefix length.
    """
    text = (text or '').strip()
    if '/' in text:
        raise ValidationError(
            _('"{value}": enter an address without a prefix length.').format(value=text)
        )
    try:
        return netaddr.IPAddress(text)
    except (netaddr.AddrFormatError, ValueError, TypeError):
        raise ValidationError(_('"{value}" is not an IP address.').format(value=text))


def parse_host(text):
    """
    Parse a host address (`10.0.0.1`, also accepted as `10.0.0.1/32`) into an
    IPNetwork with the full prefix length.
    """
    text = (text or '').strip()
    if '/' in text:
        try:
            network = netaddr.IPNetwork(text)
        except (netaddr.AddrFormatError, ValueError, TypeError):
            raise ValidationError(_('"{value}" is not an IP address.').format(value=text))
        if network.prefixlen != max_prefixlen(network):
            raise ValidationError(
                _(
                    '"{value}" is a network. Enter a host address without a prefix length, '
                    'or choose the address type Network.'
                ).format(value=text)
            )
        return network
    ip = parse_ip(text)
    return netaddr.IPNetwork(f'{ip}/{max_prefixlen(ip)}')


def parse_network(text):
    """
    Parse a network in CIDR notation (`10.0.0.0/24`). Host bits must be zero.
    """
    text = (text or '').strip()
    if '/' not in text:
        raise ValidationError(
            _('"{value}": enter a network with a prefix length, for example 10.0.0.0/24.').format(
                value=text
            )
        )
    try:
        network = netaddr.IPNetwork(text)
    except (netaddr.AddrFormatError, ValueError, TypeError):
        raise ValidationError(_('"{value}" is not a network.').format(value=text))
    if network.ip != network.network:
        raise ValidationError(
            _('"{value}" has host bits set. Did you mean {network}?').format(
                value=text, network=network.cidr
            )
        )
    return network


def parse_wildcard_mask(text):
    """
    Parse an IPv4 wildcard mask (`0.0.255.0`). Set bits are "don't care" bits;
    they do not have to be contiguous.
    """
    text = (text or '').strip()
    try:
        mask = netaddr.IPAddress(text)
    except (netaddr.AddrFormatError, ValueError, TypeError):
        raise ValidationError(_('"{value}" is not a wildcard mask.').format(value=text))
    if mask.version != 4:
        raise ValidationError(_('A wildcard mask must be an IPv4 mask.'))
    return mask


def expand_address_pattern(text):
    """
    Expand one address pattern of Bulk Create, as NetBox expands new IP
    addresses: `10.0.[1-3].0/24` gives three networks. Text without a pattern
    is one address.
    """
    text = (text or '').strip()
    if not text:
        return []
    if re.search(IP4_EXPANSION_PATTERN, text) and ':' not in text:
        values = list(expand_ipnetwork_pattern(text, 4))
    elif re.search(IP6_EXPANSION_PATTERN, text) and ':' in text:
        values = list(expand_ipnetwork_pattern(text, 6))
    else:
        values = [text]
    _check_size(values)
    return values


#
# Interface names
#

# As the name of a NetBox interface (dcim.Interface, virtualization.VMInterface)
INTERFACE_NAME_MAX_LENGTH = 64


def validate_interface_name(name):
    """
    Raise a ValidationError unless `name` can be an interface name: as in
    NetBox, any text of 1 to 64 characters. Whether the device accepts the
    name (Linux allows 15 characters, no spaces, "/" or ":") is up to the
    administrator, as for any other value.
    """
    if not name:
        raise ValidationError(_('Enter the interface name.'))
    if len(name) > INTERFACE_NAME_MAX_LENGTH:
        raise ValidationError(
            _('The interface name "{name}" is longer than {length} characters.').format(
                name=name, length=INTERFACE_NAME_MAX_LENGTH
            )
        )


def expand_interface_pattern(text):
    """
    Expand one interface name pattern of Bulk Create, as NetBox does when it
    creates interfaces: `eth[0-2]` gives ['eth0', 'eth1', 'eth2'],
    `Gi0/[1-3]` three names.
    """
    return _expand_alphanumeric(text)
