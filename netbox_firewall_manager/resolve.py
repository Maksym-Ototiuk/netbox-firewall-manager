"""
Resolution of groups: the addresses, services or targets a group stands
for, after nested groups are expanded and the IPv4/IPv6 filter is applied.

The result is used for the group page (members, summary, duplicates) and
for the calculated fields of FirewallGroup (compliance, duplicates, content
hash). Policies will use it to render rules.

IPv4/IPv6 filter: a member passes on only the IP versions that are enabled
on every group between the member and the group being resolved (the
filters are intersected along the path).

Excluded members (except): the entries of a group are the entries of its
included members, nested groups expanded, and separately those of its own
excluded members. The excluded members of nested groups are not subtracted
from these lists; they are counted (nested_except_*) and kept in the tree of
results (MemberResult.nested), from which rules are rendered exactly.
"""

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field

import netaddr
from django.utils.translation import gettext_lazy as _

from .choices import (
    PORT_SERVICE_TYPES,
    AddressTypeChoices,
    GroupTypeChoices,
    ObjectTypeChoices,
    ServiceTypeChoices,
)
from .compliance import UFW_IP_PROTOCOLS

__all__ = (
    'ALL_FAMILIES',
    'Entry',
    'GroupResult',
    'MemberResult',
    'compute_compliance',
    'object_entries',
    'resolve_group',
)

ALL_FAMILIES = frozenset({4, 6})

# Order and labels of the kinds of members (summary panel and member table)
MEMBER_KIND_LABELS = {
    'member_group': _('Groups'),
    'ip_address': _('IP addresses'),
    'prefix': _('Prefixes'),
    'interface': _('Interfaces'),
    'device': _('Devices'),
    'virtual_machine': _('Virtual machines'),
    'vm_interface': _('VM interfaces'),
}
OBJECT_KIND_LABELS = {
    ObjectTypeChoices.TYPE_ADDRESS: _('Address objects'),
    ObjectTypeChoices.TYPE_SERVICE: _('Service objects'),
    ObjectTypeChoices.TYPE_TARGET: _('Targets'),
    ObjectTypeChoices.TYPE_INTERFACE: _('Interface objects'),
}
MEMBER_TYPE_LABELS = {
    'member_group': _('Group'),
    'ip_address': _('IP address'),
    'prefix': _('Prefix'),
    'interface': _('Interface'),
    'device': _('Device'),
    'virtual_machine': _('Virtual machine'),
    'vm_interface': _('VM interface'),
}
OBJECT_TYPE_LABELS = {
    ObjectTypeChoices.TYPE_ADDRESS: _('Address object'),
    ObjectTypeChoices.TYPE_SERVICE: _('Service object'),
    ObjectTypeChoices.TYPE_TARGET: _('Target'),
    ObjectTypeChoices.TYPE_INTERFACE: _('Interface object'),
}


@dataclass(frozen=True)
class Entry:
    """
    One address, network, range, wildcard, service entry or target.

    key: canonical value, used to find duplicates and for the content hash
    label: display value
    family: 4 or 6 for addresses, None otherwise
    kind: host, network, range, wildcard, service, target or interface
    """

    key: str
    label: str
    family: int | None
    kind: str


@dataclass
class MemberResult:
    """
    A direct member of a group with the entries it passes on. The member
    table of the group page shows one row per member; nested groups are not
    expanded there.
    """

    member: object
    kind: str
    obj: object
    type_label: str
    name: str
    entries: list
    # The member has entries, but none of them passes the IPv4/IPv6 filter
    filtered: bool = False
    # The member has no entries at all (e.g. a device without a primary IP)
    empty: bool = False
    nested: object = None

    @property
    def excluded(self):
        return self.member.excluded

    @property
    def warning(self):
        """
        Text for a member that passes no addresses on, or None.
        """
        if self.filtered:
            return _(
                'This member passes no addresses on: all its addresses are of an IP version '
                'that is disabled in this group or in a group between.'
            )
        if self.empty:
            if self.kind == 'member_group':
                return _('This group is empty.')
            return _('This member has no addresses.')
        return None

    @property
    def value_sort_key(self):
        """
        Sort key of the value column of the member table, compared as natural
        text (numbers by value): addresses first (IPv4 before IPv6, then by
        address and prefix length), then other values, then nested groups by
        their number of values, then members without values.
        """
        if self.kind == 'member_group' and not self.warning:
            return f'2 {len(self.entries)}'
        if self.warning or not self.entries:
            return '3'
        entry = self.entries[0]
        if entry.family:
            return address_sort_key(entry.label)
        return f'1 {entry.label}'

    @property
    def search_text(self):
        """
        Text the quick search of the member table looks in: the name, the
        values shown (not those of nested groups) and the description.
        """
        parts = [str(self.name)]
        if self.kind != 'member_group' and not self.warning:
            parts.extend(entry.label for entry in self.entries)
        parts.append(getattr(self.obj, 'description', '') or '')
        return ' '.join(part for part in parts if part)


def address_sort_key(label):
    """
    Sort key of an address (`10.0.0.1`, `10.0.0.0/24`, a range `a-b` or a
    wildcard `a mask`), compared as natural text: IPv4 before IPv6, then the
    (first) address as a number, then the prefix length.
    """
    text = re.split(r'[-\s]', label.strip(), maxsplit=1)[0]
    try:
        network = netaddr.IPNetwork(text)
    except (netaddr.AddrFormatError, ValueError, TypeError):
        return f'1 {label}'
    return f'0 {network.version} {int(network.ip):039d} {network.prefixlen:03d}'


@dataclass
class GroupResult:
    group: object
    families: frozenset
    members: list = field(default_factory=list)
    # Entries of the included members, nested groups expanded
    include_entries: list = field(default_factory=list)
    # Entries of the excluded members, nested groups expanded
    exclude_entries: list = field(default_factory=list)
    has_wildcard: bool = False
    has_range: bool = False
    has_except: bool = False
    # ('tcp'|'udp'|'icmp'|'icmpv6', None) or ('ip', <protocol number>)
    protocols: set = field(default_factory=set)
    technologies: set = field(default_factory=set)
    hash: str = ''
    cycle: bool = False
    # Excluded members of the nested groups (at any depth) and their entries
    nested_except_members: int = 0
    nested_except_entries: int = 0

    @property
    def except_member_count(self):
        """
        Excluded members of this group and of its nested groups.
        """
        return sum(1 for m in self.members if m.excluded) + self.nested_except_members

    @property
    def except_entry_count(self):
        """
        Entries excluded in this group and in its nested groups.
        """
        return len(self.exclude_entries) + self.nested_except_entries

    @property
    def duplicates(self):
        """
        {label: count} of the entries that are included more than once.
        """
        counts = Counter(entry.key for entry in self.include_entries)
        labels = {entry.key: entry.label for entry in self.include_entries}
        return {labels[key]: count for key, count in counts.items() if count > 1}

    @property
    def summary(self):
        """
        Rows of the summary panel: number of direct members of each kind and
        number of entries they resolve to.
        """
        rows = []
        included = [m for m in self.members if not m.excluded]
        kinds = {}
        for member in included:
            kinds.setdefault(member.kind, []).append(member)
        order = ['member_object', *MEMBER_KIND_LABELS.keys()]
        for kind in order:
            members = kinds.get(kind)
            if not members:
                continue
            if kind == 'member_object':
                label = OBJECT_KIND_LABELS.get(self.group.type, _('Objects'))
            else:
                label = MEMBER_KIND_LABELS[kind]
            rows.append({
                'label': label,
                'direct': len(members),
                'resolved': sum(len(m.entries) for m in members),
            })
        excluded = [m for m in self.members if m.excluded]
        if excluded:
            rows.append({
                'label': _('Excluded'),
                'direct': len(excluded),
                'resolved': sum(len(m.entries) for m in excluded),
                'excluded': True,
            })
        if self.nested_except_members:
            rows.append({
                'label': _('Excluded in nested groups'),
                'direct': self.nested_except_members,
                'resolved': self.nested_except_entries,
                'excluded': True,
                'tooltip': _(
                    'Members excluded inside nested groups (at any depth) / the values they stand for. They are '
                    'not subtracted from the values above; the rules of policies apply them. The page of each '
                    'nested group lists them.'
                ),
            })
        return rows


#
# Entries of single objects
#


def _host_entry(ip):
    max_len = 32 if ip.version == 4 else 128
    return Entry(key=f'{ip}/{max_len}', label=str(ip), family=ip.version, kind='host')


def _network_entry(network):
    cidr = network.cidr
    max_len = 32 if cidr.version == 4 else 128
    if cidr.prefixlen == max_len:
        return _host_entry(cidr.ip)
    return Entry(key=str(cidr), label=str(cidr), family=cidr.version, kind='network')


def object_entries(obj):
    """
    Entries of a FirewallObject.
    """
    if obj.type == ObjectTypeChoices.TYPE_ADDRESS:
        if obj.address is None:
            return []
        if obj.address_type == AddressTypeChoices.TYPE_HOST:
            return [_host_entry(obj.address.ip)]
        if obj.address_type == AddressTypeChoices.TYPE_NETWORK:
            return [_network_entry(obj.address)]
        if obj.address_type == AddressTypeChoices.TYPE_RANGE:
            label = obj.address_display
            return [Entry(key=label, label=label, family=obj.address.version, kind='range')]
        if obj.address_type == AddressTypeChoices.TYPE_WILDCARD:
            return [
                Entry(
                    key=f'{obj.address.ip}&{obj.wildcard_mask}',
                    label=obj.address_display,
                    family=4,
                    kind='wildcard',
                )
            ]
        return []
    if obj.type == ObjectTypeChoices.TYPE_SERVICE:
        return [Entry(key=e, label=e, family=None, kind='service') for e in obj.service_entries]
    if obj.type == ObjectTypeChoices.TYPE_TARGET:
        return [Entry(key=f'target:{obj.pk}', label=str(obj), family=None, kind='target')]
    if obj.type == ObjectTypeChoices.TYPE_INTERFACE:
        return _interface_entries(obj)
    return []


def _interface_entries(obj):
    """
    The entry of an interface object: its interface name.
    """
    if not obj.interface_name:
        return []
    return [Entry(key=f'name:{obj.interface_name}', label=obj.interface_name, family=None, kind='interface')]


def _ip_entries(ip_addresses):
    return [_host_entry(ip.address.ip) for ip in ip_addresses if ip is not None]


def _member_name(kind, obj):
    if kind == 'interface':
        return f'{obj.device} {obj.name}'
    if kind == 'vm_interface':
        return f'{obj.virtual_machine} {obj.name}'
    return str(obj)


def _netbox_interface_entry(kind, obj):
    """
    The entry of a NetBox interface in an interface group: the interface
    itself. The key holds its device or virtual machine: the same name on two
    devices is not a duplicate, and renaming or moving the interface changes
    the hash.
    """
    if kind == 'interface':
        scope, parent = f'device:{obj.device_id}', obj.device
    else:
        scope, parent = f'vm:{obj.virtual_machine_id}', obj.virtual_machine
    return Entry(key=f'{scope}:{obj.name}', label=f'{obj.name} ({parent})', family=None, kind='interface')


def _leaf_entries(kind, obj, group_type=GroupTypeChoices.TYPE_ADDRESS):
    """
    All entries of a member that is not a group, before the IPv4/IPv6 filter.
    A NetBox interface stands for its IP addresses in an address group, and
    for the interface itself in an interface group.
    """
    if kind == 'member_object':
        return object_entries(obj)
    if kind == 'ip_address':
        return _ip_entries([obj])
    if kind == 'prefix':
        return [_network_entry(obj.prefix)]
    if kind in ('interface', 'vm_interface'):
        if group_type == GroupTypeChoices.TYPE_INTERFACE:
            return [_netbox_interface_entry(kind, obj)]
        return _ip_entries(obj.ip_addresses.all())
    if kind in ('device', 'virtual_machine'):
        return _ip_entries([obj.primary_ip4, obj.primary_ip6])
    return []


def _members_queryset(group):
    return group.members.select_related(
        'member_object',
        'member_object__device__primary_ip4',
        'member_object__device__primary_ip6',
        'member_object__virtual_machine__primary_ip4',
        'member_object__virtual_machine__primary_ip6',
        'member_object__ip_address',
        'member_object__address_object',
        'member_group',
        'ip_address',
        'prefix',
        'interface__device',
        'device__primary_ip4',
        'device__primary_ip6',
        'virtual_machine__primary_ip4',
        'virtual_machine__primary_ip6',
        'vm_interface__virtual_machine',
    ).prefetch_related(
        'interface__ip_addresses',
        'vm_interface__ip_addresses',
    ).order_by('excluded', 'pk')


def _passes(entry, families):
    return entry.family is None or entry.family in families


def _hash(content):
    data = json.dumps(content, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(data.encode()).hexdigest()


def resolve_group(group, families=None, memo=None, _stack=()):
    """
    Resolve a FirewallGroup.

    families: the IP versions passed on by the groups above this one (None
    for the group itself). Only address groups filter by IP version.
    memo: a dict shared between calls, to resolve every (group, IP versions)
    only once.
    """
    if memo is None:
        memo = {}
    families = _group_families(group, families)

    key = (group.pk, families)
    if key in memo:
        return memo[key]

    result = GroupResult(group=group, families=families)

    if group.pk in _stack:
        # Groups cannot contain each other (validated when members are
        # added); stop here if the data is inconsistent anyway
        result.cycle = True
        return result

    own = {'include': [], 'exclude': [], 'groups': []}
    stack = (*_stack, group.pk)

    for member in _members_queryset(group):
        kind = member.member_field
        obj = member.member
        if kind is None or obj is None:
            continue

        if kind == 'member_group':
            member_result = _resolve_nested_member(member, obj, families, memo, stack, result)
            own['groups'].append([member.excluded, member_result.nested.hash])
            result.nested_except_members += member_result.nested.except_member_count
            result.nested_except_entries += member_result.nested.except_entry_count
        else:
            member_result = _resolve_leaf_member(member, kind, obj, families, result)
            own['exclude' if member.excluded else 'include'].extend(member_result.entries)

        if member.excluded:
            result.exclude_entries.extend(member_result.entries)
            result.has_except |= bool(member_result.entries)
        else:
            result.include_entries.extend(member_result.entries)
        result.members.append(member_result)

    result.hash = _hash({
        'type': group.type,
        'families': sorted(families) if group.type == GroupTypeChoices.TYPE_ADDRESS else [],
        'include': sorted(e.key for e in own['include']),
        'exclude': sorted(e.key for e in own['exclude']),
        'groups': sorted(own['groups']),
    })
    memo[key] = result
    return result


def _group_families(group, families):
    """
    The IP versions a group passes on: those of an address group, intersected with the ones passed on from
    above. Other group types do not filter by IP version.
    """
    if group.type != GroupTypeChoices.TYPE_ADDRESS:
        return ALL_FAMILIES
    return group.families if families is None else (families & group.families)


def _resolve_nested_member(member, obj, families, memo, stack, result):
    nested = resolve_group(obj, families, memo, stack)
    unfiltered = resolve_group(obj, None, memo, stack)
    entries = list(nested.include_entries)

    result.has_wildcard |= nested.has_wildcard
    result.has_range |= nested.has_range
    result.has_except |= nested.has_except
    result.protocols |= nested.protocols
    result.technologies |= nested.technologies
    result.cycle |= nested.cycle

    return MemberResult(
        member=member,
        kind='member_group',
        obj=obj,
        type_label=MEMBER_TYPE_LABELS['member_group'],
        name=str(obj),
        entries=entries,
        filtered=not entries and bool(unfiltered.include_entries),
        empty=not unfiltered.include_entries,
        nested=nested,
    )


def _resolve_leaf_member(member, kind, obj, families, result):
    all_entries = _leaf_entries(kind, obj, result.group.type)
    entries = [e for e in all_entries if _passes(e, families)]

    result.has_wildcard |= any(e.kind == 'wildcard' for e in entries)
    result.has_range |= any(e.kind == 'range' for e in entries)

    if kind == 'member_object':
        type_label = OBJECT_TYPE_LABELS.get(obj.type, _('Object'))
        if obj.type == ObjectTypeChoices.TYPE_SERVICE:
            result.protocols |= _service_protocols(obj)
        elif obj.type == ObjectTypeChoices.TYPE_TARGET and obj.technology:
            result.technologies.add(obj.technology)
    else:
        type_label = MEMBER_TYPE_LABELS[kind]

    return MemberResult(
        member=member,
        kind=kind,
        obj=obj,
        type_label=type_label,
        name=_member_name(kind, obj),
        entries=entries,
        filtered=bool(all_entries) and not entries,
        empty=not all_entries,
    )


def _service_protocols(obj):
    protocols = set()
    if obj.service_type in PORT_SERVICE_TYPES:
        protocols.update((protocol, None) for protocol in PORT_SERVICE_TYPES[obj.service_type])
    elif obj.service_type == ServiceTypeChoices.TYPE_ICMP:
        protocols.add(('icmp', None))
    elif obj.service_type == ServiceTypeChoices.TYPE_ICMPV6:
        protocols.add(('icmpv6', None))
    elif obj.service_type == ServiceTypeChoices.TYPE_IP:
        protocols.add(('ip', obj.ip_protocol))
    return protocols


def compute_compliance(result):
    """
    Return {'compliant_ufw': bool, 'compliant_nftables': bool} for a
    GroupResult. The criteria are described in compliance.py.
    """
    group_type = result.group.type
    if group_type == GroupTypeChoices.TYPE_ADDRESS:
        ufw = not (result.has_wildcard or result.has_range or result.has_except)
        nftables = True
    elif group_type == GroupTypeChoices.TYPE_SERVICE:
        ufw = all(
            protocol in ('tcp', 'udp') or (protocol == 'ip' and number in UFW_IP_PROTOCOLS)
            for protocol, number in result.protocols
        )
        nftables = True
    elif group_type == GroupTypeChoices.TYPE_INTERFACE:
        # UFW takes one interface per rule (a group becomes one rule per interface), nftables a set of names
        ufw = nftables = True
    else:
        ufw = result.technologies <= {'ufw'}
        nftables = result.technologies <= {'nftables'}
    return {'compliant_ufw': ufw, 'compliant_nftables': nftables}
