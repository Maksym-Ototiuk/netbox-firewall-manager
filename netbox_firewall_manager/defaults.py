"""
Default objects and groups, created once, when the tables of the plugin are
created (the initial migration is applied).

- Address objects for "any" IPv4 and IPv6 address and for the networks
  that are not reachable on the Internet (private, shared, loopback,
  link-local, documentation, benchmarking, multicast and reserved networks;
  IANA special-purpose address registries, RFC 6890).
- The address group "Internet": any IPv4 and IPv6 address except these
  networks.

They are normal objects and groups: users can change or delete them. They
are not created again, unless the plugin tables are created again
(`migrate netbox_firewall_manager zero` and `migrate`). The plugin setting
`create_default_objects` turns this off.
"""

import logging

import netaddr
from django.db import transaction

from netbox.plugins import get_plugin_config

from .choices import AddressTypeChoices, GroupTypeChoices, ObjectTypeChoices

__all__ = (
    'ANY_NETWORKS',
    'INTERNET_GROUP',
    'NON_INTERNET_NETWORKS',
    'create_default_objects',
    'create_defaults_after_migrate',
)

logger = logging.getLogger('netbox_firewall_manager.defaults')

INITIAL_MIGRATION = ('netbox_firewall_manager', '0001_initial')

# (name, network, description)
ANY_NETWORKS = (
    ('Any IPv4', '0.0.0.0/0', 'Any IPv4 address'),
    ('Any IPv6', '::/0', 'Any IPv6 address'),
)
NON_INTERNET_NETWORKS = (
    # IPv4
    ('This network 0.0.0.0/8', '0.0.0.0/8', '"This network" (RFC 791)'),
    ('Private-use 10.0.0.0/8', '10.0.0.0/8', 'Private-use network (RFC 1918)'),
    ('Shared address space 100.64.0.0/10', '100.64.0.0/10', 'Shared address space, carrier-grade NAT (RFC 6598)'),
    ('Loopback 127.0.0.0/8', '127.0.0.0/8', 'Loopback (RFC 1122)'),
    ('Link-local 169.254.0.0/16', '169.254.0.0/16', 'Link-local (RFC 3927)'),
    ('Private-use 172.16.0.0/12', '172.16.0.0/12', 'Private-use network (RFC 1918)'),
    ('IETF protocol assignments 192.0.0.0/24', '192.0.0.0/24', 'IETF protocol assignments (RFC 6890)'),
    ('Documentation 192.0.2.0/24', '192.0.2.0/24', 'Documentation, TEST-NET-1 (RFC 5737)'),
    ('Private-use 192.168.0.0/16', '192.168.0.0/16', 'Private-use network (RFC 1918)'),
    ('Benchmarking 198.18.0.0/15', '198.18.0.0/15', 'Benchmarking (RFC 2544)'),
    ('Documentation 198.51.100.0/24', '198.51.100.0/24', 'Documentation, TEST-NET-2 (RFC 5737)'),
    ('Documentation 203.0.113.0/24', '203.0.113.0/24', 'Documentation, TEST-NET-3 (RFC 5737)'),
    ('Multicast 224.0.0.0/4', '224.0.0.0/4', 'Multicast (RFC 5771)'),
    ('Reserved 240.0.0.0/4', '240.0.0.0/4', 'Reserved for future use and limited broadcast (RFC 1112, RFC 919)'),
    # IPv6
    ('Unspecified ::/128', '::/128', 'Unspecified address (RFC 4291)'),
    ('Loopback ::1/128', '::1/128', 'Loopback (RFC 4291)'),
    ('IPv4-mapped ::ffff:0:0/96', '::ffff:0:0/96', 'IPv4-mapped addresses (RFC 4291)'),
    ('Local-use translation 64:ff9b:1::/48', '64:ff9b:1::/48', 'Local-use IPv4/IPv6 translation (RFC 8215)'),
    ('Discard-only 100::/64', '100::/64', 'Discard-only (RFC 6666)'),
    ('Benchmarking 2001:2::/48', '2001:2::/48', 'Benchmarking (RFC 5180)'),
    ('Documentation 2001:db8::/32', '2001:db8::/32', 'Documentation (RFC 3849)'),
    ('Documentation 3fff::/20', '3fff::/20', 'Documentation (RFC 9637)'),
    ('SRv6 SIDs 5f00::/16', '5f00::/16', 'Segment Routing (SRv6) SIDs (RFC 9602)'),
    ('Unique local fc00::/7', 'fc00::/7', 'Unique local addresses (RFC 4193)'),
    ('Link-local fe80::/10', 'fe80::/10', 'Link-local unicast (RFC 4291)'),
    ('Site-local fec0::/10', 'fec0::/10', 'Site-local, deprecated (RFC 3879)'),
    ('Multicast ff00::/8', 'ff00::/8', 'Multicast (RFC 4291)'),
)
INTERNET_GROUP = (
    'Internet',
    'Public addresses: any IPv4 and IPv6 address except private, special-purpose and reserved networks',
)


def _network_object(name, network, description):
    from .models import FirewallObject

    obj = FirewallObject.objects.filter(name__iexact=name).first()
    if obj is not None:
        return obj
    obj = FirewallObject(
        name=name,
        type=ObjectTypeChoices.TYPE_ADDRESS,
        address_type=AddressTypeChoices.TYPE_NETWORK,
        address=netaddr.IPNetwork(network),
        description=description,
    )
    obj.full_clean()
    obj.save()
    return obj


def create_default_objects():
    """
    Create the default objects and the group "Internet". Objects and groups
    that already exist (by name) are kept as they are. Returns the group.
    """
    from .models import FirewallGroup, FirewallGroupMember

    with transaction.atomic():
        included = [_network_object(*args) for args in ANY_NETWORKS]
        excluded = [_network_object(*args) for args in NON_INTERNET_NETWORKS]

        name, description = INTERNET_GROUP
        group = FirewallGroup.objects.filter(name__iexact=name).first()
        if group is not None:
            return group
        group = FirewallGroup(name=name, type=GroupTypeChoices.TYPE_ADDRESS, description=description)
        group.full_clean()
        group.save()
        for obj, is_excluded in [(o, False) for o in included] + [(o, True) for o in excluded]:
            member = FirewallGroupMember(group=group, member_object=obj, excluded=is_excluded)
            member.full_clean()
            member.save()
    return group


def create_defaults_after_migrate(sender, plan=None, **kwargs):
    """
    post_migrate handler: create the default objects when the initial
    migration of the plugin has just been applied.
    """
    if not get_plugin_config('netbox_firewall_manager', 'create_default_objects'):
        return
    applied = any(
        (migration.app_label, migration.name) == INITIAL_MIGRATION and not backwards
        for migration, backwards in plan or []
    )
    if not applied:
        return
    group = create_default_objects()
    stdout = kwargs.get('stdout')
    if stdout is not None and kwargs.get('verbosity', 1) >= 1:
        stdout.write(f'  Firewall Manager: created the default address group "{group}"\n')
    logger.info('Created the default objects and the group "%s"', group)
