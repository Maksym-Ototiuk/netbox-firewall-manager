from django.utils.translation import gettext_lazy as _

from utilities.choices import ChoiceSet

__all__ = (
    'AddressTypeChoices',
    'BulkServiceProtocolChoices',
    'GroupTypeChoices',
    'ObjectTypeChoices',
    'ServiceTypeChoices',
    'TargetPlatformChoices',
    'TechnologyChoices',
)


class ObjectTypeChoices(ChoiceSet):
    """
    The kind of an object. Groups use the same values for the kind of their
    members (an address group holds addresses, and so on).
    """

    TYPE_ADDRESS = 'address'
    TYPE_SERVICE = 'service'
    TYPE_TARGET = 'target'

    CHOICES = [
        (TYPE_ADDRESS, _('Address'), 'blue'),
        (TYPE_SERVICE, _('Service'), 'purple'),
        (TYPE_TARGET, _('Target'), 'orange'),
    ]


class GroupTypeChoices(ChoiceSet):
    TYPE_ADDRESS = ObjectTypeChoices.TYPE_ADDRESS
    TYPE_SERVICE = ObjectTypeChoices.TYPE_SERVICE
    TYPE_TARGET = ObjectTypeChoices.TYPE_TARGET

    CHOICES = [
        (TYPE_ADDRESS, _('Address group'), 'blue'),
        (TYPE_SERVICE, _('Service group'), 'purple'),
        (TYPE_TARGET, _('Target group'), 'orange'),
    ]


class AddressTypeChoices(ChoiceSet):
    TYPE_HOST = 'host'
    TYPE_NETWORK = 'network'
    TYPE_RANGE = 'range'
    TYPE_WILDCARD = 'wildcard'

    CHOICES = [
        (TYPE_HOST, _('Host')),
        (TYPE_NETWORK, _('Network')),
        (TYPE_RANGE, _('Range')),
        (TYPE_WILDCARD, _('Wildcard')),
    ]


class ServiceTypeChoices(ChoiceSet):
    """
    The kinds of services, as in FortiManager: TCP and UDP ports (one service
    may hold port lists for both protocols), ICMP or ICMPv6 with an optional
    type and code, or an IP protocol number.
    """

    TYPE_TCP_UDP = 'tcp-udp'
    TYPE_ICMP = 'icmp'
    TYPE_ICMPV6 = 'icmpv6'
    TYPE_IP = 'ip'

    CHOICES = [
        (TYPE_TCP_UDP, _('TCP/UDP')),
        (TYPE_ICMP, _('ICMP')),
        (TYPE_ICMPV6, _('ICMPv6')),
        (TYPE_IP, _('IP protocol')),
    ]


class BulkServiceProtocolChoices(ChoiceSet):
    """
    Protocols of services created in bulk: one protocol and one port or port
    range per service.
    """

    PROTOCOL_TCP = 'tcp'
    PROTOCOL_UDP = 'udp'

    CHOICES = [
        (PROTOCOL_TCP, 'TCP'),
        (PROTOCOL_UDP, 'UDP'),
    ]


class TechnologyChoices(ChoiceSet):
    """
    Firewall technologies. A target runs one of them; groups and policies
    record which of them they are compliant with.
    """

    TECHNOLOGY_UFW = 'ufw'
    TECHNOLOGY_NFTABLES = 'nftables'

    CHOICES = [
        (TECHNOLOGY_UFW, 'UFW'),
        (TECHNOLOGY_NFTABLES, 'nftables'),
    ]


class TargetPlatformChoices(ChoiceSet):
    PLATFORM_UBUNTU_2404 = 'ubuntu-24.04'
    PLATFORM_UBUNTU_2604 = 'ubuntu-26.04'

    CHOICES = [
        (PLATFORM_UBUNTU_2404, 'Ubuntu 24.04'),
        (PLATFORM_UBUNTU_2604, 'Ubuntu 26.04'),
    ]
