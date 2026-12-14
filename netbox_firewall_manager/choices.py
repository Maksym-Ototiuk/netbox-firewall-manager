from django.utils.translation import gettext_lazy as _

from utilities.choices import ChoiceSet

__all__ = (
    'AccessMethodTypeChoices',
    'AddressTypeChoices',
    'GroupTypeChoices',
    'InterfaceTypeChoices',
    'ObjectTypeChoices',
    'PORT_SERVICE_TYPES',
    'ServiceTypeChoices',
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
    TYPE_INTERFACE = 'interface'

    CHOICES = [
        (TYPE_ADDRESS, _('Address'), 'blue'),
        (TYPE_SERVICE, _('Service'), 'purple'),
        (TYPE_TARGET, _('Target'), 'orange'),
        (TYPE_INTERFACE, _('Interface'), 'green'),
    ]


class GroupTypeChoices(ChoiceSet):
    TYPE_ADDRESS = ObjectTypeChoices.TYPE_ADDRESS
    TYPE_SERVICE = ObjectTypeChoices.TYPE_SERVICE
    TYPE_TARGET = ObjectTypeChoices.TYPE_TARGET
    TYPE_INTERFACE = ObjectTypeChoices.TYPE_INTERFACE

    CHOICES = [
        (TYPE_ADDRESS, _('Address group'), 'blue'),
        (TYPE_SERVICE, _('Service group'), 'purple'),
        (TYPE_TARGET, _('Target group'), 'orange'),
        (TYPE_INTERFACE, _('Interface group'), 'green'),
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
    The kinds of services: TCP, UDP or both with one list of ports, ICMP or
    ICMPv6 with an optional type and code, or an IP protocol number.
    """

    TYPE_TCP = 'tcp'
    TYPE_UDP = 'udp'
    TYPE_TCP_UDP = 'tcp-udp'
    TYPE_ICMP = 'icmp'
    TYPE_ICMPV6 = 'icmpv6'
    TYPE_IP = 'ip'

    CHOICES = [
        (TYPE_TCP, _('TCP')),
        (TYPE_UDP, _('UDP')),
        (TYPE_TCP_UDP, _('TCP/UDP')),
        (TYPE_ICMP, _('ICMP')),
        (TYPE_ICMPV6, _('ICMPv6')),
        (TYPE_IP, _('IP protocol')),
    ]


class InterfaceTypeChoices(ChoiceSet):
    """
    Where the name of an interface object comes from: an interface of a
    NetBox device or virtual machine, or a name typed in (for hosts or
    interfaces that are not in NetBox).
    """

    TYPE_DEVICE = 'device'
    TYPE_VIRTUAL_MACHINE = 'virtual-machine'
    TYPE_NAME = 'name'

    CHOICES = [
        (TYPE_DEVICE, _('Device interface')),
        (TYPE_VIRTUAL_MACHINE, _('VM interface')),
        (TYPE_NAME, _('Name')),
    ]


# Service types that hold a list of ports, and the protocols each of them
# stands for
PORT_SERVICE_TYPES = {
    ServiceTypeChoices.TYPE_TCP: ('tcp',),
    ServiceTypeChoices.TYPE_UDP: ('udp',),
    ServiceTypeChoices.TYPE_TCP_UDP: ('tcp', 'udp'),
}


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


class AccessMethodTypeChoices(ChoiceSet):
    """
    Kinds of access methods: how a user connects to a target or to a
    management system.
    """

    TYPE_SSH_KEY = 'ssh-key'
    TYPE_API_TOKEN = 'api-token'

    CHOICES = [
        (TYPE_SSH_KEY, _('SSH key'), 'blue'),
        (TYPE_API_TOKEN, _('API token'), 'purple'),
    ]
