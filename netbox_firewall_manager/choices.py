from django.utils.translation import gettext_lazy as _

from utilities.choices import ChoiceSet

__all__ = (
    'AccessMethodTypeChoices',
    'AddressTypeChoices',
    'GroupTypeChoices',
    'NatTypeChoices',
    'ObjectTypeChoices',
    'PORT_SERVICE_TYPES',
    'PrivilegeEscalationChoices',
    'RuleActionChoices',
    'RuleDirectionChoices',
    'RuleFieldChoices',
    'RuleFlagChoices',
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


class PrivilegeEscalationChoices(ChoiceSet):
    """
    How the deployment becomes root on a target reached with an SSH key.
    """

    TYPE_SUDO = 'sudo'
    TYPE_SUDO_PASSWORD = 'sudo-password'
    TYPE_ROOT = 'root'

    CHOICES = [
        (TYPE_SUDO, _('sudo without password')),
        (TYPE_SUDO_PASSWORD, _('sudo with password')),
        (TYPE_ROOT, _('None: the SSH user is root')),
    ]


class RuleDirectionChoices(ChoiceSet):
    """
    The traffic a rule filters: to the target itself (nftables chain input),
    from the target (output) or through it (forward; UFW `route`).
    """

    DIRECTION_IN = 'in'
    DIRECTION_OUT = 'out'
    DIRECTION_FORWARD = 'forward'

    CHOICES = [
        (DIRECTION_IN, _('Inbound'), 'blue'),
        (DIRECTION_OUT, _('Outbound'), 'purple'),
        (DIRECTION_FORWARD, _('Forwarded'), 'orange'),
    ]


class RuleActionChoices(ChoiceSet):
    ACTION_ALLOW = 'allow'
    ACTION_DENY = 'deny'
    ACTION_REJECT = 'reject'

    CHOICES = [
        (ACTION_ALLOW, _('Allow'), 'green'),
        (ACTION_DENY, _('Deny'), 'red'),
        (ACTION_REJECT, _('Reject'), 'orange'),
    ]


class RuleFieldChoices(ChoiceSet):
    """
    The fields of a rule that hold values (objects, groups and NetBox
    interfaces).
    """

    FIELD_SOURCE = 'source'
    FIELD_DESTINATION = 'destination'
    FIELD_SERVICE = 'service'
    FIELD_IN_INTERFACE = 'in_interface'
    FIELD_OUT_INTERFACE = 'out_interface'

    CHOICES = [
        (FIELD_SOURCE, _('Source')),
        (FIELD_DESTINATION, _('Destination')),
        (FIELD_SERVICE, _('Service')),
        (FIELD_IN_INTERFACE, _('Incoming interface')),
        (FIELD_OUT_INTERFACE, _('Outgoing interface')),
    ]


class RuleFlagChoices(ChoiceSet):
    """
    Properties of the content of a rule, calculated by the plugin. They tell
    which firewalls can express the rule and why it may not be installed.
    """

    FLAG_ANY = 'any'
    FLAG_WILDCARD = 'wildcard'
    FLAG_RANGE = 'range'
    FLAG_EXCEPT = 'except'
    FLAG_ICMP = 'icmp'
    FLAG_IP_PROTOCOL = 'ip-protocol'
    FLAG_NETBOX_INTERFACE = 'netbox-interface'
    FLAG_EMPTY = 'empty'
    FLAG_FILTERED = 'filtered'

    CHOICES = [
        (FLAG_ANY, _('Any'), 'yellow'),
        (FLAG_WILDCARD, _('Wildcard'), 'gray'),
        (FLAG_RANGE, _('Address range'), 'gray'),
        (FLAG_EXCEPT, _('Except'), 'gray'),
        (FLAG_ICMP, _('ICMP'), 'gray'),
        (FLAG_IP_PROTOCOL, _('IP protocol'), 'gray'),
        (FLAG_NETBOX_INTERFACE, _('NetBox interface'), 'green'),
        (FLAG_EMPTY, _('Empty field'), 'red'),
        (FLAG_FILTERED, _('No addresses after the IPv4/IPv6 filter'), 'red'),
    ]


class NatTypeChoices(ChoiceSet):
    """
    The kinds of NAT rules, as in ansible-role-nft: masquerade and SNAT
    change the source of packets that leave (postrouting), DNAT and redirect
    the destination of packets that arrive (prerouting).
    """

    TYPE_MASQUERADE = 'masquerade'
    TYPE_SNAT = 'snat'
    TYPE_DNAT = 'dnat'
    TYPE_REDIRECT = 'redirect'

    CHOICES = [
        (TYPE_MASQUERADE, _('Masquerade'), 'purple'),
        (TYPE_SNAT, _('SNAT'), 'blue'),
        (TYPE_DNAT, _('DNAT'), 'orange'),
        (TYPE_REDIRECT, _('Redirect'), 'teal'),
    ]
