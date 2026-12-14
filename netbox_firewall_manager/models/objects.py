import netaddr
from django.contrib.postgres.fields import ArrayField, IntegerRangeField
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models.functions import Lower
from django.utils.translation import gettext_lazy as _

from ipam.fields import IPAddressField
from netbox.models import PrimaryModel

from ..choices import (
    PORT_SERVICE_TYPES,
    AddressTypeChoices,
    InterfaceTypeChoices,
    ObjectTypeChoices,
    ServiceTypeChoices,
    TechnologyChoices,
)
from ..utils import (
    PORT_MAX,
    PORT_MIN,
    format_port_ranges,
    max_prefixlen,
    port_range_bounds,
    validate_interface_name,
)

__all__ = (
    'ADDRESS_FIELDS',
    'FirewallObject',
    'INTERFACE_FIELDS',
    'IP_PROTOCOL_NAMES',
    'SERVICE_FIELDS',
    'TARGET_FIELDS',
)

# Fields used by each object type. Fields of the other types are cleared
# when an object is validated.
ADDRESS_FIELDS = ('address_type', 'address', 'end_address', 'wildcard_mask')
SERVICE_FIELDS = (
    'service_type',
    'ports',
    'icmp_type',
    'icmp_code',
    'ip_protocol',
)
TARGET_FIELDS = (
    'technology',
    'device',
    'virtual_machine',
    'ip_address',
    'address_object',
    'management_port',
)
INTERFACE_FIELDS = ('interface_type', 'interface', 'vm_interface', 'interface_name')
FIELDS_BY_TYPE = {
    ObjectTypeChoices.TYPE_ADDRESS: ADDRESS_FIELDS,
    ObjectTypeChoices.TYPE_SERVICE: SERVICE_FIELDS,
    ObjectTypeChoices.TYPE_TARGET: TARGET_FIELDS,
    ObjectTypeChoices.TYPE_INTERFACE: INTERFACE_FIELDS,
}

# Names of common IP protocol numbers, for display
IP_PROTOCOL_NAMES = {
    1: 'ICMP',
    2: 'IGMP',
    6: 'TCP',
    17: 'UDP',
    41: 'IPv6',
    47: 'GRE',
    50: 'ESP',
    51: 'AH',
    58: 'ICMPv6',
    89: 'OSPF',
    112: 'VRRP',
    132: 'SCTP',
}

DEFAULT_MANAGEMENT_PORT = 22


class FirewallObject(PrimaryModel):
    """
    An object of the firewall object catalog that does not exist in NetBox:

    - address: a host, a network, a range or an address with a wildcard mask;
    - service: TCP, UDP or TCP/UDP ports, ICMP/ICMPv6 type and code, or an
      IP protocol number;
    - target: a host on which policies are installed;
    - interface: the name of a network interface, for the interface of
      rules: an interface of a NetBox device or virtual machine, or a name
      typed in for hosts and interfaces that are not in NetBox.
    """

    name = models.CharField(
        verbose_name=_('name'),
        max_length=100,
    )
    type = models.CharField(
        verbose_name=_('type'),
        max_length=30,
        choices=ObjectTypeChoices,
    )
    role = models.ForeignKey(
        to='netbox_firewall_manager.FirewallRole',
        on_delete=models.SET_NULL,
        related_name='firewall_objects',
        blank=True,
        null=True,
        verbose_name=_('role'),
    )

    #
    # Address
    #
    address_type = models.CharField(
        verbose_name=_('address type'),
        max_length=30,
        choices=AddressTypeChoices,
        blank=True,
    )
    address = IPAddressField(
        verbose_name=_('address'),
        blank=True,
        null=True,
        help_text=_('Host, network, first address of a range or address of a wildcard'),
    )
    end_address = IPAddressField(
        verbose_name=_('end address'),
        blank=True,
        null=True,
        help_text=_('Last address of a range'),
    )
    wildcard_mask = models.GenericIPAddressField(
        verbose_name=_('wildcard mask'),
        protocol='IPv4',
        blank=True,
        null=True,
        help_text=_('Bits set in the mask are not compared, for example 0.0.255.0'),
    )

    #
    # Service
    #
    service_type = models.CharField(
        verbose_name=_('service type'),
        max_length=30,
        choices=ServiceTypeChoices,
        blank=True,
    )
    ports = ArrayField(
        base_field=IntegerRangeField(),
        verbose_name=_('ports'),
        blank=True,
        null=True,
        help_text=_('Ports and port ranges of a TCP, UDP or TCP/UDP service'),
    )
    icmp_type = models.PositiveSmallIntegerField(
        verbose_name=_('ICMP type'),
        blank=True,
        null=True,
        validators=[MaxValueValidator(255)],
    )
    icmp_code = models.PositiveSmallIntegerField(
        verbose_name=_('ICMP code'),
        blank=True,
        null=True,
        validators=[MaxValueValidator(255)],
    )
    ip_protocol = models.PositiveSmallIntegerField(
        verbose_name=_('IP protocol'),
        blank=True,
        null=True,
        validators=[MaxValueValidator(255)],
    )

    #
    # Target
    #
    technology = models.CharField(
        verbose_name=_('firewall'),
        max_length=30,
        choices=TechnologyChoices,
        blank=True,
        help_text=_('Firewall that manages the rules on the target'),
    )
    device = models.ForeignKey(
        to='dcim.Device',
        on_delete=models.SET_NULL,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('device'),
    )
    virtual_machine = models.ForeignKey(
        to='virtualization.VirtualMachine',
        on_delete=models.SET_NULL,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('virtual machine'),
    )
    ip_address = models.ForeignKey(
        to='ipam.IPAddress',
        on_delete=models.SET_NULL,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('IP address'),
        help_text=_('Management address (a NetBox IP address)'),
    )
    address_object = models.ForeignKey(
        to='netbox_firewall_manager.FirewallObject',
        on_delete=models.PROTECT,
        related_name='targets',
        blank=True,
        null=True,
        verbose_name=_('address object'),
        help_text=_('Management address (a host address object)'),
    )
    management_port = models.PositiveIntegerField(
        verbose_name=_('management port'),
        blank=True,
        null=True,
        validators=[MinValueValidator(1), MaxValueValidator(65535)],
        help_text=_('SSH port of the target'),
    )

    #
    # Interface
    #
    interface_type = models.CharField(
        verbose_name=_('interface type'),
        max_length=30,
        choices=InterfaceTypeChoices,
        blank=True,
    )
    # NetBox does not delete an interface (or its device or virtual machine) while an object uses it
    interface = models.ForeignKey(
        to='dcim.Interface',
        on_delete=models.PROTECT,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('interface'),
        help_text=_('Interface of a NetBox device'),
    )
    vm_interface = models.ForeignKey(
        to='virtualization.VMInterface',
        on_delete=models.PROTECT,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('VM interface'),
        help_text=_('Interface of a NetBox virtual machine'),
    )
    interface_name = models.CharField(
        verbose_name=_('interface name'),
        max_length=64,
        blank=True,
        help_text=_(
            'Linux interface name, for example eth0. For an interface of NetBox, its name (kept up to date '
            'when the interface is renamed).'
        ),
    )

    clone_fields = (
        'type',
        'role',
        'description',
        'address_type',
        'wildcard_mask',
        'service_type',
        'technology',
        'management_port',
        'interface_type',
    )

    class Meta:
        ordering = ('name',)
        constraints = (
            models.UniqueConstraint(
                Lower('name'),
                name='%(app_label)s_%(class)s_unique_name',
                violation_error_message=_('An object with this name already exists.'),
            ),
        )
        verbose_name = _('object')
        verbose_name_plural = _('objects')

    def __str__(self):
        return self.name

    def get_type_color(self):
        return ObjectTypeChoices.colors.get(self.type)

    #
    # Validation
    #

    def clean(self):
        super().clean()

        # Clear the fields of the other object types
        for object_type, fields in FIELDS_BY_TYPE.items():
            if object_type == self.type:
                continue
            for name in fields:
                field = self._meta.get_field(name)
                empty = '' if isinstance(field, models.CharField) and not field.null else None
                setattr(self, name, empty)

        if self.pk and self.type:
            self._clean_type_change()

        if self.type == ObjectTypeChoices.TYPE_ADDRESS:
            self._clean_address()
        elif self.type == ObjectTypeChoices.TYPE_SERVICE:
            self._clean_service()
        elif self.type == ObjectTypeChoices.TYPE_TARGET:
            self._clean_target()
        elif self.type == ObjectTypeChoices.TYPE_INTERFACE:
            self._clean_interface()

    def _clean_type_change(self):
        previous = (
            FirewallObject.objects.filter(pk=self.pk).values_list('type', flat=True).first()
        )
        if previous and previous != self.type and self.memberships.exists():
            raise ValidationError({
                'type': _('The type cannot be changed while the object is a member of groups.'),
            })
        if previous == ObjectTypeChoices.TYPE_ADDRESS and previous != self.type and self.targets.exists():
            raise ValidationError({
                'type': _('The type cannot be changed while targets use this object as their address.'),
            })

    def _clean_address(self):
        if not self.address_type:
            raise ValidationError({'address_type': _('Select the address type.')})
        if self.address is None:
            raise ValidationError({'address': _('Enter the address.')})
        validators = {
            AddressTypeChoices.TYPE_HOST: self._validate_host,
            AddressTypeChoices.TYPE_NETWORK: self._validate_network,
            AddressTypeChoices.TYPE_RANGE: self._validate_range,
            AddressTypeChoices.TYPE_WILDCARD: self._validate_wildcard,
        }
        validators[self.address_type]()
        self._normalize_address()

    def _validate_host(self):
        if self.address.prefixlen != max_prefixlen(self.address):
            raise ValidationError({
                'address': _('A host address has no prefix length; choose the type Network for a network.'),
            })

    def _validate_network(self):
        if self.address.ip != self.address.network:
            raise ValidationError({
                'address': _('{address} has host bits set. Did you mean {network}?').format(
                    address=self.address, network=self.address.cidr
                ),
            })

    def _validate_range(self):
        if self.end_address is None:
            raise ValidationError({'end_address': _('Enter the last address of the range.')})
        if self.end_address.version != self.address.version:
            raise ValidationError({
                'end_address': _('The first and the last address must be of the same IP version.'),
            })
        if self.end_address.ip < self.address.ip:
            raise ValidationError({
                'end_address': _('The last address must not be lower than the first address.'),
            })

    def _validate_wildcard(self):
        if self.address.version != 4:
            raise ValidationError({'address': _('Wildcard masks are supported for IPv4 only.')})
        if not self.wildcard_mask:
            raise ValidationError({'wildcard_mask': _('Enter the wildcard mask.')})

    def _normalize_address(self):
        """
        Hosts and ranges are stored with the full prefix length, a wildcard address without its "don't care"
        bits. Fields the address type does not use are cleared.
        """
        max_len = max_prefixlen(self.address)
        if self.address_type in (AddressTypeChoices.TYPE_HOST, AddressTypeChoices.TYPE_RANGE):
            self.address = netaddr.IPNetwork(f'{self.address.ip}/{max_len}')
        if self.address_type == AddressTypeChoices.TYPE_RANGE:
            self.end_address = netaddr.IPNetwork(f'{self.end_address.ip}/{max_len}')
        else:
            self.end_address = None
        if self.address_type == AddressTypeChoices.TYPE_WILDCARD:
            mask = int(netaddr.IPAddress(str(self.wildcard_mask)))
            base = int(self.address.ip) & ~mask & 0xFFFFFFFF
            self.address = netaddr.IPNetwork(f'{netaddr.IPAddress(base, 4)}/32')
        else:
            self.wildcard_mask = None

    def _clean_service(self):
        if not self.service_type:
            raise ValidationError({'service_type': _('Select the service type.')})
        if self.service_type in PORT_SERVICE_TYPES:
            self._clean_ports()
        elif self.service_type in (ServiceTypeChoices.TYPE_ICMP, ServiceTypeChoices.TYPE_ICMPV6):
            self._clean_icmp()
        elif self.service_type == ServiceTypeChoices.TYPE_IP:
            self._clean_ip_protocol()

        # An empty port list is stored as NULL
        self.ports = self.ports or None

    def _clean_ports(self):
        if not self.ports:
            raise ValidationError({'ports': _('Enter the ports.')})
        for lower, upper in port_range_bounds(self.ports):
            if lower < PORT_MIN or upper > PORT_MAX or lower > upper:
                raise ValidationError({
                    'ports': _('Ports must be between {min} and {max}.').format(min=PORT_MIN, max=PORT_MAX),
                })
        self.icmp_type = self.icmp_code = self.ip_protocol = None

    def _clean_icmp(self):
        if self.icmp_code is not None and self.icmp_type is None:
            raise ValidationError({'icmp_code': _('An ICMP code requires an ICMP type.')})
        self.ports = None
        self.ip_protocol = None

    def _clean_ip_protocol(self):
        if self.ip_protocol is None:
            raise ValidationError({'ip_protocol': _('Enter the IP protocol number.')})
        if self.ip_protocol in (1, 6, 17, 58):
            raise ValidationError({
                'ip_protocol': _('Use the service type TCP, UDP, ICMP or ICMPv6 for this protocol.'),
            })
        self.ports = None
        self.icmp_type = self.icmp_code = None

    def _clean_target(self):
        if not self.technology:
            raise ValidationError({'technology': _('Select the firewall of the target.')})
        if self.device and self.virtual_machine:
            raise ValidationError(_('A target can be linked to a device or to a virtual machine, not to both.'))
        if self.ip_address and self.address_object:
            raise ValidationError(
                _('Select the management address either as a NetBox IP address or as an address object.')
            )
        if self.address_object and not (
            self.address_object.type == ObjectTypeChoices.TYPE_ADDRESS
            and self.address_object.address_type == AddressTypeChoices.TYPE_HOST
        ):
            raise ValidationError({'address_object': _('The address object must be a host address.')})
        if self.address_object_id and self.address_object_id == self.pk:
            raise ValidationError({'address_object': _('A target cannot use itself as its address.')})
        if self.management_address is None:
            raise ValidationError(
                _(
                    'The target has no management address. Select an IP address or an address object, '
                    'or a device or virtual machine with a primary IP address.'
                )
            )
        if self.management_port is None:
            self.management_port = DEFAULT_MANAGEMENT_PORT

    def _clean_interface(self):
        """
        An interface object takes its name from the selected NetBox interface,
        or from the name typed in. The name must be a valid Linux interface
        name.
        """
        if not self.interface_type:
            raise ValidationError({'interface_type': _('Select the interface type.')})
        if self.interface_type == InterfaceTypeChoices.TYPE_DEVICE:
            self.vm_interface = None
            if self.interface is None:
                raise ValidationError({'interface': _('Select the interface.')})
            self.interface_name = self.interface.name
            field = 'interface'
        elif self.interface_type == InterfaceTypeChoices.TYPE_VIRTUAL_MACHINE:
            self.interface = None
            if self.vm_interface is None:
                raise ValidationError({'vm_interface': _('Select the VM interface.')})
            self.interface_name = self.vm_interface.name
            field = 'vm_interface'
        else:
            self.interface = self.vm_interface = None
            self.interface_name = (self.interface_name or '').strip()
            field = 'interface_name'
        try:
            validate_interface_name(self.interface_name)
        except ValidationError as e:
            raise ValidationError({field: e.messages})

    #
    # Display
    #

    @property
    def family(self):
        """
        IP version (4 or 6) of an address object.
        """
        if self.type == ObjectTypeChoices.TYPE_ADDRESS and self.address is not None:
            return self.address.version
        return None

    @property
    def address_display(self):
        if self.type != ObjectTypeChoices.TYPE_ADDRESS or self.address is None:
            return ''
        if self.address_type == AddressTypeChoices.TYPE_HOST:
            return str(self.address.ip)
        if self.address_type == AddressTypeChoices.TYPE_NETWORK:
            return str(self.address.cidr)
        if self.address_type == AddressTypeChoices.TYPE_RANGE:
            end = self.end_address.ip if self.end_address is not None else '?'
            return f'{self.address.ip}-{end}'
        if self.address_type == AddressTypeChoices.TYPE_WILDCARD:
            return f'{self.address.ip} {self.wildcard_mask}'
        return str(self.address)

    @property
    def ip_protocol_display(self):
        if self.ip_protocol is None:
            return ''
        name = IP_PROTOCOL_NAMES.get(self.ip_protocol)
        return f'{self.ip_protocol} ({name})' if name else str(self.ip_protocol)

    @property
    def service_entries(self):
        """
        The service as a list of display strings, one per protocol and port
        or port range: ['tcp/80', 'tcp/8000-8100', 'udp/53'].
        """
        if self.type != ObjectTypeChoices.TYPE_SERVICE:
            return []
        entries = []
        if self.service_type in PORT_SERVICE_TYPES:
            for protocol in PORT_SERVICE_TYPES[self.service_type]:
                for lower, upper in port_range_bounds(self.ports):
                    port = str(lower) if lower == upper else f'{lower}-{upper}'
                    entries.append(f'{protocol}/{port}')
        elif self.service_type in (ServiceTypeChoices.TYPE_ICMP, ServiceTypeChoices.TYPE_ICMPV6):
            entry = self.service_type
            if self.icmp_type is not None:
                entry += f'/{self.icmp_type}'
                if self.icmp_code is not None:
                    entry += f'/{self.icmp_code}'
            entries.append(entry)
        elif self.service_type == ServiceTypeChoices.TYPE_IP:
            entries.append(f'ip/{self.ip_protocol}')
        return entries

    @property
    def service_display(self):
        if self.type != ObjectTypeChoices.TYPE_SERVICE:
            return ''
        if self.service_type in PORT_SERVICE_TYPES:
            return f'{self.get_service_type_display()} {format_port_ranges(self.ports or [])}'.strip()
        if self.service_type in (ServiceTypeChoices.TYPE_ICMP, ServiceTypeChoices.TYPE_ICMPV6):
            label = 'ICMP' if self.service_type == ServiceTypeChoices.TYPE_ICMP else 'ICMPv6'
            if self.icmp_type is None:
                return f'{label} (any type)'
            if self.icmp_code is None:
                return f'{label} type {self.icmp_type}'
            return f'{label} type {self.icmp_type} code {self.icmp_code}'
        if self.service_type == ServiceTypeChoices.TYPE_IP:
            return f'IP protocol {self.ip_protocol_display}'
        return ''

    @property
    def is_multi_entry_service(self):
        """
        True if the service holds more than one protocol/port entry. Such a
        service is expanded into several rules on firewalls that accept one
        protocol and one port or range per rule.
        """
        return len(self.service_entries) > 1

    @property
    def management_address(self):
        """
        The address used to manage a target: the selected IP address or
        address object, otherwise the primary IP of the linked device or
        virtual machine (IPv4 first).
        """
        if self.type != ObjectTypeChoices.TYPE_TARGET:
            return None
        if self.ip_address is not None:
            return self.ip_address.address.ip
        if self.address_object is not None and self.address_object.address is not None:
            return self.address_object.address.ip
        host = self.device or self.virtual_machine
        if host is not None:
            primary = host.primary_ip4 or host.primary_ip6
            if primary is not None:
                return primary.address.ip
        return None

    @property
    def target_display(self):
        if self.type != ObjectTypeChoices.TYPE_TARGET:
            return ''
        address = self.management_address
        technology = self.get_technology_display() if self.technology else ''
        if address is None:
            return technology
        return f'{technology} {address}:{self.management_port or DEFAULT_MANAGEMENT_PORT}'.strip()

    @property
    def interface_parent(self):
        """
        The NetBox device or virtual machine of an interface object, or None.
        """
        if self.type != ObjectTypeChoices.TYPE_INTERFACE:
            return None
        if self.interface is not None:
            return self.interface.device
        if self.vm_interface is not None:
            return self.vm_interface.virtual_machine
        return None

    @property
    def interface_display(self):
        """
        The interface name, followed by its device or virtual machine: "eth0 (server1)".
        """
        if self.type != ObjectTypeChoices.TYPE_INTERFACE:
            return ''
        parent = self.interface_parent
        return f'{self.interface_name} ({parent})' if parent is not None else self.interface_name

    @property
    def has_valid_interface_name(self):
        """
        False if the name of an interface object is not a valid Linux interface
        name (an interface of NetBox can be renamed after the object was saved).
        """
        if self.type != ObjectTypeChoices.TYPE_INTERFACE:
            return True
        try:
            validate_interface_name(self.interface_name)
        except ValidationError:
            return False
        return True

    @property
    def value_display(self):
        """
        The value of the object in one line, for tables.
        """
        if self.type == ObjectTypeChoices.TYPE_ADDRESS:
            return self.address_display
        if self.type == ObjectTypeChoices.TYPE_SERVICE:
            return self.service_display
        if self.type == ObjectTypeChoices.TYPE_TARGET:
            return self.target_display
        if self.type == ObjectTypeChoices.TYPE_INTERFACE:
            return self.interface_display
        return ''
