from django import forms
from django.utils.translation import gettext_lazy as _

from dcim.models import Device, Interface
from ipam.models import IPAddress
from netbox.forms import OrganizationalModelImportForm, PrimaryModelImportForm
from utilities.forms.fields import CSVChoiceField, CSVModelChoiceField
from virtualization.models import VirtualMachine, VMInterface

from ..choices import (
    AddressTypeChoices,
    GroupTypeChoices,
    InterfaceTypeChoices,
    ObjectTypeChoices,
    ServiceTypeChoices,
    TechnologyChoices,
)
from ..models import (
    ADDRESS_FIELDS,
    INTERFACE_FIELDS,
    SERVICE_FIELDS,
    TARGET_FIELDS,
    FirewallGroup,
    FirewallObject,
    FirewallRole,
)
from .fields import PortRangesField
from .model_forms import clean_object_address

__all__ = (
    'FirewallGroupImportForm',
    'FirewallObjectImportForm',
    'FirewallRoleImportForm',
)


class FirewallRoleImportForm(OrganizationalModelImportForm):
    class Meta:
        model = FirewallRole
        fields = ('name', 'slug', 'color', 'description', 'owner', 'comments', 'tags')


class FirewallObjectImportForm(PrimaryModelImportForm):
    type = CSVChoiceField(
        label=_('Type'),
        choices=ObjectTypeChoices,
        help_text=_('address, service, target or interface'),
    )
    role = CSVModelChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
        to_field_name='name',
        help_text=_('Name of the role'),
    )
    address_type = CSVChoiceField(
        label=_('Address type'),
        choices=AddressTypeChoices,
        required=False,
        help_text=_('Addresses: host, network, range or wildcard'),
    )
    address = forms.CharField(
        label=_('Address'),
        required=False,
        help_text=_('Addresses: host, network (CIDR), first address of a range, or wildcard address'),
    )
    end_address = forms.CharField(
        label=_('End address'),
        required=False,
        help_text=_('Ranges: last address'),
    )
    wildcard_mask = forms.CharField(
        label=_('Wildcard mask'),
        required=False,
        help_text=_('Wildcards: the mask, for example 0.0.255.0'),
    )
    service_type = CSVChoiceField(
        label=_('Service type'),
        choices=ServiceTypeChoices,
        required=False,
        help_text=_('Services: tcp, udp, tcp-udp, icmp, icmpv6 or ip'),
    )
    ports = PortRangesField(
        label=_('Ports'),
        help_text=_('Services tcp, udp and tcp-udp: ports and ranges, for example "80,443,8000-8100"'),
    )
    technology = CSVChoiceField(
        label=_('Firewall'),
        choices=TechnologyChoices,
        required=False,
        help_text=_('Targets: ufw or nftables'),
    )
    device = CSVModelChoiceField(
        label=_('Device'),
        queryset=Device.objects.all(),
        required=False,
        to_field_name='name',
        help_text=_('Targets, and interfaces of type device: name of the device'),
    )
    virtual_machine = CSVModelChoiceField(
        label=_('Virtual machine'),
        queryset=VirtualMachine.objects.all(),
        required=False,
        to_field_name='name',
        help_text=_('Targets, and interfaces of type virtual-machine: name of the virtual machine'),
    )
    ip_address = CSVModelChoiceField(
        label=_('IP address'),
        queryset=IPAddress.objects.all(),
        required=False,
        to_field_name='pk',
        help_text=_('Targets: ID of the NetBox IP address used as management address'),
    )
    address_object = CSVModelChoiceField(
        label=_('Address object'),
        queryset=FirewallObject.objects.filter(
            type=ObjectTypeChoices.TYPE_ADDRESS, address_type=AddressTypeChoices.TYPE_HOST
        ),
        required=False,
        to_field_name='name',
        help_text=_('Targets: name of the host address object used as management address'),
    )
    interface_type = CSVChoiceField(
        label=_('Interface type'),
        choices=InterfaceTypeChoices,
        required=False,
        help_text=_('Interfaces: device, virtual-machine or name'),
    )
    interface = CSVModelChoiceField(
        label=_('Interface'),
        queryset=Interface.objects.all(),
        required=False,
        to_field_name='name',
        help_text=_('Interfaces of type device: name of the interface of the device'),
    )
    vm_interface = CSVModelChoiceField(
        label=_('VM interface'),
        queryset=VMInterface.objects.all(),
        required=False,
        to_field_name='name',
        help_text=_('Interfaces of type virtual-machine: name of the interface of the virtual machine'),
    )
    interface_name = forms.CharField(
        label=_('Interface name'),
        required=False,
        help_text=_('Interfaces of type name: the Linux interface name, for example eth0'),
    )

    class Meta:
        model = FirewallObject
        fields = (
            'name',
            'type',
            'role',
            'description',
            *ADDRESS_FIELDS,
            *SERVICE_FIELDS,
            *TARGET_FIELDS,
            *INTERFACE_FIELDS,
            'owner',
            'comments',
            'tags',
        )

    def __init__(self, data=None, *args, **kwargs):
        super().__init__(data, *args, **kwargs)
        if data:
            # Interfaces are found by name on the device or virtual machine of the row
            self.fields['interface'].queryset = Interface.objects.filter(
                **self.get_related_filter('device', 'device', data.get('device'))
            )
            self.fields['vm_interface'].queryset = VMInterface.objects.filter(
                **self.get_related_filter('virtual_machine', 'virtual_machine', data.get('virtual_machine'))
            )

    def clean(self):
        super().clean()
        clean_object_address(self)
        return self.cleaned_data


class FirewallGroupImportForm(PrimaryModelImportForm):
    type = CSVChoiceField(
        label=_('Type'),
        choices=GroupTypeChoices,
        help_text=_('address, service, target or interface'),
    )
    role = CSVModelChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
        to_field_name='name',
        help_text=_('Name of the role'),
    )
    ipv4 = forms.NullBooleanField(
        label=_('IPv4'),
        required=False,
        help_text=_('Address groups: use the IPv4 addresses of the members (default: true)'),
    )
    ipv6 = forms.NullBooleanField(
        label=_('IPv6'),
        required=False,
        help_text=_('Address groups: use the IPv6 addresses of the members (default: true)'),
    )

    class Meta:
        model = FirewallGroup
        fields = ('name', 'type', 'role', 'ipv4', 'ipv6', 'description', 'owner', 'comments', 'tags')

    def clean_ipv4(self):
        value = self.cleaned_data.get('ipv4')
        return True if value is None else value

    def clean_ipv6(self):
        value = self.cleaned_data.get('ipv6')
        return True if value is None else value
