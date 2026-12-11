from django import forms
from django.utils.translation import gettext_lazy as _

from dcim.models import Device
from ipam.models import IPAddress
from netbox.forms import OrganizationalModelImportForm, PrimaryModelImportForm
from utilities.forms.fields import CSVChoiceField, CSVModelChoiceField
from virtualization.models import VirtualMachine

from ..choices import (
    AddressTypeChoices,
    GroupTypeChoices,
    ObjectTypeChoices,
    ServiceTypeChoices,
    TargetPlatformChoices,
    TechnologyChoices,
)
from ..models import (
    ADDRESS_FIELDS,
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
        help_text=_('address, service or target'),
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
        help_text=_('Services: tcp-udp, icmp, icmpv6 or ip'),
    )
    tcp_ports = PortRangesField(
        label=_('TCP ports'),
        help_text=_('Services: TCP ports and ranges, for example "80,443,8000-8100"'),
    )
    udp_ports = PortRangesField(
        label=_('UDP ports'),
        help_text=_('Services: UDP ports and ranges'),
    )
    technology = CSVChoiceField(
        label=_('Firewall'),
        choices=TechnologyChoices,
        required=False,
        help_text=_('Targets: ufw or nftables'),
    )
    platform = CSVChoiceField(
        label=_('Platform'),
        choices=TargetPlatformChoices,
        required=False,
        help_text=_('Targets: ubuntu-24.04 or ubuntu-26.04'),
    )
    device = CSVModelChoiceField(
        label=_('Device'),
        queryset=Device.objects.all(),
        required=False,
        to_field_name='name',
        help_text=_('Targets: name of the device'),
    )
    virtual_machine = CSVModelChoiceField(
        label=_('Virtual machine'),
        queryset=VirtualMachine.objects.all(),
        required=False,
        to_field_name='name',
        help_text=_('Targets: name of the virtual machine'),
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
            'owner',
            'comments',
            'tags',
        )

    def clean(self):
        super().clean()
        clean_object_address(self)
        return self.cleaned_data


class FirewallGroupImportForm(PrimaryModelImportForm):
    type = CSVChoiceField(
        label=_('Type'),
        choices=GroupTypeChoices,
        help_text=_('address, service or target'),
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
