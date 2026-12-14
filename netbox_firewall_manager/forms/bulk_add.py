from django import forms
from django.utils.safestring import mark_safe
from django.utils.translation import gettext_lazy as _

from dcim.models import Device
from netbox.forms import PrimaryModelForm
from utilities.forms.fields import DynamicModelChoiceField
from utilities.forms.rendering import FieldSet
from utilities.forms.utils import get_field_value
from utilities.forms.widgets import HTMXSelect
from virtualization.models import VirtualMachine

from ..choices import (
    PORT_SERVICE_TYPES,
    AddressTypeChoices,
    InterfaceTypeChoices,
    ObjectTypeChoices,
    ServiceTypeChoices,
)
from ..models import FirewallObject, FirewallRole

__all__ = (
    'FirewallObjectBulkAddForm',
    'FirewallObjectBulkAddPatternForm',
)

BULK_OBJECT_TYPES = (
    (ObjectTypeChoices.TYPE_ADDRESS, _('Address')),
    (ObjectTypeChoices.TYPE_SERVICE, _('Service')),
    (ObjectTypeChoices.TYPE_INTERFACE, _('Interface')),
)
BULK_ADDRESS_TYPES = (
    (AddressTypeChoices.TYPE_HOST, _('Host')),
    (AddressTypeChoices.TYPE_NETWORK, _('Network')),
    (AddressTypeChoices.TYPE_WILDCARD, _('Wildcard')),
)
# Services created in bulk hold one port or port range each
BULK_SERVICE_TYPES = tuple(
    (value, label) for value, label in ServiceTypeChoices if value in PORT_SERVICE_TYPES
)


class FirewallObjectBulkAddPatternForm(forms.Form):
    pattern = forms.CharField(
        label=_('Pattern'),
        help_text=mark_safe(
            _(
                'One object is created for each value. Values are separated by commas or spaces; '
                'patterns are expanded as in NetBox.<br>'
                'Addresses: <code>10.0.[1-3].0/24</code> creates three networks, '
                '<code>192.0.2.[10,20]</code> two hosts.<br>'
                'Services (one port or port range each): <code>6[1-3]00</code> creates 6100, 6200 '
                'and 6300, <code>80, 443, 8000-8100</code> three services.<br>'
                'Interfaces (one interface name each): <code>eth[0-3]</code> creates eth0 to eth3, '
                '<code>ens[3,5], wg0</code> three interfaces. Interfaces of a device or virtual machine must '
                'exist on it in NetBox.'
            )
        ),
    )


class FirewallObjectBulkAddForm(PrimaryModelForm):
    """
    The common fields of objects created in bulk. The value of each object
    (its address, or its protocol and port) comes from the pattern.
    """

    type = forms.ChoiceField(
        label=_('Type'),
        choices=BULK_OBJECT_TYPES,
        initial=ObjectTypeChoices.TYPE_ADDRESS,
        widget=HTMXSelect(),
    )
    name = forms.CharField(
        label=_('Name'),
        max_length=100,
        help_text=mark_safe(
            _(
                'Use <code>{value}</code> for the value of each object, for example '
                '<code>net-{value}</code> or <code>{protocol}-{value}</code> (protocol: tcp, udp or '
                'tcp-udp). For interfaces the value is the interface name, for example '
                '<code>server1-{value}</code>.'
            )
        ),
    )
    role = DynamicModelChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
    )
    address_type = forms.ChoiceField(
        label=_('Address type'),
        choices=BULK_ADDRESS_TYPES,
        initial=AddressTypeChoices.TYPE_HOST,
        required=False,
        widget=HTMXSelect(),
    )
    wildcard_mask = forms.CharField(
        label=_('Wildcard mask'),
        required=False,
        help_text=_('The same mask for all addresses, for example 0.0.255.0'),
    )
    service_type = forms.ChoiceField(
        label=_('Service type'),
        choices=BULK_SERVICE_TYPES,
        initial=ServiceTypeChoices.TYPE_TCP,
        required=False,
    )
    interface_type = forms.ChoiceField(
        label=_('Interface type'),
        choices=InterfaceTypeChoices,
        initial=InterfaceTypeChoices.TYPE_NAME,
        required=False,
        widget=HTMXSelect(),
    )
    device = DynamicModelChoiceField(
        label=_('Device'),
        queryset=Device.objects.all(),
        required=False,
        selector=True,
        help_text=_('The interfaces of the pattern are looked up by name on this device'),
    )
    virtual_machine = DynamicModelChoiceField(
        label=_('Virtual machine'),
        queryset=VirtualMachine.objects.all(),
        required=False,
        selector=True,
        help_text=_('The interfaces of the pattern are looked up by name on this virtual machine'),
    )

    class Meta:
        model = FirewallObject
        fields = (
            'name',
            'type',
            'role',
            'description',
            'address_type',
            'wildcard_mask',
            'service_type',
            'interface_type',
            'device',
            'virtual_machine',
            'owner',
            'tags',
        )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        object_type = get_field_value(self, 'type') or ObjectTypeChoices.TYPE_ADDRESS
        fieldsets = [FieldSet('name', 'type', 'role', 'description', 'tags', name=_('Objects'))]
        if object_type == ObjectTypeChoices.TYPE_ADDRESS:
            address_type = get_field_value(self, 'address_type') or AddressTypeChoices.TYPE_HOST
            fields = ['address_type']
            if address_type == AddressTypeChoices.TYPE_WILDCARD:
                fields.append('wildcard_mask')
            fieldsets.append(FieldSet(*fields, name=_('Address')))
        elif object_type == ObjectTypeChoices.TYPE_INTERFACE:
            interface_type = get_field_value(self, 'interface_type') or InterfaceTypeChoices.TYPE_NAME
            fields = ['interface_type']
            if interface_type == InterfaceTypeChoices.TYPE_DEVICE:
                fields.append('device')
            elif interface_type == InterfaceTypeChoices.TYPE_VIRTUAL_MACHINE:
                fields.append('virtual_machine')
            fieldsets.append(FieldSet(*fields, name=_('Interface')))
        else:
            fields = ['service_type']
            fieldsets.append(FieldSet(*fields, name=_('Service')))
        # Remove the fields of the other types
        for field in ('address_type', 'wildcard_mask', 'service_type', 'interface_type', 'device', 'virtual_machine'):
            if field not in fields:
                del self.fields[field]
        self.fieldsets = tuple(fieldsets)

    def _post_clean(self):
        # This form only holds the values shared by the objects to create; it is never saved. Each object is
        # created and validated through FirewallObjectForm, with the value from the pattern. Validating the
        # model here would fail on the value fields, which this form does not have.
        pass
