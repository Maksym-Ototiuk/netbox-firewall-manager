import netaddr
from django import forms
from django.core.exceptions import ValidationError
from django.utils.translation import gettext_lazy as _

from dcim.models import Device, Interface
from ipam.models import IPAddress, Prefix
from netbox.forms import OrganizationalModelForm, PrimaryModelForm
from utilities.forms.fields import (
    ColorField,
    DynamicModelChoiceField,
    DynamicModelMultipleChoiceField,
)
from utilities.forms.rendering import FieldSet
from utilities.forms.utils import get_field_value
from utilities.forms.widgets import HTMXSelect
from virtualization.models import VirtualMachine, VMInterface

from ..choices import (
    PORT_SERVICE_TYPES,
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
    FirewallGroupMember,
    FirewallObject,
    FirewallRole,
    validate_group_member,
)
from ..models.objects import DEFAULT_MANAGEMENT_PORT
from ..utils import (
    max_prefixlen,
    parse_host,
    parse_ip,
    parse_network,
    parse_wildcard_mask,
)
from .fields import PortRangesField

__all__ = (
    'FirewallGroupForm',
    'FirewallObjectForm',
    'FirewallRoleForm',
    'MEMBER_FORM_FIELDS',
    'clean_object_address',
)


#
# Roles
#


class FirewallRoleForm(OrganizationalModelForm):
    color = ColorField(
        label=_('Color'),
        required=False,
    )

    fieldsets = (FieldSet('name', 'slug', 'color', 'description', 'tags', name=_('Role')),)

    class Meta:
        model = FirewallRole
        fields = ('name', 'slug', 'color', 'description', 'owner', 'comments', 'tags')


#
# Objects
#

ADDRESS_HELP_TEXTS = {
    AddressTypeChoices.TYPE_HOST: _('A host address, for example 192.0.2.10 or 2001:db8::10'),
    AddressTypeChoices.TYPE_NETWORK: _('A network with prefix length, for example 192.0.2.0/24'),
    AddressTypeChoices.TYPE_RANGE: _('The first address of the range, for example 192.0.2.10'),
    AddressTypeChoices.TYPE_WILDCARD: _(
        'An IPv4 address, for example 10.0.0.1. With the wildcard mask 0.0.255.0 it matches '
        '10.0.0.1, 10.0.1.1 ... 10.0.255.1.'
    ),
}


def _single_address(text):
    """
    Parse one IP address (no prefix length) into an IPNetwork with the full prefix length.
    """
    ip = parse_ip(text)
    return netaddr.IPNetwork(f'{ip}/{max_prefixlen(ip)}')


def _wildcard_mask(text):
    return str(parse_wildcard_mask(text))


# Parser of the first address field, by address type
ADDRESS_PARSERS = {
    AddressTypeChoices.TYPE_HOST: parse_host,
    AddressTypeChoices.TYPE_NETWORK: parse_network,
    AddressTypeChoices.TYPE_RANGE: _single_address,
    AddressTypeChoices.TYPE_WILDCARD: _single_address,
}


def _parse_field(form, field, parser, missing_message):
    """
    Replace the text of a form field with its parsed model value. Returns False and adds a form error when the
    value is missing or invalid. A value that is not text (already parsed) is kept.
    """
    value = form.cleaned_data.get(field)
    if isinstance(value, str):
        value = value.strip()
    if not value:
        form.add_error(field, missing_message)
        return False
    if not isinstance(value, str):
        return True
    try:
        form.cleaned_data[field] = parser(value)
    except ValidationError as e:
        form.add_error(field, e)
        return False
    return True


def clean_object_address(form):
    """
    Convert the address fields of a FirewallObject form (text) into the
    values stored in the model. Used by the model form and the import form.
    """
    data = form.cleaned_data
    if data.get('type') != ObjectTypeChoices.TYPE_ADDRESS:
        return
    address_type = data.get('address_type')
    if not address_type:
        form.add_error('address_type', _('Select the address type.'))
        return
    if not _parse_field(form, 'address', ADDRESS_PARSERS[address_type], _('Enter the address.')):
        return
    if address_type == AddressTypeChoices.TYPE_RANGE:
        _parse_field(form, 'end_address', _single_address, _('Enter the last address of the range.'))
    elif address_type == AddressTypeChoices.TYPE_WILDCARD:
        _parse_field(form, 'wildcard_mask', _wildcard_mask, _('Enter the wildcard mask.'))


class FirewallObjectForm(PrimaryModelForm):
    """
    Form of an object. The fields shown depend on the type of the object
    (and on the address or service type); changing the type re-renders the
    form (HTMX), as in NetBox forms.
    """

    type = forms.ChoiceField(
        label=_('Type'),
        choices=ObjectTypeChoices,
        initial=ObjectTypeChoices.TYPE_ADDRESS,
        widget=HTMXSelect(),
    )
    role = DynamicModelChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
    )

    # Address
    address_type = forms.ChoiceField(
        label=_('Address type'),
        choices=AddressTypeChoices,
        initial=AddressTypeChoices.TYPE_HOST,
        required=False,
        widget=HTMXSelect(),
    )
    address = forms.CharField(
        label=_('Address'),
        required=False,
    )
    end_address = forms.CharField(
        label=_('End address'),
        required=False,
        help_text=_('The last address of the range'),
    )
    wildcard_mask = forms.CharField(
        label=_('Wildcard mask'),
        required=False,
        help_text=_('Bits set in the mask are not compared, for example 0.0.255.0'),
    )

    # Service
    service_type = forms.ChoiceField(
        label=_('Service type'),
        choices=ServiceTypeChoices,
        initial=ServiceTypeChoices.TYPE_TCP,
        required=False,
        widget=HTMXSelect(),
    )
    ports = PortRangesField(label=_('Ports'))
    icmp_type = forms.IntegerField(
        label=_('ICMP type'),
        min_value=0,
        max_value=255,
        required=False,
        help_text=_('Empty: any type, for example 8 for echo request'),
    )
    icmp_code = forms.IntegerField(
        label=_('ICMP code'),
        min_value=0,
        max_value=255,
        required=False,
        help_text=_('Empty: any code'),
    )
    ip_protocol = forms.IntegerField(
        label=_('IP protocol'),
        min_value=0,
        max_value=255,
        required=False,
        help_text=_('Protocol number, for example 47 (GRE), 50 (ESP), 51 (AH), 89 (OSPF), 112 (VRRP)'),
    )

    # Target
    technology = forms.ChoiceField(
        label=_('Firewall'),
        choices=TechnologyChoices,
        required=False,
        help_text=_('Firewall that manages the rules on the target'),
    )
    device = DynamicModelChoiceField(
        label=_('Device'),
        queryset=Device.objects.all(),
        required=False,
        selector=True,
    )
    virtual_machine = DynamicModelChoiceField(
        label=_('Virtual machine'),
        queryset=VirtualMachine.objects.all(),
        required=False,
        selector=True,
    )
    ip_address = DynamicModelChoiceField(
        label=_('IP address'),
        queryset=IPAddress.objects.all(),
        required=False,
        selector=True,
        help_text=_('Management address. Empty: the primary IP of the device or virtual machine.'),
    )
    address_object = DynamicModelChoiceField(
        label=_('Address object'),
        queryset=FirewallObject.objects.filter(
            type=ObjectTypeChoices.TYPE_ADDRESS, address_type=AddressTypeChoices.TYPE_HOST
        ),
        required=False,
        query_params={
            'type': ObjectTypeChoices.TYPE_ADDRESS,
            'address_type': AddressTypeChoices.TYPE_HOST,
        },
        help_text=_('Management address as a host address object, instead of a NetBox IP address'),
    )
    management_port = forms.IntegerField(
        label=_('Management port'),
        min_value=1,
        max_value=65535,
        required=False,
        initial=DEFAULT_MANAGEMENT_PORT,
        help_text=_('SSH port of the target'),
    )

    # Interface (the fields device and virtual_machine narrow the choice of interfaces)
    interface_type = forms.ChoiceField(
        label=_('Interface type'),
        choices=InterfaceTypeChoices,
        initial=InterfaceTypeChoices.TYPE_DEVICE,
        required=False,
        widget=HTMXSelect(),
        help_text=_('An interface of a NetBox device or virtual machine, or a name for an interface that is not in NetBox'),
    )
    interface = DynamicModelChoiceField(
        label=_('Interface'),
        queryset=Interface.objects.all(),
        required=False,
        selector=True,
        query_params={'device_id': '$device'},
        context={'parent': 'device'},
        help_text=_('Renaming the interface in NetBox renames the object'),
    )
    vm_interface = DynamicModelChoiceField(
        label=_('VM interface'),
        queryset=VMInterface.objects.all(),
        required=False,
        selector=True,
        query_params={'virtual_machine_id': '$virtual_machine'},
        context={'parent': 'virtual_machine'},
        help_text=_('Renaming the interface in NetBox renames the object'),
    )
    interface_name = forms.CharField(
        label=_('Interface name'),
        required=False,
        help_text=_('Linux interface name, up to 15 characters, for example eth0, ens3 or wg0'),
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

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        # The type of an existing object is fixed: groups and targets refer to it
        if self.instance.pk:
            self.fields['type'].disabled = True
            self._set_address_initial()
            self._set_interface_initial()

        object_type = get_field_value(self, 'type') or ObjectTypeChoices.TYPE_ADDRESS
        fieldsets = [FieldSet('name', 'type', 'role', 'description', 'tags', name=_('Object'))]

        if object_type == ObjectTypeChoices.TYPE_ADDRESS:
            fieldsets.append(self._init_address())
        elif object_type == ObjectTypeChoices.TYPE_SERVICE:
            fieldsets.append(self._init_service())
        elif object_type == ObjectTypeChoices.TYPE_TARGET:
            fieldsets.append(
                FieldSet(*TARGET_FIELDS, name=_('Target')),
            )
        elif object_type == ObjectTypeChoices.TYPE_INTERFACE:
            fieldsets.append(self._init_interface())

        # Remove the fields of the other types
        fields_by_type = {
            ObjectTypeChoices.TYPE_ADDRESS: ADDRESS_FIELDS,
            ObjectTypeChoices.TYPE_SERVICE: SERVICE_FIELDS,
            ObjectTypeChoices.TYPE_TARGET: TARGET_FIELDS,
            ObjectTypeChoices.TYPE_INTERFACE: (*INTERFACE_FIELDS, 'device', 'virtual_machine'),
        }
        kept = set(fields_by_type.get(object_type, ()))
        for fields in fields_by_type.values():
            for field in fields:
                if field not in kept:
                    self.fields.pop(field, None)

        self.fieldsets = tuple(fieldsets)

    def _set_address_initial(self):
        instance = self.instance
        if instance.type != ObjectTypeChoices.TYPE_ADDRESS or instance.address is None:
            return
        if instance.address_type == AddressTypeChoices.TYPE_NETWORK:
            self.initial['address'] = str(instance.address.cidr)
        else:
            self.initial['address'] = str(instance.address.ip)
        if instance.end_address is not None:
            self.initial['end_address'] = str(instance.end_address.ip)

    def _set_interface_initial(self):
        # The device or virtual machine of an interface object is not stored: show the one of its interface
        instance = self.instance
        if instance.type != ObjectTypeChoices.TYPE_INTERFACE:
            return
        if instance.interface is not None:
            self.initial.setdefault('device', instance.interface.device_id)
        if instance.vm_interface is not None:
            self.initial.setdefault('virtual_machine', instance.vm_interface.virtual_machine_id)

    def _init_interface(self):
        interface_type = get_field_value(self, 'interface_type') or InterfaceTypeChoices.TYPE_DEVICE
        if interface_type == InterfaceTypeChoices.TYPE_DEVICE:
            fields = ['interface_type', 'device', 'interface']
        elif interface_type == InterfaceTypeChoices.TYPE_VIRTUAL_MACHINE:
            fields = ['interface_type', 'virtual_machine', 'vm_interface']
        else:
            fields = ['interface_type', 'interface_name']
        for field in ('device', 'interface', 'virtual_machine', 'vm_interface', 'interface_name'):
            if field not in fields:
                del self.fields[field]
        if 'device' in self.fields:
            self.fields['device'].help_text = _('Narrows the choice of interfaces to those of this device')
        if 'virtual_machine' in self.fields:
            self.fields['virtual_machine'].help_text = _(
                'Narrows the choice of interfaces to those of this virtual machine'
            )
        return FieldSet(*fields, name=_('Interface'))

    def _init_address(self):
        address_type = get_field_value(self, 'address_type') or AddressTypeChoices.TYPE_HOST
        self.fields['address'].help_text = ADDRESS_HELP_TEXTS.get(address_type, '')
        fields = ['address_type', 'address']
        if address_type == AddressTypeChoices.TYPE_RANGE:
            fields.append('end_address')
            self.fields['address'].label = _('Start address')
        else:
            del self.fields['end_address']
        if address_type == AddressTypeChoices.TYPE_WILDCARD:
            fields.append('wildcard_mask')
        else:
            del self.fields['wildcard_mask']
        return FieldSet(*fields, name=_('Address'))

    def _init_service(self):
        service_type = get_field_value(self, 'service_type') or ServiceTypeChoices.TYPE_TCP
        if service_type in PORT_SERVICE_TYPES:
            fields = ['service_type', 'ports']
        elif service_type in (ServiceTypeChoices.TYPE_ICMP, ServiceTypeChoices.TYPE_ICMPV6):
            fields = ['service_type', 'icmp_type', 'icmp_code']
        else:
            fields = ['service_type', 'ip_protocol']
        for field in ('ports', 'icmp_type', 'icmp_code', 'ip_protocol'):
            if field not in fields:
                del self.fields[field]
        return FieldSet(*fields, name=_('Service'))

    def clean(self):
        super().clean()
        clean_object_address(self)
        return self.cleaned_data


#
# Groups
#

# Form fields for the members of a group, and the member field of
# FirewallGroupMember each of them sets. Excluded members use the same
# fields with the prefix "excluded_".
MEMBER_FORM_FIELDS = {
    'member_objects': 'member_object',
    'member_groups': 'member_group',
    'ip_addresses': 'ip_address',
    'prefixes': 'prefix',
    'interfaces': 'interface',
    'devices': 'device',
    'virtual_machines': 'virtual_machine',
    'vm_interfaces': 'vm_interface',
}
NETBOX_MEMBER_FORM_FIELDS = (
    'ip_addresses',
    'prefixes',
    'interfaces',
    'devices',
    'virtual_machines',
    'vm_interfaces',
)
OBJECT_FIELD_LABELS = {
    GroupTypeChoices.TYPE_ADDRESS: _('Address objects'),
    GroupTypeChoices.TYPE_SERVICE: _('Service objects'),
    GroupTypeChoices.TYPE_TARGET: _('Targets'),
    GroupTypeChoices.TYPE_INTERFACE: _('Interface objects'),
}


def _member_fields(prefix='', label_prefix=''):
    def label(text):
        return f'{label_prefix}{text}' if label_prefix else text

    return {
        f'{prefix}member_objects': DynamicModelMultipleChoiceField(
            label=label(_('Objects')),
            queryset=FirewallObject.objects.all(),
            required=False,
        ),
        f'{prefix}member_groups': DynamicModelMultipleChoiceField(
            label=label(_('Groups')),
            queryset=FirewallGroup.objects.all(),
            required=False,
            help_text=_('Nested groups of the same type'),
        ),
        f'{prefix}ip_addresses': DynamicModelMultipleChoiceField(
            label=label(_('IP addresses')),
            queryset=IPAddress.objects.all(),
            required=False,
            selector=True,
        ),
        f'{prefix}prefixes': DynamicModelMultipleChoiceField(
            label=label(_('Prefixes')),
            queryset=Prefix.objects.all(),
            required=False,
            selector=True,
        ),
        f'{prefix}interfaces': DynamicModelMultipleChoiceField(
            label=label(_('Interfaces')),
            queryset=Interface.objects.all(),
            required=False,
            selector=True,
            context={'parent': 'device'},
            help_text=_('All IP addresses of the interfaces'),
        ),
        f'{prefix}devices': DynamicModelMultipleChoiceField(
            label=label(_('Devices')),
            queryset=Device.objects.all(),
            required=False,
            selector=True,
            help_text=_('The primary IPv4 and IPv6 addresses of the devices'),
        ),
        f'{prefix}virtual_machines': DynamicModelMultipleChoiceField(
            label=label(_('Virtual machines')),
            queryset=VirtualMachine.objects.all(),
            required=False,
            selector=True,
            help_text=_('The primary IPv4 and IPv6 addresses of the virtual machines'),
        ),
        f'{prefix}vm_interfaces': DynamicModelMultipleChoiceField(
            label=label(_('VM interfaces')),
            queryset=VMInterface.objects.all(),
            required=False,
            selector=True,
            context={'parent': 'virtual_machine'},
            help_text=_('All IP addresses of the VM interfaces'),
        ),
    }


# The member fields of the group form, declared on a mixin
GroupMemberFieldsMixin = type(
    'GroupMemberFieldsMixin',
    (forms.Form,),
    {
        **_member_fields(),
        **_member_fields('excluded_', label_prefix=_('Except') + ': '),
    },
)


class FirewallGroupForm(GroupMemberFieldsMixin, PrimaryModelForm):
    """
    Form of a group, including its members. The member fields shown depend on
    the type of the group: only address groups take NetBox objects and
    excluded members.
    """

    type = forms.ChoiceField(
        label=_('Type'),
        choices=GroupTypeChoices,
        initial=GroupTypeChoices.TYPE_ADDRESS,
        widget=HTMXSelect(),
    )
    role = DynamicModelChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
    )

    class Meta:
        model = FirewallGroup
        fields = ('name', 'type', 'role', 'ipv4', 'ipv6', 'description', 'owner', 'comments', 'tags')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        instance = self.instance

        if instance.pk and (instance.members.exists() or instance.memberships.exists()):
            # Members and parent groups depend on the type
            self.fields['type'].disabled = True
            self.fields['type'].help_text = _(
                'The type cannot be changed while the group has members or is a member of other groups.'
            )

        group_type = get_field_value(self, 'type') or GroupTypeChoices.TYPE_ADDRESS
        is_address = group_type == GroupTypeChoices.TYPE_ADDRESS

        for prefix in ('', 'excluded_'):
            objects_field = self.fields[f'{prefix}member_objects']
            objects_field.queryset = FirewallObject.objects.filter(type=group_type)
            objects_field.widget.add_query_params({'type': group_type})
            objects_field.label = (_('Except') + ': ' if prefix else '') + str(OBJECT_FIELD_LABELS[group_type])

            groups_field = self.fields[f'{prefix}member_groups']
            groups_queryset = FirewallGroup.objects.filter(type=group_type)
            groups_params = {'type': group_type}
            if instance.pk:
                groups_queryset = groups_queryset.exclude(pk=instance.pk)
                groups_params['id__n'] = instance.pk
            groups_field.queryset = groups_queryset
            groups_field.widget.add_query_params(groups_params)

        if instance.pk:
            self._set_member_initial()

        fieldsets = [FieldSet('name', 'type', 'role', 'description', 'tags', name=_('Group'))]
        if is_address:
            fieldsets.extend((
                FieldSet('ipv4', 'ipv6', name=_('IP versions')),
                FieldSet(*MEMBER_FORM_FIELDS, name=_('Members')),
                FieldSet(*(f'excluded_{f}' for f in MEMBER_FORM_FIELDS), name=_('Excluded members (except)')),
            ))
        else:
            del self.fields['ipv4']
            del self.fields['ipv6']
            for field in NETBOX_MEMBER_FORM_FIELDS:
                del self.fields[field]
            for field in MEMBER_FORM_FIELDS:
                del self.fields[f'excluded_{field}']
            fieldsets.append(FieldSet('member_objects', 'member_groups', name=_('Members')))
        self.fieldsets = tuple(fieldsets)

    def _set_member_initial(self):
        reverse = {v: k for k, v in MEMBER_FORM_FIELDS.items()}
        for member in self.instance.members.all():
            field = member.member_field
            if field is None:
                continue
            form_field = ('excluded_' if member.excluded else '') + reverse[field]
            self.initial.setdefault(form_field, []).append(getattr(member, f'{field}_id'))

    def _selected_members(self):
        """
        {(excluded, member field, pk): object} of the members selected in the
        form.
        """
        selected = {}
        for prefix, excluded in (('', False), ('excluded_', True)):
            for form_field, member_field in MEMBER_FORM_FIELDS.items():
                name = f'{prefix}{form_field}'
                if name not in self.fields:
                    continue
                for obj in self.cleaned_data.get(name) or []:
                    selected[(excluded, member_field, obj.pk)] = obj
        return selected

    def clean(self):
        super().clean()
        if self.errors:
            return self.cleaned_data

        selected = self._selected_members()

        # A member cannot be included and excluded at the same time
        both = {
            (field, pk) for excluded, field, pk in selected if not excluded
        } & {
            (field, pk) for excluded, field, pk in selected if excluded
        }
        if both:
            names = ', '.join(
                str(selected[(False, field, pk)]) for field, pk in sorted(both, key=str)
            )
            raise ValidationError(
                _('These members are both included and excluded: {names}').format(names=names)
            )

        # Nested groups must not contain this group (no cycles)
        group = self.instance
        group.type = self.cleaned_data.get('type') or group.type
        for (excluded, field, pk), obj in selected.items():
            if field != 'member_group':
                continue
            form_field = ('excluded_' if excluded else '') + 'member_groups'
            try:
                validate_group_member(group, obj)
            except ValidationError as e:
                self.add_error(form_field, e)

        return self.cleaned_data

    def save(self, *args, **kwargs):
        instance = super().save(*args, **kwargs)
        self._save_members(instance)
        return instance

    def _save_members(self, group):
        selected = self._selected_members()
        existing = {}
        for member in group.members.all():
            field = member.member_field
            if field is not None:
                existing[(member.excluded, field, getattr(member, f'{field}_id'))] = member

        for key, member in existing.items():
            if key not in selected:
                member.delete()
        for key, obj in selected.items():
            if key in existing:
                continue
            excluded, field, _pk = key
            FirewallGroupMember(group=group, excluded=excluded, **{field: obj}).save()
