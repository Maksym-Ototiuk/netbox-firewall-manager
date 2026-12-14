from django import forms
from django.utils.translation import gettext_lazy as _

from netbox.forms import (
    OrganizationalModelFilterSetForm,
    PrimaryModelFilterSetForm,
)
from utilities.forms import BOOLEAN_WITH_BLANK_CHOICES
from utilities.forms.fields import DynamicModelMultipleChoiceField, TagFilterField
from utilities.forms.rendering import FieldSet

from ..choices import (
    AddressTypeChoices,
    GroupTypeChoices,
    InterfaceTypeChoices,
    ObjectTypeChoices,
    ServiceTypeChoices,
    TechnologyChoices,
)
from ..models import FirewallGroup, FirewallObject, FirewallRole

__all__ = (
    'FirewallGroupFilterForm',
    'FirewallObjectFilterForm',
    'FirewallRoleFilterForm',
)


def _boolean_field(label):
    return forms.NullBooleanField(
        label=label,
        required=False,
        widget=forms.Select(choices=BOOLEAN_WITH_BLANK_CHOICES),
    )


class FirewallRoleFilterForm(OrganizationalModelFilterSetForm):
    model = FirewallRole
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('owner_group_id', 'owner_id', name=_('Ownership')),
    )
    tag = TagFilterField(model)


class FirewallObjectFilterForm(PrimaryModelFilterSetForm):
    model = FirewallObject
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('type', 'role_id', 'is_used', name=_('Attributes')),
        FieldSet('address_type', name=_('Address')),
        FieldSet('service_type', name=_('Service')),
        FieldSet('technology', name=_('Target')),
        FieldSet('interface_type', 'interface_name', name=_('Interface')),
        FieldSet('owner_group_id', 'owner_id', name=_('Ownership')),
    )
    type = forms.MultipleChoiceField(
        label=_('Type'),
        choices=ObjectTypeChoices,
        required=False,
    )
    role_id = DynamicModelMultipleChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
    )
    is_used = _boolean_field(_('Used'))
    address_type = forms.MultipleChoiceField(
        label=_('Address type'),
        choices=AddressTypeChoices,
        required=False,
    )
    service_type = forms.MultipleChoiceField(
        label=_('Service type'),
        choices=ServiceTypeChoices,
        required=False,
    )
    technology = forms.MultipleChoiceField(
        label=_('Firewall'),
        choices=TechnologyChoices,
        required=False,
    )
    interface_type = forms.MultipleChoiceField(
        label=_('Interface type'),
        choices=InterfaceTypeChoices,
        required=False,
    )
    interface_name = forms.CharField(
        label=_('Interface name'),
        required=False,
    )
    tag = TagFilterField(model)


class FirewallGroupFilterForm(PrimaryModelFilterSetForm):
    model = FirewallGroup
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('type', 'role_id', 'ipv4', 'ipv6', name=_('Attributes')),
        FieldSet('is_used', 'has_duplicates', name=_('Status')),
        FieldSet('compliant_ufw', 'compliant_nftables', name=_('Compliance')),
        FieldSet('owner_group_id', 'owner_id', name=_('Ownership')),
    )
    type = forms.MultipleChoiceField(
        label=_('Type'),
        choices=GroupTypeChoices,
        required=False,
    )
    role_id = DynamicModelMultipleChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
    )
    ipv4 = _boolean_field(_('IPv4'))
    ipv6 = _boolean_field(_('IPv6'))
    is_used = _boolean_field(_('Used'))
    has_duplicates = _boolean_field(_('Has duplicates'))
    compliant_ufw = _boolean_field(_('UFW compliant'))
    compliant_nftables = _boolean_field(_('nftables compliant'))
    tag = TagFilterField(model)
