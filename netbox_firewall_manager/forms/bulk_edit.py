from django import forms
from django.utils.translation import gettext_lazy as _

from netbox.forms import OrganizationalModelBulkEditForm, PrimaryModelBulkEditForm
from utilities.forms import BOOLEAN_WITH_BLANK_CHOICES
from utilities.forms.fields import ColorField, DynamicModelChoiceField
from utilities.forms.rendering import FieldSet

from ..models import FirewallGroup, FirewallObject, FirewallRole

__all__ = (
    'FirewallGroupBulkEditForm',
    'FirewallObjectBulkEditForm',
    'FirewallRoleBulkEditForm',
)


class FirewallRoleBulkEditForm(OrganizationalModelBulkEditForm):
    color = ColorField(
        label=_('Color'),
        required=False,
    )
    description = forms.CharField(
        label=_('Description'),
        max_length=200,
        required=False,
    )

    model = FirewallRole
    fieldsets = (FieldSet('color', 'description'),)
    nullable_fields = ('color', 'description', 'comments')


class FirewallObjectBulkEditForm(PrimaryModelBulkEditForm):
    role = DynamicModelChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
    )
    description = forms.CharField(
        label=_('Description'),
        max_length=200,
        required=False,
    )

    model = FirewallObject
    fieldsets = (FieldSet('role', 'description'),)
    nullable_fields = ('role', 'description', 'comments')


class FirewallGroupBulkEditForm(PrimaryModelBulkEditForm):
    role = DynamicModelChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
    )
    ipv4 = forms.NullBooleanField(
        label=_('IPv4'),
        required=False,
        widget=forms.Select(choices=BOOLEAN_WITH_BLANK_CHOICES),
        help_text=_('Address groups only'),
    )
    ipv6 = forms.NullBooleanField(
        label=_('IPv6'),
        required=False,
        widget=forms.Select(choices=BOOLEAN_WITH_BLANK_CHOICES),
        help_text=_('Address groups only'),
    )
    description = forms.CharField(
        label=_('Description'),
        max_length=200,
        required=False,
    )

    model = FirewallGroup
    fieldsets = (FieldSet('role', 'ipv4', 'ipv6', 'description'),)
    nullable_fields = ('role', 'description', 'comments')
