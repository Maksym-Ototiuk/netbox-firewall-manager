from django import forms
from django.utils.translation import gettext_lazy as _

from dcim.models import Interface
from ipam.models import IPAddress
from netbox.forms import (
    NetBoxModelBulkEditForm,
    PrimaryModelBulkEditForm,
    PrimaryModelFilterSetForm,
    PrimaryModelForm,
    PrimaryModelImportForm,
)
from utilities.forms.fields import (
    CSVChoiceField,
    CSVModelChoiceField,
    DynamicModelChoiceField,
    DynamicModelMultipleChoiceField,
    TagFilterField,
)
from utilities.forms.rendering import FieldSet
from utilities.forms.utils import get_field_value
from utilities.forms.widgets import HTMXSelect
from virtualization.models import VMInterface

from ..choices import (
    AddressTypeChoices,
    GroupTypeChoices,
    NatTypeChoices,
    ObjectTypeChoices,
    RuleFlagChoices,
    TechnologyChoices,
)
from ..models import (
    INTERFACE_FIELDS_BY_NAT_TYPE,
    WEIGHT_MAX,
    WEIGHT_MIN,
    FirewallGroup,
    FirewallObject,
    FirewallRole,
    NatPolicy,
    NatPolicyAssignment,
    NatRule,
)
from ..models.nat import ADDRESS_NAT_TYPES, PORT_NAT_TYPES
from .policies import (
    RULE_VALUE_FORM_FIELDS,
    FirewallPolicyAssignmentFilterForm,
    FirewallPolicyAssignmentForm,
    FirewallPolicyAssignmentImportForm,
    RuleValueCSVFieldsMixin,
    RuleValueFieldsMixin,
    RuleValuesFormMixin,
    TrueByDefaultMixin,
    _boolean_field,
)

__all__ = (
    'NatPolicyAssignmentBulkEditForm',
    'NatPolicyAssignmentFilterForm',
    'NatPolicyAssignmentForm',
    'NatPolicyAssignmentImportForm',
    'NatPolicyBulkEditForm',
    'NatPolicyFilterForm',
    'NatPolicyForm',
    'NatPolicyImportForm',
    'NatRuleBulkEditForm',
    'NatRuleFilterForm',
    'NatRuleForm',
    'NatRuleImportForm',
)

HOST_PARAMS = {'type': ObjectTypeChoices.TYPE_ADDRESS, 'address_type': AddressTypeChoices.TYPE_HOST}
NFTABLES_TARGET_PARAMS = {'type': ObjectTypeChoices.TYPE_TARGET, 'technology': TechnologyChoices.TECHNOLOGY_NFTABLES}

# The form fields of the translation each type uses
TRANSLATION_FIELDS = {
    NatTypeChoices.TYPE_MASQUERADE: (),
    NatTypeChoices.TYPE_SNAT: ('translated_address', 'translated_ip_address', 'translated_port'),
    NatTypeChoices.TYPE_DNAT: ('translated_address', 'translated_ip_address', 'translated_port', 'allow_forward'),
    NatTypeChoices.TYPE_REDIRECT: ('translated_port',),
}
ALL_TRANSLATION_FIELDS = ('translated_address', 'translated_ip_address', 'translated_port', 'allow_forward')
PORT_HELP = {
    NatTypeChoices.TYPE_SNAT: _('The new source port. Empty: the port is kept. Needs a service of TCP or UDP ports.'),
    NatTypeChoices.TYPE_DNAT: _(
        'The new destination port. Empty: the port is kept. Needs a service of TCP or UDP ports.'
    ),
    NatTypeChoices.TYPE_REDIRECT: _(
        'The port on the target. Empty: the port is kept. Needs a service of TCP or UDP ports.'
    ),
}


#
# NAT policies
#


class NatPolicyForm(PrimaryModelForm):
    role = DynamicModelChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
    )

    fieldsets = (
        FieldSet('name', 'role', 'description', 'tags', name=_('NAT policy')),
    )

    class Meta:
        model = NatPolicy
        fields = ('name', 'role', 'description', 'owner', 'comments', 'tags')


class NatPolicyBulkEditForm(PrimaryModelBulkEditForm):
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

    model = NatPolicy
    fieldsets = (FieldSet('role', 'description'),)
    nullable_fields = ('role', 'description', 'comments')


class NatPolicyImportForm(PrimaryModelImportForm):
    role = CSVModelChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
        to_field_name='name',
        help_text=_('Name of the role'),
    )

    class Meta:
        model = NatPolicy
        fields = ('name', 'role', 'description', 'owner', 'comments', 'tags')


class NatPolicyFilterForm(PrimaryModelFilterSetForm):
    model = NatPolicy
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('role_id', name=_('Attributes')),
        FieldSet('pending', 'is_assigned', 'group_id', 'object_id', name=_('Status')),
        FieldSet('compliant_nftables', 'flags', name=_('Compliance')),
        FieldSet('owner_group_id', 'owner_id', name=_('Ownership')),
    )
    role_id = DynamicModelMultipleChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
    )
    pending = _boolean_field(_('Waits for recalculation'))
    is_assigned = _boolean_field(_('Assigned'))
    group_id = DynamicModelMultipleChoiceField(
        label=_('Uses group'),
        queryset=FirewallGroup.objects.all(),
        required=False,
    )
    object_id = DynamicModelMultipleChoiceField(
        label=_('Uses object'),
        queryset=FirewallObject.objects.all(),
        required=False,
        help_text=_('As a value or as the translated address'),
    )
    compliant_nftables = _boolean_field(_('nftables compliant'))
    flags = forms.MultipleChoiceField(
        label=_('Flags'),
        choices=RuleFlagChoices,
        required=False,
    )
    tag = TagFilterField(model)


#
# NAT rules
#


class NatRuleValuesFormMixin(RuleValuesFormMixin):
    """
    RuleValuesFormMixin for NAT rules: the type selects the interface field,
    and the translation is part of the compliance check.
    """

    rule_selector = 'type'
    interface_fields_by_selector = INTERFACE_FIELDS_BY_NAT_TYPE
    compliance_attrs = ('type', 'enabled', 'ipv4', 'ipv6', *ALL_TRANSLATION_FIELDS)
    compliance_hint = _('Disable the rule, or change its values or its translation.')

    def prepare_rule(self, rule):
        rule.normalize_translation()


class NatRuleForm(NatRuleValuesFormMixin, RuleValueFieldsMixin, PrimaryModelForm):
    """
    Form of a NAT rule with its values. The translation fields and the
    interface field shown depend on the type (re-rendered with HTMX).
    """

    policy = DynamicModelChoiceField(
        label=_('NAT policy'),
        queryset=NatPolicy.objects.all(),
    )
    type = forms.ChoiceField(
        label=_('Type'),
        choices=NatTypeChoices,
        initial=NatTypeChoices.TYPE_MASQUERADE,
        widget=HTMXSelect(),
        help_text=_(
            'Masquerade: the source becomes the address of the outgoing interface. SNAT: the source becomes the '
            'translated address. DNAT: the destination becomes the translated address. Redirect: the destination '
            'becomes a port of the target itself.'
        ),
    )
    translated_address = DynamicModelChoiceField(
        label=_('Translated address'),
        queryset=FirewallObject.objects.filter(**HOST_PARAMS),
        required=False,
        query_params=HOST_PARAMS,
        help_text=_('A host object'),
    )
    translated_ip_address = DynamicModelChoiceField(
        label=_('Translated NetBox IP address'),
        queryset=IPAddress.objects.all(),
        required=False,
        selector=True,
        help_text=_('Instead of a host object'),
    )

    class Meta:
        model = NatRule
        fields = (
            'policy', 'position', 'name', 'enabled', 'type', 'translated_address', 'translated_ip_address',
            'translated_port', 'allow_forward', 'log', 'ipv4', 'ipv6', 'source_any', 'destination_any',
            'service_any', 'description', 'owner', 'comments', 'tags',
        )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.pk:
            self._set_value_initial()

        nat_type = get_field_value(self, 'type') or NatTypeChoices.TYPE_MASQUERADE
        translation = TRANSLATION_FIELDS.get(nat_type, ())
        for name in ALL_TRANSLATION_FIELDS:
            if name not in translation:
                del self.fields[name]
        match = ['log']
        if nat_type in ADDRESS_NAT_TYPES:
            # The IP version of SNAT and DNAT is the version of the translated address
            del self.fields['ipv4']
            del self.fields['ipv6']
        else:
            match += ['ipv4', 'ipv6']
        if nat_type in PORT_NAT_TYPES:
            self.fields['translated_port'].help_text = PORT_HELP[nat_type]
        self.fieldsets = (
            FieldSet('policy', 'position', 'name', 'enabled', 'description', 'tags', name=_('Rule')),
            FieldSet('type', *translation, name=_('Translation')),
            FieldSet(*match, name=_('Match')),
            *self._value_fieldsets(INTERFACE_FIELDS_BY_NAT_TYPE.get(nat_type, ())),
        )

    def clean(self):
        super().clean()
        self.clean_rule_values()
        return self.cleaned_data

    def save(self, *args, **kwargs):
        instance = super().save(*args, **kwargs)
        self.save_rule_values(instance)
        return instance


class NatRuleBulkEditForm(PrimaryModelBulkEditForm):
    enabled = _boolean_field(_('Enabled'))
    log = _boolean_field(_('Log'))
    allow_forward = _boolean_field(_('Allow forwarding'), _('DNAT rules'))
    description = forms.CharField(
        label=_('Description'),
        max_length=200,
        required=False,
    )

    model = NatRule
    fieldsets = (FieldSet('enabled', 'log', 'allow_forward', 'description'),)
    nullable_fields = ('description', 'comments')


class NatRuleImportForm(
    TrueByDefaultMixin, NatRuleValuesFormMixin, RuleValueCSVFieldsMixin, PrimaryModelImportForm
):
    policy = CSVModelChoiceField(
        label=_('NAT policy'),
        queryset=NatPolicy.objects.all(),
        to_field_name='name',
        help_text=_('Name of the NAT policy'),
    )
    type = CSVChoiceField(
        label=_('Type'),
        choices=NatTypeChoices,
        required=False,
        help_text=_('masquerade, snat, dnat or redirect (default: masquerade)'),
    )
    translated_address = CSVModelChoiceField(
        label=_('Translated address'),
        queryset=FirewallObject.objects.filter(**HOST_PARAMS),
        required=False,
        to_field_name='pk',
        help_text=_('SNAT and DNAT: ID of a host object'),
    )
    translated_ip_address = CSVModelChoiceField(
        label=_('Translated NetBox IP address'),
        queryset=IPAddress.objects.all(),
        required=False,
        to_field_name='pk',
        help_text=_('SNAT and DNAT: ID of a NetBox IP address, instead of a host object'),
    )
    enabled = forms.NullBooleanField(
        label=_('Enabled'),
        required=False,
        help_text=_('Install the rule (default: true)'),
    )
    allow_forward = forms.NullBooleanField(
        label=_('Allow forwarding'),
        required=False,
        help_text=_('DNAT: allow the forwarded connections the rule translates (default: true)'),
    )
    ipv4 = forms.NullBooleanField(
        label=_('IPv4'),
        required=False,
        help_text=_('Masquerade and redirect: install the rule for IPv4 (default: true)'),
    )
    ipv6 = forms.NullBooleanField(
        label=_('IPv6'),
        required=False,
        help_text=_('Masquerade and redirect: install the rule for IPv6 (default: true)'),
    )

    class Meta:
        model = NatRule
        fields = (
            'policy', 'position', 'name', 'enabled', 'type', 'translated_address', 'translated_ip_address',
            'translated_port', 'allow_forward', 'log', 'ipv4', 'ipv6', 'source_any', 'destination_any',
            'service_any', *(
                name for form_fields in RULE_VALUE_FORM_FIELDS.values() for name in form_fields
            ),
            'description', 'owner', 'comments', 'tags',
        )

    def clean_type(self):
        return self.cleaned_data.get('type') or NatTypeChoices.TYPE_MASQUERADE

    def clean_allow_forward(self):
        return self._true_by_default('allow_forward')

    def clean(self):
        super().clean()
        self.clean_rule_values()
        return self.cleaned_data

    def save(self, *args, **kwargs):
        instance = super().save(*args, **kwargs)
        self.save_rule_values(instance)
        return instance


class NatRuleFilterForm(PrimaryModelFilterSetForm):
    model = NatRule
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('policy_id', 'enabled', 'type', 'log', 'allow_forward', name=_('Attributes')),
        FieldSet('translated_address_id', 'translated_ip_address_id', name=_('Translation')),
        FieldSet('group_id', 'object_id', 'interface_id', 'vm_interface_id', name=_('Values')),
        FieldSet('compliant_nftables', 'flags', name=_('Compliance')),
        FieldSet('owner_group_id', 'owner_id', name=_('Ownership')),
    )
    policy_id = DynamicModelMultipleChoiceField(
        label=_('NAT policy'),
        queryset=NatPolicy.objects.all(),
        required=False,
    )
    enabled = _boolean_field(_('Enabled'))
    type = forms.MultipleChoiceField(
        label=_('Type'),
        choices=NatTypeChoices,
        required=False,
    )
    log = _boolean_field(_('Log'))
    allow_forward = _boolean_field(_('Allow forwarding'))
    translated_address_id = DynamicModelMultipleChoiceField(
        label=_('Translated address'),
        queryset=FirewallObject.objects.filter(**HOST_PARAMS),
        required=False,
        query_params=HOST_PARAMS,
    )
    translated_ip_address_id = DynamicModelMultipleChoiceField(
        label=_('Translated NetBox IP address'),
        queryset=IPAddress.objects.all(),
        required=False,
        selector=True,
    )
    group_id = DynamicModelMultipleChoiceField(
        label=_('Uses group'),
        queryset=FirewallGroup.objects.all(),
        required=False,
    )
    object_id = DynamicModelMultipleChoiceField(
        label=_('Uses object'),
        queryset=FirewallObject.objects.all(),
        required=False,
    )
    interface_id = DynamicModelMultipleChoiceField(
        label=_('Uses interface'),
        queryset=Interface.objects.all(),
        required=False,
        selector=True,
    )
    vm_interface_id = DynamicModelMultipleChoiceField(
        label=_('Uses VM interface'),
        queryset=VMInterface.objects.all(),
        required=False,
        selector=True,
    )
    compliant_nftables = _boolean_field(_('nftables compliant'))
    flags = forms.MultipleChoiceField(
        label=_('Flags'),
        choices=RuleFlagChoices,
        required=False,
    )
    tag = TagFilterField(model)


#
# NAT assignments
#

WEIGHT_HELP = _('Order of the NAT policies on a target: the rules of the policy with the lowest weight come first')


class NatPolicyAssignmentForm(FirewallPolicyAssignmentForm):
    policy = DynamicModelChoiceField(
        label=_('NAT policy'),
        queryset=NatPolicy.objects.all(),
    )
    target = DynamicModelChoiceField(
        label=_('Target'),
        queryset=FirewallObject.objects.filter(**NFTABLES_TARGET_PARAMS),
        required=False,
        query_params=NFTABLES_TARGET_PARAMS,
        help_text=_('An nftables target'),
    )
    target_group = DynamicModelChoiceField(
        label=_('Target group'),
        queryset=FirewallGroup.objects.filter(type=GroupTypeChoices.TYPE_TARGET),
        required=False,
        query_params={'type': GroupTypeChoices.TYPE_TARGET},
        help_text=_('The nftables targets of the group, nested groups included. Other targets are skipped.'),
    )

    class Meta(FirewallPolicyAssignmentForm.Meta):
        model = NatPolicyAssignment

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['weight'].help_text = WEIGHT_HELP


class NatPolicyAssignmentBulkEditForm(NetBoxModelBulkEditForm):
    weight = forms.IntegerField(
        label=_('Weight'),
        min_value=WEIGHT_MIN,
        max_value=WEIGHT_MAX,
        required=False,
    )

    model = NatPolicyAssignment
    fieldsets = (FieldSet('weight'),)


class NatPolicyAssignmentImportForm(FirewallPolicyAssignmentImportForm):
    policy = CSVModelChoiceField(
        label=_('NAT policy'),
        queryset=NatPolicy.objects.all(),
        to_field_name='name',
        help_text=_('Name of the NAT policy'),
    )
    target = CSVModelChoiceField(
        label=_('Target'),
        queryset=FirewallObject.objects.filter(**NFTABLES_TARGET_PARAMS),
        required=False,
        to_field_name='pk',
        help_text=_('ID of an nftables target'),
    )

    class Meta(FirewallPolicyAssignmentImportForm.Meta):
        model = NatPolicyAssignment


class NatPolicyAssignmentFilterForm(FirewallPolicyAssignmentFilterForm):
    model = NatPolicyAssignment
    policy_id = DynamicModelMultipleChoiceField(
        label=_('NAT policy'),
        queryset=NatPolicy.objects.all(),
        required=False,
    )
    tag = TagFilterField(model)
