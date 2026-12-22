from django import forms
from django.contrib import messages
from django.core.exceptions import NON_FIELD_ERRORS, ValidationError
from django.utils.translation import gettext_lazy as _
from django.utils.translation import ngettext

from dcim.models import Interface
from netbox.forms import (
    NetBoxModelBulkEditForm,
    NetBoxModelFilterSetForm,
    NetBoxModelForm,
    NetBoxModelImportForm,
    PrimaryModelBulkEditForm,
    PrimaryModelFilterSetForm,
    PrimaryModelForm,
    PrimaryModelImportForm,
)
from utilities.forms import BOOLEAN_WITH_BLANK_CHOICES
from utilities.forms.fields import (
    CSVChoiceField,
    CSVModelChoiceField,
    CSVModelMultipleChoiceField,
    CSVMultipleChoiceField,
    DynamicModelChoiceField,
    DynamicModelMultipleChoiceField,
    TagFilterField,
)
from utilities.forms.rendering import FieldSet
from utilities.forms.utils import get_field_value
from utilities.forms.widgets import HTMXSelect
from virtualization.models import VMInterface

from ..choices import (
    GroupTypeChoices,
    ObjectTypeChoices,
    RuleActionChoices,
    RuleDirectionChoices,
    RuleFieldChoices,
    RuleFlagChoices,
    TechnologyChoices,
)
from ..models import (
    ANY_FIELDS,
    FIELD_VALUE_TYPES,
    INTERFACE_FIELDS_BY_DIRECTION,
    WEIGHT_MAX,
    WEIGHT_MIN,
    FirewallGroup,
    FirewallObject,
    FirewallPolicy,
    FirewallPolicyAssignment,
    FirewallRole,
    FirewallRule,
)

__all__ = (
    'FirewallPolicyAssignmentBulkEditForm',
    'FirewallPolicyAssignmentFilterForm',
    'FirewallPolicyAssignmentForm',
    'FirewallPolicyAssignmentImportForm',
    'FirewallPolicyBulkEditForm',
    'FirewallPolicyFilterForm',
    'FirewallPolicyForm',
    'FirewallPolicyImportForm',
    'FirewallRuleBulkEditForm',
    'FirewallRuleFilterForm',
    'FirewallRuleForm',
    'FirewallRuleImportForm',
    'RULE_VALUE_FORM_FIELDS',
    'RuleValueCSVFieldsMixin',
    'RuleValueFieldsMixin',
    'RuleValuesFormMixin',
    'TrueByDefaultMixin',
    'disable_noncompliant_rules',
)


def _boolean_field(label, help_text=''):
    return forms.NullBooleanField(
        label=label,
        required=False,
        widget=forms.Select(choices=BOOLEAN_WITH_BLANK_CHOICES),
        help_text=help_text,
    )


def disable_noncompliant_rules(policy):
    """
    Disable the enabled rules of a policy that are not compliant with all
    its firewalls (after firewalls were added to the policy). Returns the
    rules disabled.
    """
    disabled = []
    for rule in policy.rules.filter(enabled=True):
        if all(rule.is_compliant_with(technology) for technology in policy.technologies):
            continue
        rule.snapshot()
        rule.enabled = False
        rule._skip_compliance_check = True
        rule.save()
        disabled.append(rule)
    return disabled


#
# Policies
#


class FirewallPolicyForm(PrimaryModelForm):
    role = DynamicModelChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
    )
    technologies = forms.MultipleChoiceField(
        label=_('Firewalls'),
        choices=TechnologyChoices,
        widget=forms.CheckboxSelectMultiple,
        help_text=_(
            'The enabled rules must be compliant with all selected firewalls, and the policy can be assigned to '
            'targets of any of them. Adding a firewall disables the rules that are not compliant with it. nftables '
            'can express everything UFW can.'
        ),
    )

    fieldsets = (
        FieldSet('name', 'role', 'technologies', 'description', 'tags', name=_('Policy')),
    )

    class Meta:
        model = FirewallPolicy
        fields = ('name', 'role', 'technologies', 'description', 'owner', 'comments', 'tags')

    def clean(self):
        super().clean()
        technologies = self.cleaned_data.get('technologies') or []
        instance = self.instance
        if instance.pk and technologies:
            # Targets assigned directly must keep a firewall of the policy
            mismatched = [
                assignment.target
                for assignment in instance.assignments.filter(target__isnull=False).select_related('target')
                if assignment.target.technology not in technologies
            ]
            if mismatched:
                self.add_error('technologies', _(
                    'The policy is assigned to targets that use other firewalls: {targets}. Remove these '
                    'assignments first.'
                ).format(targets=', '.join(str(target) for target in mismatched[:10])))
        return self.cleaned_data

    def save(self, *args, **kwargs):
        instance = super().save(*args, **kwargs)
        disabled = disable_noncompliant_rules(instance)
        request = getattr(instance, '_request', None)
        if disabled and request is not None:
            messages.warning(request, ngettext(
                'Disabled {count} rule that is not compliant with the firewalls of the policy: {rules}',
                'Disabled {count} rules that are not compliant with the firewalls of the policy: {rules}',
                len(disabled),
            ).format(count=len(disabled), rules=', '.join(str(rule) for rule in disabled)))
        return instance


class FirewallPolicyBulkEditForm(PrimaryModelBulkEditForm):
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

    model = FirewallPolicy
    fieldsets = (FieldSet('role', 'description'),)
    nullable_fields = ('role', 'description', 'comments')


class FirewallPolicyImportForm(PrimaryModelImportForm):
    role = CSVModelChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
        to_field_name='name',
        help_text=_('Name of the role'),
    )
    technologies = CSVMultipleChoiceField(
        label=_('Firewalls'),
        choices=TechnologyChoices,
        help_text=_('Firewalls the policy is written for, for example "ufw,nftables"'),
    )

    class Meta:
        model = FirewallPolicy
        fields = ('name', 'role', 'technologies', 'description', 'owner', 'comments', 'tags')


class FirewallPolicyFilterForm(PrimaryModelFilterSetForm):
    model = FirewallPolicy
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('role_id', 'technologies', name=_('Attributes')),
        FieldSet('pending', 'is_assigned', 'group_id', 'object_id', name=_('Status')),
        FieldSet('compliant', 'compliant_ufw', 'compliant_nftables', 'flags', name=_('Compliance')),
        FieldSet('owner_group_id', 'owner_id', name=_('Ownership')),
    )
    role_id = DynamicModelMultipleChoiceField(
        label=_('Role'),
        queryset=FirewallRole.objects.all(),
        required=False,
    )
    technologies = forms.MultipleChoiceField(
        label=_('Firewalls'),
        choices=TechnologyChoices,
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
    )
    compliant = _boolean_field(_('Compliant'), _('With all firewalls of the policy'))
    compliant_ufw = _boolean_field(_('UFW compliant'))
    compliant_nftables = _boolean_field(_('nftables compliant'))
    flags = forms.MultipleChoiceField(
        label=_('Flags'),
        choices=RuleFlagChoices,
        required=False,
    )
    tag = TagFilterField(model)


#
# Rules
#

# Form fields for the values of each field of a rule: {rule field: {form
# field: member field of FirewallRuleValue}}
RULE_VALUE_FORM_FIELDS = {
    field: {
        f'{field}_objects': 'member_object',
        f'{field}_groups': 'member_group',
        **(
            {f'{field}_interfaces': 'interface', f'{field}_vm_interfaces': 'vm_interface'}
            if FIELD_VALUE_TYPES[field] == ObjectTypeChoices.TYPE_INTERFACE
            else {}
        ),
    }
    for field, _label in RuleFieldChoices
}
VALUE_LABELS = {
    ObjectTypeChoices.TYPE_ADDRESS: (_('Address objects'), _('Address groups')),
    ObjectTypeChoices.TYPE_SERVICE: (_('Service objects'), _('Service groups')),
    ObjectTypeChoices.TYPE_INTERFACE: (_('Interface objects'), _('Interface groups')),
}


def _value_fields(csv=False):
    """
    The form fields for the values of all rule fields. With csv=True, CSV
    fields: objects and NetBox interfaces by ID, groups by name.
    """
    fields = {}
    for field, form_fields in RULE_VALUE_FORM_FIELDS.items():
        value_type = FIELD_VALUE_TYPES[field]
        object_label, group_label = VALUE_LABELS[value_type]
        prefix = f'{dict(RuleFieldChoices)[field]}: '
        for name, member_field in form_fields.items():
            if member_field == 'member_object':
                queryset, label = FirewallObject.objects.filter(type=value_type), object_label
                params = {'type': value_type}
            elif member_field == 'member_group':
                queryset, label = FirewallGroup.objects.filter(type=value_type), group_label
                params = {'type': value_type}
            elif member_field == 'interface':
                queryset, label, params = Interface.objects.all(), _('NetBox interfaces'), {}
            else:
                queryset, label, params = VMInterface.objects.all(), _('NetBox VM interfaces'), {}
            if csv:
                to_field = 'name' if member_field == 'member_group' else 'pk'
                fields[name] = CSVModelMultipleChoiceField(
                    label=f'{prefix}{label}',
                    queryset=queryset,
                    required=False,
                    to_field_name=to_field,
                    help_text=_('Names, separated by commas') if to_field == 'name' else _('IDs, separated by commas'),
                )
                continue
            kwargs = {}
            if member_field == 'interface':
                kwargs = {'selector': True, 'context': {'parent': 'device'}}
            elif member_field == 'vm_interface':
                kwargs = {'selector': True, 'context': {'parent': 'virtual_machine'}}
            fields[name] = DynamicModelMultipleChoiceField(
                label=label,
                queryset=queryset,
                required=False,
                query_params=params,
                **kwargs,
            )
    return fields


def _any_fields():
    return {
        f'{field}_any': forms.BooleanField(
            label=_('Any'),
            required=False,
            help_text=_('Any {field}. "Any" is explicit: a field without values is an error.').format(
                field=str(dict(RuleFieldChoices)[field]).lower()
            ),
        )
        for field in ANY_FIELDS
    }


class RuleValuesFormMixin:
    """
    Values of a rule (a filter rule or a NAT rule) in a form: validation
    (any or values, compliance) and saving them as rule values.

    A rule field is edited when the form has its form fields. An import that
    updates a rule has only the columns given: the other rule fields keep
    their "any" and their values.
    """

    # The field of the rule that selects its interface fields, and the
    # interface fields by its value
    rule_selector = 'direction'
    interface_fields_by_selector = INTERFACE_FIELDS_BY_DIRECTION
    # Fields of the rule taken from the form to check its compliance
    compliance_attrs = ('direction', 'enabled', 'ipv4', 'ipv6')
    compliance_hint = _('Disable the rule, change its values or the firewalls of the policy.')

    def _rule_fields(self):
        """
        The rule fields of the rule: source, destination, service and the
        interface fields of its direction (or of its type, for NAT rules).
        """
        selector = self.cleaned_data.get(self.rule_selector) or getattr(self.instance, self.rule_selector)
        return [*ANY_FIELDS, *self.interface_fields_by_selector.get(selector, ())]

    def _value_fieldsets(self, interface_fields):
        """
        The fieldsets of the values: source, destination, service and the
        given interface fields. Removes the form fields of the other
        interface fields.
        """
        labels = dict(RuleFieldChoices)
        fieldsets = []
        for field, form_fields in RULE_VALUE_FORM_FIELDS.items():
            if field in ANY_FIELDS:
                fieldsets.append(FieldSet(f'{field}_any', *form_fields, name=labels[field]))
            elif field in interface_fields:
                fieldsets.append(FieldSet(*form_fields, name=labels[field]))
            else:
                for name in form_fields:
                    del self.fields[name]
        for field in interface_fields:
            first = next(iter(RULE_VALUE_FORM_FIELDS[field]))
            self.fields[first].help_text = _(
                'No values: any interface. A NetBox interface applies only on the target of its device or '
                'virtual machine.'
            )
        return fieldsets

    def _set_value_initial(self):
        reverse = {
            (field, member_field): name
            for field, form_fields in RULE_VALUE_FORM_FIELDS.items()
            for name, member_field in form_fields.items()
        }
        for value in self.instance.values.all():
            member_field = value.member_field
            if member_field is None:
                continue
            name = reverse[(value.field, member_field)]
            self.initial.setdefault(name, []).append(getattr(value, f'{member_field}_id'))

    def _update_errors(self, errors):
        # Errors of the model on fields the form does not have (an import
        # that updates some columns only) become errors of the form
        if hasattr(errors, 'error_dict'):
            error_dict = {}
            for name, messages in errors.error_dict.items():
                error_dict.setdefault(name if name in self.fields else NON_FIELD_ERRORS, []).extend(messages)
            errors = ValidationError(error_dict)
        super()._update_errors(errors)

    @staticmethod
    def _form_field_names(field):
        names = list(RULE_VALUE_FORM_FIELDS[field])
        if field in ANY_FIELDS:
            names.append(f'{field}_any')
        return names

    def _edited_fields(self):
        return [
            field for field in self._rule_fields()
            if any(name in self.fields for name in self._form_field_names(field))
        ]

    def _is_any(self, field):
        name = f'{field}_any'
        if name in self.fields:
            return bool(self.cleaned_data.get(name))
        return self.instance.is_any(field)

    def _selected_values(self):
        """
        {(rule field, member field, pk): member} of the values selected in
        the form for the edited rule fields.
        """
        selected = {}
        for field in self._edited_fields():
            if field in ANY_FIELDS and self._is_any(field):
                continue
            for name, member_field in RULE_VALUE_FORM_FIELDS[field].items():
                if name not in self.fields:
                    continue
                for member in self.cleaned_data.get(name) or []:
                    selected[(field, member_field, member.pk)] = member
        return selected

    def _kept_values(self):
        """
        (rule field, member field, member) of the saved values of the rule
        fields the form does not edit.
        """
        if not self.instance.pk:
            return []
        edited = self._edited_fields()
        rule_fields = self._rule_fields()
        return [
            (value.field, value.member_field, value.member)
            for value in self.instance.values.all()
            if value.member_field and value.field in rule_fields and value.field not in edited
        ]

    def clean_rule_values(self):
        if self.errors:
            return
        self._check_any_or_values()
        if not self.errors:
            self._check_compliance()

    def _check_any_or_values(self):
        """
        Each edited field of source, destination and service is "any" or has
        values, not both.
        """
        rule = self.instance
        labels = dict(RuleFieldChoices)
        edited = self._edited_fields()
        for field in ANY_FIELDS:
            if field not in edited:
                continue
            any_name = f'{field}_any'
            value_names = [name for name in RULE_VALUE_FORM_FIELDS[field] if name in self.fields]
            has_values = any(self.cleaned_data.get(name) for name in value_names)
            if any_name not in self.fields and has_values:
                # Values given without the "any" column: the field is not "any"
                setattr(rule, any_name, False)
            error_field = any_name if any_name in self.fields else value_names[0]
            label = str(labels[field]).lower()
            if self._is_any(field) and has_values:
                self.add_error(error_field, _('Select values or "any" for the {field}, not both.').format(field=label))
            elif not self._is_any(field) and not has_values:
                self.add_error(error_field, _('Select values or "any" for the {field}.').format(field=label))

    def _check_compliance(self):
        """
        An enabled rule must be compliant with the firewalls of its policy.
        """
        from ..rules import resolve_rule

        rule = self.instance
        for name in (*self.compliance_attrs, *(f'{field}_any' for field in ANY_FIELDS)):
            if name in self.fields and name in self.cleaned_data:
                setattr(rule, name, self.cleaned_data[name])
        self.prepare_rule(rule)
        policy = self.cleaned_data.get('policy') or getattr(rule, 'policy', None)
        if not rule.enabled or policy is None:
            return
        values = [
            *((field, member_field, member) for (field, member_field, _pk), member in self._selected_values().items()),
            *self._kept_values(),
        ]
        result = resolve_rule(rule, values=values)
        problems = [
            problem for problem in result.policy_problems(policy.technologies)
            if problem not in result.problems
        ]
        if problems:
            self.add_error('enabled' if 'enabled' in self.fields else None, ValidationError(
                [*problems, self.compliance_hint]
            ))
        else:
            # Checked here with the new values; the model checks the saved values only
            rule._skip_compliance_check = True

    def prepare_rule(self, rule):
        """
        Called with the rule and the values of the form, before its
        compliance is checked.
        """

    def save_rule_values(self, rule):
        selected = self._selected_values()
        edited = self._edited_fields()
        rule_fields = self._rule_fields()
        existing = {}
        for value in rule.values.all():
            member_field = value.member_field
            if member_field is None:
                continue
            key = (value.field, member_field, getattr(value, f'{member_field}_id'))
            if value.field not in rule_fields or (value.field in edited and key not in selected):
                # A field the direction of the rule does not have, or a value no longer selected
                value.delete()
            else:
                existing[key] = value
        for key, member in selected.items():
            if key in existing:
                continue
            field, member_field, _pk = key
            value = rule.values.model(rule=rule, field=field, **{member_field: member})
            value.full_clean()
            value.save()


RuleValueFieldsMixin = type(
    'RuleValueFieldsMixin',
    (forms.Form,),
    {**_any_fields(), **_value_fields()},
)


class FirewallRuleForm(RuleValuesFormMixin, RuleValueFieldsMixin, PrimaryModelForm):
    """
    Form of a rule with its values. The interface fields shown depend on the
    direction of the rule (re-rendered with HTMX, as in NetBox forms).
    """

    policy = DynamicModelChoiceField(
        label=_('Policy'),
        queryset=FirewallPolicy.objects.all(),
    )
    direction = forms.ChoiceField(
        label=_('Direction'),
        choices=RuleDirectionChoices,
        initial=RuleDirectionChoices.DIRECTION_IN,
        widget=HTMXSelect(),
        help_text=_('Inbound: to the target; outbound: from the target; forwarded: through the target'),
    )
    action = forms.ChoiceField(
        label=_('Action'),
        choices=RuleActionChoices,
        initial=RuleActionChoices.ACTION_ALLOW,
    )

    class Meta:
        model = FirewallRule
        fields = (
            'policy', 'position', 'name', 'enabled', 'direction', 'action', 'log', 'ipv4', 'ipv6',
            'source_any', 'destination_any', 'service_any', 'description', 'owner', 'comments', 'tags',
        )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.pk:
            self._set_value_initial()

        direction = get_field_value(self, 'direction') or RuleDirectionChoices.DIRECTION_IN
        self.fieldsets = (
            FieldSet('policy', 'position', 'name', 'enabled', 'description', 'tags', name=_('Rule')),
            FieldSet('direction', 'action', 'log', 'ipv4', 'ipv6', name=_('Match')),
            *self._value_fieldsets(INTERFACE_FIELDS_BY_DIRECTION.get(direction, ())),
        )

    def clean(self):
        super().clean()
        self.clean_rule_values()
        return self.cleaned_data

    def save(self, *args, **kwargs):
        instance = super().save(*args, **kwargs)
        self.save_rule_values(instance)
        return instance


class FirewallRuleBulkEditForm(PrimaryModelBulkEditForm):
    enabled = _boolean_field(_('Enabled'))
    action = forms.ChoiceField(
        label=_('Action'),
        choices=((None, '---------'), *RuleActionChoices),
        required=False,
    )
    log = _boolean_field(_('Log'))
    ipv4 = _boolean_field(_('IPv4'))
    ipv6 = _boolean_field(_('IPv6'))
    description = forms.CharField(
        label=_('Description'),
        max_length=200,
        required=False,
    )

    model = FirewallRule
    fieldsets = (FieldSet('enabled', 'action', 'log', 'ipv4', 'ipv6', 'description'),)
    nullable_fields = ('description', 'comments')


RuleValueCSVFieldsMixin = type(
    'RuleValueCSVFieldsMixin',
    (forms.Form,),
    _value_fields(csv=True),
)


class TrueByDefaultMixin:
    """
    Import forms: enabled, ipv4 and ipv6 are true when the column is empty.
    """

    def _true_by_default(self, name):
        value = self.cleaned_data.get(name)
        return True if value is None else value

    def clean_enabled(self):
        return self._true_by_default('enabled')

    def clean_ipv4(self):
        return self._true_by_default('ipv4')

    def clean_ipv6(self):
        return self._true_by_default('ipv6')


class FirewallRuleImportForm(
    TrueByDefaultMixin, RuleValuesFormMixin, RuleValueCSVFieldsMixin, PrimaryModelImportForm
):
    policy = CSVModelChoiceField(
        label=_('Policy'),
        queryset=FirewallPolicy.objects.all(),
        to_field_name='name',
        help_text=_('Name of the policy'),
    )
    direction = CSVChoiceField(
        label=_('Direction'),
        choices=RuleDirectionChoices,
        required=False,
        help_text=_('in, out or forward (default: in)'),
    )
    action = CSVChoiceField(
        label=_('Action'),
        choices=RuleActionChoices,
        required=False,
        help_text=_('allow, deny or reject (default: allow)'),
    )
    enabled = forms.NullBooleanField(
        label=_('Enabled'),
        required=False,
        help_text=_('Install the rule (default: true)'),
    )
    ipv4 = forms.NullBooleanField(
        label=_('IPv4'),
        required=False,
        help_text=_('Install the rule for IPv4 (default: true)'),
    )
    ipv6 = forms.NullBooleanField(
        label=_('IPv6'),
        required=False,
        help_text=_('Install the rule for IPv6 (default: true)'),
    )

    class Meta:
        model = FirewallRule
        fields = (
            'policy', 'position', 'name', 'enabled', 'direction', 'action', 'log', 'ipv4', 'ipv6',
            'source_any', 'destination_any', 'service_any', *(
                name for form_fields in RULE_VALUE_FORM_FIELDS.values() for name in form_fields
            ),
            'description', 'owner', 'comments', 'tags',
        )

    def clean_direction(self):
        return self.cleaned_data.get('direction') or RuleDirectionChoices.DIRECTION_IN

    def clean_action(self):
        return self.cleaned_data.get('action') or RuleActionChoices.ACTION_ALLOW

    def clean(self):
        super().clean()
        self.clean_rule_values()
        return self.cleaned_data

    def save(self, *args, **kwargs):
        instance = super().save(*args, **kwargs)
        self.save_rule_values(instance)
        return instance


class FirewallRuleFilterForm(PrimaryModelFilterSetForm):
    model = FirewallRule
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('policy_id', 'enabled', 'direction', 'action', 'log', name=_('Attributes')),
        FieldSet('group_id', 'object_id', 'interface_id', 'vm_interface_id', name=_('Values')),
        FieldSet('compliant_ufw', 'compliant_nftables', 'flags', name=_('Compliance')),
        FieldSet('owner_group_id', 'owner_id', name=_('Ownership')),
    )
    policy_id = DynamicModelMultipleChoiceField(
        label=_('Policy'),
        queryset=FirewallPolicy.objects.all(),
        required=False,
    )
    enabled = _boolean_field(_('Enabled'))
    direction = forms.MultipleChoiceField(
        label=_('Direction'),
        choices=RuleDirectionChoices,
        required=False,
    )
    action = forms.MultipleChoiceField(
        label=_('Action'),
        choices=RuleActionChoices,
        required=False,
    )
    log = _boolean_field(_('Log'))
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
    compliant_ufw = _boolean_field(_('UFW compliant'))
    compliant_nftables = _boolean_field(_('nftables compliant'))
    flags = forms.MultipleChoiceField(
        label=_('Flags'),
        choices=RuleFlagChoices,
        required=False,
    )
    tag = TagFilterField(model)


#
# Assignments
#


class FirewallPolicyAssignmentForm(NetBoxModelForm):
    policy = DynamicModelChoiceField(
        label=_('Policy'),
        queryset=FirewallPolicy.objects.all(),
    )
    target = DynamicModelChoiceField(
        label=_('Target'),
        queryset=FirewallObject.objects.filter(type=ObjectTypeChoices.TYPE_TARGET),
        required=False,
        query_params={'type': ObjectTypeChoices.TYPE_TARGET},
    )
    target_group = DynamicModelChoiceField(
        label=_('Target group'),
        queryset=FirewallGroup.objects.filter(type=GroupTypeChoices.TYPE_TARGET),
        required=False,
        query_params={'type': GroupTypeChoices.TYPE_TARGET},
        help_text=_('All targets of the group, nested groups included'),
    )
    weight = forms.IntegerField(
        label=_('Weight'),
        min_value=WEIGHT_MIN,
        max_value=WEIGHT_MAX,
        initial=1000,
        help_text=_('Order of the policies on a target: the rules of the policy with the lowest weight come first'),
    )

    fieldsets = (
        FieldSet('policy', 'target', 'target_group', 'weight', 'tags', name=_('Assignment')),
    )

    class Meta:
        model = FirewallPolicyAssignment
        fields = ('policy', 'target', 'target_group', 'weight', 'tags')


class FirewallPolicyAssignmentBulkEditForm(NetBoxModelBulkEditForm):
    weight = forms.IntegerField(
        label=_('Weight'),
        min_value=WEIGHT_MIN,
        max_value=WEIGHT_MAX,
        required=False,
    )

    model = FirewallPolicyAssignment
    fieldsets = (FieldSet('weight'),)


class FirewallPolicyAssignmentImportForm(NetBoxModelImportForm):
    policy = CSVModelChoiceField(
        label=_('Policy'),
        queryset=FirewallPolicy.objects.all(),
        to_field_name='name',
        help_text=_('Name of the policy'),
    )
    target = CSVModelChoiceField(
        label=_('Target'),
        queryset=FirewallObject.objects.filter(type=ObjectTypeChoices.TYPE_TARGET),
        required=False,
        to_field_name='pk',
        help_text=_('ID of the target'),
    )
    target_group = CSVModelChoiceField(
        label=_('Target group'),
        queryset=FirewallGroup.objects.filter(type=GroupTypeChoices.TYPE_TARGET),
        required=False,
        to_field_name='name',
        help_text=_('Name of the target group'),
    )

    class Meta:
        model = FirewallPolicyAssignment
        fields = ('policy', 'target', 'target_group', 'weight', 'tags')


class FirewallPolicyAssignmentFilterForm(NetBoxModelFilterSetForm):
    model = FirewallPolicyAssignment
    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('policy_id', 'target_id', 'target_group_id', name=_('Assignment')),
    )
    policy_id = DynamicModelMultipleChoiceField(
        label=_('Policy'),
        queryset=FirewallPolicy.objects.all(),
        required=False,
    )
    target_id = DynamicModelMultipleChoiceField(
        label=_('Target'),
        queryset=FirewallObject.objects.filter(type=ObjectTypeChoices.TYPE_TARGET),
        required=False,
        query_params={'type': ObjectTypeChoices.TYPE_TARGET},
    )
    target_group_id = DynamicModelMultipleChoiceField(
        label=_('Target group'),
        queryset=FirewallGroup.objects.filter(type=GroupTypeChoices.TYPE_TARGET),
        required=False,
        query_params={'type': GroupTypeChoices.TYPE_TARGET},
    )
    tag = TagFilterField(model)
