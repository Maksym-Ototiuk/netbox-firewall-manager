from django.utils.translation import gettext_lazy as _
from rest_framework import serializers

from dcim.api.serializers import DeviceSerializer, InterfaceSerializer
from dcim.models import Interface
from ipam.api.field_serializers import IPAddressField
from ipam.api.serializers import IPAddressSerializer, PrefixSerializer
from netbox.api.fields import (
    ChoiceField,
    IntegerRangeSerializer,
    RelatedObjectCountField,
    SerializedPKRelatedField,
)
from netbox.api.serializers import (
    NetBoxModelSerializer,
    OrganizationalModelSerializer,
    PrimaryModelSerializer,
    ValidatedModelSerializer,
    WritableNestedSerializer,
)
from netbox.api.serializers.features import ChangeLogMessageSerializer
from virtualization.api.serializers import (
    VirtualMachineSerializer,
    VMInterfaceSerializer,
)
from virtualization.models import VMInterface

from ..choices import (
    AddressTypeChoices,
    GroupTypeChoices,
    ObjectTypeChoices,
    RuleActionChoices,
    RuleDirectionChoices,
    RuleFieldChoices,
    RuleFlagChoices,
    ServiceTypeChoices,
    TechnologyChoices,
)
from ..models import (
    ADDRESS_FIELDS,
    ANY_FIELDS,
    FIELD_VALUE_TYPES,
    INTERFACE_FIELDS,
    INTERFACE_FIELDS_BY_DIRECTION,
    SERVICE_FIELDS,
    TARGET_FIELDS,
    FirewallGroup,
    FirewallGroupMember,
    FirewallObject,
    FirewallPolicy,
    FirewallPolicyAssignment,
    FirewallRole,
    FirewallRule,
    FirewallRuleValue,
)

__all__ = (
    'FirewallGroupMemberSerializer',
    'FirewallGroupSerializer',
    'FirewallObjectSerializer',
    'FirewallPolicyAssignmentSerializer',
    'FirewallPolicySerializer',
    'FirewallRoleSerializer',
    'FirewallRuleSerializer',
    'FirewallRuleValueSerializer',
    'NestedFirewallGroupSerializer',
    'NestedFirewallObjectSerializer',
    'NestedFirewallPolicySerializer',
    'NestedFirewallRuleSerializer',
)


#
# Roles
#


class FirewallRoleSerializer(OrganizationalModelSerializer):
    object_count = RelatedObjectCountField('firewall_objects')
    group_count = RelatedObjectCountField('firewall_groups')
    policy_count = RelatedObjectCountField('firewall_policies')

    class Meta:
        model = FirewallRole
        fields = [
            'id', 'url', 'display_url', 'display', 'name', 'slug', 'color', 'description', 'owner', 'comments',
            'tags', 'custom_fields', 'created', 'last_updated', 'object_count', 'group_count', 'policy_count',
        ]
        brief_fields = ('id', 'url', 'display', 'name', 'slug', 'color', 'description')


#
# Nested representations (used where a serializer references its own model)
#


class NestedFirewallObjectSerializer(WritableNestedSerializer):

    class Meta:
        model = FirewallObject
        fields = ['id', 'url', 'display_url', 'display', 'name', 'type', 'description']


class NestedFirewallGroupSerializer(WritableNestedSerializer):

    class Meta:
        model = FirewallGroup
        fields = ['id', 'url', 'display_url', 'display', 'name', 'type', 'description']


class NestedFirewallPolicySerializer(WritableNestedSerializer):

    class Meta:
        model = FirewallPolicy
        fields = ['id', 'url', 'display_url', 'display', 'name', 'description']


class NestedFirewallRuleSerializer(WritableNestedSerializer):

    class Meta:
        model = FirewallRule
        fields = ['id', 'url', 'display_url', 'display', 'name', 'position', 'description']


#
# Objects
#


class FirewallObjectSerializer(PrimaryModelSerializer):
    type = ChoiceField(choices=ObjectTypeChoices)
    role = FirewallRoleSerializer(nested=True, required=False, allow_null=True)

    # Address
    address_type = ChoiceField(choices=AddressTypeChoices, required=False, allow_blank=True)
    address = IPAddressField(required=False, allow_null=True)
    end_address = IPAddressField(required=False, allow_null=True)

    # Service
    service_type = ChoiceField(choices=ServiceTypeChoices, required=False, allow_blank=True)
    ports = IntegerRangeSerializer(many=True, required=False, allow_null=True)

    # Target
    technology = ChoiceField(choices=TechnologyChoices, required=False, allow_blank=True)
    device = DeviceSerializer(nested=True, required=False, allow_null=True)
    virtual_machine = VirtualMachineSerializer(nested=True, required=False, allow_null=True)
    ip_address = IPAddressSerializer(nested=True, required=False, allow_null=True)
    address_object = NestedFirewallObjectSerializer(required=False, allow_null=True)

    # Calculated
    value = serializers.CharField(source='value_display', read_only=True)
    membership_count = RelatedObjectCountField('memberships')

    class Meta:
        model = FirewallObject
        fields = [
            'id', 'url', 'display_url', 'display', 'name', 'type', 'role', 'value',
            *ADDRESS_FIELDS, *SERVICE_FIELDS, *TARGET_FIELDS, *INTERFACE_FIELDS,
            'description', 'owner', 'comments', 'tags', 'custom_fields', 'created', 'last_updated',
            'membership_count',
        ]
        brief_fields = ('id', 'url', 'display', 'name', 'type', 'value', 'description')
        # FirewallObject.clean() clears the fields of other types and normalizes addresses and interface names
        model_clean_fields = (*ADDRESS_FIELDS, *SERVICE_FIELDS, *TARGET_FIELDS, *INTERFACE_FIELDS)

    def validate_type(self, value):
        if self.instance is not None and self.instance.type != value:
            raise serializers.ValidationError(_('The type of an existing object cannot be changed.'))
        return value


#
# Groups
#


class FirewallGroupSerializer(PrimaryModelSerializer):
    type = ChoiceField(choices=GroupTypeChoices)
    role = FirewallRoleSerializer(nested=True, required=False, allow_null=True)
    member_count = RelatedObjectCountField('members')

    class Meta:
        model = FirewallGroup
        fields = [
            'id', 'url', 'display_url', 'display', 'name', 'type', 'role', 'ipv4', 'ipv6',
            'compliant_ufw', 'compliant_nftables', 'has_duplicates', 'content_hash',
            'description', 'owner', 'comments', 'tags', 'custom_fields', 'created', 'last_updated',
            'member_count',
        ]
        brief_fields = ('id', 'url', 'display', 'name', 'type', 'description')
        read_only_fields = ('compliant_ufw', 'compliant_nftables', 'has_duplicates', 'content_hash')
        # FirewallGroup.clean() enables both address families for non-address groups
        model_clean_fields = ('ipv4', 'ipv6')


class FirewallGroupMemberSerializer(ChangeLogMessageSerializer, ValidatedModelSerializer):
    group = NestedFirewallGroupSerializer()
    member_object = NestedFirewallObjectSerializer(required=False, allow_null=True)
    member_group = NestedFirewallGroupSerializer(required=False, allow_null=True)
    ip_address = IPAddressSerializer(nested=True, required=False, allow_null=True)
    prefix = PrefixSerializer(nested=True, required=False, allow_null=True)
    interface = InterfaceSerializer(nested=True, required=False, allow_null=True)
    device = DeviceSerializer(nested=True, required=False, allow_null=True)
    virtual_machine = VirtualMachineSerializer(nested=True, required=False, allow_null=True)
    vm_interface = VMInterfaceSerializer(nested=True, required=False, allow_null=True)
    member_type = serializers.CharField(read_only=True)

    class Meta:
        model = FirewallGroupMember
        fields = [
            'id', 'url', 'display', 'group', 'excluded', 'member_type', 'member_object', 'member_group',
            'ip_address', 'prefix', 'interface', 'device', 'virtual_machine', 'vm_interface',
            'created', 'last_updated',
        ]
        brief_fields = ('id', 'url', 'display', 'group', 'excluded', 'member_type')


#
# Policies
#


class FirewallPolicySerializer(PrimaryModelSerializer):
    role = FirewallRoleSerializer(nested=True, required=False, allow_null=True)
    technologies = serializers.ListField(
        child=ChoiceField(choices=TechnologyChoices),
        allow_empty=False,
    )
    flags = serializers.ListField(child=ChoiceField(choices=RuleFlagChoices), read_only=True)
    pending = serializers.BooleanField(read_only=True)
    rule_count = RelatedObjectCountField('rules')
    assignment_count = RelatedObjectCountField('assignments')

    class Meta:
        model = FirewallPolicy
        fields = [
            'id', 'url', 'display_url', 'display', 'name', 'role', 'technologies',
            'compliant_ufw', 'compliant_nftables', 'flags', 'content_hash', 'revision_hash', 'recalculated', 'pending',
            'description', 'owner', 'comments', 'tags', 'custom_fields', 'created', 'last_updated',
            'rule_count', 'assignment_count',
        ]
        brief_fields = ('id', 'url', 'display', 'name', 'description')
        read_only_fields = (
            'compliant_ufw', 'compliant_nftables', 'content_hash', 'revision_hash', 'recalculated',
        )
        # FirewallPolicy.clean() sorts the firewalls and removes duplicates
        model_clean_fields = ('technologies',)

    def to_representation(self, instance):
        data = super().to_representation(instance)
        # ListField of ChoiceField: keep plain values, as written
        if 'technologies' in data:
            data['technologies'] = list(instance.technologies or ())
        if 'flags' in data:
            data['flags'] = list(instance.flags or ())
        return data

    def validate(self, data):
        data = super().validate(data)
        technologies = data.get('technologies')
        if self.instance is not None and technologies:
            mismatched = [
                str(assignment.target)
                for assignment in self.instance.assignments.filter(target__isnull=False).select_related('target')
                if assignment.target.technology not in technologies
            ]
            if mismatched:
                raise serializers.ValidationError({
                    'technologies': _(
                        'The policy is assigned to targets that use other firewalls: {targets}. Remove these '
                        'assignments first.'
                    ).format(targets=', '.join(mismatched[:10])),
                })
        return data

    def create(self, validated_data):
        from ..forms.policies import disable_noncompliant_rules

        instance = super().create(validated_data)
        disable_noncompliant_rules(instance)
        return instance

    def update(self, instance, validated_data):
        from ..forms.policies import disable_noncompliant_rules

        instance = super().update(instance, validated_data)
        disable_noncompliant_rules(instance)
        return instance


class RuleValuesField(serializers.ManyRelatedField):
    """
    The values of one field of a rule that are of one kind (objects, groups,
    NetBox interfaces or VM interfaces): written as a list of IDs, read as
    nested objects.
    """

    def __init__(self, rule_field, member_field, **kwargs):
        self.rule_field = rule_field
        self.member_field = member_field
        super().__init__(**kwargs)

    def get_attribute(self, instance):
        return [
            value.member
            for value in instance.values.all()
            if value.field == self.rule_field and value.member_field == self.member_field
        ]


def _rule_value_fields():
    """
    {serializer field: RuleValuesField} for the values of all rule fields,
    named as in the rule form: source_objects, source_groups, ...,
    in_interface_interfaces, in_interface_vm_interfaces.
    """
    fields = {}
    for field, _label in RuleFieldChoices:
        value_type = FIELD_VALUE_TYPES[field]
        kinds = [
            ('objects', 'member_object', FirewallObject.objects.filter(type=value_type), FirewallObjectSerializer),
            ('groups', 'member_group', FirewallGroup.objects.filter(type=value_type), FirewallGroupSerializer),
        ]
        if value_type == ObjectTypeChoices.TYPE_INTERFACE:
            kinds += [
                ('interfaces', 'interface', Interface.objects.all(), InterfaceSerializer),
                ('vm_interfaces', 'vm_interface', VMInterface.objects.all(), VMInterfaceSerializer),
            ]
        for suffix, member_field, queryset, serializer in kinds:
            fields[f'{field}_{suffix}'] = (field, member_field, queryset, serializer)
    return fields


RULE_VALUE_SERIALIZER_FIELDS = _rule_value_fields()

# The value fields of the rule serializer, declared on a base class
RuleValueSerializerFields = type(
    'RuleValueSerializerFields',
    (serializers.Serializer,),
    {
        name: RuleValuesField(
            field,
            member_field,
            child_relation=SerializedPKRelatedField(queryset=queryset, serializer=serializer, nested=True),
            required=False,
        )
        for name, (field, member_field, queryset, serializer) in RULE_VALUE_SERIALIZER_FIELDS.items()
    },
)


class FirewallRuleSerializer(RuleValueSerializerFields, PrimaryModelSerializer):
    """
    A rule with its values. The values of a field are lists of IDs per kind,
    for example "source_groups": [1, 2], "service_objects": [5]. A list that
    is given replaces the values of its kind; lists that are not given are
    kept. "source_any", "destination_any" and "service_any" select "any"
    explicitly; a field without values and without "any" is refused.
    """

    policy = NestedFirewallPolicySerializer()
    direction = ChoiceField(choices=RuleDirectionChoices, required=False)
    action = ChoiceField(choices=RuleActionChoices, required=False)
    flags = serializers.ListField(child=ChoiceField(choices=RuleFlagChoices), read_only=True)

    class Meta:
        model = FirewallRule
        fields = [
            'id', 'url', 'display_url', 'display', 'policy', 'position', 'name', 'enabled', 'direction', 'action',
            'log', 'ipv4', 'ipv6', 'source_any', 'destination_any', 'service_any',
            *RULE_VALUE_SERIALIZER_FIELDS,
            'compliant_ufw', 'compliant_nftables', 'flags',
            'description', 'owner', 'comments', 'tags', 'custom_fields', 'created', 'last_updated',
        ]
        brief_fields = ('id', 'url', 'display', 'name', 'position', 'description')
        read_only_fields = ('compliant_ufw', 'compliant_nftables')

    def to_representation(self, instance):
        data = super().to_representation(instance)
        if 'flags' in data:
            data['flags'] = list(instance.flags or ())
        return data

    def _final_values(self, value_lists, data):
        """
        (field, member field, member) of the values after this request.
        """
        given = {(field, member_field): value_lists[name]
                 for name, (field, member_field, _q, _s) in RULE_VALUE_SERIALIZER_FIELDS.items()
                 if name in value_lists}
        values = [
            (field, member_field, member)
            for (field, member_field), members in given.items()
            for member in members
        ]
        if self.instance is not None:
            for value in self.instance.values.all():
                if (value.field, value.member_field) not in given:
                    values.append((value.field, value.member_field, value.member))
        return values

    @staticmethod
    def _field_errors(rule, values):
        """
        {serializer field: error} for fields that are "any" and have values
        (or neither), and values of interface fields the direction of the
        rule does not have.
        """
        labels = dict(RuleFieldChoices)
        errors = {}
        allowed = (*ANY_FIELDS, *INTERFACE_FIELDS_BY_DIRECTION.get(rule.direction, ()))
        for field, _label in RuleFieldChoices:
            has_values = any(value[0] == field for value in values)
            label = str(labels[field]).lower()
            if field not in allowed:
                if has_values:
                    errors[f'{field}_interfaces'] = _(
                        'A rule of the direction {direction} has no {field}: remove its values.'
                    ).format(direction=rule.get_direction_display().lower(), field=label)
            elif field in ANY_FIELDS and rule.is_any(field) and has_values:
                errors[f'{field}_any'] = _('Select values or "any" for the {field}, not both.').format(field=label)
            elif field in ANY_FIELDS and not rule.is_any(field) and not has_values:
                errors[f'{field}_any'] = _('Select values or "any" for the {field}.').format(field=label)
        return errors

    def validate(self, data):
        from ..rules import resolve_rule

        value_lists = {name: data.pop(name) for name in RULE_VALUE_SERIALIZER_FIELDS if name in data}
        if self.instance is not None:
            # The values are checked below, with the new ones
            self.instance._skip_compliance_check = True
        data = super().validate(data)

        # The rule as it will be saved (concrete fields only: tags and custom fields do not matter here)
        concrete = {field.name for field in FirewallRule._meta.concrete_fields}
        attrs = {name: value for name, value in data.items() if name in concrete}
        rule = self.instance if self.instance is not None else FirewallRule(**attrs)
        if self.instance is not None:
            for name, value in attrs.items():
                setattr(rule, name, value)
        values = self._final_values(value_lists, data)
        errors = self._field_errors(rule, values)
        if errors:
            raise serializers.ValidationError(errors)

        if rule.enabled:
            result = resolve_rule(rule, values=values)
            problems = [p for p in result.policy_problems(rule.policy.technologies) if p not in result.problems]
            if problems:
                raise serializers.ValidationError({'enabled': [str(p) for p in problems]})

        self._value_lists = value_lists
        return data

    def _save_values(self, rule):
        for name, members in getattr(self, '_value_lists', {}).items():
            field, member_field, _queryset, _serializer = RULE_VALUE_SERIALIZER_FIELDS[name]
            existing = {
                getattr(value, f'{member_field}_id'): value
                for value in rule.values.filter(field=field, **{f'{member_field}__isnull': False})
            }
            wanted = {member.pk: member for member in members}
            for pk, value in existing.items():
                if pk not in wanted:
                    value.delete()
            for pk, member in wanted.items():
                if pk not in existing:
                    value = FirewallRuleValue(rule=rule, field=field, **{member_field: member})
                    value.full_clean()
                    value.save()
        # Values of interface fields the direction no longer has
        allowed = (*ANY_FIELDS, *INTERFACE_FIELDS_BY_DIRECTION.get(rule.direction, ()))
        for value in rule.values.exclude(field__in=allowed):
            value.delete()

    def create(self, validated_data):
        instance = super().create(validated_data)
        self._save_values(instance)
        return instance

    def update(self, instance, validated_data):
        instance = super().update(instance, validated_data)
        self._save_values(instance)
        return instance


class FirewallRuleValueSerializer(ChangeLogMessageSerializer, ValidatedModelSerializer):
    rule = NestedFirewallRuleSerializer()
    field = ChoiceField(choices=RuleFieldChoices)
    member_object = NestedFirewallObjectSerializer(required=False, allow_null=True)
    member_group = NestedFirewallGroupSerializer(required=False, allow_null=True)
    interface = InterfaceSerializer(nested=True, required=False, allow_null=True)
    vm_interface = VMInterfaceSerializer(nested=True, required=False, allow_null=True)

    class Meta:
        model = FirewallRuleValue
        fields = [
            'id', 'url', 'display', 'rule', 'field', 'member_object', 'member_group', 'interface', 'vm_interface',
            'created', 'last_updated',
        ]
        brief_fields = ('id', 'url', 'display', 'rule', 'field')


class FirewallPolicyAssignmentSerializer(NetBoxModelSerializer):
    policy = NestedFirewallPolicySerializer()
    target = NestedFirewallObjectSerializer(required=False, allow_null=True)
    target_group = NestedFirewallGroupSerializer(required=False, allow_null=True)

    class Meta:
        model = FirewallPolicyAssignment
        fields = [
            'id', 'url', 'display', 'policy', 'target', 'target_group', 'weight',
            'tags', 'custom_fields', 'created', 'last_updated',
        ]
        brief_fields = ('id', 'url', 'display', 'policy', 'target', 'target_group', 'weight')
