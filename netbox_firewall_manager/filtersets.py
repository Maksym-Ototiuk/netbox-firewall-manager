import django_filters
from django.db.models import Exists, F, OuterRef, Q
from django.utils.translation import gettext_lazy as _

from dcim.models import Device, Interface
from ipam.models import IPAddress, Prefix
from netbox.filtersets import (
    ChangeLoggedModelFilterSet,
    NetBoxModelFilterSet,
    OrganizationalModelFilterSet,
    PrimaryModelFilterSet,
)
from users.models import User
from utilities.filtersets import register_filterset
from virtualization.models import VirtualMachine, VMInterface

from .choices import (
    AccessMethodTypeChoices,
    AddressTypeChoices,
    GroupTypeChoices,
    NatTypeChoices,
    ObjectTypeChoices,
    RuleActionChoices,
    RuleDirectionChoices,
    RuleFieldChoices,
    RuleFlagChoices,
    ServiceTypeChoices,
    TechnologyChoices,
)
from .models import (
    AccessMethod,
    FirewallGroup,
    FirewallGroupMember,
    FirewallObject,
    FirewallPolicy,
    FirewallPolicyAssignment,
    FirewallRole,
    FirewallRule,
    FirewallRuleValue,
    NatPolicy,
    NatPolicyAssignment,
    NatRule,
    NatRuleValue,
)

__all__ = (
    'AccessMethodFilterSet',
    'FirewallGroupFilterSet',
    'FirewallGroupMemberFilterSet',
    'FirewallObjectFilterSet',
    'FirewallPolicyAssignmentFilterSet',
    'FirewallPolicyFilterSet',
    'FirewallRoleFilterSet',
    'FirewallRuleFilterSet',
    'FirewallRuleValueFilterSet',
    'NatPolicyAssignmentFilterSet',
    'NatPolicyFilterSet',
    'NatRuleFilterSet',
    'NatRuleValueFilterSet',
)


def _groups_with_parents(groups):
    """
    IDs of the given groups and of all groups that contain them.
    """
    from .recalc import with_parent_groups

    return with_parent_groups({group.pk for group in groups})


def _groups_containing_objects(objects):
    """
    IDs of the groups that contain one of the given objects, directly or
    through nested groups.
    """
    from .recalc import with_parent_groups

    return with_parent_groups(set(
        FirewallGroupMember.objects.filter(member_object__in=objects).values_list('group_id', flat=True)
    ))


def _used_object():
    """
    Condition on FirewallObject: the object is a member of a group, the
    address of a target, a value of a rule or of a NAT rule, the translated
    address of a NAT rule or a target a policy or a NAT policy is assigned
    to.
    """
    return (
        Exists(FirewallGroupMember.objects.filter(member_object=OuterRef('pk')))
        | Exists(FirewallObject.objects.filter(address_object=OuterRef('pk')))
        | Exists(FirewallRuleValue.objects.filter(member_object=OuterRef('pk')))
        | Exists(FirewallPolicyAssignment.objects.filter(target=OuterRef('pk')))
        | Exists(NatRuleValue.objects.filter(member_object=OuterRef('pk')))
        | Exists(NatRule.objects.filter(translated_address=OuterRef('pk')))
        | Exists(NatPolicyAssignment.objects.filter(target=OuterRef('pk')))
    )


def _used_group():
    """
    Condition on FirewallGroup: the group is a member of another group, a
    value of a rule or of a NAT rule or a target group a policy or a NAT
    policy is assigned to.
    """
    return (
        Exists(FirewallGroupMember.objects.filter(member_group=OuterRef('pk')))
        | Exists(FirewallRuleValue.objects.filter(member_group=OuterRef('pk')))
        | Exists(FirewallPolicyAssignment.objects.filter(target_group=OuterRef('pk')))
        | Exists(NatRuleValue.objects.filter(member_group=OuterRef('pk')))
        | Exists(NatPolicyAssignment.objects.filter(target_group=OuterRef('pk')))
    )


@register_filterset
class FirewallRoleFilterSet(OrganizationalModelFilterSet):
    class Meta:
        model = FirewallRole
        fields = ('id', 'name', 'slug', 'color', 'description')


@register_filterset
class FirewallObjectFilterSet(PrimaryModelFilterSet):
    role_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallRole.objects.all(),
        label=_('Role (ID)'),
    )
    role = django_filters.ModelMultipleChoiceFilter(
        field_name='role__slug',
        queryset=FirewallRole.objects.all(),
        to_field_name='slug',
        label=_('Role (slug)'),
    )
    type = django_filters.MultipleChoiceFilter(
        choices=ObjectTypeChoices,
    )
    address_type = django_filters.MultipleChoiceFilter(
        choices=AddressTypeChoices,
    )
    service_type = django_filters.MultipleChoiceFilter(
        choices=ServiceTypeChoices,
    )
    technology = django_filters.MultipleChoiceFilter(
        choices=TechnologyChoices,
    )
    device_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Device.objects.all(),
        label=_('Device (ID)'),
    )
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(
        queryset=VirtualMachine.objects.all(),
        label=_('Virtual machine (ID)'),
    )
    ip_address_id = django_filters.ModelMultipleChoiceFilter(
        queryset=IPAddress.objects.all(),
        label=_('IP address (ID)'),
    )
    address_object_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallObject.objects.all(),
        label=_('Address object (ID)'),
    )
    group_id = django_filters.ModelMultipleChoiceFilter(
        field_name='memberships__group',
        queryset=FirewallGroup.objects.all(),
        label=_('Member of group (ID)'),
    )
    is_used = django_filters.BooleanFilter(
        method='filter_is_used',
        label=_('Used (member of a group, address of a target, value or translation of a rule, target of a policy)'),
    )

    class Meta:
        model = FirewallObject
        fields = (
            'id',
            'name',
            'description',
            'icmp_type',
            'icmp_code',
            'ip_protocol',
            'management_port',
            'interface_name',
        )

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(name__icontains=value)
            | Q(description__icontains=value)
            | Q(comments__icontains=value)
            | Q(interface_name__icontains=value)
        )

    def filter_is_used(self, queryset, name, value):
        if value is None:
            return queryset
        used = _used_object()
        return queryset.filter(used if value else ~used)


@register_filterset
class FirewallGroupFilterSet(PrimaryModelFilterSet):
    role_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallRole.objects.all(),
        label=_('Role (ID)'),
    )
    role = django_filters.ModelMultipleChoiceFilter(
        field_name='role__slug',
        queryset=FirewallRole.objects.all(),
        to_field_name='slug',
        label=_('Role (slug)'),
    )
    type = django_filters.MultipleChoiceFilter(
        choices=GroupTypeChoices,
    )
    parent_id = django_filters.ModelMultipleChoiceFilter(
        field_name='memberships__group',
        queryset=FirewallGroup.objects.all(),
        label=_('Member of group (ID)'),
    )
    is_used = django_filters.BooleanFilter(
        method='filter_is_used',
        label=_('Used (member of another group, value of a rule or target group of a policy)'),
    )

    class Meta:
        model = FirewallGroup
        fields = (
            'id',
            'name',
            'description',
            'ipv4',
            'ipv6',
            'compliant_ufw',
            'compliant_nftables',
            'has_duplicates',
            'content_hash',
        )

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(name__icontains=value) | Q(description__icontains=value) | Q(comments__icontains=value)
        )

    def filter_is_used(self, queryset, name, value):
        if value is None:
            return queryset
        used = _used_group()
        return queryset.filter(used if value else ~used)


@register_filterset
class FirewallGroupMemberFilterSet(ChangeLoggedModelFilterSet):
    group_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallGroup.objects.all(),
        label=_('Group (ID)'),
    )
    member_object_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallObject.objects.all(),
        label=_('Object (ID)'),
    )
    member_group_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallGroup.objects.all(),
        label=_('Member group (ID)'),
    )
    ip_address_id = django_filters.ModelMultipleChoiceFilter(
        queryset=IPAddress.objects.all(),
        label=_('IP address (ID)'),
    )
    prefix_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Prefix.objects.all(),
        label=_('Prefix (ID)'),
    )
    interface_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Interface.objects.all(),
        label=_('Interface (ID)'),
    )
    device_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Device.objects.all(),
        label=_('Device (ID)'),
    )
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(
        queryset=VirtualMachine.objects.all(),
        label=_('Virtual machine (ID)'),
    )
    vm_interface_id = django_filters.ModelMultipleChoiceFilter(
        queryset=VMInterface.objects.all(),
        label=_('VM interface (ID)'),
    )

    class Meta:
        model = FirewallGroupMember
        fields = ('id', 'excluded')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(group__name__icontains=value)


@register_filterset
class AccessMethodFilterSet(ChangeLoggedModelFilterSet):
    """
    Filters of access methods. The fields only the owner may see (user name,
    key details) cannot be filtered on: a filter would reveal them to the
    superusers who see the list.
    """

    type = django_filters.MultipleChoiceFilter(
        choices=AccessMethodTypeChoices,
    )
    user_id = django_filters.ModelMultipleChoiceFilter(
        queryset=User.objects.all(),
        label=_('User (ID)'),
    )
    user = django_filters.ModelMultipleChoiceFilter(
        field_name='user__username',
        queryset=User.objects.all(),
        to_field_name='username',
        label=_('User (name)'),
    )

    class Meta:
        model = AccessMethod
        fields = ('id', 'name', 'is_default', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value))


def _compliant_condition():
    """
    Condition on FirewallPolicy: compliant with all its firewalls.
    """
    condition = Q()
    for technology, _label in TechnologyChoices:
        condition &= ~Q(technologies__contains=[technology]) | Q(**{f'compliant_{technology}': True})
    return condition


@register_filterset
class FirewallPolicyFilterSet(PrimaryModelFilterSet):
    role_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallRole.objects.all(),
        label=_('Role (ID)'),
    )
    role = django_filters.ModelMultipleChoiceFilter(
        field_name='role__slug',
        queryset=FirewallRole.objects.all(),
        to_field_name='slug',
        label=_('Role (slug)'),
    )
    technologies = django_filters.MultipleChoiceFilter(
        choices=TechnologyChoices,
        method='filter_technologies',
        label=_('Firewalls (any of them)'),
    )
    pending = django_filters.BooleanFilter(
        method='filter_pending',
        label=_('Waits for recalculation'),
    )
    is_assigned = django_filters.BooleanFilter(
        method='filter_is_assigned',
        label=_('Assigned to a target or a target group'),
    )
    compliant = django_filters.BooleanFilter(
        method='filter_compliant',
        label=_('Compliant with all its firewalls'),
    )
    flags = django_filters.MultipleChoiceFilter(
        choices=RuleFlagChoices,
        method='filter_flags',
        label=_('Flags (any of them)'),
    )
    group_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallGroup.objects.all(),
        method='filter_group',
        label=_('Uses group (ID), also through other groups'),
    )
    object_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallObject.objects.all(),
        method='filter_object',
        label=_('Uses object (ID), also through groups'),
    )
    target_id = django_filters.ModelMultipleChoiceFilter(
        field_name='assignments__target',
        queryset=FirewallObject.objects.filter(type=ObjectTypeChoices.TYPE_TARGET),
        label=_('Assigned to target (ID)'),
    )
    target_group_id = django_filters.ModelMultipleChoiceFilter(
        field_name='assignments__target_group',
        queryset=FirewallGroup.objects.filter(type=GroupTypeChoices.TYPE_TARGET),
        label=_('Assigned to target group (ID)'),
    )

    class Meta:
        model = FirewallPolicy
        fields = (
            'id',
            'name',
            'description',
            'compliant_ufw',
            'compliant_nftables',
            'content_hash',
            'revision_hash',
        )

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(name__icontains=value) | Q(description__icontains=value) | Q(comments__icontains=value)
        )

    def filter_technologies(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(technologies__overlap=value)

    def filter_flags(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(flags__overlap=value)

    def filter_pending(self, queryset, name, value):
        if value is None:
            return queryset
        same = Q(content_hash=F('revision_hash'))
        return queryset.filter(~same if value else same)

    def filter_is_assigned(self, queryset, name, value):
        if value is None:
            return queryset
        assigned = Exists(FirewallPolicyAssignment.objects.filter(policy=OuterRef('pk')))
        return queryset.filter(assigned if value else ~assigned)

    def filter_compliant(self, queryset, name, value):
        if value is None:
            return queryset
        condition = _compliant_condition()
        return queryset.filter(condition if value else ~condition)

    def filter_group(self, queryset, name, value):
        if not value:
            return queryset
        group_ids = _groups_with_parents(value)
        return queryset.filter(
            Q(rules__values__member_group_id__in=group_ids) | Q(assignments__target_group_id__in=group_ids)
        ).distinct()

    def filter_object(self, queryset, name, value):
        if not value:
            return queryset
        group_ids = _groups_containing_objects(value)
        return queryset.filter(
            Q(rules__values__member_object__in=value)
            | Q(rules__values__member_group_id__in=group_ids)
            | Q(assignments__target__in=value)
            | Q(assignments__target_group_id__in=group_ids)
        ).distinct()


@register_filterset
class FirewallRuleFilterSet(PrimaryModelFilterSet):
    policy_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallPolicy.objects.all(),
        label=_('Policy (ID)'),
    )
    policy = django_filters.ModelMultipleChoiceFilter(
        field_name='policy__name',
        queryset=FirewallPolicy.objects.all(),
        to_field_name='name',
        label=_('Policy (name)'),
    )
    direction = django_filters.MultipleChoiceFilter(
        choices=RuleDirectionChoices,
    )
    action = django_filters.MultipleChoiceFilter(
        choices=RuleActionChoices,
    )
    flags = django_filters.MultipleChoiceFilter(
        choices=RuleFlagChoices,
        method='filter_flags',
        label=_('Flags (any of them)'),
    )
    group_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallGroup.objects.all(),
        method='filter_group',
        label=_('Uses group (ID), also through other groups'),
    )
    object_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallObject.objects.all(),
        method='filter_object',
        label=_('Uses object (ID), also through groups'),
    )
    interface_id = django_filters.ModelMultipleChoiceFilter(
        field_name='values__interface',
        queryset=Interface.objects.all(),
        distinct=True,
        label=_('Uses interface (ID)'),
    )
    vm_interface_id = django_filters.ModelMultipleChoiceFilter(
        field_name='values__vm_interface',
        queryset=VMInterface.objects.all(),
        distinct=True,
        label=_('Uses VM interface (ID)'),
    )

    class Meta:
        model = FirewallRule
        fields = (
            'id',
            'name',
            'description',
            'position',
            'enabled',
            'log',
            'ipv4',
            'ipv6',
            'source_any',
            'destination_any',
            'service_any',
            'compliant_ufw',
            'compliant_nftables',
        )

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(name__icontains=value)
            | Q(description__icontains=value)
            | Q(comments__icontains=value)
            | Q(policy__name__icontains=value)
        )

    def filter_flags(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(flags__overlap=value)

    def filter_group(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(values__member_group_id__in=_groups_with_parents(value)).distinct()

    def filter_object(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(
            Q(values__member_object__in=value) | Q(values__member_group_id__in=_groups_containing_objects(value))
        ).distinct()


@register_filterset
class FirewallRuleValueFilterSet(ChangeLoggedModelFilterSet):
    rule_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallRule.objects.all(),
        label=_('Rule (ID)'),
    )
    policy_id = django_filters.ModelMultipleChoiceFilter(
        field_name='rule__policy',
        queryset=FirewallPolicy.objects.all(),
        label=_('Policy (ID)'),
    )
    field = django_filters.MultipleChoiceFilter(
        choices=RuleFieldChoices,
    )
    member_object_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallObject.objects.all(),
        label=_('Object (ID)'),
    )
    member_group_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallGroup.objects.all(),
        label=_('Group (ID)'),
    )
    interface_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Interface.objects.all(),
        label=_('Interface (ID)'),
    )
    vm_interface_id = django_filters.ModelMultipleChoiceFilter(
        queryset=VMInterface.objects.all(),
        label=_('VM interface (ID)'),
    )

    class Meta:
        model = FirewallRuleValue
        fields = ('id',)

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(Q(rule__name__icontains=value) | Q(rule__policy__name__icontains=value))


@register_filterset
class FirewallPolicyAssignmentFilterSet(NetBoxModelFilterSet):
    policy_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallPolicy.objects.all(),
        label=_('Policy (ID)'),
    )
    policy = django_filters.ModelMultipleChoiceFilter(
        field_name='policy__name',
        queryset=FirewallPolicy.objects.all(),
        to_field_name='name',
        label=_('Policy (name)'),
    )
    target_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallObject.objects.filter(type=ObjectTypeChoices.TYPE_TARGET),
        label=_('Target (ID)'),
    )
    target_group_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallGroup.objects.filter(type=GroupTypeChoices.TYPE_TARGET),
        label=_('Target group (ID)'),
    )

    class Meta:
        model = FirewallPolicyAssignment
        fields = ('id', 'weight')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(policy__name__icontains=value)
            | Q(target__name__icontains=value)
            | Q(target_group__name__icontains=value)
        )


#
# NAT
#


@register_filterset
class NatPolicyFilterSet(PrimaryModelFilterSet):
    role_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallRole.objects.all(),
        label=_('Role (ID)'),
    )
    role = django_filters.ModelMultipleChoiceFilter(
        field_name='role__slug',
        queryset=FirewallRole.objects.all(),
        to_field_name='slug',
        label=_('Role (slug)'),
    )
    pending = django_filters.BooleanFilter(
        method='filter_pending',
        label=_('Waits for recalculation'),
    )
    is_assigned = django_filters.BooleanFilter(
        method='filter_is_assigned',
        label=_('Assigned to a target or a target group'),
    )
    flags = django_filters.MultipleChoiceFilter(
        choices=RuleFlagChoices,
        method='filter_flags',
        label=_('Flags (any of them)'),
    )
    group_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallGroup.objects.all(),
        method='filter_group',
        label=_('Uses group (ID), also through other groups'),
    )
    object_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallObject.objects.all(),
        method='filter_object',
        label=_('Uses object (ID), also through groups and as the translated address'),
    )
    target_id = django_filters.ModelMultipleChoiceFilter(
        field_name='assignments__target',
        queryset=FirewallObject.objects.filter(type=ObjectTypeChoices.TYPE_TARGET),
        label=_('Assigned to target (ID)'),
    )
    target_group_id = django_filters.ModelMultipleChoiceFilter(
        field_name='assignments__target_group',
        queryset=FirewallGroup.objects.filter(type=GroupTypeChoices.TYPE_TARGET),
        label=_('Assigned to target group (ID)'),
    )

    class Meta:
        model = NatPolicy
        fields = ('id', 'name', 'description', 'compliant_nftables', 'content_hash', 'revision_hash')

    search = FirewallPolicyFilterSet.search
    filter_flags = FirewallPolicyFilterSet.filter_flags
    filter_pending = FirewallPolicyFilterSet.filter_pending
    filter_group = FirewallPolicyFilterSet.filter_group

    def filter_is_assigned(self, queryset, name, value):
        if value is None:
            return queryset
        assigned = Exists(NatPolicyAssignment.objects.filter(policy=OuterRef('pk')))
        return queryset.filter(assigned if value else ~assigned)

    def filter_object(self, queryset, name, value):
        if not value:
            return queryset
        group_ids = _groups_containing_objects(value)
        return queryset.filter(
            Q(rules__values__member_object__in=value)
            | Q(rules__values__member_group_id__in=group_ids)
            | Q(rules__translated_address__in=value)
            | Q(assignments__target__in=value)
            | Q(assignments__target_group_id__in=group_ids)
        ).distinct()


@register_filterset
class NatRuleFilterSet(PrimaryModelFilterSet):
    policy_id = django_filters.ModelMultipleChoiceFilter(
        queryset=NatPolicy.objects.all(),
        label=_('NAT policy (ID)'),
    )
    policy = django_filters.ModelMultipleChoiceFilter(
        field_name='policy__name',
        queryset=NatPolicy.objects.all(),
        to_field_name='name',
        label=_('NAT policy (name)'),
    )
    type = django_filters.MultipleChoiceFilter(
        choices=NatTypeChoices,
    )
    translated_address_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallObject.objects.all(),
        label=_('Translated address (ID)'),
    )
    translated_ip_address_id = django_filters.ModelMultipleChoiceFilter(
        queryset=IPAddress.objects.all(),
        label=_('Translated NetBox IP address (ID)'),
    )
    flags = django_filters.MultipleChoiceFilter(
        choices=RuleFlagChoices,
        method='filter_flags',
        label=_('Flags (any of them)'),
    )
    group_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallGroup.objects.all(),
        method='filter_group',
        label=_('Uses group (ID), also through other groups'),
    )
    object_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallObject.objects.all(),
        method='filter_object',
        label=_('Uses object (ID), also through groups and as the translated address'),
    )
    interface_id = django_filters.ModelMultipleChoiceFilter(
        field_name='values__interface',
        queryset=Interface.objects.all(),
        distinct=True,
        label=_('Uses interface (ID)'),
    )
    vm_interface_id = django_filters.ModelMultipleChoiceFilter(
        field_name='values__vm_interface',
        queryset=VMInterface.objects.all(),
        distinct=True,
        label=_('Uses VM interface (ID)'),
    )

    class Meta:
        model = NatRule
        fields = (
            'id',
            'name',
            'description',
            'position',
            'enabled',
            'translated_port',
            'allow_forward',
            'log',
            'ipv4',
            'ipv6',
            'source_any',
            'destination_any',
            'service_any',
            'compliant_nftables',
        )

    search = FirewallRuleFilterSet.search
    filter_flags = FirewallRuleFilterSet.filter_flags
    filter_group = FirewallRuleFilterSet.filter_group

    def filter_object(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(
            Q(values__member_object__in=value)
            | Q(values__member_group_id__in=_groups_containing_objects(value))
            | Q(translated_address__in=value)
        ).distinct()


@register_filterset
class NatRuleValueFilterSet(ChangeLoggedModelFilterSet):
    rule_id = django_filters.ModelMultipleChoiceFilter(
        queryset=NatRule.objects.all(),
        label=_('NAT rule (ID)'),
    )
    policy_id = django_filters.ModelMultipleChoiceFilter(
        field_name='rule__policy',
        queryset=NatPolicy.objects.all(),
        label=_('NAT policy (ID)'),
    )
    field = django_filters.MultipleChoiceFilter(
        choices=RuleFieldChoices,
    )
    member_object_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallObject.objects.all(),
        label=_('Object (ID)'),
    )
    member_group_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallGroup.objects.all(),
        label=_('Group (ID)'),
    )
    interface_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Interface.objects.all(),
        label=_('Interface (ID)'),
    )
    vm_interface_id = django_filters.ModelMultipleChoiceFilter(
        queryset=VMInterface.objects.all(),
        label=_('VM interface (ID)'),
    )

    class Meta:
        model = NatRuleValue
        fields = ('id',)

    search = FirewallRuleValueFilterSet.search


@register_filterset
class NatPolicyAssignmentFilterSet(NetBoxModelFilterSet):
    policy_id = django_filters.ModelMultipleChoiceFilter(
        queryset=NatPolicy.objects.all(),
        label=_('NAT policy (ID)'),
    )
    policy = django_filters.ModelMultipleChoiceFilter(
        field_name='policy__name',
        queryset=NatPolicy.objects.all(),
        to_field_name='name',
        label=_('NAT policy (name)'),
    )
    target_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallObject.objects.filter(type=ObjectTypeChoices.TYPE_TARGET),
        label=_('Target (ID)'),
    )
    target_group_id = django_filters.ModelMultipleChoiceFilter(
        queryset=FirewallGroup.objects.filter(type=GroupTypeChoices.TYPE_TARGET),
        label=_('Target group (ID)'),
    )

    class Meta:
        model = NatPolicyAssignment
        fields = ('id', 'weight')

    search = FirewallPolicyAssignmentFilterSet.search
