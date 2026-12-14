import django_filters
from django.db.models import Exists, OuterRef, Q
from django.utils.translation import gettext_lazy as _

from dcim.models import Device, Interface
from ipam.models import IPAddress, Prefix
from netbox.filtersets import (
    ChangeLoggedModelFilterSet,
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
    InterfaceTypeChoices,
    ObjectTypeChoices,
    ServiceTypeChoices,
    TechnologyChoices,
)
from .models import (
    AccessMethod,
    FirewallGroup,
    FirewallGroupMember,
    FirewallObject,
    FirewallRole,
)

__all__ = (
    'AccessMethodFilterSet',
    'FirewallGroupFilterSet',
    'FirewallGroupMemberFilterSet',
    'FirewallObjectFilterSet',
    'FirewallRoleFilterSet',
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
    interface_type = django_filters.MultipleChoiceFilter(
        choices=InterfaceTypeChoices,
    )
    interface_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Interface.objects.all(),
        label=_('Interface (ID)'),
    )
    vm_interface_id = django_filters.ModelMultipleChoiceFilter(
        queryset=VMInterface.objects.all(),
        label=_('VM interface (ID)'),
    )
    group_id = django_filters.ModelMultipleChoiceFilter(
        field_name='memberships__group',
        queryset=FirewallGroup.objects.all(),
        label=_('Member of group (ID)'),
    )
    is_used = django_filters.BooleanFilter(
        method='filter_is_used',
        label=_('Used (member of a group or address of a target)'),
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
        used = Exists(FirewallGroupMember.objects.filter(member_object=OuterRef('pk'))) | Exists(
            FirewallObject.objects.filter(address_object=OuterRef('pk'))
        )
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
        label=_('Used (member of another group)'),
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
        used = Exists(FirewallGroupMember.objects.filter(member_group=OuterRef('pk')))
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
