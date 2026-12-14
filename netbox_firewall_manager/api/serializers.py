from django.utils.translation import gettext_lazy as _
from rest_framework import serializers

from dcim.api.serializers import DeviceSerializer, InterfaceSerializer
from ipam.api.field_serializers import IPAddressField
from ipam.api.serializers import IPAddressSerializer, PrefixSerializer
from netbox.api.fields import (
    ChoiceField,
    IntegerRangeSerializer,
    RelatedObjectCountField,
)
from netbox.api.serializers import (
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

from ..choices import (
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
)

__all__ = (
    'FirewallGroupMemberSerializer',
    'FirewallGroupSerializer',
    'FirewallObjectSerializer',
    'FirewallRoleSerializer',
    'NestedFirewallGroupSerializer',
    'NestedFirewallObjectSerializer',
)


#
# Roles
#


class FirewallRoleSerializer(OrganizationalModelSerializer):
    object_count = RelatedObjectCountField('firewall_objects')
    group_count = RelatedObjectCountField('firewall_groups')

    class Meta:
        model = FirewallRole
        fields = [
            'id', 'url', 'display_url', 'display', 'name', 'slug', 'color', 'description', 'owner', 'comments',
            'tags', 'custom_fields', 'created', 'last_updated', 'object_count', 'group_count',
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

    # Interface (the name of an interface of NetBox is taken from the interface)
    interface_type = ChoiceField(choices=InterfaceTypeChoices, required=False, allow_blank=True)
    interface = InterfaceSerializer(nested=True, required=False, allow_null=True)
    vm_interface = VMInterfaceSerializer(nested=True, required=False, allow_null=True)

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
        # FirewallObject.clean() clears the fields of other types, normalizes addresses and sets the name of
        # interfaces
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
