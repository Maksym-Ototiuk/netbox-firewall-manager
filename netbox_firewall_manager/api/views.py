from rest_framework.routers import APIRootView

from netbox.api.viewsets import NetBoxModelViewSet

from .. import filtersets, models
from .serializers import (
    FirewallGroupMemberSerializer,
    FirewallGroupSerializer,
    FirewallObjectSerializer,
    FirewallPolicyAssignmentSerializer,
    FirewallPolicySerializer,
    FirewallRoleSerializer,
    FirewallRuleSerializer,
    FirewallRuleValueSerializer,
    NatPolicyAssignmentSerializer,
    NatPolicySerializer,
    NatRuleSerializer,
    NatRuleValueSerializer,
)

__all__ = (
    'FirewallGroupMemberViewSet',
    'FirewallGroupViewSet',
    'FirewallManagerRootView',
    'FirewallObjectViewSet',
    'FirewallPolicyAssignmentViewSet',
    'FirewallPolicyViewSet',
    'FirewallRoleViewSet',
    'FirewallRuleValueViewSet',
    'FirewallRuleViewSet',
    'NatPolicyAssignmentViewSet',
    'NatPolicyViewSet',
    'NatRuleValueViewSet',
    'NatRuleViewSet',
)


class FirewallManagerRootView(APIRootView):
    def get_view_name(self):
        return 'Firewall Manager'


class FirewallRoleViewSet(NetBoxModelViewSet):
    queryset = models.FirewallRole.objects.all()
    serializer_class = FirewallRoleSerializer
    filterset_class = filtersets.FirewallRoleFilterSet


class FirewallObjectViewSet(NetBoxModelViewSet):
    # A target without a name is displayed by its device or virtual machine, also in brief mode (selection lists)
    queryset = models.FirewallObject.objects.select_related('device', 'virtual_machine')
    serializer_class = FirewallObjectSerializer
    filterset_class = filtersets.FirewallObjectFilterSet


class FirewallGroupViewSet(NetBoxModelViewSet):
    queryset = models.FirewallGroup.objects.all()
    serializer_class = FirewallGroupSerializer
    filterset_class = filtersets.FirewallGroupFilterSet


class FirewallGroupMemberViewSet(NetBoxModelViewSet):
    queryset = models.FirewallGroupMember.objects.all()
    serializer_class = FirewallGroupMemberSerializer
    filterset_class = filtersets.FirewallGroupMemberFilterSet


class FirewallPolicyViewSet(NetBoxModelViewSet):
    queryset = models.FirewallPolicy.objects.all()
    serializer_class = FirewallPolicySerializer
    filterset_class = filtersets.FirewallPolicyFilterSet


class FirewallRuleViewSet(NetBoxModelViewSet):
    # The values are read by the value fields of the serializer, also in brief mode (display needs the policy)
    queryset = models.FirewallRule.objects.select_related('policy').prefetch_related(
        'values__member_object',
        'values__member_group',
        'values__interface',
        'values__vm_interface',
    )
    serializer_class = FirewallRuleSerializer
    filterset_class = filtersets.FirewallRuleFilterSet


class FirewallRuleValueViewSet(NetBoxModelViewSet):
    queryset = models.FirewallRuleValue.objects.select_related('rule__policy')
    serializer_class = FirewallRuleValueSerializer
    filterset_class = filtersets.FirewallRuleValueFilterSet


class FirewallPolicyAssignmentViewSet(NetBoxModelViewSet):
    queryset = models.FirewallPolicyAssignment.objects.select_related('policy')
    serializer_class = FirewallPolicyAssignmentSerializer
    filterset_class = filtersets.FirewallPolicyAssignmentFilterSet


class NatPolicyViewSet(NetBoxModelViewSet):
    queryset = models.NatPolicy.objects.all()
    serializer_class = NatPolicySerializer
    filterset_class = filtersets.NatPolicyFilterSet


class NatRuleViewSet(NetBoxModelViewSet):
    # The values are read by the value fields of the serializer, also in brief mode (display needs the policy)
    queryset = models.NatRule.objects.select_related(
        'policy', 'translated_address', 'translated_ip_address'
    ).prefetch_related(
        'values__member_object',
        'values__member_group',
        'values__interface',
        'values__vm_interface',
    )
    serializer_class = NatRuleSerializer
    filterset_class = filtersets.NatRuleFilterSet


class NatRuleValueViewSet(NetBoxModelViewSet):
    queryset = models.NatRuleValue.objects.select_related('rule__policy')
    serializer_class = NatRuleValueSerializer
    filterset_class = filtersets.NatRuleValueFilterSet


class NatPolicyAssignmentViewSet(NetBoxModelViewSet):
    queryset = models.NatPolicyAssignment.objects.select_related('policy')
    serializer_class = NatPolicyAssignmentSerializer
    filterset_class = filtersets.NatPolicyAssignmentFilterSet
