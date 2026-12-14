from rest_framework.routers import APIRootView

from netbox.api.viewsets import NetBoxModelViewSet

from .. import filtersets, models
from .serializers import (
    FirewallGroupMemberSerializer,
    FirewallGroupSerializer,
    FirewallObjectSerializer,
    FirewallRoleSerializer,
)

__all__ = (
    'FirewallGroupMemberViewSet',
    'FirewallGroupViewSet',
    'FirewallManagerRootView',
    'FirewallObjectViewSet',
    'FirewallRoleViewSet',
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
