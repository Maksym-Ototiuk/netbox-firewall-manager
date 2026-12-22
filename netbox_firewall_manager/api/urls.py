from netbox.api.routers import NetBoxRouter

from . import views

app_name = 'netbox_firewall_manager'

router = NetBoxRouter()
router.APIRootView = views.FirewallManagerRootView

router.register('roles', views.FirewallRoleViewSet)
router.register('objects', views.FirewallObjectViewSet)
router.register('groups', views.FirewallGroupViewSet)
router.register('group-members', views.FirewallGroupMemberViewSet)
router.register('policies', views.FirewallPolicyViewSet)
router.register('rules', views.FirewallRuleViewSet)
router.register('rule-values', views.FirewallRuleValueViewSet)
router.register('policy-assignments', views.FirewallPolicyAssignmentViewSet)
router.register('nat-policies', views.NatPolicyViewSet)
router.register('nat-rules', views.NatRuleViewSet)
router.register('nat-rule-values', views.NatRuleValueViewSet)
router.register('nat-policy-assignments', views.NatPolicyAssignmentViewSet)

urlpatterns = router.urls
