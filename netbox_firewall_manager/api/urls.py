from netbox.api.routers import NetBoxRouter

from . import views

app_name = 'netbox_firewall_manager'

router = NetBoxRouter()
router.APIRootView = views.FirewallManagerRootView

router.register('roles', views.FirewallRoleViewSet)
router.register('objects', views.FirewallObjectViewSet)
router.register('groups', views.FirewallGroupViewSet)
router.register('group-members', views.FirewallGroupMemberViewSet)

urlpatterns = router.urls
