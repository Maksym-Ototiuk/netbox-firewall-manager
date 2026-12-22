from django.urls import include, path

from utilities.urls import get_model_urls

# The views register themselves (register_model_view) when imported; this
# must happen before get_model_urls() collects them
from . import views  # noqa: F401

urlpatterns = (
    path('roles/', include(get_model_urls('netbox_firewall_manager', 'firewallrole', detail=False))),
    path('roles/<int:pk>/', include(get_model_urls('netbox_firewall_manager', 'firewallrole'))),
    path('objects/', include(get_model_urls('netbox_firewall_manager', 'firewallobject', detail=False))),
    path('objects/<int:pk>/', include(get_model_urls('netbox_firewall_manager', 'firewallobject'))),
    path('groups/', include(get_model_urls('netbox_firewall_manager', 'firewallgroup', detail=False))),
    path('groups/<int:pk>/', include(get_model_urls('netbox_firewall_manager', 'firewallgroup'))),
    path('policies/', include(get_model_urls('netbox_firewall_manager', 'firewallpolicy', detail=False))),
    path('policies/<int:pk>/', include(get_model_urls('netbox_firewall_manager', 'firewallpolicy'))),
    path('rules/', include(get_model_urls('netbox_firewall_manager', 'firewallrule', detail=False))),
    path('rules/<int:pk>/', include(get_model_urls('netbox_firewall_manager', 'firewallrule'))),
    path(
        'assignments/',
        include(get_model_urls('netbox_firewall_manager', 'firewallpolicyassignment', detail=False)),
    ),
    path(
        'assignments/<int:pk>/',
        include(get_model_urls('netbox_firewall_manager', 'firewallpolicyassignment')),
    ),
    path('nat-policies/', include(get_model_urls('netbox_firewall_manager', 'natpolicy', detail=False))),
    path('nat-policies/<int:pk>/', include(get_model_urls('netbox_firewall_manager', 'natpolicy'))),
    path('nat-rules/', include(get_model_urls('netbox_firewall_manager', 'natrule', detail=False))),
    path('nat-rules/<int:pk>/', include(get_model_urls('netbox_firewall_manager', 'natrule'))),
    path(
        'nat-assignments/',
        include(get_model_urls('netbox_firewall_manager', 'natpolicyassignment', detail=False)),
    ),
    path(
        'nat-assignments/<int:pk>/',
        include(get_model_urls('netbox_firewall_manager', 'natpolicyassignment')),
    ),
    path('access-methods/', include(get_model_urls('netbox_firewall_manager', 'accessmethod', detail=False))),
    path('access-methods/<int:pk>/', include(get_model_urls('netbox_firewall_manager', 'accessmethod'))),
)
