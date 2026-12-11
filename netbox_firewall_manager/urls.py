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
    path('access-methods/', include(get_model_urls('netbox_firewall_manager', 'accessmethod', detail=False))),
    path('access-methods/<int:pk>/', include(get_model_urls('netbox_firewall_manager', 'accessmethod'))),
)
