from django.utils.translation import gettext_lazy as _

from netbox.plugins import PluginMenu, PluginMenuButton, PluginMenuItem


def _add_button(model):
    return PluginMenuButton(
        link=f'plugins:netbox_firewall_manager:{model}_add',
        title=_('Add'),
        icon_class='mdi mdi-plus-thick',
        permissions=[f'netbox_firewall_manager.add_{model}'],
    )


def _bulk_add_button(model):
    return PluginMenuButton(
        link=f'plugins:netbox_firewall_manager:{model}_bulk_add',
        title=_('Bulk Create'),
        icon_class='mdi mdi-plus-box-multiple',
        permissions=[f'netbox_firewall_manager.add_{model}'],
    )


def _import_button(model):
    return PluginMenuButton(
        link=f'plugins:netbox_firewall_manager:{model}_bulk_import',
        title=_('Import'),
        icon_class='mdi mdi-upload',
        permissions=[f'netbox_firewall_manager.add_{model}'],
    )


def _item(model, text, buttons=None):
    return PluginMenuItem(
        link=f'plugins:netbox_firewall_manager:{model}_list',
        link_text=text,
        permissions=[f'netbox_firewall_manager.view_{model}'],
        buttons=buttons if buttons is not None else (_add_button(model), _import_button(model)),
    )


# Top-level "Firewall Manager" menu. NetBox renders group labels in upper
# case.
menu = PluginMenu(
    label=_('Firewall Manager (beta)'),
    icon_class='mdi mdi-wall-fire',
    groups=(
        (
            _('Objects & Groups'),
            (
                _item(
                    'firewallobject',
                    _('Objects'),
                    buttons=(
                        _add_button('firewallobject'),
                        _bulk_add_button('firewallobject'),
                        _import_button('firewallobject'),
                    ),
                ),
                _item('firewallgroup', _('Groups')),
            ),
        ),
        (
            _('Access'),
            (
                # Every user manages their own access methods: no permission
                # is needed (see views.AccessMethodPermissionMixin)
                PluginMenuItem(
                    link='plugins:netbox_firewall_manager:accessmethod_list',
                    link_text=_('Access Methods'),
                    auth_required=True,
                    buttons=(
                        PluginMenuButton(
                            link='plugins:netbox_firewall_manager:accessmethod_add',
                            title=_('Add'),
                            icon_class='mdi mdi-plus-thick',
                        ),
                    ),
                ),
            ),
        ),
        (
            _('Settings'),
            (_item('firewallrole', _('Roles')),),
        ),
    ),
)
