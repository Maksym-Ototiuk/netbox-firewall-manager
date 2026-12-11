from django.utils.translation import gettext_lazy as _

from netbox.plugins import PluginMenu, PluginMenuButton, PluginMenuItem


def _buttons(model):
    return (
        PluginMenuButton(
            link=f'plugins:netbox_firewall_manager:{model}_add',
            title=_('Add'),
            icon_class='mdi mdi-plus-thick',
            permissions=[f'netbox_firewall_manager.add_{model}'],
        ),
        PluginMenuButton(
            link=f'plugins:netbox_firewall_manager:{model}_bulk_import',
            title=_('Import'),
            icon_class='mdi mdi-upload',
            permissions=[f'netbox_firewall_manager.add_{model}'],
        ),
    )


def _item(model, text):
    return PluginMenuItem(
        link=f'plugins:netbox_firewall_manager:{model}_list',
        link_text=text,
        permissions=[f'netbox_firewall_manager.view_{model}'],
        buttons=_buttons(model),
    )


# Top-level "Firewall Manager" menu. NetBox renders group labels in upper
# case.
menu = PluginMenu(
    label=_('Firewall Manager'),
    icon_class='mdi mdi-wall-fire',
    groups=(
        (
            _('Objects & Groups'),
            (
                _item('firewallobject', _('Objects')),
                _item('firewallgroup', _('Groups')),
            ),
        ),
        (
            _('Organization'),
            (_item('firewallrole', _('Roles')),),
        ),
    ),
)
