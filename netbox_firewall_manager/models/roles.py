from django.utils.translation import gettext_lazy as _

from netbox.models import OrganizationalModel
from utilities.fields import ColorField

__all__ = ('FirewallRole',)


class FirewallRole(OrganizationalModel):
    """
    Functional role of objects, groups and (later) policies, for example
    "Management" or "Monitoring". Works like a role in NetBox.
    """

    color = ColorField(
        verbose_name=_('color'),
        blank=True,
        default='',
    )

    clone_fields = ('color', 'description')

    class Meta:
        ordering = ('name',)
        verbose_name = _('role')
        verbose_name_plural = _('roles')

    def __str__(self):
        return self.name

    def get_color(self):
        return self.color or None
