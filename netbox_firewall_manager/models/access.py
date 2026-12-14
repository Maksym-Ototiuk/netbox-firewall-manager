from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models, transaction
from django.db.models.functions import Lower
from django.urls import reverse
from django.utils.translation import gettext_lazy as _

from netbox.models import BaseModel
from netbox.models.features import ChangeLoggingMixin, CustomValidationMixin

from .. import crypto
from ..choices import (
    AccessMethodTypeChoices,
    ObjectTypeChoices,
    PrivilegeEscalationChoices,
)
from ..sshkeys import SUPPORTED_KEY_TYPES, normalize_private_key, parse_private_key

__all__ = (
    'AccessMethod',
    'TargetAccess',
    'get_access_method',
)


class PrivateChangeLoggedModel(ChangeLoggingMixin, CustomValidationMixin, BaseModel):
    """
    A change-logged model without event rules (webhooks and scripts): access
    methods never leave NetBox through events. Event rules would also need a
    REST API serializer, which these models do not have.
    """

    class Meta:
        abstract = True


class AccessMethod(PrivateChangeLoggedModel):
    """
    A personal way of a user to reach targets: an SSH key, or an API token
    for management systems. The secret is stored encrypted (see crypto.py)
    and is never shown again, not even to its owner.

    Access methods belong to their user. Other users, superusers included,
    see at most that an access method exists (see
    views.AccessMethodPermissionMixin). Deleting the user deletes them.
    """

    # Not offered in object permissions, custom fields, event rules and the
    # like: access is decided by ownership only
    _netbox_private = True

    user = models.ForeignKey(
        to=settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='firewall_access_methods',
        editable=False,
        verbose_name=_('user'),
    )
    name = models.CharField(
        verbose_name=_('name'),
        max_length=100,
    )
    type = models.CharField(
        verbose_name=_('type'),
        max_length=30,
        choices=AccessMethodTypeChoices,
    )
    username = models.CharField(
        verbose_name=_('username'),
        max_length=100,
        blank=True,
        help_text=_('The user name to log in with, for example the SSH user'),
    )
    privilege_escalation = models.CharField(
        verbose_name=_('privilege escalation'),
        max_length=30,
        choices=PrivilegeEscalationChoices,
        default=PrivilegeEscalationChoices.TYPE_SUDO,
        blank=True,
        help_text=_(
            'How the deployment becomes root on the targets. A sudo password is asked for at deployment and '
            'never stored.'
        ),
    )
    is_default = models.BooleanField(
        verbose_name=_('default'),
        default=False,
        help_text=_('Use this access method for targets for which no access method is selected'),
    )
    description = models.CharField(
        verbose_name=_('description'),
        max_length=200,
        blank=True,
    )

    #
    # The secret (encrypted) and what is known about it
    #
    secret = models.TextField(
        verbose_name=_('secret'),
        editable=False,
    )
    key_type = models.CharField(
        verbose_name=_('key type'),
        max_length=50,
        blank=True,
        editable=False,
    )
    key_bits = models.PositiveIntegerField(
        verbose_name=_('key size'),
        blank=True,
        null=True,
        editable=False,
    )
    public_key = models.TextField(
        verbose_name=_('public key'),
        blank=True,
        editable=False,
    )
    fingerprint = models.CharField(
        verbose_name=_('fingerprint'),
        max_length=100,
        blank=True,
        editable=False,
    )
    has_passphrase = models.BooleanField(
        verbose_name=_('passphrase'),
        default=False,
        editable=False,
        help_text=_('The private key is protected by a passphrase'),
    )

    # Fields left out of the change log: the secret, and what only the owner
    # may see
    PRIVATE_FIELDS = (
        'secret',
        'username',
        'privilege_escalation',
        'key_type',
        'key_bits',
        'public_key',
        'fingerprint',
        'has_passphrase',
    )

    class Meta:
        ordering = ('user', 'name')
        constraints = (
            models.UniqueConstraint(
                'user',
                Lower('name'),
                name='%(app_label)s_%(class)s_unique_user_name',
                violation_error_message=_('You already have an access method with this name.'),
            ),
        )
        verbose_name = _('access method')
        verbose_name_plural = _('access methods')

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse('plugins:netbox_firewall_manager:accessmethod', args=[self.pk])

    def get_type_color(self):
        return AccessMethodTypeChoices.colors.get(self.type)

    def serialize_object(self, exclude=None):
        return super().serialize_object(exclude=[*(exclude or []), *self.PRIVATE_FIELDS])

    def is_owned_by(self, user):
        return user is not None and user.is_authenticated and self.user_id == user.pk

    @property
    def is_ssh_key(self):
        return self.type == AccessMethodTypeChoices.TYPE_SSH_KEY

    @property
    def secret_status(self):
        return _('Stored, encrypted') if self.secret else _('Missing')

    @property
    def key_display(self):
        """
        For example "ED25519" or "RSA 4096".
        """
        if not self.is_ssh_key:
            return ''
        name = SUPPORTED_KEY_TYPES.get(self.key_type, self.key_type.upper())
        if not name:
            return _('Unknown')
        return f'{name} {self.key_bits}' if self.key_bits and name != 'ED25519' else name

    #
    # Secret
    #

    def set_secret(self, plaintext):
        """
        Store a secret (a private key or a token), encrypted.
        """
        self.secret = crypto.encrypt(plaintext)

    set_secret.alters_data = True

    def set_private_key(self, text, info=None):
        """
        Store an SSH private key, encrypted, with what is known about it.
        `info` is the result of sshkeys.parse_private_key(text), if already
        known. Raises a ValidationError if the text is not a usable key.
        """
        if info is None:
            info = parse_private_key(text)
        self.set_secret(normalize_private_key(text))
        self.key_type = info.key_type
        self.key_bits = info.bits
        self.public_key = info.public_key
        self.fingerprint = info.fingerprint
        self.has_passphrase = info.has_passphrase
        return info

    set_private_key.alters_data = True

    def decrypt_secret(self):
        """
        The secret in plain text. Only the deployment of the owner may use it.
        """
        return crypto.decrypt(self.secret)

    decrypt_secret.alters_data = True

    #
    # Validation
    #

    def clean(self):
        super().clean()

        if self.user_id is not None and self.name:
            duplicates = AccessMethod.objects.filter(user_id=self.user_id, name__iexact=self.name)
            if self.pk:
                duplicates = duplicates.exclude(pk=self.pk)
            if duplicates.exists():
                raise ValidationError({'name': _('You already have an access method with this name.')})

        if self.is_ssh_key:
            self._clean_ssh_key()
        else:
            self.privilege_escalation = ''
            self.key_type = self.public_key = self.fingerprint = ''
            self.key_bits = None
            self.has_passphrase = False

        if self.pk:
            previous = AccessMethod.objects.filter(pk=self.pk).values_list('type', flat=True).first()
            if previous and previous != self.type:
                raise ValidationError({'type': _('The type of an access method cannot be changed.')})

        if not self.secret:
            raise ValidationError(_('The access method has no secret.'))

    def _clean_ssh_key(self):
        if not self.username:
            raise ValidationError({'username': _('Enter the SSH user.')})
        if not self.privilege_escalation:
            self.privilege_escalation = PrivilegeEscalationChoices.TYPE_SUDO
        if self.privilege_escalation == PrivilegeEscalationChoices.TYPE_ROOT and self.username != 'root':
            raise ValidationError({
                'privilege_escalation': _('Without sudo, the SSH user must be root.'),
            })

    def save(self, *args, **kwargs):
        with transaction.atomic():
            if self.is_default:
                # One default per user and type
                AccessMethod.objects.filter(user_id=self.user_id, type=self.type, is_default=True).exclude(
                    pk=self.pk
                ).update(is_default=False)
            super().save(*args, **kwargs)

    save.alters_data = True


class TargetAccess(BaseModel):
    """
    The access method a user uses for a target. Without one, the default
    access method of the user is used (see get_access_method()).

    A personal setting of the user: not change-logged, so that the change
    log does not tell others which key a user uses where.
    """

    _netbox_private = True

    user = models.ForeignKey(
        to=settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='firewall_target_access',
        editable=False,
        verbose_name=_('user'),
    )
    target = models.ForeignKey(
        to='netbox_firewall_manager.FirewallObject',
        on_delete=models.CASCADE,
        related_name='access',
        limit_choices_to={'type': ObjectTypeChoices.TYPE_TARGET},
        verbose_name=_('target'),
    )
    access_method = models.ForeignKey(
        to='netbox_firewall_manager.AccessMethod',
        on_delete=models.CASCADE,
        related_name='target_access',
        verbose_name=_('access method'),
    )

    class Meta:
        ordering = ('user', 'target')
        constraints = (
            models.UniqueConstraint(
                fields=('user', 'target'),
                name='%(app_label)s_%(class)s_unique_user_target',
                violation_error_message=_('You already selected an access method for this target.'),
            ),
        )
        verbose_name = _('target access')
        verbose_name_plural = _('target access')

    def __str__(self):
        return f'{self.target_id and self.target}: {self.access_method_id and self.access_method}'

    def get_absolute_url(self):
        return self.target.get_absolute_url()

    def clean(self):
        super().clean()
        if self.target_id and self.target.type != ObjectTypeChoices.TYPE_TARGET:
            raise ValidationError({'target': _('Select a target.')})
        if self.access_method_id:
            if self.access_method.user_id != self.user_id:
                raise ValidationError({'access_method': _('Select one of your own access methods.')})
            if self.access_method.type != AccessMethodTypeChoices.TYPE_SSH_KEY:
                raise ValidationError({'access_method': _('Targets are reached with an SSH key.')})


def get_access_method(user, target):
    """
    The access method `user` uses for `target`: the one selected for the
    target, otherwise the default SSH key of the user. Returns a tuple
    (access method or None, selected: True if selected for the target).
    """
    if user is None or not user.is_authenticated:
        return None, False
    access = TargetAccess.objects.filter(user=user, target=target).select_related('access_method').first()
    if access is not None:
        return access.access_method, True
    default = AccessMethod.objects.filter(
        user=user, type=AccessMethodTypeChoices.TYPE_SSH_KEY, is_default=True
    ).first()
    return default, False
