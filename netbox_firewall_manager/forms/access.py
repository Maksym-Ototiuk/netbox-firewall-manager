from django import forms
from django.core.exceptions import ValidationError
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _

from netbox.plugins import get_plugin_config
from users.models import User
from utilities.forms import BOOLEAN_WITH_BLANK_CHOICES, FilterForm
from utilities.forms.fields import DynamicModelMultipleChoiceField
from utilities.forms.rendering import FieldSet

from .. import crypto
from ..choices import (
    AccessMethodTypeChoices,
    ObjectTypeChoices,
    PrivilegeEscalationChoices,
)
from ..models import AccessMethod, FirewallObject, TargetAccess
from ..sshkeys import parse_private_key

__all__ = (
    'AccessMethodFilterForm',
    'AccessMethodForm',
    'TargetAccessForm',
)

PLUGIN = 'netbox_firewall_manager'


class SecretTextarea(forms.Textarea):
    """
    A textarea that is always rendered empty: a secret entered once is not
    sent back to the browser, not even when the form has errors.
    """

    def format_value(self, value):
        return None


def _secret_text_attrs(rows=None):
    attrs = {
        'autocomplete': 'off',
        'autocorrect': 'off',
        'autocapitalize': 'off',
        'spellcheck': 'false',
        'class': 'font-monospace',
    }
    if rows:
        attrs['rows'] = rows
    return attrs


class AccessMethodForm(forms.ModelForm):
    """
    Form of an access method of the current user (the view sets the user).
    The type is chosen with the tabs of the add page, before any secret is
    typed, and cannot be changed later. The secret fields are write-only:
    empty when editing means "keep the current secret".
    """

    type = forms.ChoiceField(
        choices=AccessMethodTypeChoices,
        initial=AccessMethodTypeChoices.TYPE_SSH_KEY,
        widget=forms.HiddenInput(),
    )
    privilege_escalation = forms.ChoiceField(
        label=_('Privilege escalation'),
        choices=PrivilegeEscalationChoices,
        initial=PrivilegeEscalationChoices.TYPE_SUDO,
        required=False,
        help_text=_(
            'How the deployment becomes root on the targets. A sudo password is asked for at deployment and '
            'never stored.'
        ),
    )
    private_key = forms.CharField(
        label=_('Private key'),
        required=False,
        strip=False,
        widget=SecretTextarea(attrs=_secret_text_attrs(rows=8)),
    )
    token = forms.CharField(
        label=_('Token'),
        required=False,
        widget=forms.PasswordInput(attrs={**_secret_text_attrs(), 'autocomplete': 'new-password'}),
        help_text=_('Stored encrypted and never shown again.'),
    )
    targets = DynamicModelMultipleChoiceField(
        label=_('Targets'),
        queryset=FirewallObject.objects.filter(type=ObjectTypeChoices.TYPE_TARGET),
        query_params={'type': ObjectTypeChoices.TYPE_TARGET},
        required=False,
        help_text=_(
            'Use this SSH key for these targets. A target uses one of your access methods: selecting it here '
            'moves it from your other access method.'
        ),
    )

    class Meta:
        model = AccessMethod
        fields = ('name', 'type', 'username', 'privilege_escalation', 'is_default', 'description')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        instance = self.instance

        if instance.pk:
            self.fields['type'].disabled = True
            method_type = instance.type
        else:
            method_type = self.data.get('type') or self.initial.get('type') or AccessMethodTypeChoices.TYPE_SSH_KEY
            if method_type not in AccessMethodTypeChoices.values():
                method_type = AccessMethodTypeChoices.TYPE_SSH_KEY
            self.initial['type'] = method_type
        self.method_type = method_type

        if method_type == AccessMethodTypeChoices.TYPE_SSH_KEY:
            self._init_ssh_key()
        else:
            self._init_api_token()

    def _init_ssh_key(self):
        del self.fields['token']
        self.fields['username'].label = _('SSH user')
        self.fields['username'].help_text = _('The user that logs in to the targets with this key')
        self.fields['is_default'].help_text = _(
            'Use this key for all targets for which you did not select another access method'
        )
        if get_plugin_config(PLUGIN, 'require_ssh_key_passphrase'):
            passphrase = _('The key must be protected by a passphrase.')
        else:
            passphrase = _('A passphrase is recommended.')
        help_text = _(
            'The whole private key file, OpenSSH or PEM format. {passphrase} The passphrase is asked for at '
            'deployment and is never stored. The key is stored encrypted and never shown again.'
        ).format(passphrase=passphrase)
        if self.instance.pk:
            help_text = _('Leave empty to keep the current key.') + ' ' + help_text
        self.fields['private_key'].help_text = format_html(
            '{} {} <i class="mdi mdi-help-circle-outline text-muted" data-bs-toggle="tooltip" title="{}"></i>',
            help_text,
            _('Accepted keys: Ed25519, ECDSA, and RSA of 2048 bits or more.'),
            _(
                'Not accepted: DSA keys, security keys (FIDO: sk-ssh-ed25519, sk-ecdsa-sha2-nistp256), RSA keys '
                'shorter than 2048 bits, public keys, and keys in the PuTTY format (.ppk). Convert a PuTTY key '
                'with: puttygen key.ppk -O private-openssh -o key'
            ),
        )

        if self.instance.pk:
            self.initial['targets'] = list(
                TargetAccess.objects.filter(access_method=self.instance).values_list('target_id', flat=True)
            )
        self.fieldsets = (
            FieldSet(
                'name', 'username', 'privilege_escalation', 'private_key', 'is_default', 'description',
                name=_('SSH key'),
            ),
            FieldSet('targets', name=_('Targets')),
        )

    def _init_api_token(self):
        del self.fields['private_key']
        del self.fields['targets']
        del self.fields['is_default']
        del self.fields['privilege_escalation']
        self.fields['username'].help_text = _('Optional: the user the token belongs to, if the system needs it')
        if self.instance.pk:
            self.fields['token'].help_text = _('Leave empty to keep the current token.') + ' ' + str(
                self.fields['token'].help_text
            )
        self.fieldsets = (FieldSet('name', 'username', 'token', 'description', name=_('API token')),)

    def clean(self):
        super().clean()
        error = crypto.encryption_error()
        if error:
            raise ValidationError(error)
        if self.method_type == AccessMethodTypeChoices.TYPE_SSH_KEY:
            self._clean_private_key()
        else:
            self._clean_token()
        return self.cleaned_data

    def _clean_private_key(self):
        text = self.cleaned_data.get('private_key') or ''
        if not text.strip():
            if not self.instance.pk:
                self.add_error('private_key', _('Paste the private key.'))
            return
        try:
            info = parse_private_key(text)
        except ValidationError as e:
            self.add_error('private_key', e)
            return
        if not info.has_passphrase and get_plugin_config(PLUGIN, 'require_ssh_key_passphrase'):
            self.add_error(
                'private_key',
                _('The key has no passphrase. Add one with: ssh-keygen -p -f <key file>'),
            )
            return
        self.instance.set_private_key(text, info)

    def _clean_token(self):
        token = (self.cleaned_data.get('token') or '').strip()
        if not token:
            if not self.instance.pk:
                self.add_error('token', _('Enter the token.'))
            return
        if any(c.isspace() for c in token) or len(token) > 4096:
            self.add_error('token', _('A token is one word of at most 4096 characters.'))
            return
        self.instance.set_secret(token)

    def save(self, *args, **kwargs):
        instance = super().save(*args, **kwargs)
        if 'targets' in self.fields:
            self._save_targets(instance)
        return instance

    def _save_targets(self, method):
        selected = {target.pk: target for target in self.cleaned_data.get('targets') or []}
        # Targets the user cannot select (not permitted to view) are left as they are. (The queryset of the
        # form field cannot tell: a dynamic field limits it to the submitted values.)
        user = getattr(method, '_current_user', None)
        selectable = FirewallObject.objects.all()
        if user is not None:
            selectable = selectable.restrict(user, 'view')
        for access in TargetAccess.objects.filter(access_method=method, target__in=selectable).exclude(
            target_id__in=selected
        ):
            access.delete()
        for target in selected.values():
            access = TargetAccess.objects.filter(user=method.user, target=target).first()
            if access is None:
                access = TargetAccess(user=method.user, target=target, access_method=method)
            elif access.access_method_id == method.pk:
                continue
            else:
                access.access_method = method
            access.full_clean()
            access.save()


class TargetAccessForm(forms.Form):
    """
    The access method the current user uses for one target.
    """

    access_method = forms.ModelChoiceField(
        label=_('Access method'),
        queryset=AccessMethod.objects.none(),
        required=False,
    )

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        field = self.fields['access_method']
        field.queryset = AccessMethod.objects.filter(user=user, type=AccessMethodTypeChoices.TYPE_SSH_KEY)
        default = field.queryset.filter(is_default=True).first()
        if default is not None:
            field.empty_label = _('Default: {name}').format(name=default)
            field.help_text = _('Empty: your default SSH key is used.')
        else:
            field.empty_label = _('None')
            field.help_text = _('You have no default SSH key: select one, or mark one of your keys as default.')


class AccessMethodFilterForm(FilterForm):
    model = AccessMethod
    fieldsets = (
        FieldSet('q'),
        FieldSet('type', 'is_default', 'user_id', name=_('Attributes')),
    )
    type = forms.MultipleChoiceField(
        label=_('Type'),
        choices=AccessMethodTypeChoices,
        required=False,
    )
    is_default = forms.NullBooleanField(
        label=_('Default'),
        required=False,
        widget=forms.Select(choices=BOOLEAN_WITH_BLANK_CHOICES),
    )
    user_id = DynamicModelMultipleChoiceField(
        label=_('User'),
        queryset=User.objects.all(),
        required=False,
        help_text=_('Superusers only: the access methods of other users'),
    )
