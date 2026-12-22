from django.contrib.postgres.fields import ArrayField
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models import Max, Q
from django.db.models.functions import Lower
from django.utils.translation import gettext_lazy as _

from netbox.models import ChangeLoggedModel, NetBoxModel, PrimaryModel

from ..choices import (
    AddressTypeChoices,
    GroupTypeChoices,
    NatTypeChoices,
    ObjectTypeChoices,
    RuleFieldChoices,
    RuleFlagChoices,
    TechnologyChoices,
)
from .policies import (
    ANY_FIELDS,
    DEFAULT_WEIGHT,
    POSITION_STEP,
    WEIGHT_MAX,
    WEIGHT_MIN,
    PolicyAssignmentMixin,
    RuleValueMixin,
    assignment_constraints,
    rule_value_constraints,
)

__all__ = (
    'INTERFACE_FIELDS_BY_NAT_TYPE',
    'NAT_TECHNOLOGIES',
    'NatPolicy',
    'NatPolicyAssignment',
    'NatRule',
    'NatRuleValue',
)

# NAT is supported by nftables only (ansible-role-ufw has no NAT)
NAT_TECHNOLOGIES = (TechnologyChoices.TECHNOLOGY_NFTABLES,)

# The interface field of a NAT rule, by type: DNAT and redirect match the
# incoming interface (prerouting, nftables iif), masquerade and SNAT the
# outgoing one (postrouting, oif)
INTERFACE_FIELDS_BY_NAT_TYPE = {
    NatTypeChoices.TYPE_MASQUERADE: (RuleFieldChoices.FIELD_OUT_INTERFACE,),
    NatTypeChoices.TYPE_SNAT: (RuleFieldChoices.FIELD_OUT_INTERFACE,),
    NatTypeChoices.TYPE_DNAT: (RuleFieldChoices.FIELD_IN_INTERFACE,),
    NatTypeChoices.TYPE_REDIRECT: (RuleFieldChoices.FIELD_IN_INTERFACE,),
}
# Types that translate to an address, and types that can translate the port
ADDRESS_NAT_TYPES = (NatTypeChoices.TYPE_SNAT, NatTypeChoices.TYPE_DNAT)
PORT_NAT_TYPES = (NatTypeChoices.TYPE_SNAT, NatTypeChoices.TYPE_DNAT, NatTypeChoices.TYPE_REDIRECT)


class NatPolicy(PrimaryModel):
    """
    An ordered list of NAT rules, installed on the targets and target groups
    it is assigned to, stacked by the weight of the assignments. NAT
    policies are installed on nftables targets only.

    The fields compliant_nftables, flags and content_hash are calculated by
    the plugin, as for filter policies; revision_hash is the content hash at
    the last recalculation.
    """

    name = models.CharField(
        verbose_name=_('name'),
        max_length=100,
    )
    role = models.ForeignKey(
        to='netbox_firewall_manager.FirewallRole',
        on_delete=models.SET_NULL,
        related_name='nat_policies',
        blank=True,
        null=True,
        verbose_name=_('role'),
    )

    #
    # Calculated fields
    #
    compliant_nftables = models.BooleanField(
        verbose_name=_('nftables compliant'),
        default=True,
        editable=False,
    )
    flags = ArrayField(
        base_field=models.CharField(max_length=30, choices=RuleFlagChoices),
        verbose_name=_('flags'),
        default=list,
        blank=True,
        editable=False,
        help_text=_('Flags of the enabled rules'),
    )
    content_hash = models.CharField(
        verbose_name=_('content hash'),
        max_length=64,
        blank=True,
        editable=False,
        help_text=_('SHA-256 of the current content of the enabled rules'),
    )
    revision_hash = models.CharField(
        verbose_name=_('revision hash'),
        max_length=64,
        blank=True,
        editable=False,
        help_text=_('The content hash at the last recalculation'),
    )
    recalculated = models.DateTimeField(
        verbose_name=_('recalculated'),
        blank=True,
        null=True,
        editable=False,
    )

    clone_fields = ('role', 'description')

    # Firewalls with a compliant_* field
    COMPLIANCE_TECHNOLOGIES = NAT_TECHNOLOGIES
    is_nat = True

    class Meta:
        ordering = ('name',)
        constraints = (
            models.UniqueConstraint(
                Lower('name'),
                name='%(app_label)s_%(class)s_unique_name',
                violation_error_message=_('A NAT policy with this name already exists.'),
            ),
        )
        verbose_name = _('NAT policy')
        verbose_name_plural = _('NAT policies')

    def __str__(self):
        return self.name

    @property
    def technologies(self):
        """
        The firewalls a NAT policy is installed on: nftables only.
        """
        return list(NAT_TECHNOLOGIES)

    def get_technologies_display(self):
        labels = dict(TechnologyChoices)
        return ', '.join(str(labels[value]) for value in NAT_TECHNOLOGIES)

    def is_compliant_with(self, technology):
        return getattr(self, f'compliant_{technology}', False)

    @property
    def compliant(self):
        return self.compliant_nftables

    @property
    def pending(self):
        return self.content_hash != self.revision_hash


class NatRule(PrimaryModel):
    """
    A NAT rule of a NAT policy, as in ansible-role-nft:

    - masquerade: packets that leave get the address of the outgoing
      interface as their source;
    - SNAT: packets that leave get the translated address (and port) as
      their source;
    - DNAT: packets that arrive are sent to the translated address (and
      port); with allow_forward, the forwarded connections it translates are
      allowed;
    - redirect: packets that arrive are sent to a port of the target itself.

    The match fields (source, destination, service, interface) work as in
    filter rules. The translated address is a host object or a NetBox IP
    address; its IP version is the IP version of an SNAT or DNAT rule.
    """

    policy = models.ForeignKey(
        to='netbox_firewall_manager.NatPolicy',
        on_delete=models.CASCADE,
        related_name='rules',
        verbose_name=_('NAT policy'),
    )
    position = models.PositiveIntegerField(
        verbose_name=_('position'),
        blank=True,
        help_text=_('Rules are evaluated in the order of their position. Empty: after the last rule.'),
    )
    name = models.CharField(
        verbose_name=_('name'),
        max_length=100,
        blank=True,
    )
    enabled = models.BooleanField(
        verbose_name=_('enabled'),
        default=True,
        help_text=_('A disabled rule is not installed'),
    )
    type = models.CharField(
        verbose_name=_('type'),
        max_length=30,
        choices=NatTypeChoices,
        default=NatTypeChoices.TYPE_MASQUERADE,
    )
    translated_address = models.ForeignKey(
        to='netbox_firewall_manager.FirewallObject',
        on_delete=models.PROTECT,
        related_name='nat_translations',
        blank=True,
        null=True,
        limit_choices_to={'type': ObjectTypeChoices.TYPE_ADDRESS, 'address_type': AddressTypeChoices.TYPE_HOST},
        verbose_name=_('translated address'),
        help_text=_('SNAT and DNAT: a host object'),
    )
    translated_ip_address = models.ForeignKey(
        to='ipam.IPAddress',
        on_delete=models.PROTECT,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('translated IP address'),
        help_text=_('SNAT and DNAT: a NetBox IP address, instead of a host object'),
    )
    translated_port = models.PositiveIntegerField(
        verbose_name=_('translated port'),
        blank=True,
        null=True,
        validators=[MinValueValidator(1), MaxValueValidator(65535)],
        help_text=_('SNAT, DNAT and redirect: the new port. Needs a TCP or UDP service.'),
    )
    allow_forward = models.BooleanField(
        verbose_name=_('allow forwarding'),
        default=True,
        help_text=_(
            'DNAT: allow the forwarded connections this rule translates, before the rules of the filter policies'
        ),
    )
    log = models.BooleanField(
        verbose_name=_('log'),
        default=False,
        help_text=_('Log the packets that match the rule'),
    )
    ipv4 = models.BooleanField(
        verbose_name=_('IPv4'),
        default=True,
        help_text=_('Masquerade and redirect: install the rule for IPv4. SNAT, DNAT: by the translated address.'),
    )
    ipv6 = models.BooleanField(
        verbose_name=_('IPv6'),
        default=True,
        help_text=_('Masquerade and redirect: install the rule for IPv6. SNAT, DNAT: by the translated address.'),
    )
    source_any = models.BooleanField(
        verbose_name=_('any source'),
        default=False,
    )
    destination_any = models.BooleanField(
        verbose_name=_('any destination'),
        default=False,
    )
    service_any = models.BooleanField(
        verbose_name=_('any service'),
        default=False,
    )

    #
    # Calculated fields
    #
    compliant_nftables = models.BooleanField(
        verbose_name=_('nftables compliant'),
        default=True,
        editable=False,
    )
    flags = ArrayField(
        base_field=models.CharField(max_length=30, choices=RuleFlagChoices),
        verbose_name=_('flags'),
        default=list,
        blank=True,
        editable=False,
    )

    clone_fields = (
        'policy',
        'enabled',
        'type',
        'translated_address',
        'translated_ip_address',
        'translated_port',
        'allow_forward',
        'log',
        'ipv4',
        'ipv6',
        'source_any',
        'destination_any',
        'service_any',
        'description',
    )

    # Firewalls with a compliant_* field
    COMPLIANCE_TECHNOLOGIES = NAT_TECHNOLOGIES
    # Field of HiddenRuleWarning that points to rules of this model
    HIDDEN_WARNING_FIELD = 'nat_rule'
    is_nat = True

    class Meta:
        ordering = ('policy', 'position', 'pk')
        constraints = (
            models.CheckConstraint(
                condition=Q(ipv4=True) | Q(ipv6=True),
                name='%(app_label)s_%(class)s_ip_family',
                violation_error_message=_('Enable IPv4, IPv6 or both.'),
            ),
            models.CheckConstraint(
                condition=Q(translated_address__isnull=True) | Q(translated_ip_address__isnull=True),
                name='%(app_label)s_%(class)s_one_translated_address',
                violation_error_message=_('Select a host object or a NetBox IP address, not both.'),
            ),
        )
        verbose_name = _('NAT rule')
        verbose_name_plural = _('NAT rules')

    def __str__(self):
        label = self.name or f'#{self.position}'
        try:
            return f'{self.policy}: {label}'
        except NatPolicy.DoesNotExist:
            return label

    def get_type_color(self):
        return NatTypeChoices.colors.get(self.type)

    @property
    def interface_fields(self):
        return INTERFACE_FIELDS_BY_NAT_TYPE.get(self.type, ())

    def is_any(self, field):
        return field in ANY_FIELDS and getattr(self, f'{field}_any')

    def is_compliant_with(self, technology):
        return getattr(self, f'compliant_{technology}', False)

    @property
    def translates_address(self):
        return self.type in ADDRESS_NAT_TYPES

    @property
    def translated(self):
        """
        The translated address: the host object or the NetBox IP address.
        """
        if self.translated_address_id:
            return self.translated_address
        if self.translated_ip_address_id:
            return self.translated_ip_address
        return None

    @property
    def translated_value(self):
        """
        The translated address as a netaddr.IPAddress, or None.
        """
        if self.translated_address_id:
            address = self.translated_address.address
        elif self.translated_ip_address_id:
            address = self.translated_ip_address.address
        else:
            return None
        return address.ip if address is not None else None

    def get_translation_display(self):
        """
        The translation as nftables writes it: 10.0.0.1, 10.0.0.1:80,
        [2001:db8::1]:80, :3128 (redirect) or the interface address
        (masquerade).
        """
        if self.type == NatTypeChoices.TYPE_MASQUERADE:
            return str(_('address of the outgoing interface'))
        port = self.translated_port
        if self.type == NatTypeChoices.TYPE_REDIRECT:
            return f':{port}' if port else str(_('same port, on the target'))
        address = self.translated_value
        if address is None:
            return '—'
        if port and address.version == 6:
            return f'[{address}]:{port}'
        return f'{address}:{port}' if port else str(address)

    def ip_families(self):
        """
        The IP versions the rule is installed for: the version of the
        translated address for SNAT and DNAT, the switches otherwise.
        """
        if self.translates_address:
            address = self.translated_value
            return frozenset({address.version}) if address is not None else frozenset()
        return frozenset(family for family, enabled in ((4, self.ipv4), (6, self.ipv6)) if enabled)

    def hash_attributes(self):
        address = self.translated_value
        return {
            'type': self.type,
            'log': self.log,
            'translated': str(address) if address is not None else None,
            'port': self.translated_port,
            'allow_forward': self.allow_forward if self.type == NatTypeChoices.TYPE_DNAT else None,
        }

    def no_interface_field_message(self, field_label):
        return _('A {type} rule has no {field}.').format(
            type=self.get_type_display(), field=str(field_label).lower()
        )

    def normalize_translation(self):
        """
        Clear what the type of the rule does not use: the translated address
        of masquerade and redirect, the port of masquerade. For SNAT and
        DNAT, the IPv4/IPv6 switches follow the translated address.
        """
        if not self.translates_address:
            self.translated_address = None
            self.translated_ip_address = None
        if self.type not in PORT_NAT_TYPES:
            self.translated_port = None
        if self.translates_address:
            address = self.translated_value
            if address is not None:
                self.ipv4 = address.version == 4
                self.ipv6 = address.version == 6

    def clean(self):
        super().clean()
        if self.translated_address_id and self.translated_ip_address_id:
            raise ValidationError(_('Select a host object or a NetBox IP address, not both.'))
        self.normalize_translation()
        if self.translates_address:
            if self.translated is None:
                raise ValidationError({
                    'translated_address': _('{type} needs the translated address: a host object or a NetBox IP '
                                            'address.').format(type=self.get_type_display()),
                })
            if self.translated_address_id and not (
                self.translated_address.type == ObjectTypeChoices.TYPE_ADDRESS
                and self.translated_address.address_type == AddressTypeChoices.TYPE_HOST
            ):
                raise ValidationError({'translated_address': _('The translated address must be a host object.')})
        if not self.ipv4 and not self.ipv6:
            raise ValidationError(_('Enable IPv4, IPv6 or both.'))
        if self.enabled and self.policy_id and not self.compliant_nftables and not getattr(
            self, '_skip_compliance_check', False
        ):
            raise ValidationError({
                'enabled': _(
                    'nftables cannot install the rule as it is (see its page): it cannot be enabled. Change its '
                    'values or its translation.'
                ),
            })

    def save(self, *args, **kwargs):
        if self.position is None:
            last = NatRule.objects.filter(policy_id=self.policy_id).aggregate(last=Max('position'))['last']
            self.position = (last or 0) + POSITION_STEP
        super().save(*args, **kwargs)

    save.alters_data = True


class NatRuleValue(RuleValueMixin, ChangeLoggedModel):
    """
    A value of a match field of a NAT rule, as FirewallRuleValue for filter
    rules. Values are protected in the same way.
    """

    rule = models.ForeignKey(
        to='netbox_firewall_manager.NatRule',
        on_delete=models.CASCADE,
        related_name='values',
        verbose_name=_('NAT rule'),
    )
    field = models.CharField(
        verbose_name=_('field'),
        max_length=30,
        choices=RuleFieldChoices,
    )
    member_object = models.ForeignKey(
        to='netbox_firewall_manager.FirewallObject',
        on_delete=models.PROTECT,
        related_name='nat_rule_values',
        blank=True,
        null=True,
        verbose_name=_('object'),
    )
    member_group = models.ForeignKey(
        to='netbox_firewall_manager.FirewallGroup',
        on_delete=models.PROTECT,
        related_name='nat_rule_values',
        blank=True,
        null=True,
        verbose_name=_('group'),
    )
    interface = models.ForeignKey(
        to='dcim.Interface',
        on_delete=models.PROTECT,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('interface'),
    )
    vm_interface = models.ForeignKey(
        to='virtualization.VMInterface',
        on_delete=models.PROTECT,
        related_name='+',
        blank=True,
        null=True,
        verbose_name=_('VM interface'),
    )

    class Meta:
        ordering = ('rule', 'field', 'pk')
        constraints = rule_value_constraints()
        verbose_name = _('NAT rule value')
        verbose_name_plural = _('NAT rule values')


class NatPolicyAssignment(PolicyAssignmentMixin, NetBoxModel):
    """
    A NAT policy installed on a target, or on the targets of a target group,
    stacked by weight. Only nftables targets get NAT policies. The target and
    the target group are protected while assigned.
    """

    policy = models.ForeignKey(
        to='netbox_firewall_manager.NatPolicy',
        on_delete=models.CASCADE,
        related_name='assignments',
        verbose_name=_('NAT policy'),
    )
    target = models.ForeignKey(
        to='netbox_firewall_manager.FirewallObject',
        on_delete=models.PROTECT,
        related_name='nat_policy_assignments',
        blank=True,
        null=True,
        limit_choices_to={'type': ObjectTypeChoices.TYPE_TARGET},
        verbose_name=_('target'),
    )
    target_group = models.ForeignKey(
        to='netbox_firewall_manager.FirewallGroup',
        on_delete=models.PROTECT,
        related_name='nat_policy_assignments',
        blank=True,
        null=True,
        limit_choices_to={'type': GroupTypeChoices.TYPE_TARGET},
        verbose_name=_('target group'),
    )
    weight = models.PositiveIntegerField(
        verbose_name=_('weight'),
        default=DEFAULT_WEIGHT,
        validators=[MinValueValidator(WEIGHT_MIN), MaxValueValidator(WEIGHT_MAX)],
        help_text=_(
            'Order of the NAT policies on a target: the rules of the policy with the lowest weight come first'
        ),
    )

    clone_fields = ('policy', 'weight')

    class Meta:
        ordering = ('policy', 'weight', 'pk')
        constraints = assignment_constraints()
        verbose_name = _('NAT policy assignment')
        verbose_name_plural = _('NAT policy assignments')

    def technology_mismatch_message(self):
        return _('The target uses {technology}: NAT policies are installed on nftables targets only.').format(
            technology=self.target.get_technology_display()
        )
