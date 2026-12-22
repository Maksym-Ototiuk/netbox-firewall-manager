from django.conf import settings
from django.contrib.postgres.fields import ArrayField
from django.core.exceptions import ObjectDoesNotExist, ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models import Max, Q
from django.db.models.functions import Lower
from django.utils.translation import gettext_lazy as _

from netbox.models import BaseModel, ChangeLoggedModel, NetBoxModel, PrimaryModel

from ..choices import (
    GroupTypeChoices,
    ObjectTypeChoices,
    RuleActionChoices,
    RuleDirectionChoices,
    RuleFieldChoices,
    RuleFlagChoices,
    TechnologyChoices,
)

__all__ = (
    'ALL_TECHNOLOGIES',
    'ANY_FIELDS',
    'DEFAULT_WEIGHT',
    'FIELD_VALUE_TYPES',
    'FirewallPolicy',
    'FirewallPolicyAssignment',
    'FirewallRule',
    'FirewallRuleValue',
    'HiddenRuleWarning',
    'RULE_INTERFACE_FIELDS',
    'INTERFACE_FIELDS_BY_DIRECTION',
    'RULE_VALUE_MEMBER_FIELDS',
    'RuleValueMixin',
    'WEIGHT_MAX',
    'WEIGHT_MIN',
    'validate_rule_value',
)

DEFAULT_WEIGHT = 1000
WEIGHT_MIN = 1
WEIGHT_MAX = 65535
# Step between the positions of rules added without one
POSITION_STEP = 10

# The kind of objects and groups each rule field takes
FIELD_VALUE_TYPES = {
    RuleFieldChoices.FIELD_SOURCE: ObjectTypeChoices.TYPE_ADDRESS,
    RuleFieldChoices.FIELD_DESTINATION: ObjectTypeChoices.TYPE_ADDRESS,
    RuleFieldChoices.FIELD_SERVICE: ObjectTypeChoices.TYPE_SERVICE,
    RuleFieldChoices.FIELD_IN_INTERFACE: ObjectTypeChoices.TYPE_INTERFACE,
    RuleFieldChoices.FIELD_OUT_INTERFACE: ObjectTypeChoices.TYPE_INTERFACE,
}
# Fields that take "any" explicitly. An interface field without values
# means any interface: the rule does not match on interfaces.
ANY_FIELDS = (
    RuleFieldChoices.FIELD_SOURCE,
    RuleFieldChoices.FIELD_DESTINATION,
    RuleFieldChoices.FIELD_SERVICE,
)
RULE_INTERFACE_FIELDS = (RuleFieldChoices.FIELD_IN_INTERFACE, RuleFieldChoices.FIELD_OUT_INTERFACE)
# Interface fields a rule has, by direction: an inbound rule matches the
# incoming interface (nftables iif, UFW `direction: in`), an outbound rule
# the outgoing one, a forwarded rule both
INTERFACE_FIELDS_BY_DIRECTION = {
    RuleDirectionChoices.DIRECTION_IN: (RuleFieldChoices.FIELD_IN_INTERFACE,),
    RuleDirectionChoices.DIRECTION_OUT: (RuleFieldChoices.FIELD_OUT_INTERFACE,),
    RuleDirectionChoices.DIRECTION_FORWARD: RULE_INTERFACE_FIELDS,
}

# Member fields of FirewallRuleValue. Exactly one of them is set.
RULE_VALUE_MEMBER_FIELDS = ('member_object', 'member_group', 'interface', 'vm_interface')


ALL_TECHNOLOGIES = tuple(value for value, _label in TechnologyChoices)


def _sorted_technologies(values):
    order = [value for value, _label in TechnologyChoices]
    return sorted(set(values or ()), key=lambda value: order.index(value) if value in order else len(order))


class FirewallPolicy(PrimaryModel):
    """
    An ordered list of rules, installed on the targets and target groups it
    is assigned to. Several policies on one target are stacked by the weight
    of their assignments.

    A policy is written for one or more firewalls (technologies): its
    enabled rules must be compliant with all of them, and it can be assigned
    to targets of any of them. One policy can so be installed in different
    environments.

    The fields compliant_*, flags and content_hash are calculated by the
    plugin (netbox_firewall_manager.rules) whenever the content of the policy
    changes, including the groups and objects its rules use. revision_hash
    is the content hash at the last recalculation: a policy whose content
    changed since then waits for recalculation.
    """

    name = models.CharField(
        verbose_name=_('name'),
        max_length=100,
    )
    role = models.ForeignKey(
        to='netbox_firewall_manager.FirewallRole',
        on_delete=models.SET_NULL,
        related_name='firewall_policies',
        blank=True,
        null=True,
        verbose_name=_('role'),
    )
    technologies = ArrayField(
        base_field=models.CharField(max_length=30, choices=TechnologyChoices),
        verbose_name=_('firewalls'),
        help_text=_(
            'Firewalls the policy is written for: its enabled rules must be compliant with all of them, and it '
            'can be assigned to targets of any of them'
        ),
    )

    #
    # Calculated fields
    #
    compliant_ufw = models.BooleanField(
        verbose_name=_('UFW compliant'),
        default=True,
        editable=False,
    )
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

    clone_fields = ('role', 'technologies', 'description')

    # Firewalls with a compliant_* field
    COMPLIANCE_TECHNOLOGIES = ALL_TECHNOLOGIES

    class Meta:
        ordering = ('name',)
        constraints = (
            models.UniqueConstraint(
                Lower('name'),
                name='%(app_label)s_%(class)s_unique_name',
                violation_error_message=_('A policy with this name already exists.'),
            ),
        )
        verbose_name = _('policy')
        verbose_name_plural = _('policies')

    def __str__(self):
        return self.name

    def clean(self):
        super().clean()
        self.technologies = _sorted_technologies(self.technologies)
        if not self.technologies:
            raise ValidationError({'technologies': _('Select at least one firewall.')})

    def get_technologies_display(self):
        labels = dict(TechnologyChoices)
        return ', '.join(str(labels.get(value, value)) for value in self.technologies or ())

    def is_compliant_with(self, technology):
        return getattr(self, f'compliant_{technology}', False)

    @property
    def compliant(self):
        """
        True if the enabled rules are compliant with all firewalls of the
        policy.
        """
        return all(self.is_compliant_with(technology) for technology in self.technologies or ())

    @property
    def pending(self):
        """
        True if the content changed since the last recalculation.
        """
        return self.content_hash != self.revision_hash


class FirewallRule(PrimaryModel):
    """
    A rule of a policy. Rules are evaluated in the order of their position;
    the first rule that matches decides.

    The fields source, destination and service take "any" (explicitly) or
    values: objects and groups of the matching type (FirewallRuleValue). An
    empty group never stands for "any": a rule with a field that resolves to
    no value is not installed. The interface fields take interface objects,
    interface groups and NetBox interfaces; without values the rule matches
    any interface.

    The fields compliant_*, flags are calculated by the plugin.
    """

    policy = models.ForeignKey(
        to='netbox_firewall_manager.FirewallPolicy',
        on_delete=models.CASCADE,
        related_name='rules',
        verbose_name=_('policy'),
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
    direction = models.CharField(
        verbose_name=_('direction'),
        max_length=30,
        choices=RuleDirectionChoices,
        default=RuleDirectionChoices.DIRECTION_IN,
    )
    action = models.CharField(
        verbose_name=_('action'),
        max_length=30,
        choices=RuleActionChoices,
        default=RuleActionChoices.ACTION_ALLOW,
    )
    log = models.BooleanField(
        verbose_name=_('log'),
        default=False,
        help_text=_('Log the packets (connections) that match the rule'),
    )
    ipv4 = models.BooleanField(
        verbose_name=_('IPv4'),
        default=True,
        help_text=_('Install the rule for IPv4'),
    )
    ipv6 = models.BooleanField(
        verbose_name=_('IPv6'),
        default=True,
        help_text=_('Install the rule for IPv6'),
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
    compliant_ufw = models.BooleanField(
        verbose_name=_('UFW compliant'),
        default=True,
        editable=False,
    )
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
        'direction',
        'action',
        'log',
        'ipv4',
        'ipv6',
        'source_any',
        'destination_any',
        'service_any',
        'description',
    )

    # Firewalls with a compliant_* field
    COMPLIANCE_TECHNOLOGIES = ALL_TECHNOLOGIES
    # Field of HiddenRuleWarning that points to rules of this model
    HIDDEN_WARNING_FIELD = 'rule'

    class Meta:
        ordering = ('policy', 'position', 'pk')
        constraints = (
            models.CheckConstraint(
                condition=Q(ipv4=True) | Q(ipv6=True),
                name='%(app_label)s_%(class)s_ip_family',
                violation_error_message=_('Enable IPv4, IPv6 or both.'),
            ),
        )
        verbose_name = _('rule')
        verbose_name_plural = _('rules')

    def __str__(self):
        label = self.name or f'#{self.position}'
        try:
            return f'{self.policy}: {label}'
        except FirewallPolicy.DoesNotExist:
            return label

    def get_direction_color(self):
        return RuleDirectionChoices.colors.get(self.direction)

    def get_action_color(self):
        return RuleActionChoices.colors.get(self.action)

    @property
    def interface_fields(self):
        """
        The interface fields of this rule (by direction).
        """
        return INTERFACE_FIELDS_BY_DIRECTION.get(self.direction, ())

    def is_any(self, field):
        return field in ANY_FIELDS and getattr(self, f'{field}_any')

    def is_compliant_with(self, technology):
        return getattr(self, f'compliant_{technology}', False)

    def ip_families(self):
        """
        The IP versions the rule is installed for, by its switches.
        """
        return frozenset(family for family, enabled in ((4, self.ipv4), (6, self.ipv6)) if enabled)

    def hash_attributes(self):
        """
        The attributes of the rule (besides its values) that make up the
        content hash of its policy.
        """
        return {'direction': self.direction, 'action': self.action, 'log': self.log}

    def no_interface_field_message(self, field_label):
        return _('A rule of the direction {direction} has no {field}.').format(
            direction=self.get_direction_display().lower(), field=str(field_label).lower()
        )

    def clean(self):
        super().clean()
        if not self.ipv4 and not self.ipv6:
            raise ValidationError(_('Enable IPv4, IPv6 or both.'))
        # An enabled rule must be compliant with all firewalls of its policy. This checks the saved values
        # (calculated fields); forms and the REST API that change the values check the new ones instead.
        if self.enabled and self.policy_id and not getattr(self, '_skip_compliance_check', False):
            labels = dict(TechnologyChoices)
            noncompliant = [
                str(labels.get(technology, technology))
                for technology in self.policy.technologies or ()
                if not self.is_compliant_with(technology)
            ]
            if noncompliant:
                raise ValidationError({
                    'enabled': _(
                        'The rule is not compliant with {technologies}, a firewall of its policy: it cannot be '
                        'enabled. Change its values or the firewalls of the policy.'
                    ).format(technologies=', '.join(noncompliant)),
                })

    def save(self, *args, **kwargs):
        if self.position is None:
            self.position = self.next_position(self.policy_id)
        super().save(*args, **kwargs)

    save.alters_data = True

    @staticmethod
    def next_position(policy_id):
        """
        The position after the last rule of a policy.
        """
        last = FirewallRule.objects.filter(policy_id=policy_id).aggregate(last=Max('position'))['last']
        return (last or 0) + POSITION_STEP


def _exactly_one_member():
    condition = Q()
    for field in RULE_VALUE_MEMBER_FIELDS:
        single = Q(**{f'{field}__isnull': False})
        for other in RULE_VALUE_MEMBER_FIELDS:
            if other != field:
                single &= Q(**{f'{other}__isnull': True})
        condition |= single
    return condition


class RuleValueMixin:
    """
    Methods shared by the values of filter rules and NAT rules.
    """

    def __str__(self):
        try:
            rule = self.rule
        except ObjectDoesNotExist:
            rule = f'#{self.rule_id}'
        member = self.member
        if member is None and self.member_field:
            member = f'#{getattr(self, f"{self.member_field}_id")}'
        return f'{rule}: {self.get_field_display()} {member}'

    def get_absolute_url(self):
        return self.rule.get_absolute_url()

    @property
    def member_field(self):
        for field in RULE_VALUE_MEMBER_FIELDS:
            if getattr(self, f'{field}_id') is not None:
                return field
        return None

    @property
    def member(self):
        field = self.member_field
        return getattr(self, field) if field else None

    def clean(self):
        super().clean()

        set_fields = [f for f in RULE_VALUE_MEMBER_FIELDS if getattr(self, f'{f}_id') is not None]
        if len(set_fields) != 1:
            raise ValidationError(_('Select exactly one value.'))
        if self.rule_id is None or not self.field:
            return
        validate_rule_value(self.rule, self.field, set_fields[0], self.member)


def rule_value_constraints():
    """
    Constraints of a rule value model: exactly one member, each value once
    per field.
    """
    return (
        models.CheckConstraint(
            condition=_exactly_one_member(),
            name='%(app_label)s_%(class)s_one_member',
            violation_error_message=_('Select exactly one value.'),
        ),
        *(
            models.UniqueConstraint(
                fields=('rule', 'field', member),
                name=f'%(app_label)s_%(class)s_unique_{member}',
                violation_error_message=_('This value is already in the field.'),
            )
            for member in RULE_VALUE_MEMBER_FIELDS
        ),
    )


class FirewallRuleValue(RuleValueMixin, ChangeLoggedModel):
    """
    A value of a field of a rule: an object or a group of the plugin, or a
    NetBox interface or VM interface (interface fields). Exactly one of the
    member fields is set.

    Values are protected, as the members of groups: an object, a group or a
    NetBox interface (and its device or virtual machine) cannot be deleted
    while a rule uses it, so a rule never loses a value silently.
    """

    rule = models.ForeignKey(
        to='netbox_firewall_manager.FirewallRule',
        on_delete=models.CASCADE,
        related_name='values',
        verbose_name=_('rule'),
    )
    field = models.CharField(
        verbose_name=_('field'),
        max_length=30,
        choices=RuleFieldChoices,
    )
    member_object = models.ForeignKey(
        to='netbox_firewall_manager.FirewallObject',
        on_delete=models.PROTECT,
        related_name='rule_values',
        blank=True,
        null=True,
        verbose_name=_('object'),
    )
    member_group = models.ForeignKey(
        to='netbox_firewall_manager.FirewallGroup',
        on_delete=models.PROTECT,
        related_name='rule_values',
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
        verbose_name = _('rule value')
        verbose_name_plural = _('rule values')


def validate_rule_value(rule, field, member_field, member):
    """
    Raise a ValidationError if `member` (set as `member_field` of a
    FirewallRuleValue) cannot be a value of the field `field` of `rule`.
    """
    field_label = dict(RuleFieldChoices).get(field, field)
    if field in ANY_FIELDS and rule.is_any(field):
        raise ValidationError(
            _('The {field} of this rule is "any": it takes no values.').format(field=str(field_label).lower())
        )
    if field in RULE_INTERFACE_FIELDS and field not in rule.interface_fields:
        raise ValidationError(rule.no_interface_field_message(field_label))
    if member_field in ('interface', 'vm_interface'):
        if field not in RULE_INTERFACE_FIELDS:
            raise ValidationError(_('NetBox interfaces are values of the interface fields only.'))
        return
    expected = FIELD_VALUE_TYPES[field]
    if member.type != expected:
        kinds = {
            ObjectTypeChoices.TYPE_ADDRESS: _('addresses'),
            ObjectTypeChoices.TYPE_SERVICE: _('services'),
            ObjectTypeChoices.TYPE_INTERFACE: _('interfaces'),
        }
        raise ValidationError(
            _('{member} cannot be a value of the {field}: the {field} takes {kind}.').format(
                member=member, field=str(field_label).lower(), kind=kinds.get(expected, expected)
            )
        )


class PolicyAssignmentMixin:
    """
    Methods shared by the assignments of filter policies and NAT policies.
    """

    def __str__(self):
        try:
            policy = self.policy
        except ObjectDoesNotExist:
            policy = f'#{self.policy_id}'
        assigned = self.assigned_object
        if assigned is None:
            assigned = f'#{self.target_id or self.target_group_id}'
        return f'{policy} → {assigned}'

    def get_absolute_url(self):
        return self.policy.get_absolute_url()

    @property
    def assigned_object(self):
        if self.target_id:
            return self.target
        if self.target_group_id:
            return self.target_group
        return None

    def clean(self):
        super().clean()
        if bool(self.target_id) == bool(self.target_group_id):
            raise ValidationError(_('Select a target or a target group.'))
        if self.target_id:
            if self.target.type != ObjectTypeChoices.TYPE_TARGET:
                raise ValidationError({'target': _('Select a target.')})
            if self.policy_id and self.target.technology not in (self.policy.technologies or ()):
                raise ValidationError({'target': self.technology_mismatch_message()})
        if self.target_group_id and self.target_group.type != GroupTypeChoices.TYPE_TARGET:
            raise ValidationError({'target_group': _('Select a target group.')})

    def technology_mismatch_message(self):
        return _(
            'The target uses {technology}, but the policy is written for {technologies}. Add {technology} to the '
            'firewalls of the policy first.'
        ).format(
            technology=self.target.get_technology_display(),
            technologies=self.policy.get_technologies_display(),
        )


def assignment_constraints():
    return (
        models.CheckConstraint(
            condition=(
                Q(target__isnull=False, target_group__isnull=True)
                | Q(target__isnull=True, target_group__isnull=False)
            ),
            name='%(app_label)s_%(class)s_target_or_group',
            violation_error_message=_('Select a target or a target group.'),
        ),
        models.UniqueConstraint(
            fields=('policy', 'target'),
            name='%(app_label)s_%(class)s_unique_target',
            violation_error_message=_('The policy is already assigned to this target.'),
        ),
        models.UniqueConstraint(
            fields=('policy', 'target_group'),
            name='%(app_label)s_%(class)s_unique_target_group',
            violation_error_message=_('The policy is already assigned to this target group.'),
        ),
    )


class FirewallPolicyAssignment(PolicyAssignmentMixin, NetBoxModel):
    """
    A policy installed on a target, or on all targets of a target group.
    Several policies on a target are stacked by weight: the rules of the
    policy with the lowest weight come first.

    The target and the target group are protected: they cannot be deleted
    while a policy is assigned to them, so a policy never disappears from a
    target silently.
    """

    policy = models.ForeignKey(
        to='netbox_firewall_manager.FirewallPolicy',
        on_delete=models.CASCADE,
        related_name='assignments',
        verbose_name=_('policy'),
    )
    target = models.ForeignKey(
        to='netbox_firewall_manager.FirewallObject',
        on_delete=models.PROTECT,
        related_name='policy_assignments',
        blank=True,
        null=True,
        limit_choices_to={'type': ObjectTypeChoices.TYPE_TARGET},
        verbose_name=_('target'),
    )
    target_group = models.ForeignKey(
        to='netbox_firewall_manager.FirewallGroup',
        on_delete=models.PROTECT,
        related_name='policy_assignments',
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
            'Order of the policies on a target: the rules of the policy with the lowest weight come first'
        ),
    )

    clone_fields = ('policy', 'weight')

    class Meta:
        ordering = ('policy', 'weight', 'pk')
        constraints = assignment_constraints()
        verbose_name = _('policy assignment')
        verbose_name_plural = _('policy assignments')


class HiddenRuleWarning(BaseModel):
    """
    A warning about a rule on a target that a user chose not to see again
    ("interface of device X in a policy for target Y"). Personal: other users
    still see the warning. The key identifies the warning: when the skipped
    values change, the warning is shown again. Deleted with the user, the
    rule or the target.
    """

    _netbox_private = True

    user = models.ForeignKey(
        to=settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='firewall_hidden_warnings',
        editable=False,
        verbose_name=_('user'),
    )
    rule = models.ForeignKey(
        to='netbox_firewall_manager.FirewallRule',
        on_delete=models.CASCADE,
        related_name='hidden_warnings',
        blank=True,
        null=True,
        verbose_name=_('rule'),
    )
    nat_rule = models.ForeignKey(
        to='netbox_firewall_manager.NatRule',
        on_delete=models.CASCADE,
        related_name='hidden_warnings',
        blank=True,
        null=True,
        verbose_name=_('NAT rule'),
    )
    target = models.ForeignKey(
        to='netbox_firewall_manager.FirewallObject',
        on_delete=models.CASCADE,
        related_name='hidden_warnings',
        verbose_name=_('target'),
    )
    key = models.CharField(
        verbose_name=_('key'),
        max_length=64,
    )
    created = models.DateTimeField(
        verbose_name=_('created'),
        auto_now_add=True,
    )

    class Meta:
        ordering = ('user', 'rule', 'target')
        constraints = (
            models.CheckConstraint(
                condition=(
                    Q(rule__isnull=False, nat_rule__isnull=True) | Q(rule__isnull=True, nat_rule__isnull=False)
                ),
                name='%(app_label)s_%(class)s_rule_or_nat_rule',
            ),
            models.UniqueConstraint(
                fields=('user', 'rule', 'target'),
                name='%(app_label)s_%(class)s_unique_user_rule_target',
            ),
            models.UniqueConstraint(
                fields=('user', 'nat_rule', 'target'),
                name='%(app_label)s_%(class)s_unique_user_nat_rule_target',
            ),
        )
        verbose_name = _('hidden rule warning')
        verbose_name_plural = _('hidden rule warnings')

    def __str__(self):
        return f'{self.rule_id or self.nat_rule_id}/{self.target_id}'
