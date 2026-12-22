import netaddr
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db.models import ProtectedError
from django.test import TestCase

from ipam.models import IPAddress

from .helpers import (
    add_member,
    add_value,
    assign_nat,
    make_address,
    make_group,
    make_interface,
    make_nat_policy,
    make_nat_rule,
    make_policy,
    make_rule,
    make_service,
    make_target,
)
from netbox_firewall_manager.filtersets import (
    FirewallGroupFilterSet,
    FirewallObjectFilterSet,
    NatPolicyFilterSet,
    NatRuleFilterSet,
)
from netbox_firewall_manager.models import (
    FirewallPolicy,
    HiddenRuleWarning,
    NatPolicy,
    NatPolicyAssignment,
    NatRule,
    NatRuleValue,
)
from netbox_firewall_manager.recalc import recalculate_policy_revision
from netbox_firewall_manager.rules import (
    policy_rule_rows,
    resolve_rule,
    target_policy_stack,
)
from netbox_firewall_manager.utils import parse_port_ranges


def net(value):
    return netaddr.IPNetwork(value)


class NatModelTestCase(TestCase):

    @classmethod
    def setUpTestData(cls):
        cls.policy = make_nat_policy('Edge')
        cls.web = make_address('Web', net('10.0.0.10/32'))
        cls.web6 = make_address('Web 6', net('2001:db8::10/128'))
        cls.lan = make_address('LAN', net('10.0.0.0/24'), address_type='network')
        cls.wg0 = make_interface('WireGuard', 'wg0')

    def test_policy(self):
        self.assertEqual(self.policy.technologies, ['nftables'])
        self.assertEqual(self.policy.get_technologies_display(), 'nftables')
        with self.assertRaises(ValidationError):
            make_nat_policy('edge')

    def test_masquerade(self):
        rule = make_nat_rule(self.policy, translated_address=self.web, translated_port=80)
        # What masquerade does not use is cleared
        self.assertIsNone(rule.translated_address)
        self.assertIsNone(rule.translated_port)
        self.assertEqual(rule.get_translation_display(), 'address of the outgoing interface')
        self.assertEqual(rule.interface_fields, ('out_interface',))
        self.assertEqual(rule.ip_families(), {4, 6})
        self.assertEqual((rule.position, str(rule)), (10, 'Edge: #10'))

    def test_snat_and_dnat_need_a_host(self):
        for nat_type in ('snat', 'dnat'):
            with self.subTest(type=nat_type):
                with self.assertRaises(ValidationError):
                    make_nat_rule(self.policy, type=nat_type)
                with self.assertRaises(ValidationError):
                    make_nat_rule(self.policy, type=nat_type, translated_address=self.lan)
        ip = IPAddress.objects.create(address=net('192.0.2.5/24'))
        with self.assertRaises(ValidationError):
            make_nat_rule(self.policy, type='dnat', translated_address=self.web, translated_ip_address=ip)

    def test_translation(self):
        rule = make_nat_rule(self.policy, type='snat', translated_address=self.web)
        self.assertEqual(rule.get_translation_display(), '10.0.0.10')
        self.assertEqual((rule.ipv4, rule.ipv6), (True, False))
        self.assertEqual(rule.interface_fields, ('out_interface',))

        # The IP version of DNAT and SNAT is the version of the translated address
        rule = make_nat_rule(self.policy, type='dnat', translated_address=self.web6, translated_port=8080)
        self.assertEqual((rule.ipv4, rule.ipv6), (False, True))
        self.assertEqual(rule.ip_families(), {6})
        self.assertEqual(rule.get_translation_display(), '[2001:db8::10]:8080')
        self.assertEqual(rule.interface_fields, ('in_interface',))

        ip = IPAddress.objects.create(address=net('192.0.2.5/24'))
        rule = make_nat_rule(self.policy, type='dnat', translated_ip_address=ip, translated_port=80)
        self.assertEqual(rule.translated, ip)
        self.assertEqual(rule.get_translation_display(), '192.0.2.5:80')

    def test_redirect(self):
        rule = make_nat_rule(self.policy, type='redirect', translated_address=self.web, translated_port=3128)
        self.assertIsNone(rule.translated_address)
        self.assertEqual(rule.get_translation_display(), ':3128')
        self.assertEqual(rule.interface_fields, ('in_interface',))
        rule = make_nat_rule(self.policy, type='redirect')
        self.assertEqual(rule.get_translation_display(), 'same port, on the target')

    def test_interface_field_by_type(self):
        rule = make_nat_rule(self.policy)
        add_value(rule, 'out_interface', member_object=self.wg0)
        with self.assertRaisesMessage(ValidationError, 'A Masquerade rule has no incoming interface.'):
            add_value(rule, 'in_interface', member_object=self.wg0)

    def test_assignment(self):
        router = make_target('Router')
        ufw = make_target('UFW', technology='ufw', address='192.0.2.2/32')
        with self.assertRaisesMessage(ValidationError, 'NAT policies are installed on nftables targets only'):
            assign_nat(self.policy, target=ufw)
        group = make_group('All', type='target')
        add_member(group, member_object=router)
        add_member(group, member_object=ufw)
        assign_nat(self.policy, weight=10, target_group=group)
        assign_nat(self.policy, weight=20, target=router)

        context = policy_rule_rows(self.policy, None)
        self.assertEqual(context['skipped_targets'], [ufw])
        self.assertEqual(
            [(item['target'], item['weight'], item['supported']) for item in context['policy_targets']],
            [(router, 10, True), (ufw, 10, False)],
        )
        self.assertEqual(target_policy_stack(router, NatPolicyAssignment), [(10, self.policy, group)])
        # NAT policies are not filter policies
        self.assertEqual(target_policy_stack(router), [])

    def test_protected(self):
        router = make_target('Router')
        group = make_group('Servers')
        rule = make_nat_rule(
            self.policy, type='dnat', translated_address=self.web, values=[('destination', 'member_group', group)]
        )
        assignment = assign_nat(self.policy, target=router)
        with self.assertRaises(ProtectedError):
            self.web.delete()
        with self.assertRaises(ProtectedError):
            group.delete()
        with self.assertRaises(ProtectedError):
            router.delete()

        self.policy.delete()
        self.assertFalse(NatRule.objects.filter(pk=rule.pk).exists())
        self.assertFalse(NatRuleValue.objects.exists())
        self.assertFalse(NatPolicyAssignment.objects.filter(pk=assignment.pk).exists())
        self.web.delete()
        group.delete()

    def test_hidden_warning_of_rule_or_nat_rule(self):
        user = get_user_model().objects.create_user(username='user')
        target = make_target('Router')
        nat_rule = make_nat_rule(self.policy)
        rule = make_rule(make_policy('Web'))
        HiddenRuleWarning(user=user, target=target, nat_rule=nat_rule, key='x').full_clean()
        for kwargs in ({}, {'rule': rule, 'nat_rule': nat_rule}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValidationError):
                    HiddenRuleWarning(user=user, target=target, key='x', **kwargs).full_clean()


class NatResolutionTestCase(TestCase):

    @classmethod
    def setUpTestData(cls):
        cls.policy = make_nat_policy('Edge')
        cls.web = make_address('Web', net('10.0.0.10/32'))
        cls.http = make_service('HTTP', ports=parse_port_ranges('80'))
        cls.dns = make_service('DNS', service_type='udp', ports=parse_port_ranges('53'))
        cls.ping = make_service('Ping', service_type='icmp', icmp_type=8)

    def dnat(self, values=(), **kwargs):
        kwargs.setdefault('translated_port', 8080)
        return make_nat_rule(self.policy, values, type='dnat', translated_address=self.web, **kwargs)

    def test_ufw_has_no_nat(self):
        result = resolve_rule(make_nat_rule(self.policy))
        self.assertFalse(result.is_compliant_with('ufw'))
        self.assertTrue(result.is_compliant_with('nftables'))
        self.assertEqual(result.policy_problems(self.policy.technologies), [])

    def test_port_translation_needs_tcp_or_udp(self):
        mixed = make_group('Mixed', type='service')
        add_member(mixed, member_object=self.http)
        add_member(mixed, member_object=self.ping)
        for values, compliant in (
            ((), False),
            ([('service', 'member_object', self.http)], True),
            ([('service', 'member_object', self.dns)], True),
            ([('service', 'member_object', self.ping)], False),
            ([('service', 'member_group', mixed)], False),
        ):
            with self.subTest(values=values):
                result = resolve_rule(self.dnat(values))
                self.assertEqual(result.is_compliant_with('nftables'), compliant)
                if not compliant:
                    self.assertIn('TCP or UDP', ' '.join(str(p) for p in result.policy_problems(['nftables'])))
        # Without a port translation, any service is fine
        self.assertTrue(resolve_rule(self.dnat(translated_port=None)).is_compliant_with('nftables'))
        rule = make_nat_rule(self.policy, type='redirect', translated_port=3128)
        self.assertFalse(resolve_rule(rule).is_compliant_with('nftables'))

    def test_ip_version_of_the_translation(self):
        web6 = make_address('Web 6', net('2001:db8::10/128'))
        client = make_address('Client', net('192.0.2.10/32'))
        rule = make_nat_rule(
            self.policy, type='dnat', translated_address=web6, values=[('source', 'member_object', client)]
        )
        result = resolve_rule(rule)
        self.assertEqual(result.families, frozenset())
        self.assertIn('filtered', result.flags)
        self.assertTrue(result.problems)


class NatRecalculationTestCase(TestCase):

    @classmethod
    def setUpTestData(cls):
        cls.web = make_address('Web', net('10.0.0.10/32'))
        cls.http = make_service('HTTP', ports=parse_port_ranges('80'))

    def content(self, policy):
        return NatPolicy.objects.get(pk=policy.pk).content_hash

    def test_content_and_revision(self):
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_nat_policy('Edge')
            make_nat_rule(policy, type='snat', translated_address=self.web)
        policy.refresh_from_db()
        self.assertTrue(policy.content_hash)
        self.assertTrue(policy.pending)
        policy = recalculate_policy_revision(policy)
        self.assertFalse(policy.pending)
        self.assertIsNotNone(policy.recalculated)

        # The translated address changed
        with self.captureOnCommitCallbacks(execute=True):
            self.web.address = net('10.0.0.11/32')
            self.web.save()
        policy.refresh_from_db()
        self.assertTrue(policy.pending)

    def test_netbox_ip_address_changed(self):
        ip = IPAddress.objects.create(address=net('192.0.2.5/24'))
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_nat_policy('Edge')
            make_nat_rule(policy, type='dnat', translated_ip_address=ip)
        before = self.content(policy)
        with self.captureOnCommitCallbacks(execute=True):
            ip.address = net('192.0.2.6/24')
            ip.save()
        self.assertNotEqual(self.content(policy), before)

    def test_group_changed(self):
        group = make_group('Clients')
        add_member(group, member_object=make_address('Client 1', net('192.0.2.1/32')))
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_nat_policy('Edge')
            make_nat_rule(policy, values=[('source', 'member_group', group)])
        before = self.content(policy)
        with self.captureOnCommitCallbacks(execute=True):
            add_member(group, member_object=make_address('Client 2', net('192.0.2.2/32')))
        self.assertNotEqual(self.content(policy), before)

    def test_allow_forward_is_content_of_dnat_only(self):
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_nat_policy('Edge')
            dnat = make_nat_rule(policy, type='dnat', translated_address=self.web)
            snat = make_nat_rule(policy, type='snat', translated_address=self.web)
        before = self.content(policy)
        with self.captureOnCommitCallbacks(execute=True):
            snat.allow_forward = False
            snat.save()
        self.assertEqual(self.content(policy), before)
        with self.captureOnCommitCallbacks(execute=True):
            dnat.allow_forward = False
            dnat.save()
        self.assertNotEqual(self.content(policy), before)

    def test_noncompliant_rule(self):
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_nat_policy('Edge')
            # Created directly: the forms and the API refuse it
            rule = make_nat_rule(policy, type='dnat', translated_address=self.web, translated_port=8080)
        rule.refresh_from_db()
        policy.refresh_from_db()
        self.assertFalse(rule.compliant_nftables)
        self.assertFalse(policy.compliant_nftables)
        self.assertFalse(policy.compliant)
        rule.description = 'Changed'
        with self.assertRaises(ValidationError):
            rule.full_clean()
        rule.enabled = False
        rule.full_clean()

    def test_filter_policies_not_affected(self):
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_policy('Web')
            make_rule(policy, values=[('destination', 'member_object', self.web)])
        before = FirewallPolicy.objects.get(pk=policy.pk).content_hash
        with self.captureOnCommitCallbacks(execute=True):
            make_nat_rule(make_nat_policy('Edge'), type='dnat', translated_address=self.web)
        self.assertEqual(FirewallPolicy.objects.get(pk=policy.pk).content_hash, before)


class NatFilterSetTestCase(TestCase):

    @classmethod
    def setUpTestData(cls):
        cls.web = make_address('Web', net('10.0.0.10/32'))
        cls.peer = make_address('Client', net('192.0.2.10/32'))
        cls.unused = make_address('Unused', net('10.0.0.99/32'))
        cls.child = make_group('Child')
        cls.parent = make_group('Parent')
        add_member(cls.parent, member_group=cls.child)
        cls.target = make_target('Router')
        with cls.captureOnCommitCallbacks(execute=True):
            cls.edge = make_nat_policy('Edge')
            cls.inbound = make_nat_policy('Inbound')
            cls.masquerade = make_nat_rule(cls.edge, values=[('source', 'member_group', cls.parent)])
            cls.dnat = make_nat_rule(
                cls.inbound, type='dnat', translated_address=cls.web,
                values=[('source', 'member_object', cls.peer)],
            )
        assign_nat(cls.inbound, target=cls.target)
        recalculate_policy_revision(cls.edge)

    def filter(self, filterset, **params):
        return set(filterset(params, filterset.Meta.model.objects.all()).qs)

    def test_policy_filters(self):
        self.assertEqual(self.filter(NatPolicyFilterSet, pending=True), {self.inbound})
        self.assertEqual(self.filter(NatPolicyFilterSet, is_assigned=True), {self.inbound})
        self.assertEqual(self.filter(NatPolicyFilterSet, group_id=[self.child.pk]), {self.edge})
        # As a value or as the translated address
        self.assertEqual(self.filter(NatPolicyFilterSet, object_id=[self.peer.pk]), {self.inbound})
        self.assertEqual(self.filter(NatPolicyFilterSet, object_id=[self.web.pk]), {self.inbound})
        self.assertEqual(self.filter(NatPolicyFilterSet, target_id=[self.target.pk]), {self.inbound})
        self.assertEqual(self.filter(NatPolicyFilterSet, flags=['any']), {self.edge, self.inbound})

    def test_rule_filters(self):
        self.assertEqual(self.filter(NatRuleFilterSet, type=['dnat']), {self.dnat})
        self.assertEqual(self.filter(NatRuleFilterSet, object_id=[self.web.pk]), {self.dnat})
        self.assertEqual(self.filter(NatRuleFilterSet, translated_address_id=[self.web.pk]), {self.dnat})
        self.assertEqual(self.filter(NatRuleFilterSet, group_id=[self.child.pk]), {self.masquerade})
        self.assertEqual(self.filter(NatRuleFilterSet, policy_id=[self.edge.pk]), {self.masquerade})

    def test_used_by_nat(self):
        used = self.filter(FirewallObjectFilterSet, is_used=True)
        self.assertTrue({self.web, self.peer, self.target} <= used)
        self.assertNotIn(self.unused, used)
        self.assertEqual(self.filter(FirewallGroupFilterSet, is_used=True), {self.child, self.parent})
