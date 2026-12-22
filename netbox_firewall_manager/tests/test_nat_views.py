import netaddr
from django.test import override_settings
from django.urls import reverse

from dcim.models import Interface
from utilities.testing import ViewTestCases, create_tags, create_test_device, post_data

from .custom import ModelViewTestCase
from .helpers import (
    add_member,
    add_value,
    assign_nat,
    make_address,
    make_group,
    make_interface,
    make_nat_policy,
    make_nat_rule,
    make_service,
    make_target,
)
from netbox_firewall_manager.models import (
    HiddenRuleWarning,
    NatPolicy,
    NatPolicyAssignment,
    NatRule,
)
from netbox_firewall_manager.rules import policy_rule_rows
from netbox_firewall_manager.utils import parse_port_ranges


def net(value):
    return netaddr.IPNetwork(value)


def values(rule):
    return sorted((value.field, value.member_field, str(value.member)) for value in rule.values.all())


class NatPolicyViewTestCase(ModelViewTestCase, ViewTestCases.PrimaryObjectViewTestCase):
    model = NatPolicy

    @classmethod
    def setUpTestData(cls):
        web = make_address('Web', net('10.0.0.10/32'))
        policies = [make_nat_policy('Policy 1'), make_nat_policy('Policy 2'), make_nat_policy('Policy 3')]
        make_nat_rule(policies[0], name='Outbound')
        make_nat_rule(policies[0], name='Web', type='dnat', translated_address=web)
        assign_nat(policies[0], target=make_target('Router'))
        tags = create_tags('Alpha', 'Bravo', 'Charlie')

        cls.form_data = {
            'name': 'Policy X',
            'description': 'New NAT policy',
            'tags': [t.pk for t in tags],
        }
        cls.csv_data = (
            'name,description',
            'Policy 4,',
            'Policy 5,Inbound',
            'Policy 6,',
        )
        cls.csv_update_data = (
            'id,name,description',
            f'{policies[0].pk},Policy 7,New description 7',
            f'{policies[1].pk},Policy 8,New description 8',
            f'{policies[2].pk},Policy 9,New description 9',
        )
        cls.bulk_edit_data = {
            'description': 'New description',
        }

    def test_detail_view_with_rules(self):
        self.add_permissions('netbox_firewall_manager.view_natpolicy')
        policy = NatPolicy.objects.get(name='Policy 1')
        response = self.client.get(policy.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Outbound')
        self.assertContains(response, 'address of the outgoing interface')
        self.assertContains(response, '10.0.0.10')
        self.assertContains(response, 'forward')
        self.assertContains(response, 'Router')
        self.assertNotContains(response, 'Recalculate now')
        self.add_permissions('netbox_firewall_manager.change_natpolicy')
        response = self.client.get(policy.get_absolute_url())
        self.assertContains(response, 'Recalculate now')

    def test_recalculate(self):
        policy = NatPolicy.objects.get(name='Policy 1')
        NatPolicy.objects.filter(pk=policy.pk).update(content_hash='a' * 64)
        url = reverse('plugins:netbox_firewall_manager:natpolicy_recalculate', kwargs={'pk': policy.pk})
        self.add_permissions('netbox_firewall_manager.view_natpolicy')
        self.assertHttpStatus(self.client.post(url), 403)

        self.add_permissions('netbox_firewall_manager.change_natpolicy')
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url)
        self.assertRedirects(response, policy.get_absolute_url(), fetch_redirect_response=False)
        policy.refresh_from_db()
        self.assertFalse(policy.pending)
        self.assertNotEqual(policy.content_hash, 'a' * 64)


class NatRuleViewTestCase(ModelViewTestCase, ViewTestCases.PrimaryObjectViewTestCase):
    model = NatRule

    @classmethod
    def setUpTestData(cls):
        cls.policy = make_nat_policy('Edge')
        cls.web = make_address('Web', net('10.0.0.10/32'))
        cls.public = make_address('Public', net('203.0.113.10/32'))
        cls.lan = make_address('LAN', net('10.0.0.0/24'), address_type='network')
        cls.http = make_service('HTTP', ports=parse_port_ranges('80'))
        cls.wan = make_interface('WAN', 'eth0')
        rules = [
            make_nat_rule(cls.policy, name='Rule 1', values=[
                ('source', 'member_object', cls.lan), ('out_interface', 'member_object', cls.wan),
            ]),
            make_nat_rule(cls.policy, name='Rule 2', type='snat', translated_address=cls.public),
            make_nat_rule(cls.policy, name='Rule 3', type='redirect', translated_port=3128,
                          values=[('service', 'member_object', cls.http)]),
        ]
        tags = create_tags('Alpha', 'Bravo', 'Charlie')

        cls.form_data = {
            'policy': cls.policy.pk,
            'name': 'Rule X',
            'enabled': True,
            'type': 'dnat',
            'translated_address': cls.web.pk,
            'translated_port': 8080,
            'allow_forward': True,
            'log': True,
            'source_any': True,
            'destination_objects': [cls.public.pk],
            'service_objects': [cls.http.pk],
            'in_interface_objects': [cls.wan.pk],
            'description': 'New rule',
            'tags': [t.pk for t in tags],
        }
        cls.csv_data = (
            'policy,name,type,translated_address,translated_port,source_any,destination_any,service_any,'
            'service_objects',
            'Edge,Rule 4,masquerade,,,true,true,true,',
            f'Edge,Rule 5,snat,{cls.public.pk},,true,true,true,',
            f'Edge,Rule 6,dnat,{cls.web.pk},8080,true,true,false,{cls.http.pk}',
        )
        cls.csv_update_data = (
            'id,name,description',
            f'{rules[0].pk},Rule 7,New description 7',
            f'{rules[1].pk},Rule 8,New description 8',
            f'{rules[2].pk},Rule 9,New description 9',
        )
        cls.bulk_edit_data = {
            'log': True,
            'description': 'New description',
        }

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_values_and_type(self):
        self.add_permissions('netbox_firewall_manager.add_natrule', 'netbox_firewall_manager.change_natrule')
        response = self.client.post(self._get_url('add'), post_data(self.form_data))
        self.assertHttpStatus(response, 302)
        rule = NatRule.objects.get(name='Rule X')
        self.assertEqual(rule.get_translation_display(), '10.0.0.10:8080')
        self.assertEqual((rule.ipv4, rule.ipv6), (True, False))
        self.assertEqual(values(rule), [
            ('destination', 'member_object', 'Public'),
            ('in_interface', 'member_object', 'WAN'),
            ('service', 'member_object', 'HTTP'),
        ])

        # Masquerade: the translation and the incoming interface are dropped
        data = {**self.form_data, 'type': 'masquerade', 'ipv4': True, 'ipv6': True,
                'out_interface_objects': [self.wan.pk]}
        response = self.client.post(self._get_url('edit', rule), post_data(data))
        self.assertHttpStatus(response, 302)
        rule.refresh_from_db()
        self.assertIsNone(rule.translated_address)
        self.assertIsNone(rule.translated_port)
        self.assertEqual(values(rule), [
            ('destination', 'member_object', 'Public'),
            ('out_interface', 'member_object', 'WAN'),
            ('service', 'member_object', 'HTTP'),
        ])

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_form_by_type(self):
        self.add_permissions('netbox_firewall_manager.add_natrule')
        response = self.client.get(f'{self._get_url("add")}?type=dnat')
        self.assertContains(response, 'name="translated_address"')
        self.assertContains(response, 'name="allow_forward"')
        self.assertContains(response, 'name="in_interface_objects"')
        self.assertNotContains(response, 'name="out_interface_objects"')
        self.assertNotContains(response, 'name="ipv4"')
        response = self.client.get(f'{self._get_url("add")}?type=masquerade')
        self.assertNotContains(response, 'name="translated_address"')
        self.assertNotContains(response, 'name="translated_port"')
        self.assertContains(response, 'name="ipv4"')
        self.assertContains(response, 'name="out_interface_objects"')
        response = self.client.get(f'{self._get_url("add")}?type=redirect')
        self.assertContains(response, 'name="translated_port"')
        self.assertNotContains(response, 'name="translated_address"')

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_translation_checked(self):
        self.add_permissions('netbox_firewall_manager.add_natrule')
        data = {**self.form_data, 'service_objects': [], 'service_any': True}
        response = self.client.post(self._get_url('add'), post_data(data))
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'a port translation needs a service of TCP or UDP ports only')
        self.assertFalse(NatRule.objects.filter(name='Rule X').exists())

        response = self.client.post(self._get_url('add'), post_data({**self.form_data, 'translated_address': ''}))
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'DNAT needs the translated address')

        # A disabled rule is not checked
        response = self.client.post(self._get_url('add'), post_data({**data, 'enabled': False}))
        self.assertHttpStatus(response, 302)

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_import_type_and_values(self):
        self.add_permissions('netbox_firewall_manager.add_natrule', 'netbox_firewall_manager.change_natrule')
        rule = NatRule.objects.get(name='Rule 1')
        # SNAT keeps the outgoing interface of the masquerade rule
        data = {'data': f'id,type,translated_address\n{rule.pk},snat,{self.public.pk}', 'format': 'csv',
                'csv_delimiter': ','}
        self.assertHttpStatus(self.client.post(self._get_url('bulk_import'), data), 302)
        rule.refresh_from_db()
        self.assertEqual(rule.get_translation_display(), '203.0.113.10')
        self.assertEqual(values(rule), [('out_interface', 'member_object', 'WAN'), ('source', 'member_object', 'LAN')])

        # DNAT: the outgoing interface is removed; without a translated address, the import is refused
        data = {'data': f'id,type,translated_address\n{rule.pk},dnat,', 'format': 'csv', 'csv_delimiter': ','}
        response = self.client.post(self._get_url('bulk_import'), data)
        self.assertHttpStatus(response, 200)
        data = {'data': f'id,type\n{rule.pk},dnat', 'format': 'csv', 'csv_delimiter': ','}
        self.assertHttpStatus(self.client.post(self._get_url('bulk_import'), data), 302)
        self.assertEqual(values(rule), [('source', 'member_object', 'LAN')])

    def test_detail_view(self):
        rule = NatRule.objects.get(name='Rule 3')
        self.add_permissions('netbox_firewall_manager.view_natrule')
        response = self.client.get(rule.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, ':3128')
        self.assertContains(response, 'HTTP')


class NatPolicyAssignmentViewTestCase(
    ModelViewTestCase,
    ViewTestCases.GetObjectChangelogViewTestCase,
    ViewTestCases.CreateObjectViewTestCase,
    ViewTestCases.EditObjectViewTestCase,
    ViewTestCases.DeleteObjectViewTestCase,
    ViewTestCases.ListObjectsViewTestCase,
    ViewTestCases.BulkImportObjectsViewTestCase,
    ViewTestCases.BulkEditObjectsViewTestCase,
    ViewTestCases.BulkDeleteObjectsViewTestCase,
):
    model = NatPolicyAssignment

    @classmethod
    def setUpTestData(cls):
        # The page of an assignment is the page of its NAT policy
        policies = [make_nat_policy(f'Policy {i}') for i in range(1, 4)]
        other = make_nat_policy('Edge')
        targets = [make_target(f'Target {i}', address=f'192.0.2.{i}/32') for i in range(1, 5)]
        group = make_group('Routers', type='target')
        assignments = [
            assign_nat(policies[0], target=targets[0]),
            assign_nat(policies[1], target=targets[1]),
            assign_nat(policies[2], target_group=group),
        ]
        tags = create_tags('Alpha', 'Bravo', 'Charlie')

        cls.form_data = {
            'policy': other.pk,
            'target': targets[3].pk,
            'weight': 500,
            'tags': [t.pk for t in tags],
        }
        cls.csv_data = (
            'policy,target,target_group,weight',
            f'Edge,{targets[0].pk},,100',
            f'Edge,{targets[1].pk},,200',
            'Edge,,Routers,300',
        )
        cls.csv_update_data = (
            'id,weight',
            f'{assignments[0].pk},10',
            f'{assignments[1].pk},20',
            f'{assignments[2].pk},30',
        )
        cls.bulk_edit_data = {
            'weight': 2000,
        }

    @override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
    def test_nftables_targets_only(self):
        self.add_permissions('netbox_firewall_manager.add_natpolicyassignment')
        ufw = make_target('UFW', technology='ufw', address='192.0.2.9/32')
        policy = NatPolicy.objects.get(name='Policy 1')
        response = self.client.post(self._get_url('add'), {'policy': policy.pk, 'target': ufw.pk, 'weight': 1000})
        self.assertHttpStatus(response, 200)
        self.assertFalse(NatPolicyAssignment.objects.filter(target=ufw).exists())


@override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
class NatRuleWarningViewTestCase(ModelViewTestCase):
    model = NatRule

    @classmethod
    def setUpTestData(cls):
        eth0 = Interface.objects.create(device=create_test_device('Device 1'), name='eth0', type='1000base-t')
        cls.target = make_target('Router', device=create_test_device('Device 2'))
        cls.policy = make_nat_policy('Edge')
        cls.rule = make_nat_rule(cls.policy, name='Uplink', values=[('out_interface', 'interface', eth0)])
        assign_nat(cls.policy, target=cls.target)

    def test_hide_and_show(self):
        response = self.client.get(self.policy.get_absolute_url())
        self.assertContains(response, "Don't show again")
        self.assertContains(response, 'ignored on all targets')
        warning = policy_rule_rows(self.policy, self.user)['warnings'][0]

        url = reverse('plugins:netbox_firewall_manager:natrule_hide_warning', kwargs={'pk': self.rule.pk})
        response = self.client.post(url, {'target': self.target.pk, 'key': warning.key,
                                          'return_url': self.policy.get_absolute_url()})
        self.assertRedirects(response, self.policy.get_absolute_url(), fetch_redirect_response=False)
        hidden = HiddenRuleWarning.objects.get(user=self.user)
        self.assertEqual((hidden.nat_rule, hidden.rule, hidden.key), (self.rule, None, warning.key))
        response = self.client.get(self.policy.get_absolute_url())
        self.assertNotContains(response, "Don't show again")
        self.assertContains(response, '1 hidden warning')
        response = self.client.get(self.rule.get_absolute_url())
        self.assertNotContains(response, 'the rule is ignored')

        url = reverse('plugins:netbox_firewall_manager:natrule_show_warning', kwargs={'pk': self.rule.pk})
        self.client.post(url, {'target': self.target.pk})
        self.assertFalse(HiddenRuleWarning.objects.exists())


@override_settings(EXEMPT_VIEW_PERMISSIONS=['*'])
class NatPanelsViewTestCase(ModelViewTestCase):
    model = NatPolicy

    def test_group_pending_nat_policies(self):
        group = make_group('Clients')
        add_member(group, member_object=make_address('Client', net('192.0.2.10/32')))
        with self.captureOnCommitCallbacks(execute=True):
            policy = make_nat_policy('Edge')
            make_nat_rule(policy, values=[('source', 'member_group', group)])
        response = self.client.get(group.get_absolute_url())
        self.assertContains(response, '1 NAT policy waits for recalculation')
        self.assertContains(response, reverse('plugins:netbox_firewall_manager:natpolicy_list'))
        self.assertContains(response, 'Edge: #10')
        self.assertNotContains(response, 'Not used anywhere')

    def test_object_used_as_translation(self):
        web = make_address('Web', net('10.0.0.10/32'))
        make_nat_rule(make_nat_policy('Inbound'), name='Web', type='dnat', translated_address=web)
        response = self.client.get(web.get_absolute_url())
        self.assertContains(response, 'NAT translation')
        self.assertContains(response, 'Inbound: Web')
        self.assertNotContains(response, 'Not used anywhere')

    def test_target_nat_policies(self):
        router = make_target('Router')
        group = make_group('All', type='target')
        add_member(group, member_object=router)
        assign_nat(make_nat_policy('Base'), weight=10, target_group=group)
        assign_nat(make_nat_policy('Edge'), weight=20, target=router)
        response = self.client.get(router.get_absolute_url())
        content = response.content.decode()
        self.assertIn('NAT policies', content)
        self.assertLess(content.index('>Base</a>'), content.index('>Edge</a>'))

        # A UFW target gets no NAT panel, unless it is in a group a NAT policy is assigned to
        ufw = make_target('UFW', technology='ufw', address='192.0.2.2/32')
        response = self.client.get(ufw.get_absolute_url())
        self.assertNotContains(response, 'NAT policies')
        add_member(group, member_object=ufw)
        response = self.client.get(ufw.get_absolute_url())
        self.assertContains(response, 'NAT policies')
        self.assertContains(response, 'NAT policies are installed on nftables targets only')

    def test_interface_value_of_nat_rule(self):
        wg0 = make_interface('WireGuard', 'wg0')
        rule = make_nat_rule(make_nat_policy('Edge'))
        add_value(rule, 'out_interface', member_object=wg0)
        response = self.client.get(wg0.get_absolute_url())
        self.assertContains(response, 'NAT rule')
        self.assertContains(response, 'Edge: #10')
