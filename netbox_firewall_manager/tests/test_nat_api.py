import netaddr
from rest_framework import status

from ipam.models import IPAddress
from utilities.testing import APIViewTestCases

from .custom import APITestCase
from .helpers import (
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
    NatPolicy,
    NatPolicyAssignment,
    NatRule,
    NatRuleValue,
)
from netbox_firewall_manager.utils import parse_port_ranges


def net(value):
    return netaddr.IPNetwork(value)


def values(rule):
    return sorted((value.field, value.member_field, str(value.member)) for value in rule.values.all())


class NatPolicyAPITestCase(APITestCase, APIViewTestCases.APIViewTestCase):
    model = NatPolicy
    graphql_base_name = 'nat_policy'
    brief_fields = ['description', 'display', 'id', 'name', 'url']
    create_data = [
        {'name': 'Policy 4'},
        {'name': 'Policy 5', 'description': 'Inbound'},
        {'name': 'Policy 6'},
    ]
    update_data = {
        'description': 'Updated',
    }
    bulk_update_data = {
        'description': 'New description',
    }
    bulk_update_invalid_data = {
        'name': '',
    }

    @classmethod
    def setUpTestData(cls):
        policy = make_nat_policy('Policy 1')
        make_nat_policy('Policy 2')
        make_nat_policy('Policy 3')
        make_nat_rule(policy)

    def test_calculated_fields_read_only(self):
        self.add_permissions('netbox_firewall_manager.change_natpolicy')
        policy = NatPolicy.objects.get(name='Policy 1')
        data = {'content_hash': 'x', 'revision_hash': 'x', 'compliant_nftables': False, 'flags': ['icmp']}
        self.client.patch(self._get_detail_url(policy), data, format='json', **self.header)
        policy.refresh_from_db()
        self.assertNotEqual(policy.content_hash, 'x')
        self.assertNotEqual(policy.revision_hash, 'x')
        self.assertTrue(policy.compliant_nftables)


class NatRuleAPITestCase(APITestCase, APIViewTestCases.APIViewTestCase):
    model = NatRule
    graphql_base_name = 'nat_rule'
    brief_fields = ['description', 'display', 'id', 'name', 'position', 'type', 'url']
    update_data = {
        'description': 'Updated',
        'log': True,
    }
    bulk_update_data = {
        'description': 'New description',
    }
    bulk_update_invalid_data = {
        'translated_port': 0,
    }
    # GraphQL returns the related objects only if the user may view them (as in NetBox core)
    user_permissions = (
        'netbox_firewall_manager.view_natpolicy',
    )

    @classmethod
    def setUpTestData(cls):
        cls.policy = make_nat_policy('Edge')
        cls.web = make_address('Web', net('10.0.0.10/32'))
        cls.web6 = make_address('Web 6', net('2001:db8::10/128'))
        cls.lan = make_address('LAN', net('10.0.0.0/24'), address_type='network')
        cls.http = make_service('HTTP', ports=parse_port_ranges('80'))
        cls.wg0 = make_interface('WireGuard', 'wg0')
        cls.ip = IPAddress.objects.create(address=net('192.0.2.5/24'))
        make_nat_rule(cls.policy, name='Rule 1', values=[('out_interface', 'member_object', cls.wg0)])
        make_nat_rule(cls.policy, name='Rule 2', type='snat', translated_address=cls.web)
        make_nat_rule(cls.policy, name='Rule 3', type='redirect')

        cls.create_data = [
            {
                'policy': cls.policy.pk, 'name': 'Rule 4', 'source_any': True, 'destination_any': True,
                'service_any': True, 'out_interface_objects': [cls.wg0.pk],
            },
            {
                'policy': cls.policy.pk, 'name': 'Rule 5', 'type': 'snat', 'translated_address': cls.web.pk,
                'source_objects': [cls.lan.pk], 'destination_any': True, 'service_any': True,
            },
            {
                'policy': cls.policy.pk, 'name': 'Rule 6', 'type': 'dnat', 'translated_ip_address': cls.ip.pk,
                'translated_port': 8080, 'source_any': True, 'destination_any': True,
                'service_objects': [cls.http.pk], 'in_interface_objects': [cls.wg0.pk], 'allow_forward': False,
            },
        ]

    def test_translation_normalized(self):
        self.add_permissions('netbox_firewall_manager.add_natrule')
        data = {
            'policy': self.policy.pk, 'source_any': True, 'destination_any': True, 'service_any': True,
            'translated_address': self.web.pk, 'translated_port': 80,
        }
        response = self.client.post(self._get_list_url(), data, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_201_CREATED)
        self.assertEqual(response.data['type']['value'], 'masquerade')
        self.assertIsNone(response.data['translated_address'])
        self.assertIsNone(response.data['translated_port'])
        self.assertEqual(response.data['translation'], 'address of the outgoing interface')

        data = {**data, 'type': 'dnat', 'translated_address': self.web6.pk, 'translated_port': None, 'ipv4': True}
        response = self.client.post(self._get_list_url(), data, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_201_CREATED)
        self.assertEqual((response.data['ipv4'], response.data['ipv6']), (False, True))
        self.assertEqual(response.data['translation'], '2001:db8::10')
        rule = NatRule.objects.get(pk=response.data['id'])
        self.assertEqual((rule.ipv4, rule.ipv6, rule.translated_address), (False, True, self.web6))

    def test_type_selects_interface_field(self):
        self.add_permissions('netbox_firewall_manager.add_natrule', 'netbox_firewall_manager.change_natrule')
        data = {
            'policy': self.policy.pk, 'source_any': True, 'destination_any': True, 'service_any': True,
            'in_interface_objects': [self.wg0.pk],
        }
        response = self.client.post(self._get_list_url(), data, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
        self.assertIn('in_interface_interfaces', response.data)

        # DNAT has no outgoing interface: its values must be removed
        rule = NatRule.objects.get(name='Rule 1')
        url = self._get_detail_url(rule)
        patch = {'type': 'dnat', 'translated_address': self.web.pk}
        response = self.client.patch(url, patch, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
        response = self.client.patch(url, {**patch, 'out_interface_objects': []}, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_200_OK)
        self.assertEqual(values(rule), [])

    def test_compliance(self):
        self.add_permissions('netbox_firewall_manager.add_natrule')
        data = {
            'policy': self.policy.pk, 'type': 'dnat', 'translated_address': self.web.pk, 'translated_port': 8080,
            'source_any': True, 'destination_any': True, 'service_any': True,
        }
        response = self.client.post(self._get_list_url(), data, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
        self.assertIn('TCP or UDP', str(response.data['enabled']))
        response = self.client.post(self._get_list_url(), {**data, 'enabled': False}, format='json', **self.header)
        self.assertHttpStatus(response, status.HTTP_201_CREATED)

        response = self.client.post(
            self._get_list_url(), {**data, 'translated_address': None}, format='json', **self.header
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
        self.assertIn('translated_address', response.data)


class NatRuleValueAPITestCase(APITestCase, APIViewTestCases.APIViewTestCase):
    model = NatRuleValue
    graphql_base_name = 'nat_rule_value'
    brief_fields = ['display', 'field', 'id', 'rule', 'url']
    bulk_update_invalid_data = {
        'field': 'source',
    }
    user_permissions = (
        'netbox_firewall_manager.view_natrule',
        'netbox_firewall_manager.view_firewallobject',
        'netbox_firewall_manager.view_firewallgroup',
    )

    @classmethod
    def setUpTestData(cls):
        policy = make_nat_policy('Edge')
        hosts = [make_address(f'Host {i}', net(f'10.0.0.{i}/32')) for i in range(1, 6)]
        web = make_address('Web', net('10.0.1.10/32'))
        first = make_nat_rule(policy, name='First', values=[('destination', 'member_object', h) for h in hosts[:3]])
        second = make_nat_rule(policy, name='Second', type='dnat', translated_address=web, values=[
            ('destination', 'member_object', hosts[4]),
        ])
        cls.update_data = {'member_object': hosts[3].pk}
        cls.bulk_update_data = {'rule': second.pk}
        cls.create_data = [
            {'rule': first.pk, 'field': 'destination', 'member_object': hosts[3].pk},
            {'rule': second.pk, 'field': 'in_interface', 'member_object': make_interface('WireGuard', 'wg0').pk},
            {'rule': first.pk, 'field': 'out_interface', 'member_group': make_group('WAN', type='interface').pk},
        ]

    def test_interface_field_by_type(self):
        self.add_permissions('netbox_firewall_manager.add_natrulevalue')
        rule = NatRule.objects.get(name='First')
        response = self.client.post(
            self._get_list_url(),
            {'rule': rule.pk, 'field': 'in_interface', 'member_object': make_interface('LAN', 'eth1').pk},
            format='json', **self.header,
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)


class NatPolicyAssignmentAPITestCase(APITestCase, APIViewTestCases.APIViewTestCase):
    model = NatPolicyAssignment
    graphql_base_name = 'nat_policy_assignment'
    brief_fields = ['display', 'id', 'policy', 'target', 'target_group', 'url', 'weight']
    update_data = {
        'weight': 100,
    }
    bulk_update_data = {
        'weight': 2000,
    }
    bulk_update_invalid_data = {
        'weight': 0,
    }
    user_permissions = (
        'netbox_firewall_manager.view_natpolicy',
        'netbox_firewall_manager.view_firewallobject',
        'netbox_firewall_manager.view_firewallgroup',
    )

    @classmethod
    def setUpTestData(cls):
        policies = [make_nat_policy(f'Policy {i}') for i in range(1, 4)]
        targets = [make_target(f'Target {i}', address=f'192.0.2.{i}/32') for i in range(1, 4)]
        groups = [make_group(f'Group {i}', type='target') for i in range(1, 3)]
        assign_nat(policies[0], target=targets[0])
        assign_nat(policies[1], target=targets[1])
        assign_nat(policies[2], target_group=groups[0])
        cls.create_data = [
            {'policy': policies[0].pk, 'target': targets[1].pk, 'weight': 10},
            {'policy': policies[1].pk, 'target_group': groups[1].pk},
            {'policy': policies[2].pk, 'target': targets[2].pk, 'weight': 65535},
        ]

    def test_nftables_targets_only(self):
        self.add_permissions('netbox_firewall_manager.add_natpolicyassignment')
        policy = NatPolicy.objects.get(name='Policy 1')
        ufw = make_target('UFW', technology='ufw', address='192.0.2.9/32')
        response = self.client.post(
            self._get_list_url(), {'policy': policy.pk, 'target': ufw.pk}, format='json', **self.header
        )
        self.assertHttpStatus(response, status.HTTP_400_BAD_REQUEST)
        self.assertIn('nftables targets only', str(response.data['target']))
