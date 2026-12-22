"""
Compliance of groups (and later policies) with firewall technologies.

A group is compliant with a technology when the firewall can express its
content. The criteria are shown as tooltips in the web interface.
"""

from django.utils.translation import gettext_lazy as _

from .choices import GroupTypeChoices, TechnologyChoices

__all__ = (
    'COMPLIANCE_CRITERIA',
    'COMPLIANCE_FIELDS',
    'NAT_COMPLIANCE_CRITERIA',
    'POLICY_COMPLIANCE_CRITERIA',
    'UFW_IP_PROTOCOLS',
    'compliance_rows',
    'policy_compliance_rows',
)

# Model field of FirewallGroup that stores the compliance with a technology
COMPLIANCE_FIELDS = {
    TechnologyChoices.TECHNOLOGY_UFW: 'compliant_ufw',
    TechnologyChoices.TECHNOLOGY_NFTABLES: 'compliant_nftables',
}

# IP protocols (other than TCP and UDP) that UFW accepts as `proto`
UFW_IP_PROTOCOLS = {
    2: 'IGMP',
    41: 'IPv6',
    47: 'GRE',
    50: 'ESP',
    51: 'AH',
}

COMPLIANCE_CRITERIA = {
    TechnologyChoices.TECHNOLOGY_UFW: {
        GroupTypeChoices.TYPE_ADDRESS: _(
            'Compliant when the group and its nested groups contain no wildcard addresses, '
            'no address ranges and no excluded members (except).'
        ),
        GroupTypeChoices.TYPE_SERVICE: _(
            'Compliant when the group and its nested groups contain only TCP, UDP and TCP/UDP '
            'services and the IP protocols ESP, AH, GRE, IGMP and IPv6. UFW cannot filter ICMP.'
        ),
        GroupTypeChoices.TYPE_TARGET: _(
            'Compliant when all targets of the group and its nested groups use UFW.'
        ),
        GroupTypeChoices.TYPE_INTERFACE: _(
            'Always compliant: UFW takes one interface per rule, so a rule with this group is installed as '
            'one rule per interface.'
        ),
    },
    TechnologyChoices.TECHNOLOGY_NFTABLES: {
        GroupTypeChoices.TYPE_ADDRESS: _(
            'Always compliant: nftables supports hosts, networks, ranges, wildcard masks and '
            'excluded members.'
        ),
        GroupTypeChoices.TYPE_SERVICE: _(
            'Always compliant: nftables supports TCP and UDP ports, ICMP and ICMPv6 types and codes, '
            'and all IP protocols.'
        ),
        GroupTypeChoices.TYPE_TARGET: _(
            'Compliant when all targets of the group and its nested groups use nftables.'
        ),
        GroupTypeChoices.TYPE_INTERFACE: _(
            'Always compliant: nftables matches a set of interface names.'
        ),
    },
}


def compliance_rows(group):
    """
    One row per technology for the compliance panel of a group: label,
    compliant (bool) and the criteria.
    """
    return [
        {
            'technology': value,
            'label': label,
            'compliant': getattr(group, COMPLIANCE_FIELDS[value]),
            'criteria': COMPLIANCE_CRITERIA[value].get(group.type, ''),
        }
        for value, label in TechnologyChoices
    ]


POLICY_COMPLIANCE_CRITERIA = {
    TechnologyChoices.TECHNOLOGY_UFW: _(
        'Compliant when the enabled rules use no wildcard addresses, no address ranges, no excluded members '
        '(except), no ICMP and no IP protocols other than ESP, AH, GRE, IGMP and IPv6.'
    ),
    TechnologyChoices.TECHNOLOGY_NFTABLES: _(
        'Always compliant: nftables can express every rule.'
    ),
}

NAT_COMPLIANCE_CRITERIA = {
    TechnologyChoices.TECHNOLOGY_NFTABLES: _(
        'Compliant when the enabled NAT rules that translate the port have a service of TCP or UDP ports only, '
        'and the translated address of SNAT and DNAT rules has an IP address. NAT policies are installed on '
        'nftables targets only.'
    ),
}


def policy_compliance_rows(obj):
    """
    One row per technology for the compliance panel of a policy or rule (or
    a NAT policy or NAT rule: nftables only): label, compliant (bool), the
    criteria and whether the policy is written for the technology
    (required).
    """
    technologies = obj.technologies if hasattr(obj, 'technologies') else obj.policy.technologies
    criteria = NAT_COMPLIANCE_CRITERIA if getattr(obj, 'is_nat', False) else POLICY_COMPLIANCE_CRITERIA
    labels = dict(TechnologyChoices)
    return [
        {
            'technology': value,
            'label': labels[value],
            'compliant': obj.is_compliant_with(value),
            'criteria': criteria.get(value, ''),
            'required': value in (technologies or ()),
        }
        for value in obj.COMPLIANCE_TECHNOLOGIES
    ]
