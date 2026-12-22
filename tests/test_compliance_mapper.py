import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))

from compliance_mapper import enrich_violations, load_compliance_maps, map_violation
from policy_engine import load_policies

FRAMEWORKS = load_compliance_maps()['frameworks']
POLICY_IDS = set(load_policies()['policies'])


def test_expected_references():
    result = map_violation('PII_IN_PROMPT')
    assert result['gdpr']['framework_name'] == 'GDPR'
    assert result['gdpr']['references'] == [
        'Art. 5 (data minimisation)', 'Art. 32 (security of processing)',
    ]
    assert result['soc2']['references'] == ['CC6.1', 'CC6.7']
    assert result['iso27001']['references'] == ['A.8.2.3', 'A.13.2.1']
    assert result['nist_ai_rmf']['references'] == ['GOVERN-1.1', 'MAP-4.1']


def test_off_hours_use_has_no_gdpr_mapping():
    result = map_violation('OFF_HOURS_USAGE')
    assert 'gdpr' not in result
    assert result['soc2']['references'] == ['CC7.2']


@pytest.mark.parametrize('policy_id', sorted(POLICY_IDS))
def test_every_policy_maps_to_something(policy_id):
    result = map_violation(policy_id)
    assert result
    for details in result.values():
        assert details['references']
        assert details['description']


@pytest.mark.parametrize('framework', sorted(FRAMEWORKS))
def test_mappings_only_use_known_policy_ids(framework):
    assert set(FRAMEWORKS[framework]['mappings']) <= POLICY_IDS


def test_unmapped_finding_is_kept():
    finding = {'policy_id': 'NOT_A_POLICY', 'severity': 'low'}
    assert enrich_violations([finding]) == [{**finding, 'compliance': {}}]
