import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tools'))

import run_batch
from compliance_mapper import load_compliance_maps, map_violation
from policy_engine import load_policies

POLICY_IDS = sorted(load_policies()['policies'])

# Annex A control IDs this project uses.
KNOWN_CONTROLS = {'A.6.2.6', 'A.9.2'}


def test_every_policy_has_an_iso42001_mapping():
    mappings = load_compliance_maps()['frameworks']['iso42001']['mappings']
    assert sorted(mappings) == POLICY_IDS


@pytest.mark.parametrize('policy_id', POLICY_IDS)
def test_mapper_returns_iso42001(policy_id):
    result = map_violation(policy_id)['iso42001']
    assert result['framework_name'] == 'ISO/IEC 42001:2023'
    assert 'A.6.2.6' in result['references']
    assert set(result['references']) <= KNOWN_CONTROLS
    assert result['description']


def test_saved_report_carries_iso42001(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    run_batch.run(os.path.join(ROOT, 'sample_data', 'events.json'))
    saved = json.loads(next((tmp_path / 'reports').glob('*.json')).read_text())
    findings = saved['critical_findings'] + saved['high_findings']
    assert findings
    assert all('iso42001' in f['compliance'] for f in findings)
