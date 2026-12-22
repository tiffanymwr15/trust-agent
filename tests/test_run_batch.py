import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tools'))

import run_batch

SAMPLE = os.path.join(ROOT, 'sample_data', 'events.json')


@pytest.fixture
def in_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # reports/ is written to the current folder
    return tmp_path


def test_sample_batch(in_tmp):
    report = run_batch.run(SAMPLE)
    summary = report['summary']
    assert summary['total_events_analyzed'] == 5
    assert summary['total_violations'] == 8
    assert summary['severity_breakdown'] == {
        'critical': 2, 'high': 2, 'medium': 0, 'low': 4, 'info': 0,
    }
    assert summary['top_violations'] == {
        'OFF_HOURS_USAGE': 4,
        'CREDENTIALS_IN_PROMPT': 2,
        'PII_IN_PROMPT': 1,
        'BULK_DATA_EXTRACTION': 1,
    }
    assert [f['event_id'] for f in report['critical_findings']] == ['evt-001', 'evt-005']
    assert [f['event_id'] for f in report['high_findings']] == ['evt-002', 'evt-004']
    assert all(f['compliance'] for f in report['critical_findings'])


def test_report_is_saved(in_tmp):
    report = run_batch.run(SAMPLE, 'monthly')
    saved = list((in_tmp / 'reports').glob('monthly_*.json'))
    assert len(saved) == 1
    assert json.loads(saved[0].read_text()) == report


def test_batch_with_no_findings(in_tmp, capsys):
    path = in_tmp / 'events.json'
    path.write_text(json.dumps([
        {'event_id': 'ok-1', 'prompt': 'Hello', 'output': 'Hi', 'token_count': 5},
    ]))
    report = run_batch.run(str(path))
    assert report['summary']['total_violations'] == 0
    assert report['recommendations'] == []
    assert 'no violations' in capsys.readouterr().out
