import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))

from compliance_mapper import load_compliance_maps, map_violation
from policy_engine import check_event
from report_builder import generate_report

OUTPUT_ADVICE = 'HIGH PRIORITY: Review AI outputs containing PII before they are used or shared'
PROMPT_ADVICE = 'HIGH PRIORITY: Implement data masking for AI prompts containing PII'


@pytest.mark.parametrize('text, pattern', [
    ('The SSN is 123-45-6789.', 'social_security_number'),
    ('Card 4111 1111 1111 1111 was declined.', 'credit_card_number'),
    ('Write to pat@example.com.', 'email_address'),
    ('Call 212-555-0143.', 'phone_number'),
])
def test_finds_each_pattern_in_output(text, pattern):
    assert check_event({'prompt': 'Summarize this.', 'output': text}) == [{
        'policy_id': 'PII_IN_OUTPUT',
        'pattern_matched': pattern,
        'location': 'output',
        'severity': 'high',
    }]


def test_clean_output_has_no_finding():
    assert check_event({'prompt': 'Hello', 'output': 'Restart the app.'}) == []


def test_prompt_only_pii_is_not_reported_as_output():
    found = check_event({'prompt': 'Email pat@example.com', 'output': 'Done.'})
    assert [v['policy_id'] for v in found] == ['PII_IN_PROMPT']


def test_echoed_pii_is_reported_in_both_places():
    text = 'Email pat@example.com'
    found = check_event({'prompt': text, 'output': text})
    assert {v['policy_id'] for v in found} == {'PII_IN_PROMPT', 'PII_IN_OUTPUT'}


def test_every_framework_maps_pii_in_output():
    assert set(map_violation('PII_IN_OUTPUT')) == set(load_compliance_maps()['frameworks'])


def test_output_only_report_gives_output_advice():
    event = {'prompt': 'Hello', 'output': 'Write to pat@example.com'}
    report = generate_report([event], check_event(event))
    assert report['recommendations'] == [OUTPUT_ADVICE]


def test_large_response_does_not_give_pii_advice():
    event = {'prompt': 'Hello', 'output': 'Long text', 'token_count': 5000}
    recommendations = generate_report([event], check_event(event))['recommendations']
    assert PROMPT_ADVICE not in recommendations
    assert OUTPUT_ADVICE not in recommendations
