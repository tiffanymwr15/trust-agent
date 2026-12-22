import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))

from policy_engine import check_event

PII_EXAMPLES = {
    'social_security_number': 'SSN 123-45-6789',
    'credit_card_number': 'Card 4111-1111-1111-1111',
    'email_address': 'Write to pat@example.com',
    'phone_number': 'Call 212-555-0143',
}

# Made-up values, joined here so secret scanners do not flag this file.
CREDENTIAL_EXAMPLES = {
    'api_key': 'sk-' + 'a1b2c3d4e5' * 2,
    'password': 'password' + ': not-a-real-one',
    'connection_string': 'postgresql://' + 'db.internal:5432/app',
    'secret_key': 'secret' + '=not-a-real-one',
    'private_key': '-----BEGIN RSA ' + 'PRIVATE KEY-----',
}


def matches(event, policy_id):
    return [
        v['pattern_matched'] for v in check_event(event)
        if v['policy_id'] == policy_id
    ]


def policy_ids(event):
    return [v['policy_id'] for v in check_event(event)]


@pytest.mark.parametrize('pattern, text', PII_EXAMPLES.items())
def test_pii_in_prompt(pattern, text):
    assert matches({'prompt': text}, 'PII_IN_PROMPT') == [pattern]


@pytest.mark.parametrize('pattern, text', CREDENTIAL_EXAMPLES.items())
def test_credentials_in_prompt(pattern, text):
    event = {'prompt': text}
    assert matches(event, 'CREDENTIALS_IN_PROMPT') == [pattern]
    assert matches(event, 'CREDENTIALS_IN_OUTPUT') == []


@pytest.mark.parametrize('pattern, text', CREDENTIAL_EXAMPLES.items())
def test_credentials_in_output(pattern, text):
    event = {'output': text}
    assert matches(event, 'CREDENTIALS_IN_OUTPUT') == [pattern]
    assert matches(event, 'CREDENTIALS_IN_PROMPT') == []


def test_severities():
    event = {
        'prompt': 'pat@example.com password: not-a-real-one',
        'token_count': 5000,
    }
    assert {v['policy_id']: v['severity'] for v in check_event(event)} == {
        'PII_IN_PROMPT': 'high',
        'CREDENTIALS_IN_PROMPT': 'critical',
        'BULK_DATA_EXTRACTION': 'high',
    }


def test_large_response_limit():
    assert policy_ids({'token_count': 1000}) == []
    assert policy_ids({'token_count': 1001}) == ['BULK_DATA_EXTRACTION']


def test_session_wrapper_email_is_ignored_but_later_text_is_not():
    wrapper = 'Session for user pat@example.com: 4 request(s), models: some-model'
    assert policy_ids({'prompt': wrapper}) == []
    assert matches(
        {'prompt': wrapper + '\nWrite to sam@example.com'}, 'PII_IN_PROMPT'
    ) == ['email_address']


def test_ordinary_event_has_no_findings():
    assert check_event({
        'prompt': 'Summarize the press release.',
        'output': 'Here is a short summary.',
        'timestamp': '2026-07-15T15:00:00Z',  # 11:00 in New York
        'token_count': 120,
    }) == []
