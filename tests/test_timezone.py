import os
import sys
from zoneinfo import ZoneInfoNotFoundError

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))

import policy_engine


def off_hours(timestamp):
    violations = policy_engine.check_event({'timestamp': timestamp})
    return [v for v in violations if v['policy_id'] == 'OFF_HOURS_USAGE']


@pytest.fixture
def new_york_hours(monkeypatch):
    monkeypatch.setattr(
        policy_engine, '_business_hours', lambda: (8, 18, 'America/New_York')
    )


@pytest.mark.parametrize('timestamp, expected', [
    ('2026-01-15T14:00:00Z', (9, 'EST')),
    ('2026-07-15T14:00:00Z', (10, 'EDT')),
])
def test_converts_utc_to_new_york(timestamp, expected):
    assert policy_engine._local_hour(timestamp, 'America/New_York') == expected


def test_off_hours_uses_new_york_time(new_york_hours):
    assert off_hours('2026-07-15T21:00:00Z') == []  # 17:00 EDT, 21:00 UTC
    assert len(off_hours('2026-07-15T09:00:00Z')) == 1  # 05:00 EDT, 09:00 UTC


def test_unknown_time_zone_raises():
    with pytest.raises(ValueError, match="'Not/AZone' could not be loaded"):
        policy_engine._local_hour('2026-07-15T14:00:00Z', 'Not/AZone')


def test_missing_tzdata_stops_the_check(monkeypatch, new_york_hours):
    def no_tzdata(name):
        raise ZoneInfoNotFoundError(name)

    monkeypatch.setattr(policy_engine, 'ZoneInfo', no_tzdata)
    with pytest.raises(ValueError, match='install tzdata'):
        off_hours('2026-07-15T14:00:00Z')


def test_blank_time_zone_means_utc(monkeypatch):
    monkeypatch.setattr(
        policy_engine, 'load_policies',
        lambda: {'business_hours': {'timezone': None}},
    )
    assert policy_engine._business_hours() == (8, 18, 'UTC')


def test_placeholder_date_does_not_crash():
    result = policy_engine._local_hour('0001-01-01T00:00:00Z', 'America/New_York')
    assert result == (0, 'UTC')
