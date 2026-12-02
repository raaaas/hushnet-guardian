"""Startup channel handling: a persisted channel is a hint, not a hard pin."""
from hushnet.config import Settings, demote_persisted_channel


def test_persisted_channel_is_demoted_to_hint():
    s = Settings(channel=6)
    demote_persisted_channel(s)
    assert s.channel == 0
    assert s.extra["persisted_channel_hint"] == 6


def test_explicit_channel_is_not_demoted():
    s = Settings(channel=10, extra={"channel_explicit": True})
    demote_persisted_channel(s)
    assert s.channel == 10
    assert "persisted_channel_hint" not in s.extra


def test_hop_is_not_demoted():
    s = Settings(channel=0, hop=True)
    demote_persisted_channel(s)
    assert s.channel == 0
    assert "persisted_channel_hint" not in s.extra


def test_no_channel_is_untouched():
    s = Settings(channel=0)
    demote_persisted_channel(s)
    assert s.channel == 0
    assert "persisted_channel_hint" not in s.extra
