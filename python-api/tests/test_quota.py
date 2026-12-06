from app.quota import ScanQuota


def test_quota_enforces_global_minute_and_daily_limits():
    quota = ScanQuota()
    assert quota.reserve(per_minute=1, per_day=10) is None
    assert quota.reserve(per_minute=1, per_day=10) == "rate_limited"

    daily = ScanQuota()
    assert daily.reserve(per_minute=10, per_day=1) is None
    assert daily.reserve(per_minute=10, per_day=1) == "daily_quota_exceeded"
