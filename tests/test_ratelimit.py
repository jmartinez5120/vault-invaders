from vi_agent.ratelimit import RateLimiter


def test_sliding_window():
    t = [0.0]; rl = RateLimiter(2, clock=lambda: t[0])
    assert rl.allow("a") and rl.allow("a") and not rl.allow("a") and rl.allow("b")
    t[0] = 60.1; assert rl.allow("a")


def test_zero_means_unlimited():
    rl = RateLimiter(0, clock=lambda: 0.0)
    assert all(rl.allow("a") for _ in range(1000))


def test_limit_can_change_on_a_live_limiter():
    t = [0.0]; rl = RateLimiter(1, clock=lambda: t[0])
    assert rl.allow("a") and not rl.allow("a")
    rl.limit = 3
    assert rl.allow("a") and rl.allow("a") and not rl.allow("a")
    rl.limit = 0
    assert rl.allow("a")
