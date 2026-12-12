from vi_agent.ratelimit import RateLimiter


def test_sliding_window():
    t = [0.0]; rl = RateLimiter(2, clock=lambda: t[0])
    assert rl.allow("a") and rl.allow("a") and not rl.allow("a") and rl.allow("b")
    t[0] = 60.1; assert rl.allow("a")
