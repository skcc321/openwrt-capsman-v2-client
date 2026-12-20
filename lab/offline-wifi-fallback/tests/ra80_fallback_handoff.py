"""Control specification for the offline fixture, not a router boot hook.

The backend supplies independently verified observations over the reserved
PHY set. Unknown ownership is never permission to start or stop an owner.
Return values describe one attempt; no automatic retry or journal replay.
"""


def _matches(candidate, expected):
    if type(candidate) is not type(expected):
        return False
    if isinstance(expected, tuple):
        return isinstance(candidate, tuple) and len(candidate) == len(expected) and all(
            _matches(value, reference) for value, reference in zip(candidate, expected)
        )
    return candidate == expected


def approved(candidate, expected, now, expires):
    """Match an already validated static approval at a trusted fixture time."""
    return (type(now) is int and type(expires) is int and 0 <= now < expires
            and candidate is not None and _matches(candidate, expected))


def boot(fixture):
    if not fixture.admission():
        return 'down'
    if fixture.state() != 'empty':
        return 'blocked'
    fixture.start_native()
    return 'native' if fixture.state() == 'native' else 'blocked'


def takeover(fixture):
    # Reachability or enrollment alone cannot satisfy manager_ready().
    if fixture.manager_ready() is not True:
        return 'frozen'
    if fixture.state() != 'native':
        return 'blocked'
    fixture.stop_native()
    if fixture.state() != 'empty':
        return 'blocked'
    if fixture.manager_ready() is True:
        fixture.start_cap_fresh()
        state = fixture.state()
        if state == 'cap-ready':
            return 'managed'
        if state == 'cap-partial':
            fixture.stop_cap()  # A verified partial owner, not a foreign one.
        if fixture.state() != 'empty':
            return 'blocked'
    result = boot(fixture)
    return 'rolled-back' if result == 'native' else result
