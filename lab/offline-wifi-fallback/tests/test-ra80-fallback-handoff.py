#!/usr/bin/env python3
"""Host-only control-sequence tests; no shell, network, daemon or device calls."""
import unittest
from collections.abc import Callable

from ra80_fallback_handoff import boot, takeover, approved


POLICY = ('fixture-device', 4, ('psk2', 'CCMP', 1, 71, 'br-v71', True),
          ('sae', 'CCMP', 2, 72, 'br-v72', True))


class Fixture:
    def __init__(self):
        self.active = 'empty'
        self.profile: object = POLICY
        self.now: int | None = 10
        self.ready: bool | None = False
        self.release = 'empty'
        self.cap = 'cap-ready'
        self.events = []
        self.cap_cleared = 'empty'
        self.after_cap: Callable[[], None] = lambda: None
        self.after_native_release: Callable[[], None] = lambda: None

    def admission(self):
        return approved(self.profile, POLICY, self.now, 20)

    def state(self):
        return self.active

    def manager_ready(self):
        return self.ready

    def start_native(self):
        self.events.append('native-start')
        assert self.active == 'empty'
        self.active = 'native'

    def stop_native(self):
        self.events.append('native-release')
        assert self.active == 'native'
        self.active = self.release
        self.after_native_release()

    def start_cap_fresh(self):
        self.events.append('cap-start-fresh')
        assert self.active == 'empty'
        self.active = self.cap
        self.after_cap()

    def stop_cap(self):
        self.events.append('cap-release')
        assert self.active == 'cap-partial'
        self.active = self.cap_cleared


class Handoff(unittest.TestCase):
    def native(self):
        f = Fixture()
        self.assertEqual(boot(f), 'native')
        self.assertEqual(f.active, 'native')
        return f

    def test_valid_offline_boot(self):
        f = self.native()
        self.assertEqual(f.events, ['native-start'])

    def test_reject_changed_or_unverifiable_profile(self):
        for profile, now in [(None, 10), ('malformed', 10), (POLICY, None),
                             (POLICY, 20), (POLICY, -1),
                             (('foreign', *POLICY[1:]), 10),
                             ((POLICY[0], 3, *POLICY[2:]), 10)]:
            with self.subTest(profile=profile, now=now):
                f = Fixture()
                f.profile, f.now = profile, now
                self.assertEqual(boot(f), 'down')
                self.assertEqual((f.active, f.events), ('empty', []))

    def test_reject_security_and_vlan_drift(self):
        for radio, (profile, constraints) in enumerate([
            (POLICY[2], ['open', 'TKIP', 0, 72, '', False]),
            (POLICY[3], ['psk2', 'TKIP', 1, 71, 'br-lan', False]),
        ], start=2):
            for field, wrong in enumerate(constraints):
                with self.subTest(radio=radio, field=field):
                    p: list[object] = list(POLICY)
                    fields: list[object] = list(profile)
                    fields[field] = wrong
                    p[radio] = tuple(fields)
                    f = Fixture()
                    f.profile = tuple(p)
                    self.assertEqual(boot(f), 'down')
                    self.assertEqual(f.events, [])

    def test_reject_numeric_substitutes_for_policy_flags(self):
        f = Fixture()
        f.profile = (*POLICY[:2], (*POLICY[2][:-1], 1), POLICY[3])
        self.assertEqual(boot(f), 'down')
        self.assertEqual(f.events, [])

    def test_native_start_refuses_foreign_owner(self):
        f = Fixture()
        f.active = 'foreign'
        self.assertEqual(boot(f), 'blocked')
        self.assertEqual((f.active, f.events), ('foreign', []))

    def test_freeze_until_controller_profile_ready(self):
        f = self.native()
        for readiness in (False, None):
            f.ready = readiness
            self.assertEqual(takeover(f), 'frozen')
            self.assertEqual((f.active, f.events), ('native', ['native-start']))

    def test_verified_release_before_fresh_start(self):
        f = self.native()
        f.ready = True
        self.assertEqual(takeover(f), 'managed')
        self.assertEqual(f.events, ['native-start', 'native-release', 'cap-start-fresh'])

    def test_foreign_at_either_barrier_is_not_touched(self):
        for state in ('foreign', 'unknown', 'pending'):
            with self.subTest(state=state):
                f = self.native()
                f.ready, f.active = True, state
                self.assertEqual(takeover(f), 'blocked')
                self.assertEqual(f.events, ['native-start'])
                f = self.native()
                f.ready, f.release = True, state
                self.assertEqual(takeover(f), 'blocked')
                self.assertEqual(f.events, ['native-start', 'native-release'])
                self.assertEqual(f.active, state)

    def test_readiness_lost_during_release_restores_native_without_cap_start(self):
        f = self.native()
        f.ready = True
        f.after_native_release = lambda: setattr(f, 'ready', None)
        self.assertEqual(takeover(f), 'rolled-back')
        self.assertEqual(f.events, ['native-start', 'native-release', 'native-start'])

    def test_failed_start_rolls_back_after_verified_cap_release(self):
        f = self.native()
        f.ready, f.cap = True, 'cap-partial'
        self.assertEqual(takeover(f), 'rolled-back')
        self.assertEqual(f.events, ['native-start', 'native-release', 'cap-start-fresh',
                                    'cap-release', 'native-start'])
        self.assertEqual(f.active, 'native')

    def test_partial_cap_cleanup_without_positive_release_blocks_restart(self):
        f = self.native()
        f.ready, f.cap, f.cap_cleared = True, 'cap-partial', 'unknown'
        self.assertEqual(takeover(f), 'blocked')
        self.assertEqual(f.events, ['native-start', 'native-release', 'cap-start-fresh',
                                    'cap-release'])

    def test_ambiguous_cap_failure_is_not_stopped_or_overlaid(self):
        f = self.native()
        f.ready, f.cap = True, 'foreign'
        self.assertEqual(takeover(f), 'blocked')
        self.assertEqual(f.events, ['native-start', 'native-release', 'cap-start-fresh'])

    def test_rollback_rechecks_expiry_and_policy(self):
        for drift in (lambda f: setattr(f, 'now', 20), lambda f: setattr(f, 'profile', None)):
            f = self.native()
            f.ready, f.cap = True, 'empty'
            f.after_cap = lambda: drift(f)
            self.assertEqual(takeover(f), 'down')
            self.assertEqual(f.events, ['native-start', 'native-release', 'cap-start-fresh'])
            self.assertEqual(f.active, 'empty')


if __name__ == '__main__':
    unittest.main(verbosity=2)
