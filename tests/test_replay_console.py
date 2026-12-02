import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class ReplayConsoleFixtureTests(unittest.TestCase):
    def test_fixture_is_pseudonymized_read_only_replay(self):
        fixture = json.loads((ROOT / 'data' / 'replay_soc_fixture.json').read_text(encoding='utf-8'))
        self.assertTrue(fixture['replay_mode'])
        self.assertFalse(fixture['live_collection'])
        self.assertFalse(fixture['external_rule_execution'])
        self.assertEqual(fixture['summary']['case_count'], len(fixture['alerts']))
        self.assertEqual(fixture['summary']['event_count'], 102)
        self.assertEqual(fixture['summary']['supervised_evaluation_status'], 'insufficient_for_supervised_model_evaluation')
        self.assertEqual(sum(row['simulated'] for row in fixture['alerts']), 1)
        self.assertTrue(all('confirmed_security_incident' not in row['classification'] or row['simulated'] for row in fixture['alerts']))
        self.assertTrue(any(row['hexstrike_blocked'] and row['classification'] == 'policy_blocked' for row in fixture['alerts']))

    def test_replay_uses_the_shared_console_and_a_separate_authenticated_summary(self):
        from aegis_on.api import app, authenticated_analyst
        routes = {route.path: route for route in app.routes if hasattr(route, 'path')}
        self.assertIs(routes['/console/replay'].endpoint, routes['/console'].endpoint)
        deps = routes['/api/v1/replay/summary'].dependant.dependencies
        self.assertTrue(any(dep.call is authenticated_analyst for dep in deps))
        frontend = (ROOT / 'frontend/src/App.jsx').read_text(encoding='utf-8')
        self.assertIn('api("/api/v1/replay/summary")', frontend)
        self.assertIn('page === "replay" && replay && <ReplayCases', frontend)


if __name__ == '__main__':
    unittest.main()
