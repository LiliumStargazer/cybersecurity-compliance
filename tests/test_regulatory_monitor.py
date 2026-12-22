import json
import unittest
from unittest.mock import patch
from scripts import regulatory_monitor as monitor

class MonitorTests(unittest.TestCase):
    def test_cellar_normalizes_and_validates(self):
        def row(relation, value):
            return {"relation": {"value": relation}, "id": {"value": value}}
        doc = row("document", "32022L2555")
        amendment = row("incoming:amends", "32026L0001")
        raw = json.dumps({"results": {"bindings": [amendment, doc, amendment]}})
        self.assertEqual(monitor.parse_cellar(raw, "32022L2555"), [
            "document | 32022L2555", "incoming:amends | 32026L0001"])
        with self.assertRaises(ValueError):
            monitor.parse_cellar(raw, "32024R2847")

    def test_acn_ignores_scripts_and_rejects_empty_page(self):
        text = "NIS2 misure di sicurezza e incidenti. " * 20
        first = f"<html><main>{text}</main><script>1</script></html>".encode()
        second = f"<html><main>{text}</main><script>2</script></html>".encode()
        self.assertEqual(monitor.parse_acn(first), monitor.parse_acn(second))
        self.assertNotEqual(monitor.parse_acn(first), monitor.parse_acn(second.replace(b"incidenti", b"notifiche")))
        with self.assertRaises(ValueError):
            monitor.parse_acn(b"<html><body>Access denied</body></html>")

    @patch.object(monitor, "notify")
    def test_baseline_and_changes(self, notify):
        state = {}
        monitor.reconcile("nis2", "title", "url", ["a"], state, set())
        monitor.reconcile("nis2", "title", "url", ["a"], state, set())
        notify.assert_not_called()
        monitor.reconcile("nis2", "title", "url", ["b"], state, set())
        notify.assert_called_once()
        self.assertEqual(state["nis2"], ["b"])

    @patch.object(monitor, "notify", side_effect=RuntimeError("issue failure"))
    def test_failed_issue_preserves_baseline(self, notify):
        state = {"nis2": ["a"]}
        with self.assertRaises(RuntimeError):
            monitor.reconcile("nis2", "title", "url", ["b"], state, set())
        self.assertEqual(state["nis2"], ["a"])

    @patch.object(monitor, "gh")
    def test_existing_marker_prevents_duplicate(self, gh):
        marker = monitor.digest(["source", ["before"], ["after"]])
        monitor.notify("source", "title", "https://example.com", ["before"], ["after"], {marker})
        gh.assert_not_called()

    @patch.object(monitor, "fetch")
    def test_normattiva_filters_only_decree(self, fetch):
        fetch.return_value = json.dumps({"listaAtti": [
            {"codiceRedazionale": "24G00155", "dataUltimaModifica": "2026-01-01", "ultimiAttiModificanti": "26G00001"},
            {"codiceRedazionale": "other", "dataUltimaModifica": "2026-01-02"},
        ]}).encode()
        start = monitor.dt.datetime(2026, 1, 1, tzinfo=monitor.dt.timezone.utc)
        self.assertEqual(monitor.normattiva(start, start + monitor.dt.timedelta(days=1)), ["2026-01-01 | 26G00001"])

if __name__ == "__main__":
    unittest.main()
