import json
import unittest
from unittest.mock import Mock, patch
from scripts import regulatory_monitor as monitor
from scripts import regulatory_text as texts

def snapshot(sections, version="v1"):
    return {"version": version, "url": "https://example.com", "sections": sections}

class RegulatoryTextTests(unittest.TestCase):
    def test_extracts_articles_and_annex_ignoring_change_markers(self):
        def html(marker):
            return f'''<html><title>02022L2555</title><div class="eli-subdivision" id="art_1">
                 <p>Articolo 1</p><p class="modref">{marker}</p>
                 <p>  Testo   dell'articolo. </p></div>
                 <div class="eli-subdivision" id="art_2"><p>Articolo 2. Termine.</p></div>
                 <div id="anx_I"><p>Allegato I. Requisiti.</p></div></html>'''.encode()
        first = texts.parse_eurlex(html("▼C1"), "02022L2555-20221227", minimum=2)
        second = texts.parse_eurlex(html("▼M2"), "02022L2555-20221227", minimum=2)
        self.assertEqual(first, second)
        self.assertEqual(first["Articolo 1"], "Articolo 1 Testo dell'articolo.")
        self.assertIn("Allegato I", first)
        with self.assertRaises(ValueError):
            texts.parse_eurlex(html("▼C1"), "02022L2555-20221227", minimum=3)

    def test_select_latest_consolidation(self):
        metadata = ["consolidated | 02022L2555-20221227", "consolidated | 02022L2555-20261201"]
        fetch = Mock(return_value=b"html")
        with patch.object(texts, "parse_eurlex", return_value={"Articolo 1": "text"}):
            result = texts.eu_text("32022L2555", metadata, fetch)
        self.assertEqual(result["version"], "02022L2555-20261201")
        self.assertIn("02022L2555-20261201", fetch.call_args.args[0])

    def test_akn_article_numbers_and_embedded_quotes(self):
        raw = b'''<akomaNtoso xmlns="http://docs.oasis-open.org/legaldocml/ns/akn/3.0">
         <act><meta><identification><FRBRWork><FRBRthis value="/akn/it/act/2024-09-04/138"/></FRBRWork></identification></meta>
         <body><chapter><article><num>Art. 1.</num><heading>Oggetto</heading><paragraph><content><p>Testo precedente.</p></content></paragraph>
         <quotedStructure><article><num>Art. 9.</num><p>Citazione interna.</p></article></quotedStructure></article>
         <article><num>Art. 2-bis.</num><p>Testo aggiunto.</p></article></chapter></body></act></akomaNtoso>'''
        parsed = texts.parse_akn(raw, minimum=2)
        self.assertEqual(set(parsed), {"Articolo 1", "Articolo 2-bis"})
        self.assertIn("Testo precedente", parsed["Articolo 1"])

    def test_diff_lists_only_affected_sections(self):
        old = snapshot({"Articolo 1": "Notifica entro 24 ore.", "Articolo 2": "Invariato.",
                        "Articolo 10": "Rimosso."})
        new = snapshot({"Articolo 1": "Notifica entro 48 ore.", "Articolo 2": "Invariato.",
                        "Articolo 3": "Nuovo."}, "v2")
        body = texts.render_changes(old, new)
        self.assertIn("Articolo 1: modificato", body)
        self.assertIn("Articolo 3: aggiunto", body)
        self.assertIn("Articolo 10: rimosso", body)
        self.assertNotIn("Articolo 2", body)
        self.assertIn("Notifica entro 24 ore", body)
        self.assertIn("Notifica entro 48 ore", body)

    @patch.object(monitor, "notify")
    def test_initialization_and_no_download_without_change(self, notify):
        loader = Mock(return_value=snapshot({"Articolo 1": "Prima"}))
        state = {}
        monitor.reconcile_document("key", "title", "url", ["a"], state, set(), loader)
        monitor.reconcile_document("key", "title", "url", ["a"], state, set(), loader)
        loader.assert_called_once()
        notify.assert_not_called()
        loader.return_value = snapshot({"Articolo 1": "Dopo"}, "v2")
        monitor.reconcile_document("key", "title", "url", ["b"], state, set(), loader)
        self.assertIn("Articolo 1: modificato", notify.call_args.kwargs["details"])
        self.assertEqual(loader.call_count, 2)

    @patch.object(monitor, "notify")
    def test_download_failure_preserves_both_baselines(self, notify):
        state = {"key": ["a"], "document_texts": {"key": snapshot({"Articolo 1": "Prima"})}}
        loader = Mock(side_effect=ValueError("incomplete document"))
        with self.assertRaises(ValueError):
            monitor.reconcile_document("key", "title", "url", ["b"], state, set(), loader)
        self.assertEqual(state["key"], ["a"])
        self.assertEqual(state["document_texts"]["key"]["sections"], {"Articolo 1": "Prima"})
        notify.assert_not_called()

    @patch.object(monitor, "notify")
    def test_metadata_change_only_reports_no_text_change(self, notify):
        same = snapshot({"Articolo 1": "Invariato"})
        state = {"key": ["a"], "document_texts": {"key": same}}
        monitor.reconcile_document("key", "title", "url", ["b"], state, set(), lambda: same)
        self.assertIn("Nessuna variazione", notify.call_args.kwargs["details"])

    @patch.object(monitor, "notify")
    def test_related_act_does_not_download_text(self, notify):
        old = ["consolidated | 02022L2555-20221227"]
        new = old + ["incoming:resource_legal_based_on_resource_legal | 32026R0001"]
        state = {"key": old, "document_texts": {"key": snapshot({"Articolo 1": "Prima"})}}
        loader = Mock()
        monitor.reconcile_document("key", "title", "url", new, state, set(), loader, monitor.eu_text_signal)
        loader.assert_not_called()
        self.assertIn("Non eseguito", notify.call_args.kwargs["details"])
        self.assertEqual(state["key"], new)

    def test_existing_repository_documents(self):
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        cases = [
            ("sources/nis2/EU-2022-2555-IT.html", "02022L2555-20221227", 46, 3),
            ("sources/cra/EU-2024-2847-consolidated-2024-11-20-IT.html", "02024R2847-20241120", 71, 8),
            ("sources/machinery/EU-2023-1230-consolidated-2026-07-27-IT.html", "02023R1230-20260727", 59, 12),
        ]
        for path, version, articles, annexes in cases:
            with self.subTest(path=path):
                data = texts.parse_eurlex((root / path).read_bytes(), version)
                self.assertEqual(sum(key.startswith("Articolo ") for key in data), articles)
                self.assertEqual(sum(key.startswith("Allegato ") for key in data), annexes)

if __name__ == "__main__":
    unittest.main()
