import unittest
import os
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import Config
from database.db import init_db
from database.repositories import get_security_entity_context, insert_security_events_batch
from modules.chatbot.explainer import answer_query, extract_security_entity
from routes.chatbot_routes import chatbot_bp
from flask import Flask

class TestChatbot(unittest.TestCase):

    def test_chatbot_url_query(self):
        res = answer_query("Explain URL analyzer rules")
        self.assertIn("URL", res["title"])
        self.assertIn("URL-001", res["answer"])
        self.assertTrue(len(res["suggestions"]) >= 1)

    def test_chatbot_detection_query(self):
        res = answer_query("What is brute force vs password spraying?")
        self.assertIn("Brute Force", res["answer"])
        self.assertIn("DET-001", res["answer"])

    def test_chatbot_hash_chain_query(self):
        res = answer_query("How does the SHA-256 hash chain work?")
        self.assertIn("Hash", res["title"])
        self.assertIn("SHA-256", res["answer"])

    def test_chatbot_viva_query(self):
        res = answer_query("viva exam questions")
        self.assertIn("Viva", res["title"])
        self.assertIn("Why SQLite", res["answer"])

    def test_chatbot_empty_fallback(self):
        res = answer_query("")
        self.assertIn("Login Twin", res["title"])

    def test_chatbot_live_status_uses_current_metrics(self):
        metrics = {
            "total_events": 12,
            "active_alerts": 2,
            "critical_alerts": 1,
            "total_url_scans": 4,
            "suspicious_urls": 1,
            "completed_quizzes": 3,
            "recent_alerts": [{
                "severity": "Critical",
                "title": "<script>alert(1)</script>",
                "status": "New",
                "event_count": 5,
            }],
        }
        app = Flask(__name__)
        app.register_blueprint(chatbot_bp)

        with patch("routes.chatbot_routes.get_dashboard_metrics", return_value=metrics):
            response = app.test_client().post(
                "/api/chatbot/ask",
                json={"query": "Show current SOC status and active alerts"},
            )

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["title"], "Live SOC Status")
        self.assertIn("Security events recorded: **12**", payload["answer"])
        self.assertIn("<script>alert(1)</script>", payload["answer"])
        self.assertEqual(payload["badge"], "Live Platform Data")

    def test_regular_topic_query_does_not_load_live_metrics(self):
        app = Flask(__name__)
        app.register_blueprint(chatbot_bp)

        with patch("routes.chatbot_routes.get_dashboard_metrics") as metrics:
            response = app.test_client().post(
                "/api/chatbot/ask",
                json={"query": "Explain the URL analyzer rules"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn("URL", response.get_json()["title"])
        metrics.assert_not_called()

    def test_incident_lifecycle_status_question_keeps_feature_explanation(self):
        response = answer_query("Explain the incident status lifecycle")

        self.assertIn("Incident", response["title"])
        self.assertIn("Strict State Machine", response["answer"])

    def test_general_cybersecurity_queries_use_matching_knowledge(self):
        cases = [
            ("What is 2FA?", "Multi-Factor Authentication"),
            ("How do I protect my files from ransomware?", "Malware and Ransomware"),
            ("I clicked a phishing link, what should I do?", "Suspected Security Incident"),
            ("What is a SIEM?", "SIEM"),
            ("What is authentication versus authorization?", "Authentication vs."),
            ("Explain CVE and CVSS", "CVE, CVSS"),
            ("What is the CIA triad?", "CIA Triad"),
            ("What does phishing mean?", "Phishing"),
        ]

        for query, expected_title in cases:
            with self.subTest(query=query):
                response = answer_query(query)
                self.assertIn(expected_title, response["title"])
                self.assertNotEqual(response["badge"], "Need more context")

    def test_platform_questions_still_get_platform_explanations(self):
        response = answer_query("How does Login Twin's Phishing Lab work?")

        self.assertIn("Phishing", response["title"])
        self.assertIn("Module 2", response["answer"])

    def test_unknown_nonempty_query_asks_for_context(self):
        response = answer_query("How do I organize my desk?")

        self.assertEqual(response["badge"], "Need more context")
        self.assertIn("couldn't find a confident match", response["answer"])

    def test_chatbot_analyzes_an_ip_against_stored_events(self):
        context = {
            "event_count": 2,
            "first_seen": "2026-12-01T10:00:00+00:00",
            "last_seen": "2026-12-01T10:04:00+00:00",
            "event_breakdown": [{"event_type": "login", "outcome": "failure", "count": 2}],
            "related_alerts": [{"rule_code": "DET-001", "severity": "High", "status": "New"}],
            "recent_events": [],
        }
        app = Flask(__name__)
        app.register_blueprint(chatbot_bp)

        with patch("routes.chatbot_routes.get_security_entity_context", return_value=context) as lookup:
            with patch("routes.chatbot_routes.get_dashboard_metrics") as metrics:
                response = app.test_client().post(
                    "/api/chatbot/ask",
                    json={"query": "What happened with 192.0.2.45?"},
                )

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["title"], "Security Entity: IP address")
        self.assertIn("**2** matching security event(s)", payload["answer"])
        self.assertIn("DET-001", payload["answer"])
        lookup.assert_called_once_with("ip", "192.0.2.45")
        metrics.assert_not_called()

    def test_security_entity_lookup_reads_matching_events(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            test_db = os.path.join(temp_dir, "chatbot_entity.db")
            with patch.object(Config, "DATABASE_PATH", test_db):
                init_db(test_db)
                insert_security_events_batch(
                    [{
                        "event_time": "2026-12-01T10:00:00+00:00",
                        "event_type": "login",
                        "outcome": "failure",
                        "source_ip": "192.0.2.45",
                        "account_id": "entity_test_user",
                    }],
                    source="chatbot_test",
                )
                context = get_security_entity_context("ip", "192.0.2.45")

        self.assertEqual(context["event_count"], 1)
        self.assertEqual(context["event_breakdown"][0]["outcome"], "failure")

    def test_entity_extractor_recognizes_url_domains_and_accounts(self):
        self.assertEqual(
            extract_security_entity("Check https://example.invalid/login"),
            ("domain", "example.invalid"),
        )
        self.assertEqual(
            extract_security_entity("Review account alice@example.invalid"),
            ("account", "alice@example.invalid"),
        )

if __name__ == "__main__":
    unittest.main()
