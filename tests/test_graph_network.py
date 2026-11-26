"""Cortes de red contra Microsoft Graph (WinError 10054, TLS, timeouts): reintento y continuación."""
import json
import sys
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1] / "engine"
sys.path.insert(0, str(TOOLS))
import graph_import
import revision
from graph_import import GRAPH_ROOT, NETWORK_BACKOFF, NETWORK_RETRIES, OLE_MAGIC, GraphClient, GraphError

MAILBOX = "reportes@example.com"
TOKEN = json.dumps({"access_token": "secreto", "expires_in": 3600}).encode()
RESET = urllib.error.URLError(ConnectionResetError(10054, "Se ha forzado la interrupción"))


def client_with(transport, sleeps):
    return GraphClient("t", "c", "s", transport, sleep=sleeps.append)


class NetworkRetryTests(unittest.TestCase):
    def test_transient_reset_is_retried_with_backoff(self):
        calls, sleeps = {"n": 0}, []

        def transport(method, url, headers, body):
            if "oauth2" in url:
                return 200, {}, TOKEN
            calls["n"] += 1
            if calls["n"] <= 2:
                raise RESET
            return 200, {}, b'{"value": []}'

        data = client_with(transport, sleeps).request(f"{GRAPH_ROOT}/users/x/messages?$top=1")
        self.assertEqual(data, b'{"value": []}')
        self.assertEqual(sleeps, list(NETWORK_BACKOFF[:2]))

    def test_persistent_reset_becomes_grapherror_without_query_or_token(self):
        sleeps = []

        def transport(method, url, headers, body):
            if "oauth2" in url:
                return 200, {}, TOKEN
            raise RESET

        with self.assertRaises(GraphError) as ctx:
            client_with(transport, sleeps).request(f"{GRAPH_ROOT}/users/x/messages?$filter=secret")
        message = str(ctx.exception)
        self.assertIn("ConnectionResetError", message)
        self.assertNotIn("$filter", message)
        self.assertNotIn("secreto", message)
        self.assertEqual(len(sleeps), NETWORK_RETRIES)

    def test_token_request_is_also_retried(self):
        calls, sleeps = {"token": 0}, []

        def transport(method, url, headers, body):
            if "oauth2" in url:
                calls["token"] += 1
                if calls["token"] == 1:
                    raise TimeoutError("timed out")
                return 200, {}, TOKEN
            return 200, {}, b"ok"

        self.assertEqual(client_with(transport, sleeps).request(f"{GRAPH_ROOT}/me"), b"ok")
        self.assertEqual(calls["token"], 2)


class ReviewContinuesTests(unittest.TestCase):
    START = datetime(2026, 11, 17, 3, 0, tzinfo=timezone.utc)
    END = datetime(2026, 11, 25, 3, 0, tzinfo=timezone.utc)

    def run_review(self, transport):
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch.object(graph_import, "process_case",
                                  return_value={"case_id": "CASE-OK", "status": {"ingestion": "completed"}}):
            root = Path(temp)
            db = root / "db.sqlite"
            result = revision.review(client_with(transport, []), MAILBOX, "inbox", root / "s", root / "c", db,
                                     self.START, self.END)
            states = {cid: graph_import.get_container(db, graph_import.source_key(MAILBOX, "inbox"), cid)
                      for cid in ("C1", "C2")}
        return result, states

    def test_failing_container_is_left_for_retry_and_next_one_is_imported(self):
        messages = [{"id": "C1", "receivedDateTime": "2026-11-18T10:00:00Z", "subject": "a", "from": {}},
                    {"id": "C2", "receivedDateTime": "2026-11-19T10:00:00Z", "subject": "b", "from": {}}]
        attachment = {"@odata.type": "#microsoft.graph.fileAttachment", "id": "A2", "name": "orig.msg",
                      "contentType": "application/vnd.ms-outlook", "size": 20}

        def transport(method, url, headers, body):
            if "oauth2" in url:
                return 200, {}, TOKEN
            if "/messages/C1/attachments" in url:
                raise RESET                                   # el corte persiste para C1
            if "/messages/C2/attachments" in url and url.endswith("/$value"):
                return 200, {}, OLE_MAGIC + b"payload"
            if "/messages/C2/attachments" in url:
                return 200, {}, json.dumps({"value": [attachment]}).encode()
            return 200, {}, json.dumps({"value": messages}).encode()

        result, states = self.run_review(transport)
        self.assertNotIn("aborted", result)
        self.assertEqual(result["counts"], {"error": 1, "imported": 1})
        self.assertEqual(states["C1"]["status"], "retry")
        self.assertEqual(states["C2"]["status"], "done")

    def test_paging_failure_returns_partial_summary_instead_of_crashing(self):
        def transport(method, url, headers, body):
            if "oauth2" in url:
                return 200, {}, TOKEN
            raise RESET

        result, _ = self.run_review(transport)
        self.assertIn("ConnectionResetError", result["aborted"])
        self.assertEqual(result["counts"], {})


if __name__ == "__main__":
    unittest.main()
