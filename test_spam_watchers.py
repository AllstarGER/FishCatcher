#!/usr/bin/env python3
"""Unit-Tests für spam_watcher_common, freescout_spam_watcher, gmail_spam_watcher und FishCatcher-Whitelist."""

from datetime import datetime, timezone
import email
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fishcatcher
import freescout_spam_watcher as fsw
import gmail_spam_watcher as gsw
import spam_watcher_common as common


class FakeImap:
    def __init__(self, list_lines=None, capabilities=(), search_uids=None, messages=None, uidnext=100):
        self.list_lines = list_lines or []
        self.capabilities = tuple(capabilities)
        self.search_uids = search_uids or {}
        self.messages = messages or {}
        self.uidnext = uidnext
        self.selected = None
        self.calls = []
        self.logged_out = False

    def login(self, user, password):
        self.calls.append(("login", user))
        return "OK", [b"Logged in"]

    def logout(self):
        self.logged_out = True
        return "BYE", [b"Logout"]

    def list(self):
        return "OK", self.list_lines

    def create(self, mailbox):
        self.calls.append(("create", mailbox))
        self.list_lines.append(f'(\\HasNoChildren) "/" {mailbox}'.encode("utf-8"))
        return "OK", [b"Created"]

    def subscribe(self, mailbox):
        self.calls.append(("subscribe", mailbox))
        return "OK", [b"Subscribed"]

    def status(self, mailbox, what):
        self.calls.append(("status", mailbox, what))
        return "OK", [f"{mailbox} (UIDNEXT {self.uidnext})".encode("utf-8")]

    def select(self, mailbox, readonly=False):
        self.selected = mailbox.strip('"')
        self.calls.append(("select", self.selected, readonly))
        return "OK", [b"1"]

    def uid(self, cmd, *args):
        cmd_u = cmd.upper()
        self.calls.append(("uid", cmd_u, self.selected, args))
        if cmd_u == "SEARCH":
            if self.selected == "INBOX" and args and str(args[-1]).startswith("UID "):
                return "OK", [str(self.uidnext).encode("ascii")]
            uids = self.search_uids.get(self.selected, [])
            return "OK", [b" ".join(uids)]
        if cmd_u == "FETCH":
            uid_key = args[0] if isinstance(args[0], bytes) else str(args[0]).encode("ascii")
            raw = self.messages.get((self.selected, uid_key), b"")
            return "OK", [(b"1 (BODY[] {10})", raw), b")"]
        if cmd_u in ("COPY", "MOVE", "STORE", "EXPUNGE"):
            return "OK", [b"Done"]
        return "NO", []

    def expunge(self):
        self.calls.append(("expunge", self.selected))
        return "OK", [b"1"]


class SpamWatcherCommonTests(unittest.TestCase):
    def test_imap_since_date_uses_english_months(self):
        dt = datetime(2026, 12, 14, 7, 0, tzinfo=timezone.utc)
        self.assertEqual(common.imap_since_date_str(2, now_utc=dt), "12-Dec-2026")
        dt_mar = datetime(2026, 3, 5, 7, 0, tzinfo=timezone.utc)
        self.assertEqual(common.imap_since_date_str(3, now_utc=dt_mar), "02-Mar-2026")

    def test_parse_imap_list_and_special_use_detection_german_gmail(self):
        fake = FakeImap(list_lines=[
            b'(\\HasNoChildren) "/" "INBOX"',
            b'(\\HasNoChildren \\Junk) "/" "[Gmail]/Spam"',
            b'(\\HasNoChildren \\Trash) "/" "[Gmail]/Papierkorb"',
            b'(\\HasNoChildren) "/" "Aus-Spam-gerettet"',
        ])
        self.assertEqual(common.find_imap_folder_by_special_use(fake, r"\Junk"), "[Gmail]/Spam")
        self.assertEqual(common.find_imap_folder_by_special_use(fake, r"\Trash"), "[Gmail]/Papierkorb")

    def test_extract_email_summary_strips_html_and_lists_attachment_names_only(self):
        raw = (
            b"From: Praxis Mustermann <arzt@example.de>\r\n"
            b"To: info@baz-west.de\r\n"
            b"Subject: =?UTF-8?Q?Terminanfrage_f=C3=BCr_G37?=\r\n"
            b"Message-ID: <ABC-123@Example.DE>\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: multipart/mixed; boundary=\"bnd\"\r\n\r\n"
            b"--bnd\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b"<html><style>body{color:red}</style><body><p>Hallo,<br>wir ben&ouml;tigen einen Termin.</p></body></html>\r\n"
            b"--bnd\r\n"
            b"Content-Type: application/pdf\r\n"
            b"Content-Disposition: attachment; filename=\"befund.pdf\"\r\n\r\n"
            b"%PDF-FAKE-SECRET-CONTENT\r\n"
            b"--bnd--\r\n"
        )
        summary = common.extract_email_summary(raw)
        self.assertEqual(summary["from_email"], "arzt@example.de")
        self.assertEqual(summary["subject"], "Terminanfrage für G37")
        self.assertEqual(summary["message_id"], "<abc-123@example.de>")
        self.assertEqual(summary["attachments"], ["befund.pdf"])
        self.assertIn("wir benötigen einen Termin", summary["body_excerpt"])
        self.assertNotIn("PDF-FAKE-SECRET", summary["body_excerpt"])

    def test_rescued_registry_prevents_fishcatcher_re_quarantine(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reg = os.path.join(tmpdir, ".rescued.json")
            raw = (
                b"From: kunde@firma.de\r\n"
                b"Subject: Wichtige Anfrage\r\n"
                b"Message-ID: <rescued-999@firma.de>\r\n\r\n"
                b"Bitte um Rueckruf."
            )
            msg = email.message_from_bytes(raw)
            self.assertFalse(fishcatcher.is_rescued_from_spam(msg, raw, registry_path=reg))

            common.record_rescued_message(
                message_id="<RESCUED-999@FIRMA.DE>",
                raw_sha256="deadbeef",
                registry_path=reg,
            )
            self.assertTrue(fishcatcher.is_rescued_from_spam(msg, raw, registry_path=reg))

            # Fallback per SHA-256 auch ohne Message-ID
            raw_no_id = b"From: kunde@firma.de\r\nSubject: Ohne ID\r\n\r\nHallo Welt"
            msg_no_id = email.message_from_bytes(raw_no_id)
            summary = common.extract_email_summary(raw_no_id)
            common.record_rescued_message(
                message_id="",
                raw_sha256=summary["raw_sha256"],
                registry_path=reg,
            )
            self.assertTrue(fishcatcher.is_rescued_from_spam(msg_no_id, raw_no_id, registry_path=reg))


class GmailSafetyGuardTests(unittest.TestCase):
    def test_trash_only_allowed_for_vergabemarktplatz_nrw(self):
        # Nicht-arbeitsmedizinische Ausschreibung von Vergabe NRW -> trash erlaubt
        self.assertEqual(
            gsw.apply_gmail_safety_guards(
                "no-reply@vergabeplattform.nrw",
                {"action": "trash", "confidence": "high"},
            ),
            "trash",
        )
        # Jeder andere Absender: trash wird hart auf keep_spam gedrosselt!
        self.assertEqual(
            gsw.apply_gmail_safety_guards(
                "newsletter@irgendwas.de",
                {"action": "trash", "confidence": "high"},
            ),
            "keep_spam",
        )

    def test_low_confidence_rescue_becomes_manual_review(self):
        self.assertEqual(
            gsw.apply_gmail_safety_guards(
                "unbekannt@example.com",
                {"action": "rescue", "confidence": "low"},
            ),
            "review",
        )
        self.assertEqual(
            gsw.apply_gmail_safety_guards(
                "kunde@example.de",
                {"action": "rescue", "confidence": "high"},
            ),
            "rescue",
        )

    def test_rescue_gmail_copies_label_then_moves_to_inbox(self):
        fake = FakeImap(capabilities=("IMAP4REV1", "MOVE", "UIDPLUS"))
        fake.selected = "[Gmail]/Spam"
        gsw.rescue_gmail_message(fake, b"42", "Aus-Spam-gerettet")
        self.assertIn(("uid", "COPY", "[Gmail]/Spam", ("42", '"Aus-Spam-gerettet"')), fake.calls)
        self.assertIn(("uid", "MOVE", "[Gmail]/Spam", ("42", '"INBOX"')), fake.calls)

    def test_refresh_imap_capabilities_picks_up_post_login_move_and_uidplus(self):
        class PostAuthCapImap:
            capabilities = ("IMAP4REV1", "AUTH=PLAIN")

            def capability(self):
                return "OK", [b"IMAP4rev1 UIDPLUS MOVE SPECIAL-USE"]

        conn = PostAuthCapImap()
        self.assertFalse(common.imap_supports_capability(conn, "MOVE"))
        common.refresh_imap_capabilities(conn)
        self.assertTrue(common.imap_supports_capability(conn, "MOVE"))
        self.assertTrue(common.imap_supports_capability(conn, "UIDPLUS"))


class FreeScoutWatcherTests(unittest.TestCase):
    def test_fish_folder_requires_high_confidence_for_auto_rescue(self):
        self.assertEqual(
            fsw.should_auto_rescue("Fish", {"action": "rescue", "confidence": "medium"}),
            "review",
        )
        self.assertEqual(
            fsw.should_auto_rescue("Fish", {"action": "rescue", "confidence": "high"}),
            "rescue",
        )
        self.assertEqual(
            fsw.should_auto_rescue("Spam", {"action": "rescue", "confidence": "medium"}),
            "rescue",
        )

    def test_extract_marked_json_ignores_surrounding_noise(self):
        raw = "Error, do this: mount -t proc\n===FREESCOUT_JSON_START===\n{\"ok\": true, \"conversations\": []}\n===FREESCOUT_JSON_END===\ntrailing"
        parsed = fsw.extract_marked_json(raw)
        self.assertEqual(parsed, {"ok": True, "conversations": []})

    def test_freescout_anti_ping_pong_never_rescues_twice(self):
        calls = []

        def fake_remote(php_code, payload, remote="baz-west"):
            if "STATUS_SPAM" in php_code and "conversations" in php_code:
                return {
                    "ok": True,
                    "conversations": [
                        {
                            "id": 1001,
                            "number": 1001,
                            "subject": "Patientenanfrage",
                            "customer_name": "Max Muster",
                            "customer_email": "max@example.de",
                            "created_at": "2026-12-14 08:00:00",
                            "updated_at": "2026-12-14 09:00:00",
                            "body_excerpt": "Ich brauche einen Termin.",
                        }
                    ],
                }
            calls.append(("rescue", payload))
            return {"ok": True, "id": payload["conversation_id"], "number": payload["conversation_id"]}

        def fake_classifier(payload, sys_prompt, api_key, **kwargs):
            return {"action": "rescue", "confidence": "high", "category": "patient_or_appointment", "reason": "Terminanfrage"}

        state_fs = {}
        res1 = fsw.scan_freescout_spam(
            "dummy-key", state_fs, days=3, dry_run=False, classifier_fn=fake_classifier, remote_runner=fake_remote
        )
        self.assertEqual(len(res1["rescued"]), 1)
        self.assertEqual(len(calls), 1)
        self.assertTrue(state_fs["1001"]["rescued"])

        # Wenn ein Mensch das Ticket wieder in Spam verschiebt (updated_at ändert sich),
        # darf der Wächter es NICHT ein zweites Mal retten!
        def fake_remote_moved_back(php_code, payload, remote="baz-west"):
            resp = fake_remote(php_code, payload, remote=remote)
            if "conversations" in resp:
                resp["conversations"][0]["updated_at"] = "2026-12-14 12:00:00"
            return resp

        res2 = fsw.scan_freescout_spam(
            "dummy-key", state_fs, days=3, dry_run=False, recheck=True,
            classifier_fn=fake_classifier, remote_runner=fake_remote_moved_back,
        )
        self.assertEqual(len(res2["rescued"]), 0)
        self.assertEqual(res2["skipped"], 1)
        self.assertEqual(len(calls), 1)

    def test_rescue_imap_message_whitelists_copies_unseens_and_expunges(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            reg = os.path.join(tmpdir, ".rescued.json")
            fake = FakeImap(capabilities=("IMAP4REV1",), uidnext=555)
            fsw.rescue_imap_message(
                fake,
                src_folder="Spam",
                src_uid=b"12",
                inbox_folder="INBOX",
                message_id="<msg-12@example.de>",
                raw_sha256="abc123",
                registry_path=reg,
            )
            self.assertTrue(common.is_rescued_message_entry("<msg-12@example.de>", "abc123", registry_path=reg))
            self.assertIn(("uid", "COPY", "Spam", ("12", '"INBOX"')), fake.calls)
            self.assertIn(("uid", "STORE", "INBOX", ("555", "-FLAGS.SILENT", "(\\Seen)")), fake.calls)
            self.assertIn(("uid", "STORE", "Spam", ("12", "+FLAGS.SILENT", "(\\Deleted)")), fake.calls)
            self.assertIn(("expunge", "Spam"), fake.calls)


if __name__ == "__main__":
    unittest.main()
