#!/usr/bin/env python3
"""Unit-Tests für spam_watcher_common, freescout_spam_watcher, gmail_spam_watcher und FishCatcher-Whitelist."""

import logging
logging.basicConfig(handlers=[logging.NullHandler()], force=True)  # Tests nie ins Live-Log (/var/log/...)

from datetime import datetime, timezone
import configparser
import email
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fishcatcher
import freescout_spam_watcher as fsw
import gmail_spam_watcher as gsw
import spam_watcher_common as common


PHISHING_WITH_HARMLESS_TEXT = (
    b"From: Sparkasse <info@evil.example>\r\nSubject: Termin\r\nMIME-Version: 1.0\r\n"
    b"Message-ID: <p1@evil.example>\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
    b"--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nTermin zur Vorsorge\r\n"
    b"--b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
    b'<p>Ihre Sparkasse: Konto gesperrt</p><a href="https://evil.example/login?a=1&amp;b=2">https://www.sparkasse.de</a>\r\n'
    b"--b\r\nContent-Type: application/octet-stream; name=r.html\r\n"
    b"Content-Disposition: attachment; filename=r.html\r\n\r\n"
    b'<form action="https://anhang.example/x"></form>\r\n--b--\r\n'
)


# Kleines FreeScout für PHP_LIST_SPAM_SCRIPT: Eloquent-Verhalten auf Arrays statt Datenbank. Wie im echten Laravel 5.5
# gilt ein limit() beim Eager Loading für alle Tickets zusammen. Unbekannte Methoden brechen mit PHP-Fehler ab.
FAKE_FREESCOUT_PHP = r"""<?php
namespace Carbon { class Carbon {
    static function now() { return new self; }
    function subDays($d) { return gmdate('Y-m-d H:i:s', time() - 86400 * $d); }
} }
namespace App {
class Rows extends \ArrayIterator { function take($n) { return new self(array_slice($this->getArrayCopy(), 0, $n)); } }
class Query {
    public $outer; private $rows, $tests = [], $with = [], $order, $limit;
    function __construct($rows) { $this->rows = $rows; }
    private static function col($c) { return substr(strrchr(".$c", '.'), 1); }
    private function test($f) { $this->tests[] = $f; return $this; }
    function select($x) { return $this; }
    function from($table) { $this->rows = \DB::rows($table); return $this; }
    function where($c, $op, $v = null) {
        if (func_num_args() == 2) { [$op, $v] = ['=', $op]; }
        $c = self::col($c);
        if ($op === '=') return $this->test(fn($r) => $r->$c !== null && $r->$c == $v);
        if ($op === '>=') return $this->test(fn($r) => $r->$c !== null && $r->$c >= $v);
        throw new \Exception("Operator $op");
    }
    function whereIn($c, $vs) { $c = self::col($c); return $this->test(fn($r) => in_array($r->$c, $vs)); }
    function whereNotNull($c) { $c = self::col($c); return $this->test(fn($r) => $r->$c !== null); }
    function whereColumn($a, $b) { $a = self::col($a); $b = self::col($b); return $this->test(fn($r) => $r->$a == $this->outer->$b); }
    function whereNotExists($f) {
        return $this->test(function ($r) use ($f) { $q = new self([]); $q->outer = $r; $f($q); return !count($q->get()); });
    }
    function with($w) { $this->with = $w; return $this; }
    function orderBy($c, $dir = 'asc') { $this->order = [$c, $dir === 'desc' ? -1 : 1]; return $this; }
    function limit($n) { $this->limit = $n; return $this; }
    function get() {
        $rows = array_values(array_filter($this->rows, function ($r) { foreach ($this->tests as $t) if (!$t($r)) return false; return true; }));
        if ($this->order) { [$c, $d] = $this->order; usort($rows, fn($a, $b) => $d * ($a->$c <=> $b->$c)); }
        if ($this->limit !== null) $rows = array_slice($rows, 0, $this->limit);
        if (isset($this->with['threads'])) {
            $ids = array_column($rows, 'id');
            $q = new self(array_filter(\DB::rows('threads'), fn($t) => in_array($t->conversation_id, $ids)));
            $this->with['threads']($q);
            $threads = $q->get()->getArrayCopy();
            foreach ($rows as $r) $r->threads = new Rows(array_values(array_filter($threads, fn($t) => $t->conversation_id == $r->id)));
        }
        return new Rows($rows);
    }
}
class Conversation { const STATUS_SPAM = 4, STATE_PUBLISHED = 2; static function with($w) { return (new Query(\DB::rows('conversations')))->with($w); } }
class Thread { const TYPE_CUSTOMER = 1, TYPE_MESSAGE = 2, TYPE_NOTE = 3, TYPE_LINEITEM = 4, ACTION_TYPE_STATUS_CHANGED = 1, STATUS_SPAM = 4; }
}
namespace {
class DB {
    static $data;
    static function raw($x) { return $x; }
    static function rows($table) { return self::$data->$table; }
}
DB::$data = json_decode(file_get_contents(__DIR__ . '/../data.json'));
}
"""


def list_freescout_spam(threads_by_ticket):
    """Führt PHP_LIST_SPAM_SCRIPT über den echten Aufrufweg aus, mit sh statt ssh. {Ticket: [Thread, …]} → {Ticket: Text}."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    data = {"conversations": [], "threads": []}
    for cid, threads in threads_by_ticket.items():
        data["conversations"].append({
            "id": cid, "number": cid, "mailbox_id": 1, "subject": "s", "customer": None, "customer_email": "k@firma.de",
            "preview": "", "created_at": now, "updated_at": now, "threads_count": 1, "status": 4, "state": 2})
        for n, thread in enumerate(threads):
            data["threads"].append({"conversation_id": cid, "created_at": f"2026-12-01 08:00:{n:02d}", "type": 1, "body": "",
                                    "action_type": None, "status": 1, "created_by_user_id": None, **thread})
    with tempfile.TemporaryDirectory() as tmp:
        for name, content in {
            "data.json": json.dumps(data),
            "vendor/autoload.php": FAKE_FREESCOUT_PHP,
            "bootstrap/app.php": "<?php return new class { function make($c) { return $this; } function bootstrap() {} };",
            "ssh": '#!/bin/sh\nfor cmd; do :; done\nexec sh -c "$cmd"\n',
        }.items():
            path = os.path.join(tmp, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
        os.chmod(os.path.join(tmp, "ssh"), 0o700)
        with mock.patch.object(fsw, "SSH_BIN", os.path.join(tmp, "ssh")), mock.patch.object(fsw, "FREESCOUT_DIR", tmp):
            res = fsw.run_remote_php_json(fsw.PHP_LIST_SPAM_SCRIPT, {"days": 3})
    return {c["id"]: c["body_excerpt"] for c in res["conversations"]}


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

    def test_extract_email_summary_exposes_html_part_and_link_targets(self):
        summary = common.extract_email_summary(PHISHING_WITH_HARMLESS_TEXT)
        self.assertIn("Termin zur Vorsorge", summary["body_excerpt"])
        self.assertIn("Sparkasse", summary["html_excerpt"])
        self.assertEqual(summary["links"], ["https://evil.example/login?a=1&b=2", "https://anhang.example/x"])

    def test_links_are_limited_per_host_so_padding_cannot_hide_a_target(self):
        padding = "".join(f'<a href="https://ok.example/{i}">x</a>' for i in range(200))
        links = common.extract_links(padding + '<a href="https://evil.example/login">x</a>')
        self.assertEqual(links, ["https://ok.example/0", "https://evil.example/login"])

    def test_phishing_signals_block_rescue_but_plain_mail_passes(self):
        self.assertTrue(common.has_phishing_signals(PHISHING_WITH_HARMLESS_TEXT))
        self.assertFalse(common.has_phishing_signals(
            b"From: Kunde <k@firma.de>\r\nSubject: Termin\r\n\r\nWir brauchen einen Termin.\r\n"))

    def test_phishing_signal_check_fails_safe(self):
        with mock.patch.object(fishcatcher, "calculate_score", side_effect=RuntimeError("kaputt")):
            self.assertTrue(common.has_phishing_signals(b"Subject: x\r\n\r\ny"))

    def test_outage_is_reported_on_third_failed_run_and_daily_after(self):
        state = {}
        failed = {"checked": 0, "errors": 2}
        idle = {"checked": 0, "errors": 0}
        self.assertFalse(common.classifier_outage(state, failed))
        self.assertFalse(common.classifier_outage(state, idle))
        self.assertFalse(common.classifier_outage(state, failed))
        self.assertTrue(common.classifier_outage(state, failed))
        self.assertEqual([common.classifier_outage(state, failed) for _ in range(24)], [False] * 23 + [True])
        self.assertFalse(common.classifier_outage(state, {"checked": 1, "errors": 1}))
        self.assertEqual(state["failed_runs"], 0)

    def test_review_items_are_reported_but_rescued_ones_are_not(self):
        item = {"source": "1blu/Fish", "from": "Max <max@example.de>", "subject": "Termin", "reason": "unsicher"}
        with mock.patch.object(common, "send_telegram_notification", return_value=True) as send:
            common.notify_review_items("freescout-spam-watcher", "FreeScout-Spam-Wächter", [])
            send.assert_not_called()
            common.notify_review_items("freescout-spam-watcher", "FreeScout-Spam-Wächter", [item])
        title, text = send.call_args[0][:2]
        self.assertIn("1", title)
        self.assertIn("Termin", text)
        self.assertIn("1blu/Fish", text)
        self.assertIn("&lt;max@example.de&gt;", text)  # Telegram rendert HTML: Fremdtext nie roh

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
            # Die Message-ID wählt der Absender: allein reicht sie nie für eine Freigabe
            self.assertFalse(fishcatcher.is_rescued_from_spam(msg, raw, registry_path=reg))

            common.record_rescued_message(
                message_id="<rescued-999@firma.de>",
                raw_sha256=common.extract_email_summary(raw)["raw_sha256"],
                registry_path=reg,
            )
            self.assertTrue(fishcatcher.is_rescued_from_spam(msg, raw, registry_path=reg))
            other = raw.replace(b"Bitte um Rueckruf.", b"Konto gesperrt, hier klicken")
            self.assertFalse(fishcatcher.is_rescued_from_spam(email.message_from_bytes(other), other, registry_path=reg))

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
    def test_fish_folder_is_never_rescued_automatically(self):
        for confidence in ("low", "medium", "high"):
            self.assertEqual(
                fsw.should_auto_rescue("Fish", {"action": "rescue", "confidence": confidence}),
                "review",
            )
        self.assertEqual(
            fsw.should_auto_rescue("Spam", {"action": "rescue", "confidence": "medium"}),
            "rescue",
        )

    def _scan_imap(self, raw, folder, confidence="high"):
        fake = FakeImap(
            list_lines=[f'(\\HasNoChildren) "/" "{name}"'.encode() for name in ("INBOX", "Spam", "Fish")],
            capabilities=("UIDPLUS",), search_uids={folder: [b"7"]}, messages={(folder, b"7"): raw},
        )
        config = configparser.ConfigParser()
        config.read_dict({"imap": {"server": "x", "port": "993", "user": "u", "password": "p"}})
        payloads = []

        def classifier(payload, *_args, **_kwargs):
            payloads.append(payload)
            return {"action": "rescue", "confidence": confidence, "category": "other", "reason": "wirkt echt"}

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(fsw.imaplib, "IMAP4_SSL", return_value=fake):
            res = fsw.scan_1blu_imap(config, "k", {}, classifier_fn=classifier,
                                     registry_path=os.path.join(tmp, "r.json"))
        return res, payloads, fake

    def test_spam_mail_with_phishing_signals_goes_to_review_instead_of_inbox(self):
        res, payloads, fake = self._scan_imap(PHISHING_WITH_HARMLESS_TEXT, "Spam")
        self.assertEqual((len(res["rescued"]), len(res["review"])), (0, 1))
        self.assertIn("https://evil.example/login?a=1&b=2", payloads[0]["links"])
        self.assertIn("Sparkasse", payloads[0]["html_excerpt"])
        self.assertFalse([c for c in fake.calls if "COPY" in c])

    def test_harmless_spam_mail_is_still_rescued(self):
        raw = b"From: Kunde <k@firma.de>\r\nSubject: Termin\r\nMessage-ID: <a@firma.de>\r\n\r\nBitte um Termin.\r\n"
        res, _, _ = self._scan_imap(raw, "Spam", confidence="medium")
        self.assertEqual((len(res["rescued"]), len(res["review"])), (1, 0))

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


class ReviewFindingsTests(unittest.TestCase):
    """Befunde 11, 14, 15, 19 aus dem Review vom 15.12.2026."""

    def test_encoded_comma_in_display_name_keeps_the_address(self):
        summary = common.extract_email_summary(
            b"From: =?utf-8?q?M=C3=BCller=2C_Hans?= <hans@firma.de>\r\n"
            b"Reply-To: =?utf-8?q?DHL=2C_Service?= <x@evil.example>\r\nSubject: t\r\n\r\nHallo"
        )
        self.assertEqual((summary["from_name"], summary["from_email"]), ("Müller, Hans", "hans@firma.de"))
        self.assertEqual(summary["reply_to"], "x@evil.example")

    def test_classifier_ignores_json_that_is_not_an_object(self):
        for content in ("[]", "null", '"rescue"'):
            body = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
            resp = mock.MagicMock()
            resp.__enter__.return_value.read.return_value = body
            with self.subTest(content=content), mock.patch.object(common.urllib.request, "urlopen", return_value=resp):
                self.assertIsNone(common.classify_with_deepseek({}, "p", "k"))

    @staticmethod
    def _summary_breaking_first_mail():
        real = common.extract_email_summary
        calls = []

        def fake(raw):
            calls.append(raw)
            if len(calls) == 1:
                raise ValueError("kaputte Mail")
            return real(raw)
        return fake

    @staticmethod
    def _classifier(*_args, **_kwargs):
        return {"action": "keep_spam", "confidence": "high", "category": "spam", "reason": "Werbung"}

    def test_unreadable_mail_does_not_stop_the_imap_scan(self):
        raw = b"From: k@firma.de\r\nSubject: Termin\r\n\r\nHallo\r\n"
        fake = FakeImap(
            list_lines=[b'(\\HasNoChildren) "/" "Spam"'], capabilities=("UIDPLUS",),
            search_uids={"Spam": [b"7", b"8"]}, messages={("Spam", b"7"): raw, ("Spam", b"8"): raw},
        )
        config = configparser.RawConfigParser()
        config.read_dict({"imap": {"server": "x", "port": "993", "user": "u", "password": "p"}})
        with mock.patch.object(fsw.imaplib, "IMAP4_SSL", return_value=fake), \
                mock.patch.object(fsw, "extract_email_summary", side_effect=self._summary_breaking_first_mail()):
            res = fsw.scan_1blu_imap(config, "k", {}, dry_run=True, classifier_fn=self._classifier)
        self.assertEqual((res["checked"], res["skipped"], res["kept_spam"]), (1, 1, 1))

    def test_unreadable_mail_does_not_stop_the_gmail_scan(self):
        raw = b"From: k@firma.de\r\nSubject: Angebot\r\n\r\nHallo\r\n"
        fake = FakeImap(
            list_lines=[b'(\\HasNoChildren \\Junk) "/" "[Gmail]/Spam"', b'(\\HasNoChildren \\Trash) "/" "[Gmail]/Trash"'],
            search_uids={"[Gmail]/Spam": [b"7", b"8"]},
            messages={("[Gmail]/Spam", b"7"): raw, ("[Gmail]/Spam", b"8"): raw},
        )
        cfg = {"server": "x", "port": 993, "user": "u", "password": "p", "rescue_label": "R"}
        with mock.patch.object(gsw.imaplib, "IMAP4_SSL", return_value=fake), \
                mock.patch.object(gsw, "extract_email_summary", side_effect=self._summary_breaking_first_mail()):
            res = gsw.scan_gmail_spam(cfg, "k", {}, dry_run=True, classifier_fn=self._classifier)
        self.assertEqual((res["checked"], res["skipped"], res["kept_spam"]), (1, 1, 1))

    def test_gmail_state_is_saved_even_if_the_scan_aborts(self):
        def scan(_cfg, _key, entries, **_kwargs):
            entries["<schon-geloescht@x>"] = {"ts": time.time(), "action": "trash", "rescued": False}
            raise RuntimeError("Verbindung weg")

        with tempfile.TemporaryDirectory() as tmp:
            state_file = os.path.join(tmp, "state.json")
            argv = ["gmail_spam_watcher.py", "--env-file", os.path.join(tmp, "none.env"), "--state-file", state_file]
            env = {"DEEPSEEK_API_KEY": "k", "GMAIL_IMAP_USER": "u", "GMAIL_IMAP_APP_PASSWORD": "p"}
            with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, env), \
                    mock.patch.object(gsw, "LOCK_FILE", os.path.join(tmp, "lock")), \
                    mock.patch.object(gsw, "scan_gmail_spam", side_effect=scan), \
                    mock.patch.object(gsw, "notify_watcher_error"):
                self.assertEqual(gsw.main(), 1)
            with open(state_file) as fh:
                self.assertIn("<schon-geloescht@x>", json.load(fh)["entries"])

    @unittest.skipUnless(os.path.exists("/usr/bin/php"), "php fehlt")
    def test_freescout_threads_are_limited_per_ticket_not_for_all_tickets(self):
        tickets = {cid: [{"body": f"{cid}-{n}"} for n in range(4)] for cid in (1, 2)}
        self.assertEqual(list_freescout_spam(tickets), {1: "1-0\n---\n1-1\n---\n1-2", 2: "2-0\n---\n2-1\n---\n2-2"})

    @unittest.skipUnless(os.path.exists("/usr/bin/php"), "php fehlt")
    def test_freescout_thread_text_keeps_utf8_intact(self):
        # \R ohne /u trifft das Byte 0x85 in "х" (D1 85), "Å" (C3 85) oder "ą" (C4 85) und zerstört UTF-8;
        # json_encode liefert dann false und der ganze Abruf scheitert (echtes Ticket auf baz-west, 21.12.2026).
        self.assertEqual(list_freescout_spam({1: [{"body": "Здравствуйте,\r\n\r\nхорошо  Ånes\tą"}]}),
                         {1: "Здравствуйте,\nхорошо Ånes ą"})

    @unittest.skipUnless(os.path.exists("/usr/bin/php"), "php fehlt")
    def test_freescout_skips_tickets_staff_marked_as_spam(self):
        # Von Hand als Spam markiert ist Spam (Entscheidung 18.12.2026, Befund 16): FreeScout legt dabei eine
        # Statuszeile mit status=Spam und created_by_user_id an; solche Tickets fasst der Wächter nicht an.
        mail = {"body": "Text"}
        by_staff = {"type": 4, "action_type": 1, "status": 4, "created_by_user_id": 7}
        self.assertEqual(set(list_freescout_spam({
            1: [mail, by_staff],
            2: [mail],
            3: [mail, {**by_staff, "created_by_user_id": None}],  # Automatik
            4: [mail, {**by_staff, "status": 1}],                 # von Hand auf aktiv gesetzt
            5: [mail, {**by_staff, "action_type": 2}],            # andere Aktion
            6: [mail, {**by_staff, "type": 2}],                   # Antwort, keine Statuszeile
        })), {2, 3, 4, 5, 6})

    def test_freescout_watcher_reads_password_with_percent(self):
        fake = FakeImap()
        with tempfile.TemporaryDirectory() as tmp:
            config_path = os.path.join(tmp, "config.ini")
            with open(config_path, "w") as fh:
                fh.write("[imap]\nserver = x\nport = 993\nuser = u\npassword = ab%cd\n")
            argv = ["freescout_spam_watcher.py", "--source", "imap", "--config", config_path,
                    "--state-file", os.path.join(tmp, "state.json")]
            with mock.patch.object(sys, "argv", argv), mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "k"}), \
                    mock.patch.object(fsw, "LOCK_FILE", os.path.join(tmp, "lock")), \
                    mock.patch.object(fsw.imaplib, "IMAP4_SSL", return_value=fake), \
                    mock.patch.object(fsw, "notify_watcher_error") as alarm:
                self.assertEqual(fsw.main(), 0)
        self.assertIn(("login", "u"), fake.calls)
        alarm.assert_not_called()


if __name__ == "__main__":
    unittest.main()
