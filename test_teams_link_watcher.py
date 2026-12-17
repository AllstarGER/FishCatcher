import logging
logging.basicConfig(handlers=[logging.NullHandler()], force=True)  # Tests nie ins Live-Log (/var/log/...)

import configparser
import email
import importlib.util
import io
import json
import logging
import pathlib
import tempfile
import unittest
import urllib.error
from email.message import EmailMessage
from unittest.mock import patch


def load_watcher():
    original_basic_config = logging.basicConfig
    logging.basicConfig = lambda *args, **kwargs: None
    try:
        path = pathlib.Path(__file__).with_name("teams_link_watcher.py")
        spec = importlib.util.spec_from_file_location("teams_link_watcher", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        logging.basicConfig = original_basic_config


w = load_watcher()


def build_ics_invite_email(method="REQUEST", tzid="W. Europe Standard Time", dtstart="20261214T133000", dtend="20261214T140000"):
    msg = EmailMessage()
    msg["From"] = '"Krause, Frank - WWGLAS" <frank.krause@wwglas.de>'
    msg["To"] = "info@baz-west.de"
    msg["Subject"] = "ASA Sitzung"
    msg["Message-ID"] = "<wwglas-test-1@outlook.com>"
    msg.set_content(
        "Hallo zusammen,\n\n"
        "Microsoft Teams-Besprechung\n"
        "Teilnehmen: https://teams.microsoft.com/meet/3156672911555084?p=5R3gXkmD6koeCHXYRj\n"
        "Besprechungs-ID: 315 667 291 155 508 4\n"
        "Kenncode: 5R3gXkmD\n"
        "Besprechungsoptionen: https://teams.microsoft.com/meetingOptions/?organizerId=abc\n"
    )
    ics = (
        "BEGIN:VCALENDAR\r\n"
        f"METHOD:{method}\r\n"
        "BEGIN:VTIMEZONE\r\n"
        "TZID:W. Europe Standard Time\r\n"
        "BEGIN:STANDARD\r\n"
        "DTSTART:16010101T030000\r\n"
        "END:STANDARD\r\n"
        "END:VTIMEZONE\r\n"
        "BEGIN:VEVENT\r\n"
        "ORGANIZER;CN=\"Krause, Frank - WWGLAS\":mailto:frank.krause@wwglas.de\r\n"
        "SUMMARY;LANGUAGE=de-DE:ASA Sitzung\r\n"
        f"DTSTART;TZID={tzid}:{dtstart}\r\n"
        f"DTEND;TZID={tzid}:{dtend}\r\n"
        "LOCATION:Microsoft Teams-Besprechung\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    msg.add_attachment(ics.encode("utf-8"), maintype="text", subtype="calendar", filename="invite.ics")
    return msg.as_bytes()


class TeamsLinkWatcherTests(unittest.TestCase):
    def test_extracts_wwglas_ics_and_ignores_vtimezone_1601_and_meeting_options(self):
        raw = build_ics_invite_email()
        payload = w.extract_teams_mail_payload(raw, imap_uid=13323)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["from_email"], "frank.krause@wwglas.de")
        self.assertEqual(payload["subject"], "ASA Sitzung")
        self.assertEqual(payload["ics_start"], "2026-12-14T13:30")
        self.assertEqual(payload["ics_end"], "2026-12-14T14:00")
        self.assertEqual(payload["ics_summary"], "ASA Sitzung")
        self.assertEqual(
            payload["teams_url"],
            "https://teams.microsoft.com/meet/3156672911555084?p=5R3gXkmD6koeCHXYRj",
        )
        self.assertEqual(payload["meeting_id"], "315 667 291 155 508 4")
        self.assertEqual(payload["passcode"], "5R3gXkmD")

    def test_skips_ics_cancel_invites(self):
        raw = build_ics_invite_email(method="CANCEL")
        self.assertIsNone(w.extract_teams_mail_payload(raw, imap_uid=99))

    def test_converts_utc_ics_to_berlin_time(self):
        # Winterzeit (CET = UTC+1): 12:30Z -> 13:30 Berlin
        self.assertEqual(w.parse_ics_datetime_to_berlin("20261214T123000Z"), "2026-12-14T13:30")
        # Sommerzeit (CEST = UTC+2): 08:00Z -> 10:00 Berlin
        self.assertEqual(w.parse_ics_datetime_to_berlin("20260714T080000Z"), "2026-07-14T10:00")

    def test_unwraps_outlook_safelink_and_rejects_meeting_options_only(self):
        msg = EmailMessage()
        msg["From"] = "Kunde <kontakt@firma.de>"
        msg["Subject"] = "Link für 18.01.2027 um 09:30 Uhr"
        msg["Message-ID"] = "<safelink-1@firma.de>"
        msg.add_alternative(
            '<a href="https://eur02.safelinks.protection.outlook.com/?url='
            'https%3A%2F%2Fteams.microsoft.com%2Fl%2Fmeetup-join%2F19%253ameeting_NzI5MDhlOGYt%2540thread.v2%2F0%3Fcontext%3D%257b%257d&data=05">'
            "Jetzt teilnehmen</a>",
            subtype="html",
        )
        payload = w.extract_teams_mail_payload(msg.as_bytes(), imap_uid=200)
        self.assertIsNotNone(payload)
        self.assertTrue(payload["teams_url"].startswith("https://teams.microsoft.com/l/meetup-join/19%3ameeting_"))
        self.assertEqual(payload["body_dates"], [{"date": "2027-01-18", "time": "09:30"}])

        # Mail mit nur meetingOptions und leerem /l/meetup-join/ wird ignoriert
        junk = EmailMessage()
        junk["From"] = "Kunde <kontakt@firma.de>"
        junk["Subject"] = "Hallo"
        junk["Message-ID"] = "<junk-1@firma.de>"
        junk.set_content("https://teams.microsoft.com/meetingOptions/?organizerId=1 und https://teams.microsoft.com/l/meetup-join/")
        self.assertIsNone(w.extract_teams_mail_payload(junk.as_bytes(), imap_uid=201))

    def test_skips_auto_submitted_and_own_system_mails(self):
        msg = EmailMessage()
        msg["From"] = "Terminplaner <root@werksarzt-online.de>"
        msg["Subject"] = "Fehlender Link"
        msg["Auto-Submitted"] = "auto-generated"
        msg.set_content("https://teams.microsoft.com/meet/123456789?p=Secret123")
        self.assertIsNone(w.extract_teams_mail_payload(msg.as_bytes(), imap_uid=202))

    def test_pipeline_stage1_auto_link_skips_deepseek(self):
        raw = build_ics_invite_email()
        with patch.object(w, "terminplaner_post", return_value={"status": "auto_linked", "appointment_id": 42}) as tp_post, \
             patch.object(w, "ask_deepseek") as ds_mock:
            res = w.process_single_email(raw, 13323, "http://127.0.0.1:3000", "k", "ds-key")
        self.assertEqual(res["status"], "auto_linked")
        tp_post.assert_called_once()
        ds_mock.assert_not_called()

    def test_pipeline_stage2_deepseek_then_resolve(self):
        raw = build_ics_invite_email()
        side_effects = [
            {"status": "needs_ai_or_prompt", "candidates": [{"id": 77, "title": "WWGlas"}]},
            {"status": "auto_linked_ai", "appointment_id": 77},
        ]
        ai_out = {"decision": "assign", "appointment_id": 77, "confidence": "high", "reason": "Passt"}
        with patch.object(w, "terminplaner_post", side_effect=side_effects) as tp_post, \
             patch.object(w, "ask_deepseek", return_value=ai_out) as ds_mock:
            res = w.process_single_email(raw, 13323, "http://127.0.0.1:3000", "k", "ds-key")
        self.assertEqual(res["status"], "auto_linked_ai")
        ds_mock.assert_called_once()
        self.assertEqual(tp_post.call_count, 2)
        self.assertEqual(tp_post.call_args_list[1].args[2], "/api/external/teams-link/resolve")
        self.assertEqual(tp_post.call_args_list[1].args[3]["ai_result"], ai_out)

    def test_unknown_charset_in_email_body_does_not_raise_lookup_error(self):
        from email.mime.text import MIMEText

        msg = MIMEText(
            "Hallo,\nTeams-Link: https://teams.microsoft.com/meet/987654321?p=AbCdEf1234",
            "plain",
            "utf-8",
        )
        msg["From"] = "Kunde <kunde@firma.de>"
        msg["Subject"] = "ASA Termin 20.01.2027 10:00"
        msg["Message-ID"] = "<unknown-charset-1@firma.de>"
        msg.set_param("charset", "unknown-8bit")

        payload = w.extract_teams_mail_payload(msg.as_bytes(), imap_uid=555)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["teams_url"], "https://teams.microsoft.com/meet/987654321?p=AbCdEf1234")

    def test_run_watcher_uses_timeout_sorts_uids_numerically_and_handles_vanished_uid(self):
        import configparser
        import tempfile

        raw = build_ics_invite_email()
        created = {}
        fetched = []

        class FakeIMAP:
            def __init__(self, server, port, timeout=None):
                created["timeout"] = timeout

            def login(self, user, pw):
                return "OK", []

            def select(self, folder, readonly=False):
                created["readonly"] = readonly
                return "OK", [b"1"]

            def response(self, code):
                return code, [b"777"]

            def uid(self, cmd, *args):
                if cmd == "SEARCH":
                    return "OK", [b"10000 9999"]
                if cmd == "FETCH":
                    fetched.append(args[0])
                    if args[0] == b"9999":
                        return "OK", [None]
                    return "OK", [(b"1 (BODY[] {10})", raw), b")"]
                return "OK", []

            def logout(self):
                return "BYE", []

        cfg = configparser.RawConfigParser()
        cfg["imap"] = {"server": "imap.test", "port": "993", "user": "u", "password": "p"}
        cfg["teams_watcher"] = {"terminplaner_url": "http://127.0.0.1:3000", "terminplaner_api_key": "k"}

        with tempfile.TemporaryDirectory() as tmp:
            state_file = pathlib.Path(tmp) / ".last"
            uidval_file = pathlib.Path(tmp) / ".uidval"
            state_file.write_text("9998")
            uidval_file.write_text("777")

            with patch.object(w, "STATE_FILE", str(state_file)), \
                 patch.object(w, "UIDVALIDITY_FILE", str(uidval_file)), \
                 patch.object(w.imaplib, "IMAP4_SSL", FakeIMAP), \
                 patch.object(w, "process_single_email", return_value={"status": "auto_linked"}) as proc_mock:
                rc = w.run_watcher(cfg, dry_run=False)

            self.assertEqual(rc, 0)
            self.assertEqual(created["timeout"], w.IMAP_TIMEOUT_SECONDS)
            self.assertTrue(created["readonly"])
            self.assertEqual(fetched, [b"9999", b"10000"])
            proc_mock.assert_called_once()
            self.assertEqual(state_file.read_text(), "10000")

    def test_urls_the_terminplaner_would_parse_differently_are_not_teams_links(self):
        for url in (
            "https://evil.example\\@teams.microsoft.com/l/meetup-join/19%3ameeting_abcdefgh",
            "https://teams.microsoft.com:x/meet/123456789?p=Secret123",
            "https://user@teams.microsoft.com/meet/123456789?p=Secret123",
            "https://teams.microsoft.com/meet/123456789?p=Secret 123",
        ):
            with self.subTest(url=url):
                self.assertEqual(w.teams_url_priority(url), 0)

    def test_line_breaks_inside_a_link_are_removed(self):
        self.assertEqual(
            w.extract_best_teams_url(['<a href="https://teams.microsoft.com/meet/123456789?p=Sec\r\n ret123">x</a>'.replace("\n ", "\n")]),
            "https://teams.microsoft.com/meet/123456789?p=Secret123",
        )


def http_error(code):
    return urllib.error.HTTPError("http://127.0.0.1:3000/x", code, "Fehler", None, io.BytesIO(b'{"error":"nein"}'))


class TerminplanerFailureTests(unittest.TestCase):
    """Eine Mail darf den Wächter nie dauerhaft anhalten, ein echter Ausfall darf keine Mail kosten."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = pathlib.Path(tmp.name) / "last"
        self.state.write_text("100")
        uidval = pathlib.Path(tmp.name) / "uidval"
        uidval.write_text("777")

        class FakeIMAP:
            def __init__(self, *args, **kwargs):
                pass

            def login(self, *args, **kwargs):
                return "OK", []

            select = logout = login

            def response(self, code):
                return code, [b"777"]

            def uid(self, cmd, *args):
                if cmd == "SEARCH":
                    return "OK", [b"101 102"]
                return "OK", [(b"1 (BODY[] {10})", b"raw"), b")"]

        for name, value in (
            ("STATE_FILE", str(self.state)), ("UIDVALIDITY_FILE", str(uidval)),
            ("FAILURES_FILE", str(pathlib.Path(tmp.name) / "failures.json")),
        ):
            patch.object(w, name, value).start()
        patch.object(w.imaplib, "IMAP4_SSL", FakeIMAP).start()
        self.alarm = patch.object(w, "notify_watcher_error").start()
        self.hint = patch.object(w, "send_telegram_notification").start()
        self.addCleanup(patch.stopall)
        self.cfg = configparser.RawConfigParser()
        self.cfg["imap"] = {"server": "imap.test", "port": "993", "user": "u", "password": "p"}
        self.cfg["teams_watcher"] = {"terminplaner_api_key": "k"}

    def run_with(self, *effects):
        with patch.object(w, "process_single_email", side_effect=list(effects)) as proc:
            rc = w.run_watcher(self.cfg)
        return rc, proc.call_count, self.state.read_text()

    def test_rejected_mail_is_reported_and_skipped(self):
        self.assertEqual(self.run_with(http_error(400), {"status": "auto_linked"}), (0, 2, "102"))
        self.hint.assert_called_once()
        self.assertIn("101", self.hint.call_args[0][1])

    def test_outage_and_wrong_key_keep_the_mail_and_alarm_after_an_hour(self):
        for error in (http_error(401), http_error(503), urllib.error.URLError("refused"), TimeoutError()):
            with self.subTest(error=error):
                self.alarm.reset_mock()
                pathlib.Path(w.FAILURES_FILE).unlink(missing_ok=True)
                for _ in range(11):
                    self.assertEqual(self.run_with(error), (1, 1, "100"))
                self.alarm.assert_not_called()
                for _ in range(20):
                    self.assertEqual(self.run_with(error), (1, 1, "100"))
                self.alarm.assert_called_once()

    def test_mail_that_always_breaks_the_terminplaner_is_skipped_after_an_hour(self):
        for _ in range(11):
            self.assertEqual(self.run_with(http_error(500)), (1, 1, "100"))
        self.assertEqual(self.run_with(http_error(500), {"status": "auto_linked"}), (0, 2, "102"))
        self.alarm.assert_called_once()
        self.assertIn("--uid 101", self.alarm.call_args[0][2])

    def test_success_resets_the_failure_count(self):
        for _ in range(11):
            self.run_with(http_error(500))
        self.assertEqual(self.run_with({"status": "x"}, {"status": "x"}), (0, 2, "102"))
        self.state.write_text("100")
        self.assertEqual(self.run_with(http_error(500)), (1, 1, "100"))
        self.alarm.assert_not_called()


class ReviewFindingsTests(unittest.TestCase):
    """Befunde 11, 17, 20 aus dem Review vom 15.12.2026."""

    def test_encoded_comma_in_display_name_keeps_the_address(self):
        msg = email.message_from_bytes(build_ics_invite_email())
        msg.replace_header("From", "=?utf-8?q?M=C3=BCller=2C_Hans?= <hans@firma.de>")
        payload = w.extract_teams_mail_payload(msg.as_bytes(), imap_uid=1)
        self.assertEqual((payload["from_name"], payload["from_email"]), ("Müller, Hans", "hans@firma.de"))

    def test_api_key_lookup_ignores_other_keys_ending_in_api_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            eco = pathlib.Path(tmp) / "ecosystem.config.js"
            eco.write_text("env: {\n  PMS_API_KEY: 'falsch',\n  'API_KEY': 'richtig',\n}\n")
            cfg = configparser.RawConfigParser()
            cfg["teams_watcher"] = {"ecosystem_config": str(eco)}
            with patch.dict(w.os.environ, {"TERMINPLANER_API_KEY": ""}):
                self.assertEqual(w.load_terminplaner_config(cfg)[1], "richtig")

    def test_failed_search_never_stores_uid_zero(self):
        class FakeIMAP:
            def __init__(self, *args, **kwargs):
                pass

            def login(self, *args, **kwargs):
                return "OK", []

            select = logout = login

            def response(self, code):
                return code, [b"778"]

            def uid(self, cmd, *args):
                return "NO", [b"busy"]

        cfg = configparser.RawConfigParser()
        cfg["imap"] = {"server": "imap.test", "port": "993", "user": "u", "password": "p"}
        cfg["teams_watcher"] = {"terminplaner_api_key": "k"}
        with tempfile.TemporaryDirectory() as tmp:
            state = pathlib.Path(tmp) / "last"
            uidval = pathlib.Path(tmp) / "uidval"
            with patch.object(w, "STATE_FILE", str(state)), patch.object(w, "UIDVALIDITY_FILE", str(uidval)), \
                    patch.object(w.imaplib, "IMAP4_SSL", FakeIMAP):
                # .last_uid fehlt (Erststart)
                self.assertEqual(w.run_watcher(cfg), 1)
                self.assertFalse(state.exists())
                # UIDVALIDITY geändert
                state.write_text("100")
                uidval.write_text("777")
                self.assertEqual(w.run_watcher(cfg), 1)
                self.assertEqual((state.read_text(), uidval.read_text()), ("100", "777"))


if __name__ == "__main__":
    unittest.main()
