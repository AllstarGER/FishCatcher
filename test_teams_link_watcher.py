import email
import importlib.util
import json
import logging
import pathlib
import unittest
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


if __name__ == "__main__":
    unittest.main()
