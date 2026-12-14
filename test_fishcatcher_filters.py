import configparser
import importlib.util
import logging
import pathlib
import unittest
from unittest.mock import patch
from email.message import EmailMessage


def load_fishcatcher():
    original_basic_config = logging.basicConfig
    logging.basicConfig = lambda *args, **kwargs: None
    try:
        path = pathlib.Path(__file__).with_name("fishcatcher.py")
        spec = importlib.util.spec_from_file_location("fishcatcher", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        logging.basicConfig = original_basic_config


fc = load_fishcatcher()


def make_msg(from_header, subject, body="Bitte aktualisieren Sie Ihr Online-Banking Profil."):
    msg = EmailMessage()
    msg["From"] = from_header
    msg["Subject"] = subject
    msg.set_content(body)
    return msg


def make_html_msg(html):
    msg = EmailMessage()
    msg["From"] = "Sender <sender@example.com>"
    msg["Subject"] = "Test"
    msg.add_alternative(html, subtype="html")
    return msg


def make_spamassassin_config():
    config = configparser.ConfigParser()
    config["spamassassin"] = {
        "enabled": "true",
        "spamc_binary": "/usr/bin/spamc",
        "spamassassin_binary": "/usr/bin/spamassassin",
        "timeout": "3",
        "max_bytes": "100000",
    }
    return config


class FishcatcherFilterTests(unittest.TestCase):
    def assert_review(self, msg, expected_review, expected_bank_score=None, expected_brand_score=None):
        body = fc.get_body(msg)
        self.assertEqual(fc.requires_claude_review(msg, body), expected_review)
        if expected_bank_score is not None:
            self.assertEqual(fc.check_bank_brand_mismatch(msg, body), expected_bank_score)
        if expected_brand_score is not None:
            self.assertEqual(fc.get_brand_spoofing_score(msg, body), expected_brand_score)

    def test_apobank_claim_from_foreign_domain_forces_review(self):
        self.assert_review(
            make_msg("apoBank <info@yamanashi-seimitsu.co.jp>", "Service-Mitteilung: Aktion erforderlich"),
            True,
            expected_bank_score=30,
        )

    def test_zero_width_apobank_subject_forces_review(self):
        self.assert_review(
            make_msg("Kontakt <kontakt@example.org>", "AP\u200fOBA\u200fNK - Statusmeldung zu Ihrem Online-Ba\u200fnking"),
            True,
            expected_bank_score=30,
        )

    def test_generic_bank_display_name_is_compared_to_sender_domain(self):
        self.assert_review(
            make_msg("Muster Bank Kundenservice <info@unrelated.example>", "Bitte Zugang pruefen"),
            True,
            expected_bank_score=30,
        )
        self.assert_review(
            make_msg("Muster Bank <service@muster-bank.de>", "Terminbestaetigung"),
            False,
            expected_bank_score=0,
        )
        self.assert_review(
            make_msg("Muster Bank <info@musterbank.xyz>", "Aktion erforderlich", "Konto gesperrt, bitte Login pruefen"),
            True,
            expected_bank_score=30,
        )

    def test_body_only_bankverbindung_without_abuse_context_stays_safe(self):
        self.assert_review(
            make_msg(
                "Michelle Spier <masterdata@stockmeier.com>",
                "Kreditor 76369 - Bankverbindung",
                "Bitte beachten Sie unsere Bankverbindung in der Signatur.",
            ),
            False,
            expected_bank_score=0,
        )
        self.assert_review(
            make_msg("Blood Bank <info@klinikum.example>", "Termin", "Hallo"),
            False,
            expected_bank_score=0,
        )
        self.assert_review(
            make_msg("Datenbank Team <it@example.com>", "Wartung", "Hallo"),
            False,
            expected_bank_score=0,
        )

    def test_bank_brand_in_spoofed_domain_or_abuse_body_forces_review(self):
        self.assert_review(
            make_msg("security@sparkasse-login.de", "Neue Nachricht", "Hallo"),
            True,
            expected_bank_score=30,
        )
        self.assert_review(
            make_msg("Info <info@example.com>", "Ihre Sparkasse Nachricht", "Guten Tag, bitte lesen Sie die Nachricht."),
            True,
            expected_bank_score=30,
        )
        self.assert_review(
            make_msg("foo@example.com", "Ihre Nachricht", "Ihre Sparkasse: Konto gesperrt"),
            True,
            expected_bank_score=30,
        )

    def test_brand_body_and_local_part_need_abuse_context(self):
        self.assert_review(
            make_msg("service@example.net", "Benachrichtigung", "PayPal Konto gesperrt, bitte Login"),
            True,
            expected_brand_score=30,
        )
        self.assert_review(
            make_msg("support-paypal@example.net", "Benachrichtigung", "Konto gesperrt login erforderlich"),
            True,
            expected_brand_score=30,
        )
        self.assert_review(
            make_msg("service@example.net", "Benachrichtigung", "Wir nutzen PayPal gelegentlich."),
            False,
            expected_brand_score=0,
        )

    def test_consumer_google_microsoft_domains_do_not_flag_subject_only_brand_context(self):
        self.assert_review(
            make_msg("Person <person@gmail.com>", "Google Ads Report", "Hier ist der Report ohne Login-Aufforderung."),
            False,
            expected_brand_score=0,
        )
        self.assert_review(
            make_msg("Outlook User <user@outlook.com>", "Microsoft Teams Termin", "Normaler Teams-Link ohne Konto-Aktion."),
            False,
            expected_brand_score=0,
        )
        self.assert_review(
            make_msg("Google <security@gmail.com>", "Sicherheitswarnung", "Login erforderlich"),
            True,
            expected_brand_score=40,
        )
        self.assert_review(
            make_msg("Microsoft <account@outlook.com>", "Sicherheitswarnung", "Konto gesperrt"),
            True,
            expected_brand_score=40,
        )

    def test_s_web_is_not_web_de_spoofing(self):
        msg = make_msg("Info <info@s-web.de>", "Sparkasse", "Hallo")
        body = fc.get_body(msg)
        self.assertEqual(fc.get_brand_spoofing_score(msg, body), 0)
        self.assertEqual(fc.check_bank_brand_mismatch(msg, body), 0)

    def test_safelinks_rewrite_target_is_compared_before_wrapper_domain(self):
        msg = make_html_msg(
            '<a href="https://safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Flogin">'
            "https://outlook.com/login</a>"
        )
        body = fc.get_body(msg)
        self.assertEqual(fc.get_link_text_href_mismatch_score(body), 35)
        self.assertTrue(fc.requires_claude_review(msg, body))

        safe_msg = make_html_msg(
            '<a href="https://safelinks.protection.outlook.com/?url=https%3A%2F%2Foutlook.com%2Flogin">'
            "https://outlook.com/login</a>"
        )
        safe_body = fc.get_body(safe_msg)
        self.assertEqual(fc.get_link_text_href_mismatch_score(safe_body), 0)

    def test_spamassassin_falls_back_when_spamc_safe_fallback_returns_zero_zero(self):
        spamc_zero_zero = fc.subprocess.CompletedProcess(
            ["/usr/bin/spamc", "-x", "-c"],
            70,
            stdout=b"0/0\n",
            stderr=b"spamd unavailable",
        )
        local_spamassassin_hit = fc.subprocess.CompletedProcess(
            ["/usr/bin/spamassassin", "-t"],
            0,
            stdout=b"X-Spam-Status: Yes, score=1003.7 required=5.0 tests=GTUBE\n",
            stderr=b"",
        )

        with patch.object(fc.subprocess, "run", side_effect=[spamc_zero_zero, local_spamassassin_hit]) as run:
            result = fc.check_spamassassin(b"Subject: spam\n\nGTUBE\n", make_spamassassin_config())

        self.assertEqual(result["score"], 1003.7)
        self.assertEqual(result["threshold"], 5.0)
        self.assertIn("-x", run.call_args_list[0].args[0])
        self.assertEqual(run.call_args_list[1].args[0], ["/usr/bin/spamassassin", "-t"])

    def test_spamassassin_parser_accepts_spamc_and_x_spam_status_formats(self):
        self.assertEqual(fc.parse_spamassassin_score("9.2/5.0"), (9.2, 5.0))
        self.assertEqual(
            fc.parse_spamassassin_score("X-Spam-Status: Yes, score=1003.7 required=5.0 tests=GTUBE"),
            (1003.7, 5.0),
        )

    def test_spamassassin_fallback_ignores_outlook_2004_12_and_body_ratios(self):
        # Regression 2026-12-14: spamc-Timeout -> spamassassin -t druckt die
        # gesamte Rohmail vor dem Report aus. Die alte Regex las '2004/12' aus
        # 'http://schemas.microsoft.com/office/2004/12/omml' als Score 2004.0/12.0
        # und verschob echte ASA-Teams-Einladungen (WWGLAS, Steinco) nach Spam.
        sa_output_en = (
            "Received: from mail.example.com\n"
            "From: \"Krause, Frank - WWGLAS\" <frank.krause@wwglas.de>\n"
            "Subject: ASA Sitzung\n"
            "X-Spam-Status: No, score=-3.7 required=5.0 tests=DKIM_VALID,\n"
            " SPF_PASS autolearn=ham\n"
            "\n"
            "<html xmlns:m=\"http://schemas.microsoft.com/office/2004/12/omml\">\n"
            "Tel 0271 338/5855, Ref 2732/3654\n"
            "X-Spam-Status: Yes, score=999.0 required=5.0\n"
            "</html>\n\n"
            "Content analysis details:   (-3.7 points, 5.0 required)\n"
        )
        self.assertEqual(fc.parse_spamassassin_score(sa_output_en, allow_bare_ratio=False), (-3.7, 5.0))
        self.assertEqual(fc.parse_spamassassin_score(sa_output_en), (-3.7, 5.0))

        sa_output_de = (
            "From: Kunde <k@westmark.de>\n"
            "X-Spam-Status: No,\n"
            "\tscore=-2.4 required=5.0 tests=SPF_PASS\n"
            "\n"
            "Telefon 338/5855\n"
            "Inhaltsanalyse im Detail:   (-2.4 Punkte, 5.0 ben\u00f6tigt)\n"
        )
        self.assertEqual(fc.parse_spamassassin_score(sa_output_de, allow_bare_ratio=False), (-2.4, 5.0))

        # Body-only X-Spam-Status ohne echten Header/Report darf nicht zaehlen
        spoofed_only = "From: a@b.de\nSubject: Hi\n\n2004/12\nX-Spam-Status: Yes, score=99.0 required=5.0\n"
        self.assertIsNone(fc.parse_spamassassin_score(spoofed_only, allow_bare_ratio=False))

    def test_spamassassin_fallback_handles_timeout_with_outlook_xml_body(self):
        sa_out = (
            "From: frank.krause@wwglas.de\n"
            "X-Spam-Status: No, score=-3.7 required=5.0\n\n"
            "xmlns:m=\"http://schemas.microsoft.com/office/2004/12/omml\"\n\n"
            "Content analysis details:   (-3.7 points, 5.0 required)\n"
        ).encode("utf-8")
        local_sa = fc.subprocess.CompletedProcess(["/usr/bin/spamassassin", "-t"], 0, stdout=sa_out, stderr=b"")
        with patch.object(
            fc.subprocess,
            "run",
            side_effect=[fc.subprocess.TimeoutExpired(["/usr/bin/spamc"], 3), local_sa],
        ):
            result = fc.check_spamassassin(b"Subject: ASA Sitzung\n\n2004/12", make_spamassassin_config())
        self.assertEqual(result["score"], -3.7)
        self.assertEqual(result["threshold"], 5.0)
        self.assertFalse(fc.is_spamassassin_spam(result, 8.0))

    def test_broken_url_with_trailing_bracket_does_not_raise(self):
        # Regression: 'http://www.elektrosysteme.de]' warf ValueError('Invalid IPv6 URL')
        # und stoppte den gesamten Lauf ab UID 10081 (26.05.–16.10.2026).
        body = "Signatur: <http://www.elektrosysteme.de]> und https://david.tobit.software]"
        self.assertEqual(fc.get_url_domain("http://www.elektrosysteme.de]"), "www.elektrosysteme.de")
        self.assertEqual(fc.check_urls(body), 0)
        self.assertEqual(fc.get_link_text_href_mismatch_score('<a href="http://x.de]">http://y.de]</a>'), 35)
        msg = make_msg("Kunde <k@elektrosysteme.de>", "AUTOREPLY Re: Terminvorschlag", body)
        score, _ = fc.calculate_score(msg)
        self.assertEqual(score, 0)

    def test_invisible_chars_in_display_name_or_subject_are_strong_signal(self):
        msg = make_msg("ap\u200foBan\u200fk\ufeff <stewart@gmx.us>", "[Aktion erforderlich] Fall 1587-74", "Bitte Daten abgleichen.")
        self.assertEqual(fc.check_encoding_tricks(msg), 45)
        self.assertTrue(fc.requires_claude_review(msg))
        msg = make_msg("Max Mustermann <max@example.de>", "Ihre Eink\u200fommensteu\u200fer", "Hallo")
        self.assertEqual(fc.check_encoding_tricks(msg), 45)
        # Soft-Hyphen zaehlt ebenfalls
        msg = make_msg("Spar\u00adkasse <x@example.de>", "Hallo", "Hallo")
        self.assertEqual(fc.check_encoding_tricks(msg), 45)

    def test_cyrillic_patient_names_are_not_penalized(self):
        msg = make_msg("=?UTF-8?B?0JvRjtC00LzQuNC70LA=?= <ludmila@gmail.com>", "Anfrage Untersuchung Klasse C", "Guten Tag, ich brauche einen Termin.")
        self.assertEqual(fc.check_encoding_tricks(msg), 0)
        self.assertEqual(fc.check_freemail_institution(msg), 0)
        score, _ = fc.calculate_score(msg)
        self.assertLess(score, 30)

    def test_mixed_script_homoglyph_is_flagged(self):
        msg = make_msg("Sp\u0430rkasse <x@example.de>", "Hallo", "Hallo")  # kyrillisches а
        self.assertEqual(fc.check_encoding_tricks(msg), 30)

    def test_freemail_with_institutional_display_name(self):
        msg = make_msg("ELSTER Info <jose8397@mail.com>", "Hallo", "Hallo")
        self.assertEqual(fc.check_freemail_institution(msg), 40)  # 25 Institution + 15 exotische Freemail
        msg = make_msg("Erstattungshinweis <fermina@gmail.com>", "Hallo", "Hallo")
        self.assertEqual(fc.check_freemail_institution(msg), 25)
        msg = make_msg("Dr. med. Georg Voos <dr.georg.voos@gmx.de>", "Hallo", "Hallo")
        self.assertEqual(fc.check_freemail_institution(msg), 0)
        msg = make_msg("Service Team <service@firma.de>", "Hallo", "Hallo")
        self.assertEqual(fc.check_freemail_institution(msg), 0)

    def test_elster_phishing_reaches_claude_threshold(self):
        msg = make_msg(
            "=?UTF-8?Q?ELS=E2=80=8FTE=E2=80=8FR=EF=BB=BF_=E2=80=A2_Info?= <jose8397@mail.com>",
            "Ihre Eink\u200fommensteu\u200fer Überm\u200fittlung notwendig",
            "Ihre Steuererklärung: Übermittlung erforderlich. https://bit.ly/x",
        )
        score, details = fc.calculate_score(msg)
        self.assertGreaterEqual(score, 70, details)
        self.assertTrue(fc.requires_claude_review(msg))



class NotifyFailureTests(unittest.TestCase):
    def run_notify(self, marker, returncode):
        with patch.object(fc, "ALERT_MARKER", marker), patch.object(fc, "REPAIR_HELPER", "/test/hand-to-repair.sh"), \
                patch.object(fc.subprocess, "run", return_value=type("R", (), {"returncode": returncode})()) as run:
            fc.notify_failure(RuntimeError("<kaputt>"))
        return run

    def test_hands_over_and_throttles(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            marker = pathlib.Path(d) / "alerted"
            run = self.run_notify(str(marker), 1)
            self.assertFalse(marker.exists())   # nothing delivered -> next run tries again
            run = self.run_notify(str(marker), 3)
            args = run.call_args.args[0]
            self.assertEqual(args[:3], ["/test/hand-to-repair.sh", "fishcatcher", "Fishcatcher abgebrochen"])
            self.assertIn("RuntimeError: &lt;kaputt&gt;", args[3])
            self.assertTrue(marker.exists())
            self.assertFalse(self.run_notify(str(marker), 0).called)   # 6-h throttle



def load_cleaner():
    path = pathlib.Path(__file__).with_name("portal_auto_reply_cleaner.py")
    spec = importlib.util.spec_from_file_location("portal_auto_reply_cleaner", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ExpungeTests(unittest.TestCase):
    class FakeMail:
        def __init__(self, capabilities):
            self.capabilities = capabilities  # imaplib (Python 3) liefert str, nicht bytes
            self.calls = []

        def uid(self, *args):
            self.calls.append(("uid",) + args)
            return "OK", [None]

        def expunge(self):
            self.calls.append(("expunge",))
            return "OK", [None]

    def test_uidplus_with_str_capabilities(self):
        mail = self.FakeMail(("IMAP4REV1", "UIDPLUS"))
        load_cleaner().expunge_deleted_uids(mail, [b"12938", b"12939"])
        self.assertEqual(mail.calls, [("uid", "EXPUNGE", "12938,12939")])

    def test_without_uidplus_falls_back_to_expunge(self):
        mail = self.FakeMail(("IMAP4REV1",))
        load_cleaner().expunge_deleted_uids(mail, [b"7"])
        self.assertEqual(mail.calls, [("expunge",)])


class ImapUnavailableTests(unittest.TestCase):
    def test_reports_only_after_30_minutes_and_only_once(self):
        import contextlib, io, tempfile
        from datetime import datetime, timedelta

        cleaner = load_cleaner()
        with tempfile.TemporaryDirectory() as tmp:
            cleaner.IMAP_DOWN_PATH = pathlib.Path(tmp) / "down"

            def run_once():
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertLogs(level="WARNING"):
                    self.assertEqual(cleaner.imap_unavailable("[UNAVAILABLE] x"), 0)
                return err.getvalue()

            self.assertEqual(run_once(), "")  # first failure: only logged
            self.assertTrue(cleaner.IMAP_DOWN_PATH.exists())
            self.assertEqual(run_once(), "")  # still under 30 minutes

            since = datetime.now(cleaner.LOCAL_TZ) - timedelta(minutes=31)
            cleaner.IMAP_DOWN_PATH.write_text(since.isoformat() + "\n")
            self.assertIn("IMAP-Login seit", run_once())
            self.assertEqual(run_once(), "")  # no repeat while the outage lasts


if __name__ == "__main__":
    unittest.main()
