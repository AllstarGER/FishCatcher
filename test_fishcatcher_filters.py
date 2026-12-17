import logging
logging.basicConfig(handlers=[logging.NullHandler()], force=True)  # Tests nie ins Live-Log (/var/log/...)

import configparser
import importlib.util
import logging
import pathlib
import subprocess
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
        self.assertEqual(mail.calls, [("uid", "SEARCH", None, "DELETED"), ("expunge",)])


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


class FishcatcherHardeningTests(unittest.TestCase):
    def test_is_safe_url_rejects_userinfo_spoof_and_allows_legit(self):
        self.assertFalse(fc.is_safe_url("https://teams.microsoft.com:x@evil.xyz/login"))
        self.assertFalse(fc.is_safe_url("https://microsoft.com@evil.xyz/phish"))
        self.assertTrue(fc.is_safe_url("https://teams.microsoft.com/meet/123456"))
        self.assertFalse(fc.is_safe_url("https://evil-microsoft.com/login"))

    def test_check_urls_exact_shortener_and_ip_matching(self):
        # Regression: 't.co' Substring traf frueher 'chatgpt.com'
        self.assertEqual(fc.check_urls("Link: https://chatgpt.com/s/abc123"), 0)
        self.assertEqual(fc.check_urls("Link: https://app.lexware.de/portal"), 0)
        self.assertEqual(fc.check_urls("Kurzlink: https://t.co/xyz123"), 5)
        self.assertEqual(fc.check_urls("Kurzlink: https://www.is.gd/xyz123"), 5)
        self.assertEqual(fc.check_urls("IP: http://1.2.3.4/info"), 10)
        self.assertEqual(fc.check_urls("IP Login: http://1.2.3.4/login"), 20)

    def test_check_from_reply_mismatch_allows_subdomains_and_decodes_mime(self):
        msg_sub = make_msg("Lexware <no-reply@app.lexware.de>", "Rechnung")
        msg_sub["Reply-To"] = "Support <support@lexware.de>"
        self.assertEqual(fc.check_from_reply_mismatch(msg_sub), 0)

        msg_sub_rev = make_msg("Lexware <support@lexware.de>", "Rechnung")
        msg_sub_rev["Reply-To"] = "no-reply@mail.lexware.de"
        self.assertEqual(fc.check_from_reply_mismatch(msg_sub_rev), 0)

        msg_diff = make_msg("=?UTF-8?Q?Kunde?= <info@firma.de>", "Frage")
        msg_diff["Reply-To"] = "attacker@evil.example"
        self.assertEqual(fc.check_from_reply_mismatch(msg_diff), 20)

    def test_get_body_handles_unknown_charset_and_combines_parts_skipping_attachments(self):
        from email.mime.multipart import MIMEMultipart
        from email.mime.text import MIMEText

        msg = MIMEMultipart()
        msg["From"] = "sender@example.de"
        msg["Subject"] = "Multipart"

        p1 = MIMEText("Erster Absatz", "plain", "utf-8")
        p1.set_param("charset", "unknown-8bit")
        msg.attach(p1)

        p2 = MIMEText("Zweiter Absatz mit https://evil.example/login", "plain", "utf-8")
        msg.attach(p2)

        p_html = MIMEText("<p>HTML Inhalt</p>", "html", "utf-8")
        msg.attach(p_html)

        p_att = MIMEText("Geheimer Anhang", "plain", "utf-8")
        p_att.add_header("Content-Disposition", "attachment", filename="notes.txt")
        msg.attach(p_att)

        body = fc.get_body(msg)
        self.assertIn("Erster Absatz", body)
        self.assertIn("Zweiter Absatz", body)
        self.assertIn("HTML Inhalt", body)
        self.assertNotIn("Geheimer Anhang", body)

    def test_suspicious_attachments_score_35_and_force_claude_review(self):
        for filename in ("rechnung.exe", "dokument.lnk", "script.hta", "image.iso"):
            msg = make_msg("Kunde <k@firma.de>", "Dokument", "Bitte ansehen.")
            msg.add_attachment(b"dummy", maintype="application", subtype="octet-stream", filename=filename)
            self.assertEqual(fc.check_attachments(msg), 35, filename)
            self.assertTrue(fc.requires_claude_review(msg), filename)

        safe_msg = make_msg("Kunde <k@firma.de>", "Dokument", "Bitte ansehen.")
        safe_msg.add_attachment(b"%PDF-1.4", maintype="application", subtype="pdf", filename="befund.pdf")
        self.assertEqual(fc.check_attachments(safe_msg), 0)
        self.assertFalse(fc.requires_claude_review(safe_msg))

    def test_html_attachment_is_scored_and_forces_claude_review(self):
        form = b'<form action="https://evil.example/login"><input type="password"></form>'
        for maintype, subtype, filename in (
            ("text", "html", "Rechnung.html"),
            ("application", "octet-stream", "Rechnung.HTM"),
            ("image", "svg+xml", "scan.svg"),
        ):
            with self.subTest(filename=filename):
                msg = make_msg("Kunde <k@firma.de>", "Rechnung", "Siehe Anhang.")
                msg.add_attachment(form, maintype=maintype, subtype=subtype, filename=filename)
                self.assertIn("https://evil.example/login", fc.get_body(msg))
                self.assertTrue(fc.requires_claude_review(msg))
                _, details = fc.calculate_score(msg)
                self.assertTrue(any(d.startswith("html_forms=") for d in details), details)

    def test_html_attachment_reaches_claude_despite_long_text(self):
        msg = make_msg("Kunde <k@firma.de>", "Rechnung", "Harmloser Text. " * 400)
        msg.add_attachment(b'<a href="https://evil.example/login">Anmelden</a>',
                           maintype="text", subtype="html", filename="Rechnung.html")
        config = configparser.ConfigParser()
        done = subprocess.CompletedProcess([], 0, stdout="PHISHING \u2014 Test", stderr="")
        with patch.object(fc.subprocess, "run", return_value=done) as run:
            self.assertIs(fc.ask_claude(msg, config, []), True)
        prompt = run.call_args[0][0][2]
        self.assertIn("Rechnung.html", prompt)
        self.assertIn("https://evil.example/login", prompt)

    def test_from_domain_spoofing_allows_legit_subdomains_and_new_brands(self):
        for sender in (
            "info@mail.telekom.de",
            "service@service.sparkasse-siegen.de",
            "noreply@mail.dkb.de",
            "account@login.microsoft365.com",
            "info@mailer.netflix.com",
            "service@mail.volksbank.de",
            "info@service.postbank.de",
        ):
            self.assertEqual(fc.check_from_domain_spoofing(make_msg(sender, "Info", "Hallo")), 0, sender)

        self.assertEqual(fc.check_from_domain_spoofing(make_msg("a@paypal123.com", "Info", "Hallo")), 15)
        self.assertEqual(fc.check_from_domain_spoofing(make_msg("a@telekom.xyz", "Info", "Hallo")), 20)

    def test_parse_claude_verdict_handles_markdown_and_blank_lines(self):
        self.assertIs(fc.parse_claude_verdict("PHISHING — Eindeutig gefaelscht"), True)
        self.assertIs(fc.parse_claude_verdict("\n\n**PHISHING** - Fake Login"), True)
        self.assertIs(fc.parse_claude_verdict("> `SAFE` - Echte Kundenmail"), False)
        self.assertIsNone(fc.parse_claude_verdict("Unklar, bitte manuell pruefen"))
        self.assertIsNone(fc.parse_claude_verdict(""))

    def test_parse_imap_folder_name_and_ensure_fish_folder_exact_match(self):
        self.assertEqual(fc.parse_imap_folder_name(b'(\\HasNoChildren) "/" "MySpam"'), "MySpam")
        self.assertEqual(fc.parse_imap_folder_name(b'(\\HasNoChildren) "/" Spam'), "Spam")

        class FakeConn:
            def __init__(self, entries):
                self.entries = entries
                self.created = []
                self.subscribed = []

            def list(self):
                return "OK", self.entries

            def create(self, name):
                self.created.append(name)
                return "OK", []

            def subscribe(self, name):
                self.subscribed.append(name)
                return "OK", []

        conn_missing = FakeConn([b'(\\HasNoChildren) "/" "MySpam"'])
        fc.ensure_fish_folder(conn_missing, "Spam")
        self.assertEqual(conn_missing.created, ['"Spam"'])
        self.assertEqual(conn_missing.subscribed, ['"Spam"'])

        conn_present = FakeConn([b'(\\HasNoChildren) "/" "Spam"'])
        fc.ensure_fish_folder(conn_present, "Spam")
        self.assertEqual(conn_present.created, [])

    def test_move_to_folder_uses_uidplus_quotes_and_checks_store(self):
        class FakeMoveConn:
            def __init__(self, capabilities, store_status="OK"):
                self.capabilities = capabilities
                self.store_status = store_status
                self.calls = []

            def uid(self, cmd, *args):
                self.calls.append(("uid", cmd) + args)
                if cmd == "STORE":
                    return self.store_status, []
                return "OK", []

            def expunge(self):
                self.calls.append(("expunge",))
                return "OK", []

        c_uidplus = FakeMoveConn(("IMAP4REV1", "UIDPLUS"))
        self.assertTrue(fc.move_to_folder(c_uidplus, b"42", "Fish Folder"))
        self.assertEqual(
            c_uidplus.calls,
            [
                ("uid", "COPY", b"42", '"Fish Folder"'),
                ("uid", "STORE", b"42", "+FLAGS.SILENT", "(\\Deleted)"),
                ("uid", "EXPUNGE", "42"),
            ],
        )

        c_fallback = FakeMoveConn(("IMAP4REV1",))
        self.assertTrue(fc.move_to_folder(c_fallback, b"42", "Spam"))
        self.assertEqual(c_fallback.calls[-1], ("expunge",))

        c_store_fail = FakeMoveConn(("IMAP4REV1", "UIDPLUS"), store_status="NO")
        self.assertFalse(fc.move_to_folder(c_store_fail, b"42", "Spam"))
        self.assertEqual(len(c_store_fail.calls), 2)


class ProcessMailboxHardeningTests(unittest.TestCase):
    def _make_config(self):
        cfg = configparser.RawConfigParser()
        cfg["imap"] = {
            "server": "imap.example.test",
            "port": "993",
            "user": "info@example.test",
            "password": "secret%value",
            "folder_inbox": "INBOX",
            "folder_fish": "Fish",
            "folder_spam": "Spam",
        }
        cfg["thresholds"] = {"auto_fish": "70", "claude_check": "30", "spamassassin_spam": "8.0"}
        cfg["spamassassin"] = {"enabled": "false"}
        return cfg

    def test_numeric_uid_ordering_vanished_fetch_and_timeout(self):
        import tempfile

        raw_safe = make_msg("Kunde <kunde@firma.de>", "Normale Frage", "Hallo, bitte Rueckruf.").as_bytes()
        created_kwargs = {}
        fetched_order = []

        class FakeIMAP:
            capabilities = ("IMAP4REV1", "UIDPLUS")

            def __init__(self, server, port, timeout=None):
                created_kwargs["server"] = server
                created_kwargs["port"] = port
                created_kwargs["timeout"] = timeout
                self.logged_out = False

            def login(self, user, pw):
                return "OK", []

            def list(self):
                return "OK", [b'(\\HasNoChildren) "/" "Fish"', b'(\\HasNoChildren) "/" "Spam"']

            def select(self, folder):
                return "OK", [b"1"]

            def response(self, code):
                return code, [b"12345"]

            def uid(self, cmd, *args):
                if cmd == "SEARCH":
                    # Bewusst unsortiert ueber die 4->5-stellige Grenze + geloeschte UID 9999
                    return "OK", [b"10000 9999 9998"]
                if cmd == "FETCH":
                    uid = args[0]
                    fetched_order.append(uid)
                    if uid == b"9999":
                        return "OK", [None]  # parallel geloescht
                    return "OK", [(b"1 (BODY[] {10})", raw_safe), b")"]
                return "OK", []

            def logout(self):
                self.logged_out = True
                return "BYE", []

        with tempfile.TemporaryDirectory() as tmp:
            state_file = pathlib.Path(tmp) / ".last_uid"
            uidval_file = pathlib.Path(tmp) / ".uidvalidity"
            unavail_file = pathlib.Path(tmp) / ".unavail"
            state_file.write_text("9998")
            uidval_file.write_text("12345")

            with patch.object(fc, "STATE_FILE", str(state_file)), \
                 patch.object(fc, "UIDVALIDITY_FILE", str(uidval_file)), \
                 patch.object(fc, "IMAP_UNAVAILABLE_MARKER", str(unavail_file)), \
                 patch.object(fc.imaplib, "IMAP4_SSL", FakeIMAP):
                fc.process_mailbox(self._make_config())

            self.assertEqual(created_kwargs["timeout"], fc.IMAP_TIMEOUT_SECONDS)
            self.assertEqual(fetched_order, [b"9999", b"10000"])
            self.assertEqual(state_file.read_text(), "10000")

    def test_missing_last_uid_initializes_without_backlog_scan_and_zero_scans_uid_1(self):
        import tempfile

        raw_safe = make_msg("Kunde <kunde@firma.de>", "Erste Mail", "Hallo").as_bytes()

        class FakeIMAP:
            def __init__(self, all_uids, fetch_calls):
                self.all_uids = all_uids
                self.fetch_calls = fetch_calls

            def __call__(self, server, port, timeout=None):
                return self

            def login(self, user, pw):
                return "OK", []

            def list(self):
                return "OK", [b'(\\HasNoChildren) "/" "Fish"']

            def select(self, folder):
                return "OK", [b"1"]

            def response(self, code):
                return code, [b"999"]

            def uid(self, cmd, *args):
                if cmd == "SEARCH":
                    return "OK", [self.all_uids]
                if cmd == "FETCH":
                    self.fetch_calls.append(args[0])
                    return "OK", [(b"1 (BODY[] {10})", raw_safe), b")"]
                return "OK", []

            def logout(self):
                return "BYE", []

        with tempfile.TemporaryDirectory() as tmp:
            state_file = pathlib.Path(tmp) / ".last_uid"
            uidval_file = pathlib.Path(tmp) / ".uidvalidity"
            unavail_file = pathlib.Path(tmp) / ".unavail"

            # 1) Fehlende .last_uid -> initialisiert auf 500 ohne FETCH
            fetch_calls = []
            with patch.object(fc, "STATE_FILE", str(state_file)), \
                 patch.object(fc, "UIDVALIDITY_FILE", str(uidval_file)), \
                 patch.object(fc, "IMAP_UNAVAILABLE_MARKER", str(unavail_file)), \
                 patch.object(fc.imaplib, "IMAP4_SSL", FakeIMAP(b"1 2 500", fetch_calls)):
                fc.process_mailbox(self._make_config())
            self.assertEqual(fetch_calls, [])
            self.assertEqual(state_file.read_text(), "500")

            # 2) Leeres Postfach initialisiert ("0") -> erste echte Mail UID 1 wird gescannt
            state_file.write_text("0")
            fetch_calls2 = []
            with patch.object(fc, "STATE_FILE", str(state_file)), \
                 patch.object(fc, "UIDVALIDITY_FILE", str(uidval_file)), \
                 patch.object(fc, "IMAP_UNAVAILABLE_MARKER", str(unavail_file)), \
                 patch.object(fc.imaplib, "IMAP4_SSL", FakeIMAP(b"1", fetch_calls2)):
                fc.process_mailbox(self._make_config())
            self.assertEqual(fetch_calls2, [b"1"])
            self.assertEqual(state_file.read_text(), "1")

    def test_transient_imap_unavailable_throttles_alert_and_main_exits_1_keeping_lock(self):
        import tempfile

        class UnavailIMAP:
            def __init__(self, server, port, timeout=None):
                pass

            def login(self, user, pw):
                raise fc.imaplib.IMAP4.error("[UNAVAILABLE] Temporary login block")

            def logout(self):
                return "BYE", []

        with tempfile.TemporaryDirectory() as tmp:
            unavail_file = pathlib.Path(tmp) / ".unavail"
            lock_file = pathlib.Path(tmp) / "fishcatcher.lock"

            with patch.object(fc, "IMAP_UNAVAILABLE_MARKER", str(unavail_file)), \
                 patch.object(fc.imaplib, "IMAP4_SSL", UnavailIMAP), \
                 patch.object(fc, "notify_failure") as notify_mock:
                with self.assertRaises(fc.TransientImapUnavailable):
                    fc.process_mailbox(self._make_config())
                notify_mock.assert_not_called()
                self.assertTrue(unavail_file.exists())

                # 31 Minuten spaeter -> Alert wird ausgeloest
                unavail_file.write_text(str(fc.time.time() - 31 * 60))
                with self.assertRaises(fc.TransientImapUnavailable):
                    fc.process_mailbox(self._make_config())
                notify_mock.assert_called_once()

            # main() liefert Exit-Code 1 und loescht die Lockdatei NICHT
            with patch.object(fc, "LOCK_FILE", str(lock_file)), \
                 patch.object(fc, "process_mailbox", side_effect=fc.TransientImapUnavailable("busy")), \
                 patch.object(fc, "notify_failure") as notify_mock:
                with self.assertRaises(SystemExit) as ctx:
                    fc.main()
                self.assertEqual(ctx.exception.code, 1)
                notify_mock.assert_not_called()
                self.assertTrue(lock_file.exists())


class PortalAutoReplyCleanerHardeningTests(unittest.TestCase):
    def test_parse_internaldate_and_imap_date_locale_independent(self):
        from datetime import datetime

        cleaner = load_cleaner()
        dt_winter = cleaner.parse_internaldate('1 (INTERNALDATE "14-Dec-2026 08:09:01 +0100")')
        self.assertIsNotNone(dt_winter)
        self.assertEqual((dt_winter.year, dt_winter.month, dt_winter.day, dt_winter.hour, dt_winter.minute), (2026, 12, 14, 8, 9))

        dt_may = cleaner.parse_internaldate('2 (INTERNALDATE "05-May-2026 10:15:00 +0200")')
        self.assertIsNotNone(dt_may)
        self.assertEqual((dt_may.year, dt_may.month, dt_may.day, dt_may.hour, dt_may.minute), (2026, 5, 5, 10, 15))

        self.assertEqual(cleaner.imap_date(datetime(2026, 12, 14)), "14-Dec-2026")
        self.assertEqual(cleaner.imap_date(datetime(2026, 3, 5)), "05-Mar-2026")

    def test_subject_matches_requires_non_empty_invite_subject(self):
        cleaner = load_cleaner()
        self.assertFalse(cleaner.subject_matches("Automatische Antwort: Abwesend", ""))
        self.assertFalse(cleaner.subject_matches("Automatische Antwort: Abwesend", "   "))
        self.assertTrue(cleaner.subject_matches("Automatische Antwort: Einladung Vorsorge", "Einladung Vorsorge"))

    def test_decode_mime_handles_unknown_charset(self):
        cleaner = load_cleaner()
        self.assertEqual(cleaner.decode_mime("=?unknown-8bit?Q?Test_Betreff?="), "Test Betreff")

    def test_broken_header_never_raises_in_any_decoder(self):
        # Ein defekter Betreff stoppte sonst FishCatcher und damit die ganze FreeScout-Kette.
        import spam_watcher_common
        with patch.object(logging, "basicConfig"):  # sonst landet die Testausgabe im Live-Log
            import teams_link_watcher
        decoders = {
            "fishcatcher": fc.decode_mime_header,
            "auto_reply_cleaner": load_cleaner().decode_mime,
            "spam_watcher_common": spam_watcher_common.decode_mime_header,
            "teams_link_watcher": teams_link_watcher.decode_mime_header,
        }
        for name, decode in decoders.items():
            for broken in ("=?utf-8?B?A?=", "=?utf-8?B?QUJDR?= Rechnung", "=?a\x00b?Q?Rechnung?="):
                with self.subTest(decoder=name, header=broken):
                    self.assertTrue(decode(broken))

    def test_broken_body_charset_and_filename_do_not_bypass_checks(self):
        # Sonst bricht das Scoring ab und die Mail bleibt ungeprüft in der INBOX.
        import email
        import spam_watcher_common
        with patch.object(logging, "basicConfig"):  # sonst landet die Testausgabe im Live-Log
            import teams_link_watcher
        for charset in ("idna", "undefined"):
            raw = (
                "From: a@example.com\r\nSubject: Test\r\nMIME-Version: 1.0\r\n"
                'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
                f'--b\r\nContent-Type: text/plain; charset="{charset}"\r\n\r\nKonto gesperrt\r\n'
                "--b\r\nContent-Type: application/octet-stream\r\n"
                f"Content-Disposition: attachment; filename*={charset}''rechnung.exe\r\n\r\nx\r\n--b--\r\n"
            ).encode()
            msg = email.message_from_bytes(raw)
            with self.subTest(charset=charset, part="body"):
                self.assertIn("Konto gesperrt", fc.get_body(msg))
            with self.subTest(charset=charset, part="score"):
                _, details = fc.calculate_score(msg)
                self.assertIn("suspicious_attachments=35", details)
            with self.subTest(charset=charset, part="spam_watcher"):
                summary = str(spam_watcher_common.extract_email_summary(raw))
                self.assertIn("Konto gesperrt", summary)
                self.assertIn("rechnung.exe", summary)
            with self.subTest(charset=charset, part="teams_watcher"):
                teams_link_watcher.extract_teams_mail_payload(raw)


class RawHeaderAndExpungeSafetyTests(unittest.TestCase):
    RAW = (b"From: Bank \xc3\xbc <alert@evil.example>\r\nReply-To: x@other.example\r\n"
           b"Authentication-Results: mx; spf=fail; \xc3\xbc\r\nSubject: Konto gesperr\xc3\xbc\r\n\r\nHallo")

    def test_raw_byte_headers_are_scored(self):
        import email as email_mod
        msg = email_mod.message_from_bytes(self.RAW)
        self.assertEqual(fc.check_auth_results(msg), 15)
        self.assertGreater(fc.check_from_reply_mismatch(msg), 0)
        score, details = fc.calculate_score(msg)
        self.assertIn("auth_results=15", details)

    class Conn:
        def __init__(self, caps, server_caps, deleted):
            self.capabilities, self.server_caps, self.deleted, self.calls = caps, server_caps, deleted, []

        def capability(self):
            return "OK", [" ".join(self.server_caps).encode()]

        def uid(self, cmd, *args):
            self.calls.append((cmd,) + args)
            if cmd == "SEARCH":
                return "OK", [" ".join(self.deleted).encode()]
            return "OK", [None]

        def expunge(self):
            self.calls.append(("EXPUNGE-ALL",))
            return "OK", [None]

    def test_uidplus_announced_only_after_login_is_used(self):
        conn = self.Conn(("IMAP4REV1",), ("IMAP4REV1", "UIDPLUS"), ["42", "77"])
        self.assertTrue(fc.move_to_folder(conn, b"42", "Fish"))
        self.assertIn(("EXPUNGE", "42"), conn.calls)
        self.assertNotIn(("EXPUNGE-ALL",), conn.calls)

    def test_without_uidplus_foreign_deleted_mail_is_not_expunged(self):
        conn = self.Conn(("IMAP4REV1",), ("IMAP4REV1",), ["42", "77"])
        self.assertFalse(fc.move_to_folder(conn, b"42", "Fish"))
        self.assertNotIn(("EXPUNGE-ALL",), conn.calls)
        conn = self.Conn(("IMAP4REV1",), ("IMAP4REV1",), ["42"])
        self.assertTrue(fc.move_to_folder(conn, b"42", "Fish"))
        self.assertIn(("EXPUNGE-ALL",), conn.calls)

    def test_cleaner_does_not_expunge_foreign_deleted_mail(self):
        conn = self.Conn(("IMAP4REV1",), ("IMAP4REV1",), ["7", "9"])
        with self.assertRaises(RuntimeError):
            load_cleaner().expunge_deleted_uids(conn, [b"7"])
        self.assertNotIn(("EXPUNGE-ALL",), conn.calls)


class ReviewFindingsTests(unittest.TestCase):
    """Befunde 11, 13, 17 aus dem Review vom 15.12.2026."""

    def test_encoded_comma_in_display_name_keeps_the_address(self):
        import email as email_mod  # wie live: compat32-Parser, EmailMessage würde den Namen schon quoten

        msg = email_mod.message_from_bytes(
            b"From: =?utf-8?q?M=C3=BCller=2C_Hans?= <hans@firma.de>\r\n"
            b"Reply-To: attacker@evil.example\r\nSubject: Frage\r\n\r\nHallo")
        self.assertEqual(fc.check_from_reply_mismatch(msg), 20)
        dhl = email_mod.message_from_bytes(
            b"From: =?utf-8?q?DHL=2C_Kundenservice?= <info@evil.example>\r\nSubject: Paket\r\n\r\nIhre Sendung")
        self.assertEqual(fc.get_brand_spoofing_score(dhl), 40)

    def _run(self, imap_cls, last_uid=None, uidvalidity=None):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            files = {name: pathlib.Path(tmp) / name for name in ("last", "uidval", "unavail", "moves")}
            if last_uid is not None:
                files["last"].write_text(last_uid)
            if uidvalidity is not None:
                files["uidval"].write_text(uidvalidity)
            with patch.object(fc, "STATE_FILE", str(files["last"])), \
                 patch.object(fc, "UIDVALIDITY_FILE", str(files["uidval"])), \
                 patch.object(fc, "IMAP_UNAVAILABLE_MARKER", str(files["unavail"])), \
                 patch.object(fc, "MOVE_FAILURES_FILE", str(files["moves"]), create=True), \
                 patch.object(fc.imaplib, "IMAP4_SSL", imap_cls):
                results = []
                for _ in range(3):
                    try:
                        fc.process_mailbox(ProcessMailboxHardeningTests()._make_config())
                        results.append("ok")
                    except RuntimeError:
                        results.append("error")
                    results.append(files["last"].read_text() if files["last"].exists() else None)
                    results.append(files["uidval"].read_text() if files["uidval"].exists() else None)
                return results

    @staticmethod
    def _imap(search_status="OK", copy_status="OK", calls=None):
        raw = make_msg("Kunde <kunde@firma.de>", "Paket", "Hallo").as_bytes()

        class FakeIMAP:
            def __init__(self, *args, **kwargs):
                pass

            def login(self, *args):
                return "OK", []

            def list(self):
                return "OK", [b'(\\HasNoChildren) "/" "Fish"']

            select = logout = login

            def response(self, code):
                return code, [b"2"]

            def uid(self, cmd, *args):
                if calls is not None:
                    calls.append(cmd)
                if cmd == "SEARCH":
                    return (search_status if args[-1] == "ALL" else "OK"), [b"10"]
                if cmd == "FETCH":
                    return "OK", [(b"1 (BODY[] {10})", raw), b")"]
                if cmd == "COPY":
                    return copy_status, [b"[OVERQUOTA] Quota exceeded"]
                return "OK", [None]

            capabilities = ("UIDPLUS",)

        return FakeIMAP

    def test_failed_search_never_stores_uid_zero(self):
        # Neue UIDVALIDITY + SEARCH NO: nichts speichern, auch die neue UIDVALIDITY nicht
        with patch.object(fc, "notify_failure"):
            self.assertEqual(self._run(self._imap("NO"), last_uid="9", uidvalidity="1")[:3], ["error", "9", "1"])
            # .last_uid fehlt + SEARCH NO: keine 0 anlegen
            self.assertEqual(self._run(self._imap("NO"))[:2], ["error", None])

    def test_failed_copy_to_fish_keeps_uid_and_gives_up_after_three_runs(self):
        calls = []
        with patch.object(fc, "calculate_score", return_value=(90, ["test=90"])), \
             patch.object(fc, "requires_claude_review", return_value=False), \
             patch.object(fc, "notify_failure") as notify:
            results = self._run(self._imap(copy_status="NO", calls=calls), last_uid="9", uidvalidity="2")
        self.assertEqual(results[0::3], ["error", "error", "ok"])
        self.assertEqual(results[1::3], ["9", "9", "10"])
        self.assertEqual(calls.count("COPY"), 3)
        notify.assert_called_once()
        self.assertIn("UID 10", str(notify.call_args[0][0]))


if __name__ == "__main__":
    unittest.main()
