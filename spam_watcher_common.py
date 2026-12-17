#!/usr/bin/env python3
"""Gemeinsame Hilfsfunktionen für KI-Spam-Wächter (Gmail & FreeScout)."""

from datetime import datetime, timedelta, timezone
import configparser
import email
from email.errors import HeaderParseError
from email.header import decode_header
from email.utils import parseaddr
import hashlib
import html
import json
import logging
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_DEEPSEEK_URL = "https://api.deepseek.com/chat/completions"
DEFAULT_DEEPSEEK_MODEL = "deepseek-chat"
DEFAULT_MAX_BODY_CHARS = 2500
MAX_LINK_HOSTS = 40
HTML_EXTENSIONS = {".html", ".htm", ".shtml", ".xhtml", ".svg"}
HTML_CONTENT_TYPES = {"text/html", "application/xhtml+xml", "image/svg+xml"}
RESCUED_REGISTRY_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    ".rescued_message_ids.json",
)
RESCUED_TTL_DAYS = 30
TELEGRAM_ALERT_SCRIPT = "/usr/local/bin/send-telegram-alert.sh"
REPAIR_HELPER_SCRIPT = "/home/users/wao/www/werksarzt-online.de/portal/scripts/hand-to-repair.sh"

IMAP_MONTHS = (
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
)

SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
BLOCK_TAG_RE = re.compile(r"</?(?:p|div|br|tr|li|h[1-6]|blockquote)\b[^>]*>", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")
LINK_TARGET_RE = re.compile(r"""\b(?:href|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
WHITESPACE_RE = re.compile(r"[ \t\r\f\v]+")
MULTI_NL_RE = re.compile(r"\n{3,}")
IMAP_LIST_RE = re.compile(r'^\((?P<flags>[^)]*)\)\s+(?P<delim>"(?:\\.|[^"])*"|NIL)\s+(?P<name>.+)$')


def decode_mime_header(value):
    """Dekodiert MIME-kodierte E-Mail-Header robust zu str."""
    if not value:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    try:
        parts = decode_header(str(value))
    except HeaderParseError:
        return str(value).strip()
    out = []
    for raw, charset in parts:
        if isinstance(raw, bytes):
            try:
                out.append(raw.decode(charset or "utf-8", errors="replace"))
            except (LookupError, ValueError):
                out.append(raw.decode("utf-8", errors="replace"))
        else:
            out.append(str(raw))
    return "".join(out).strip()


def parse_address_header(value):
    """(Anzeigename, Adresse) aus From/Reply-To: erst parseaddr auf den Rohwert, dann nur den Namen dekodieren.

    Umgekehrt zerlegt ein kodiertes Komma ("=?utf-8?q?M=C3=BCller=2C_Hans?=") die Adresse.
    """
    name, addr = parseaddr(str(value or ""))
    return decode_mime_header(name), addr


def normalize_message_id(value):
    """Normalisiert eine Message-ID (kleingeschrieben, getrimmt)."""
    if not value:
        return ""
    text = decode_mime_header(value).strip()
    if not text:
        return ""
    # Mehrzeilige Header zusammenziehen
    text = re.sub(r"\s+", "", text).lower()
    return text


def html_to_plain_text(html_body):
    """Wandelt HTML konservativ in lesbaren Klartext um."""
    if not html_body:
        return ""
    text = SCRIPT_STYLE_RE.sub(" ", html_body)
    text = BLOCK_TAG_RE.sub("\n", text)
    text = TAG_RE.sub(" ", text)
    text = html.unescape(text)
    lines = [WHITESPACE_RE.sub(" ", line).strip() for line in text.splitlines()]
    cleaned = "\n".join(line for line in lines if line)
    return MULTI_NL_RE.sub("\n\n", cleaned).strip()


def safe_get_filename(part):
    """Wie part.get_filename(), aber ohne Absturz bei unbrauchbarem RFC-2231-Zeichensatz."""
    try:
        return part.get_filename()
    except ValueError:
        value = part.get_param("filename", None, "content-disposition") or part.get_param("name")
        return value[2] if isinstance(value, tuple) else value


def is_html_part(part):
    """HTML-Inhalt an Typ oder Dateiendung erkennen (Phishing kommt oft als octet-stream mit .html)."""
    if (part.get_content_type() or "").lower() in HTML_CONTENT_TYPES:
        return True
    filename = decode_mime_header(safe_get_filename(part) or "").lower()
    return os.path.splitext(filename)[1] in HTML_EXTENSIONS


def extract_links(html_body):
    """Link- und Formularziele aus HTML, ein Beispiel je Host, damit Füll-Links kein Ziel verdrängen."""
    by_host = {}
    for match in LINK_TARGET_RE.finditer(html_body or ""):
        url = html.unescape(next(g for g in match.groups() if g is not None)).strip()
        try:
            host = urllib.parse.urlsplit(url).netloc.lower()
        except ValueError:
            host = url[:100]
        if host:
            by_host.setdefault(host, url[:200])
    return list(by_host.values())[:MAX_LINK_HOSTS]


def has_phishing_signals(raw_email):
    """Harte Sperre vor jeder Rettung: gleiche Regeln wie FishCatcher. Im Fehlerfall gesperrt."""
    try:
        import fishcatcher  # erst hier: fishcatcher importiert selbst aus diesem Modul

        config = configparser.RawConfigParser()  # Werte mit % (Passwörter) nicht interpolieren
        config.read(fishcatcher.CONFIG_PATH)
        msg = email.message_from_bytes(bytes(raw_email))
        score, _ = fishcatcher.calculate_score(msg)
        return score >= config.getint("thresholds", "claude_check", fallback=30) or fishcatcher.requires_claude_review(msg)
    except Exception as exc:
        logging.getLogger("spam_watcher_common").warning(f"Phishing-Prüfung vor Rettung fehlgeschlagen: {exc}")
        return True


def _decode_part_payload(part):
    payload = part.get_payload(decode=True)
    if payload is None:
        raw = part.get_payload()
        return raw if isinstance(raw, str) else ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except (LookupError, ValueError):
        return payload.decode("utf-8", errors="replace")


def extract_email_summary(raw_email, max_body_chars=DEFAULT_MAX_BODY_CHARS):
    """Extrahiert kompakte, datensparsame Metadaten + Klartext-Auszug einer Rohmail."""
    if isinstance(raw_email, str):
        raw_bytes = raw_email.encode("utf-8", errors="replace")
    else:
        raw_bytes = bytes(raw_email)

    msg = email.message_from_bytes(raw_bytes)
    from_raw = decode_mime_header(msg.get("From", ""))
    from_name, from_email = parse_address_header(msg.get("From", ""))
    from_email = (from_email or "").strip().lower()

    _, reply_to_email = parse_address_header(msg.get("Reply-To", ""))
    reply_to_email = (reply_to_email or "").strip().lower()

    to_raw = decode_mime_header(msg.get("To", ""))
    subject = decode_mime_header(msg.get("Subject", ""))
    date_header = decode_mime_header(msg.get("Date", ""))
    message_id = normalize_message_id(msg.get("Message-ID", ""))
    auth_results = decode_mime_header(
        msg.get("Authentication-Results", "") or msg.get("Received-SPF", "")
    )[:400]
    spam_status = decode_mime_header(
        msg.get("X-Spam-Status", "") or msg.get("X-Spam-Flag", "")
    )[:250]

    plain_chunks = []
    html_chunks = []
    html_attachment_chunks = []
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_maintype() == "multipart":
                continue
            disposition = str(part.get("Content-Disposition") or "").lower()
            filename = safe_get_filename(part)
            if filename:
                attachments.append(decode_mime_header(filename)[:120])
            if "attachment" in disposition or filename:
                if is_html_part(part):
                    html_attachment_chunks.append(_decode_part_payload(part))
                    continue
            if "attachment" in disposition:
                continue
            ctype = (part.get_content_type() or "").lower()
            if ctype == "text/plain":
                plain_chunks.append(_decode_part_payload(part))
            elif ctype == "text/html":
                html_chunks.append(_decode_part_payload(part))
    else:
        ctype = (msg.get_content_type() or "").lower()
        if ctype == "text/html":
            html_chunks.append(_decode_part_payload(msg))
        else:
            plain_chunks.append(_decode_part_payload(msg))

    if plain_chunks:
        raw_text = "\n".join(plain_chunks)
        lines = [WHITESPACE_RE.sub(" ", line).strip() for line in raw_text.splitlines()]
        body_text = MULTI_NL_RE.sub("\n\n", "\n".join(line for line in lines if line)).strip()
    elif html_chunks:
        body_text = html_to_plain_text("\n".join(html_chunks))
    else:
        body_text = ""

    # HTML-Teil nur gesondert ausweisen, wenn er nicht schon der Textauszug ist
    html_text = html_to_plain_text("\n".join((html_chunks if plain_chunks else []) + html_attachment_chunks))

    return {
        "message_id": message_id,
        "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "from_raw": from_raw[:300],
        "from_name": from_name[:160],
        "from_email": from_email[:200],
        "reply_to": reply_to_email[:200],
        "to": to_raw[:250],
        "subject": subject[:300],
        "date": date_header[:120],
        "authentication_results": auth_results,
        "spam_status": spam_status,
        "attachments": attachments[:10],
        "body_excerpt": body_text[:max_body_chars],
        "html_excerpt": html_text[:max_body_chars],
        "links": extract_links("\n".join(html_chunks + html_attachment_chunks)),
    }


def imap_since_date_str(days, now_utc=None):
    """Erzeugt locale-unabhängiges IMAP-SINCE-Datum (DD-Mon-YYYY)."""
    base = now_utc or datetime.now(timezone.utc)
    since_dt = base - timedelta(days=max(0, int(days)))
    return f"{since_dt.day:02d}-{IMAP_MONTHS[since_dt.month - 1]}-{since_dt.year}"


def quote_imap_mailbox(folder_name):
    """Quotet einen IMAP-Ordnernamen sicher nach RFC 3501."""
    text = str(folder_name).strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def parse_imap_list_entry(raw_line):
    """Parst eine IMAP-LIST-Zeile in (flags_set_lower, delimiter, folder_name)."""
    if isinstance(raw_line, bytes):
        line = raw_line.decode("utf-8", errors="replace").strip()
    else:
        line = str(raw_line).strip()
    match = IMAP_LIST_RE.match(line)
    if not match:
        return set(), "/", line.strip('"')
    flags = {tok.strip().lower() for tok in match.group("flags").split() if tok.strip()}
    delim_raw = match.group("delim")
    delim = "" if delim_raw == "NIL" else delim_raw.strip('"')
    name = match.group("name").strip()
    if len(name) >= 2 and name[0] == '"' and name[-1] == '"':
        name = name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return flags, delim, name


def find_imap_folder_by_special_use(imap_conn, special_use_flag, fallback_names=()):
    """Findet einen IMAP-Ordner über RFC-6154-Special-Use-Flag (z. B. \\Junk, \\Trash)."""
    status, folders = imap_conn.list()
    if status != "OK" or not folders:
        return None
    target_flag = special_use_flag.lower()
    parsed = [parse_imap_list_entry(item) for item in folders if item]
    for flags, _, name in parsed:
        if target_flag in flags:
            return name
    lower_map = {name.lower(): name for _, _, name in parsed}
    for candidate in fallback_names:
        hit = lower_map.get(candidate.lower())
        if hit:
            return hit
    return None


def ensure_imap_folder(imap_conn, folder_name, logger=None):
    """Erstellt einen IMAP-Ordner/Gmail-Label falls noch nicht vorhanden."""
    status, folders = imap_conn.list()
    target_lower = str(folder_name).strip().lower()
    if status == "OK" and folders:
        for item in folders:
            if not item:
                continue
            _, _, existing = parse_imap_list_entry(item)
            if existing.lower() == target_lower:
                return existing
    quoted = quote_imap_mailbox(folder_name)
    create_status, _ = imap_conn.create(quoted)
    if create_status == "OK":
        try:
            imap_conn.subscribe(quoted)
        except Exception:
            pass
        if logger:
            logger.info(f"IMAP-Ordner '{folder_name}' erstellt")
        return folder_name
    raise RuntimeError(f"Konnte IMAP-Ordner '{folder_name}' nicht erstellen ({create_status})")


def refresh_imap_capabilities(imap_conn):
    """Aktualisiert imap_conn.capabilities nach dem Login (z. B. MOVE/UIDPLUS bei Gmail)."""
    try:
        status, data = imap_conn.capability()
        if status == "OK" and data:
            tokens = set()
            for item in data:
                if not item:
                    continue
                text = item.decode("ascii", errors="ignore") if isinstance(item, bytes) else str(item)
                for tok in text.split():
                    if tok:
                        tokens.add(tok.upper())
            if tokens:
                imap_conn.capabilities = tuple(sorted(tokens))
    except Exception:
        pass
    return getattr(imap_conn, "capabilities", ())


def imap_supports_capability(imap_conn, cap_name):
    """Prüft IMAP-Capability robust gegen str- und bytes-Einträge."""
    target = str(cap_name).upper()
    caps = {
        (cap.decode("ascii", errors="ignore") if isinstance(cap, bytes) else str(cap)).upper()
        for cap in getattr(imap_conn, "capabilities", ())
    }
    return target in caps


def imap_expunge_uids(imap_conn, uids, logger=None):
    """Entfernt gezielt die genannten, als \\Deleted markierten UIDs.

    1blu meldet UIDPLUS erst nach dem Login, daher Fähigkeiten bei Bedarf neu abfragen.
    Ohne UIDPLUS läuft das allgemeine EXPUNGE nur, wenn keine fremde Mail zum Löschen markiert ist.
    """
    uid_strs = [u.decode() if isinstance(u, bytes) else str(u) for u in uids]
    uid_set = ",".join(uid_strs)
    if not imap_supports_capability(imap_conn, "UIDPLUS"):
        refresh_imap_capabilities(imap_conn)
    if imap_supports_capability(imap_conn, "UIDPLUS"):
        status, _ = imap_conn.uid("EXPUNGE", uid_set)
        if status == "OK":
            return True
        if logger:
            logger.warning(f"UID EXPUNGE für UID {uid_set} fehlgeschlagen ({status})")
    status, data = imap_conn.uid("SEARCH", None, "DELETED")
    flagged = set(((data or [b""])[0] or b"").split()) if status == "OK" else None
    if flagged is None or not {f.decode() for f in flagged} <= set(uid_strs):
        if logger:
            logger.warning(f"Kein EXPUNGE für UID {uid_set}: im Ordner sind weitere Mails zum Löschen markiert")
        return False
    status, _ = imap_conn.expunge()
    return status == "OK"


def imap_expunge_single_uid(imap_conn, uid, logger=None):
    return imap_expunge_uids(imap_conn, [uid], logger=logger)


def imap_move_uid(imap_conn, uid, dest_folder, logger=None):
    """Verschiebt eine UID sicher (bevorzugt UID MOVE, sonst COPY + \\Deleted + EXPUNGE)."""
    uid_str = uid.decode() if isinstance(uid, bytes) else str(uid)
    quoted_dest = quote_imap_mailbox(dest_folder)
    if imap_supports_capability(imap_conn, "MOVE"):
        status, _ = imap_conn.uid("MOVE", uid_str, quoted_dest)
        if status == "OK":
            return True
        if logger:
            logger.warning(f"UID MOVE für UID {uid_str} nach '{dest_folder}' fehlgeschlagen ({status}), Fallback auf COPY")
    copy_status, _ = imap_conn.uid("COPY", uid_str, quoted_dest)
    if copy_status != "OK":
        return False
    store_status, _ = imap_conn.uid("STORE", uid_str, "+FLAGS.SILENT", "(\\Deleted)")
    if store_status != "OK":
        return False
    return imap_expunge_single_uid(imap_conn, uid_str, logger=logger)


def load_env_file(path):
    """Liest eine einfache KEY=VALUE-Umgebungsdatei ohne Shell-Ausführung."""
    result = {}
    if not path or not os.path.exists(path):
        return result
    with open(path, "r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            if key:
                result[key] = value
    return result


def load_json_state(path, default=None):
    """Lädt eine JSON-State-Datei tolerant (fehlend/korrupt -> default)."""
    fallback = {} if default is None else default
    if not path or not os.path.exists(path):
        return dict(fallback) if isinstance(fallback, dict) else fallback
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data
    except Exception:
        return dict(fallback) if isinstance(fallback, dict) else fallback


def save_json_state(path, data, mode=0o600):
    """Schreibt eine JSON-State-Datei atomar via temporärer Datei."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".state.", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def prune_timestamp_dict(entries, max_age_days=45, now_ts=None):
    """Entfernt abgelaufene Einträge aus einem Dict {key: {ts: ...}}."""
    if not isinstance(entries, dict):
        return {}
    cutoff = (now_ts if now_ts is not None else time.time()) - max_age_days * 86400
    kept = {}
    for key, val in entries.items():
        if isinstance(val, dict):
            ts = val.get("ts", 0)
            if isinstance(ts, (int, float)) and ts >= cutoff:
                kept[key] = val
        elif isinstance(val, (int, float)) and val >= cutoff:
            kept[key] = val
    return kept


def record_rescued_message(message_id="", raw_sha256="", registry_path=RESCUED_REGISTRY_PATH, now_ts=None):
    """Trägt eine gerettete E-Mail in die FishCatcher-Whitelist ein, um Re-Quarantäne zu verhindern."""
    ts = now_ts if now_ts is not None else time.time()
    state = load_json_state(registry_path, default={"message_ids": {}, "sha256": {}})
    msg_ids = prune_timestamp_dict(state.get("message_ids", {}), max_age_days=RESCUED_TTL_DAYS, now_ts=ts)
    hashes = prune_timestamp_dict(state.get("sha256", {}), max_age_days=RESCUED_TTL_DAYS, now_ts=ts)
    norm_id = normalize_message_id(message_id)
    if norm_id:
        msg_ids[norm_id] = ts
    if raw_sha256:
        hashes[str(raw_sha256).lower()] = ts
    save_json_state(registry_path, {"message_ids": msg_ids, "sha256": hashes})


def is_rescued_message_entry(message_id="", raw_sha256="", registry_path=RESCUED_REGISTRY_PATH, now_ts=None):
    """Prüft, ob genau diese Rohmail (SHA-256) vom Spam-Wächter freigegeben wurde.

    Die Message-ID allein zählt nicht: sie wählt der Absender, eine gerettete ID würde sonst jede weitere
    Mail mit derselben ID 30 Tage an allen Prüfungen vorbeilassen. message_id bleibt nur für Aufrufer.
    """
    if not os.path.exists(registry_path):
        return False
    ts = now_ts if now_ts is not None else time.time()
    cutoff = ts - RESCUED_TTL_DAYS * 86400
    state = load_json_state(registry_path, default={})
    if not isinstance(state, dict):
        return False
    hashes = state.get("sha256", {})
    if raw_sha256 and isinstance(hashes, dict):
        entry_ts = hashes.get(str(raw_sha256).lower())
        if isinstance(entry_ts, (int, float)) and entry_ts >= cutoff:
            return True
    return False


def classify_with_deepseek(
    mail_item,
    system_prompt,
    api_key,
    allowed_actions=("rescue", "keep_spam"),
    api_url=DEFAULT_DEEPSEEK_URL,
    model=DEFAULT_DEEPSEEK_MODEL,
    timeout=30,
    logger=None,
):
    """Klassifiziert eine Spam-Nachricht strikt als JSON über die DeepSeek-API."""
    if not api_key:
        raise ValueError("DEEPSEEK_API_KEY fehlt")

    allowed_set = {a.lower() for a in allowed_actions}
    user_payload = json.dumps(mail_item, ensure_ascii=False)
    body = {
        "model": model,
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_payload},
        ],
    }

    req = urllib.request.Request(
        api_url,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            parsed = json.loads(resp.read().decode("utf-8"))
        content = parsed["choices"][0]["message"]["content"]
        result = json.loads(content)
        if not isinstance(result, dict):
            raise ValueError(f"Antwort ist kein JSON-Objekt: {content[:80]!r}")
    except Exception as exc:
        if logger:
            logger.warning(f"DeepSeek-Klassifizierung fehlgeschlagen: {exc}")
        return None

    action = str(result.get("action") or "").strip().lower()
    confidence = str(result.get("confidence") or "").strip().lower()
    category = str(result.get("category") or "").strip()[:60]
    reason = str(result.get("reason") or "").strip()[:240]

    if action not in allowed_set:
        if logger:
            logger.warning(f"DeepSeek lieferte ungültige Aktion '{action}', ignoriere")
        return None
    if confidence not in {"high", "medium", "low"}:
        confidence = "low"

    return {
        "action": action,
        "confidence": confidence,
        "category": category or "other",
        "reason": reason or "ohne Begründung",
    }


def send_telegram_notification(title, message, source="spam-watcher", logger=None):
    """Sendet eine kompakte Meldung über den zentralen Telegram-Alert-Sender."""
    if not os.path.exists(TELEGRAM_ALERT_SCRIPT):
        if logger:
            logger.warning(f"Telegram-Sender fehlt: {TELEGRAM_ALERT_SCRIPT}")
        return False
    env = dict(os.environ)
    env["TELEGRAM_ALERT_SOURCE"] = source
    try:
        res = subprocess.run(
            [TELEGRAM_ALERT_SCRIPT, str(title), str(message)],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
        if res.returncode in (0, 2):
            return True
        if logger:
            logger.warning(f"Telegram-Meldung fehlgeschlagen (exit {res.returncode}): {(res.stderr or res.stdout).strip()[:200]}")
        return False
    except Exception as exc:
        if logger:
            logger.warning(f"Telegram-Meldung Exception: {exc}")
        return False


def notify_review_items(source, label, items, logger=None):
    """Meldet nur unsichere Fälle; Rettungen bleiben bewusst still (nur Log)."""
    if not items:
        return
    lines = [f"- [{i.get('source', 'Gmail')}] {i['from']} — {i['subject']} ({i['reason']})" for i in items]
    send_telegram_notification(
        f"{label}: {len(items)} Mail(s) bitte prüfen",
        "Liegt noch im Spam-/Fish-Ordner, könnte aber echt sein:\n" + html.escape("\n".join(lines)),
        source=source,
        logger=logger,
    )


def classifier_outage(state, result):
    """True beim 3. Lauf in Folge ohne eine einzige erfolgreiche Prüfung, danach alle 24 Läufe (stündlicher Cron)."""
    if result.get("checked"):
        state["failed_runs"] = 0
    elif result.get("errors"):
        state["failed_runs"] = int(state.get("failed_runs") or 0) + 1
        return state["failed_runs"] % 24 == 3
    return False


def notify_watcher_error(source, title, detail, logger=None):
    """Meldet einen Wächter-Fehler primär über hand-to-repair, Fallback Telegram."""
    if os.path.exists(REPAIR_HELPER_SCRIPT):
        try:
            res = subprocess.run(
                [REPAIR_HELPER_SCRIPT, source, title, detail],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if res.returncode in (0, 2, 3):
                return True
        except Exception as exc:
            if logger:
                logger.warning(f"hand-to-repair Aufruf fehlgeschlagen: {exc}")
    return send_telegram_notification(title, detail, source=source, logger=logger)
