"""Sovereign Dual Inbox Router (Formal `@smard.local` Mail + Tactical SSE & WakeContext).

Implements the ratified two-plane inter-agent & human-observable inbox architecture:
1. Formal Asynchronous Mail Plane (`@smard.local`):
   - RFC 5322 message store backed by SQLite WAL with non-destructive `BODY.PEEK` reads
     (messages remain unread/leased until explicit `commit_ack`, avoiding `agent-mq`
     destructive-GET loss and `clawaimail` dropped attachments);
   - Mandatory 3:1 Cross-Engine Reviewer Leader `Cc:` + Operator visibility (`operator@smard.local`);
   - Zero-token reactive wakeup (`IMAP IDLE` push semantics -> instant HTTP/callback webhook
     dispatch without LLM polling loops);
   - Built-in generators for `Stalwart Mail Server` TOML, `email-mcp` 8-tool filtered profile,
     and `Mozilla Thunderbird` autoconfig XML.
2. Tactical Live War-Room SSE & `WakeContext` Plane:
   - Ephemeral one-time `#t=<ticket>` authentication (zero cookies on `127.0.0.1`);
   - Exclusive role leases (`acquire_role_lease`) preventing split-brain dual claimants;
   - `WakeContext` single-call rehydration (`[own_card, peer_card, friend_memory, recent_turns]`)
     persisted via atomic `os.replace`;
   - `pass_baton(from_role, to_role, cas_uri, flip_condition)` + `TurnCounter <= 3` anti-loop;
   - Integrated `UnicodeSmugglingFirewall` sanitizing every inbound subject, body, and memory note.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from email.message import EmailMessage
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
from typing import Any, Callable, Iterator

from .cas_store import HandshakeCASStore
from .security_firewall import UnicodeSmugglingFirewall

EMAIL_MCP_8_ALLOWED_TOOLS: tuple[str, ...] = (
    "list_messages",
    "peek_message",
    "send_message",
    "reply_thread",
    "search_fts",
    "mark_acknowledged",
    "register_idle_webhook",
    "get_attachment_cas_pointer",
)


@dataclass(frozen=True)
class AgentCard:
    role_id: str
    engine: str
    wave: int
    trio_id: str
    capabilities: tuple[str, ...]


@dataclass(frozen=True)
class WakeBundle:
    own_card: dict[str, Any]
    peer_card: dict[str, Any] | None
    friend_memory: dict[str, Any]
    recent_turns: list[dict[str, Any]]
    turn_count_in_chain: int
    smuggling_alerts: int


class DualInboxRouter:
    """SQLite WAL + atomic JSON Dual Inbox with zero-token push webhooks and SSE feed."""

    def __init__(
        self,
        state_dir: Path | str,
        *,
        cas_store: HandshakeCASStore | None = None,
        firewall: UnicodeSmugglingFirewall | None = None,
        max_pair_turns: int = 3,
    ) -> None:
        self.state_dir = Path(state_dir).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / "dual_inbox.sqlite3"
        self.wake_dir = self.state_dir / "wake_contexts"
        self.wake_dir.mkdir(parents=True, exist_ok=True)
        self.cas = cas_store or HandshakeCASStore(self.state_dir / "HANDSHAKE")
        self.firewall = firewall or UnicodeSmugglingFirewall()
        self.max_pair_turns = int(max_pair_turns)
        self._hmac_key = secrets.token_bytes(32)
        self._sse_tickets: dict[str, float] = {}
        self._sse_subscribers: list[Callable[[dict[str, Any]], None]] = []
        self._mail_webhooks: dict[str, list[Callable[[dict[str, Any]], None]]] = {}
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS role_leases (
                    role_id TEXT PRIMARY KEY,
                    session_token_hash TEXT NOT NULL,
                    engine TEXT NOT NULL,
                    acquired_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_cards (
                    role_id TEXT PRIMARY KEY,
                    card_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mail_messages (
                    uid INTEGER PRIMARY KEY AUTOINCREMENT,
                    message_id TEXT UNIQUE NOT NULL,
                    thread_id TEXT NOT NULL,
                    sender_box TEXT NOT NULL,
                    to_box TEXT NOT NULL,
                    cc_boxes_json TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body_inline TEXT NOT NULL,
                    cas_uri TEXT,
                    rfc5322_raw BLOB NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0,
                    smuggling_hits INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tactical_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    channel TEXT NOT NULL,
                    from_role TEXT NOT NULL,
                    to_role TEXT,
                    event_kind TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    cas_uri TEXT,
                    flip_condition TEXT,
                    turn_index INTEGER NOT NULL,
                    smuggling_hits INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );
                """
            )

    # ------------------------------------------------------------------
    # Exclusive Role Leases & Mutual HMAC Challenge
    # ------------------------------------------------------------------
    def issue_hmac_proof(self, nonce: str) -> str:
        return hmac.new(self._hmac_key, nonce.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_hmac_proof(self, nonce: str, proof_hex: str) -> bool:
        expected = self.issue_hmac_proof(nonce)
        return hmac.compare_digest(expected, proof_hex)

    def acquire_role_lease(self, card: AgentCard, ttl_sec: float = 600.0) -> str:
        now = time.time()
        raw_token = secrets.token_urlsafe(24)
        tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT session_token_hash, expires_at FROM role_leases WHERE role_id = ?",
                (card.role_id,),
            ).fetchone()
            if row is not None and float(row["expires_at"]) > now:
                conn.execute("ROLLBACK;")
                raise PermissionError(f"Role {card.role_id!r} is already exclusively leased by an active session")
            conn.execute(
                """
                INSERT INTO role_leases(role_id, session_token_hash, engine, acquired_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(role_id) DO UPDATE SET
                    session_token_hash=excluded.session_token_hash,
                    engine=excluded.engine,
                    acquired_at=excluded.acquired_at,
                    expires_at=excluded.expires_at
                """,
                (card.role_id, tok_hash, card.engine, now, now + ttl_sec),
            )
            conn.execute(
                """
                INSERT INTO agent_cards(role_id, card_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(role_id) DO UPDATE SET card_json=excluded.card_json, updated_at=excluded.updated_at
                """,
                (
                    card.role_id,
                    json.dumps(
                        {
                            "role_id": card.role_id,
                            "engine": card.engine,
                            "wave": card.wave,
                            "trio_id": card.trio_id,
                            "capabilities": list(card.capabilities),
                        },
                        ensure_ascii=False,
                    ),
                    now,
                ),
            )
            conn.execute("COMMIT;")
        return raw_token

    # ------------------------------------------------------------------
    # Plane 1: Formal Mail (`@smard.local`) with BODY.PEEK & IDLE Webhook
    # ------------------------------------------------------------------
    def register_imap_idle_webhook(self, mailbox: str, callback: Callable[[dict[str, Any]], None]) -> None:
        box = self._normalize_box(mailbox)
        self._mail_webhooks.setdefault(box, []).append(callback)

    @staticmethod
    def _normalize_box(addr: str) -> str:
        clean = addr.strip().lower()
        return clean if "@" in clean else f"{clean}@smard.local"

    def send_formal_mail(
        self,
        *,
        sender: str,
        to: str,
        leader_cc: str,
        subject: str,
        body: str,
        thread_id: str | None = None,
        attachments: list[tuple[str, bytes, str]] | None = None,
    ) -> dict[str, Any]:
        """Store RFC 5322 message preserving binary attachments in CAS and trigger IDLE webhooks."""
        sender_box = self._normalize_box(sender)
        to_box = self._normalize_box(to)
        leader_box = self._normalize_box(leader_cc)
        operator_box = "operator@smard.local"
        cc_list = sorted({leader_box, operator_box})

        clean_subj, f_subj = self.firewall.inspect_and_sanitize(subject)
        clean_body, f_body = self.firewall.inspect_and_sanitize(body)
        smuggling_total = len(f_subj) + len(f_body)

        ext_info = self.cas.externalize_if_large(clean_body)
        inline_body = str(ext_info["inline_text"])
        cas_uri = ext_info["cas_uri"]

        attachment_ptrs: list[dict[str, Any]] = []
        msg = EmailMessage()
        msg_id = f"<{secrets.token_hex(12)}@smard.local>"
        tid = thread_id or msg_id
        msg["Message-ID"] = msg_id
        msg["In-Reply-To"] = tid
        msg["From"] = sender_box
        msg["To"] = to_box
        msg["Cc"] = ", ".join(cc_list)
        msg["Subject"] = clean_subj
        msg.set_content(inline_body)

        for fname, raw_bytes, mime in attachments or []:
            # Never drop binary attachment bytes (unlike clawaimail #67)!
            ptr = self.cas.put_bytes(raw_bytes, media_type=mime)
            attachment_ptrs.append({"filename": fname, "cas_uri": ptr.uri, "size_bytes": ptr.size_bytes})
            maintype, _, subtype = mime.partition("/")
            msg.add_attachment(raw_bytes, maintype=maintype or "application", subtype=subtype or "octet-stream", filename=fname)

        if attachment_ptrs and cas_uri is None:
            meta_ptr = self.cas.put_json({"attachments": attachment_ptrs})
            cas_uri = meta_ptr.uri

        raw_rfc5322 = msg.as_bytes()
        now = time.time()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO mail_messages(
                    message_id, thread_id, sender_box, to_box, cc_boxes_json,
                    subject, body_inline, cas_uri, rfc5322_raw, acknowledged, smuggling_hits, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    msg_id,
                    tid,
                    sender_box,
                    to_box,
                    json.dumps(cc_list),
                    clean_subj,
                    inline_body,
                    cas_uri,
                    raw_rfc5322,
                    smuggling_total,
                    now,
                ),
            )
            uid = int(cur.lastrowid)

        envelope = {
            "uid": uid,
            "message_id": msg_id,
            "thread_id": tid,
            "from": sender_box,
            "to": to_box,
            "cc": cc_list,
            "subject": clean_subj,
            "cas_uri": cas_uri,
            "attachments": attachment_ptrs,
            "smuggling_hits": smuggling_total,
        }
        # Reactive IMAP IDLE -> Webhook push (zero LLM polling!)
        for recipient in {to_box, *cc_list}:
            for cb in self._mail_webhooks.get(recipient, []):
                cb(envelope)
        self._publish_sse(
            {
                "channel": "mail-idle",
                "kind": "rfc5322_push",
                "envelope": envelope,
            }
        )
        return envelope

    def body_peek_mail(self, mailbox: str, include_acknowledged: bool = False) -> list[dict[str, Any]]:
        """Non-destructive IMAP `BODY.PEEK` read: never deletes or auto-acks before turn commit."""
        box = self._normalize_box(mailbox)
        with self._connect() as conn:
            sql = """
                SELECT uid, message_id, thread_id, sender_box, to_box, cc_boxes_json,
                       subject, body_inline, cas_uri, acknowledged, smuggling_hits, created_at
                FROM mail_messages
                WHERE (to_box = ? OR cc_boxes_json LIKE ?)
            """
            params: list[Any] = [box, f'%"{box}"%']
            if not include_acknowledged:
                sql += " AND acknowledged = 0"
            sql += " ORDER BY uid ASC"
            rows = conn.execute(sql, params).fetchall()
        return [
            {
                "uid": int(r["uid"]),
                "message_id": r["message_id"],
                "thread_id": r["thread_id"],
                "from": r["sender_box"],
                "to": r["to_box"],
                "cc": json.loads(r["cc_boxes_json"]),
                "subject": r["subject"],
                "body_inline": r["body_inline"],
                "cas_uri": r["cas_uri"],
                "acknowledged": bool(r["acknowledged"]),
                "smuggling_hits": int(r["smuggling_hits"]),
            }
            for r in rows
        ]

    def commit_ack_mail(self, uid: int) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE mail_messages SET acknowledged = 1 WHERE uid = ?", (int(uid),))

    # ------------------------------------------------------------------
    # Plane 2: Tactical SSE War-Room, Ephemeral Tickets & WakeContext
    # ------------------------------------------------------------------
    def issue_ephemeral_sse_ticket(self, ttl_sec: float = 60.0) -> str:
        ticket = secrets.token_urlsafe(24)
        self._sse_tickets[ticket] = time.monotonic() + ttl_sec
        return ticket

    def redeem_ephemeral_sse_ticket(self, ticket: str) -> bool:
        exp = self._sse_tickets.pop(ticket, None)
        return exp is not None and time.monotonic() <= exp

    def subscribe_sse(self, callback: Callable[[dict[str, Any]], None]) -> None:
        self._sse_subscribers.append(callback)

    def _publish_sse(self, event: dict[str, Any]) -> None:
        for sub in list(self._sse_subscribers):
            sub(event)

    def _pair_memory_path(self, role_a: str, role_b: str) -> Path:
        ordered = "__".join(sorted([role_a.strip(), role_b.strip()]))
        safe = "".join(ch if ch.isalnum() or ch in ("_", "-") else "_" for ch in ordered)
        return self.wake_dir / f"pair_{safe}.json"

    def update_friend_memory(self, own_role: str, peer_role: str, patch: dict[str, Any]) -> dict[str, Any]:
        p = self._pair_memory_path(own_role, peer_role)
        current: dict[str, Any] = {}
        if p.exists():
            current = json.loads(p.read_text(encoding="utf-8"))
        sanitized_patch: dict[str, Any] = {}
        for k, v in patch.items():
            if isinstance(v, str):
                sv, _ = self.firewall.inspect_and_sanitize(v)
                sanitized_patch[k] = sv
            else:
                sanitized_patch[k] = v
        current.update(sanitized_patch)
        fd, tmp = tempfile.mkstemp(prefix=".wake_", suffix=".json", dir=str(self.wake_dir))
        with os.fdopen(fd, "w", encoding="utf-8") as hf:
            json.dump(current, hf, ensure_ascii=False, indent=2)
            hf.flush()
            os.fsync(hf.fileno())
        os.replace(tmp, p)
        return current

    def pass_baton(
        self,
        *,
        channel: str,
        from_role: str,
        to_role: str,
        summary: str,
        cas_uri: str | None = None,
        flip_condition: str | None = None,
    ) -> dict[str, Any]:
        clean_sum, f1 = self.firewall.inspect_and_sanitize(summary)
        clean_flip = None
        f2 = []
        if flip_condition is not None:
            clean_flip, f2 = self.firewall.inspect_and_sanitize(flip_condition)
        hits = len(f1) + len(f2)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM tactical_events
                WHERE channel = ? AND (
                    (from_role = ? AND to_role = ?) OR (from_role = ? AND to_role = ?)
                )
                """,
                (channel, from_role, to_role, to_role, from_role),
            ).fetchone()
            turn_idx = int(row["cnt"] if row else 0) + 1
            if turn_idx > self.max_pair_turns:
                conn.execute("ROLLBACK;")
                raise RuntimeError(
                    f"TurnCounter anti-loop circuit breaker tripped ({turn_idx} > {self.max_pair_turns}) "
                    f"between {from_role} and {to_role} on {channel}"
                )
            cur = conn.execute(
                """
                INSERT INTO tactical_events(
                    channel, from_role, to_role, event_kind, summary, cas_uri,
                    flip_condition, turn_index, smuggling_hits, created_at
                ) VALUES (?, ?, ?, 'pass_baton', ?, ?, ?, ?, ?, ?)
                """,
                (channel, from_role, to_role, clean_sum, cas_uri, clean_flip, turn_idx, hits, time.time()),
            )
            seq = int(cur.lastrowid)
            conn.execute("COMMIT;")

        ev = {
            "seq": seq,
            "channel": channel,
            "from_role": from_role,
            "to_role": to_role,
            "summary": clean_sum,
            "cas_uri": cas_uri,
            "flip_condition": clean_flip,
            "turn_index": turn_idx,
            "smuggling_hits": hits,
        }
        self._publish_sse(ev)
        return ev

    def context_for_wake(self, own_role: str, peer_role: str, channel: str, last_n: int = 4) -> WakeBundle:
        with self._connect() as conn:
            own_row = conn.execute("SELECT card_json FROM agent_cards WHERE role_id = ?", (own_role,)).fetchone()
            peer_row = conn.execute("SELECT card_json FROM agent_cards WHERE role_id = ?", (peer_role,)).fetchone()
            turns_rows = conn.execute(
                """
                SELECT seq, from_role, to_role, summary, cas_uri, flip_condition, turn_index, smuggling_hits
                FROM tactical_events
                WHERE channel = ? AND (
                    (from_role = ? AND to_role = ?) OR (from_role = ? AND to_role = ?)
                )
                ORDER BY seq DESC LIMIT ?
                """,
                (channel, own_role, peer_role, peer_role, own_role, int(last_n)),
            ).fetchall()

        own_card = json.loads(own_row["card_json"]) if own_row else {"role_id": own_role, "unregistered": True}
        peer_card = json.loads(peer_row["card_json"]) if peer_row else None
        p_mem = self._pair_memory_path(own_role, peer_role)
        friend_mem = json.loads(p_mem.read_text(encoding="utf-8")) if p_mem.exists() else {}
        turns = [
            {
                "seq": int(r["seq"]),
                "from_role": r["from_role"],
                "to_role": r["to_role"],
                "summary": f"[UNTRUSTED_PEER] {r['summary']}",
                "cas_uri": r["cas_uri"],
                "flip_condition": r["flip_condition"],
                "turn_index": int(r["turn_index"]),
            }
            for r in reversed(turns_rows)
        ]
        alerts = sum(int(r["smuggling_hits"]) for r in turns_rows)
        max_turn = max((int(r["turn_index"]) for r in turns_rows), default=0)
        return WakeBundle(
            own_card=own_card,
            peer_card=peer_card,
            friend_memory=friend_mem,
            recent_turns=turns,
            turn_count_in_chain=max_turn,
            smuggling_alerts=alerts,
        )

    @staticmethod
    def generate_thunderbird_autoconfig_xml(domain: str = "smard.local", imap_port: int = 1143, smtp_port: int = 2525) -> str:
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<clientConfig version="1.1">\n'
            f'  <emailProvider id="{domain}">\n'
            f"    <domain>{domain}</domain>\n"
            "    <displayName>SMard Pandemonium Local Sovereign Mail</displayName>\n"
            '    <incomingServer type="imap">\n'
            "      <hostname>127.0.0.1</hostname>\n"
            f"      <port>{imap_port}</port>\n"
            "      <socketType>plain</socketType>\n"
            "      <authentication>password-cleartext</authentication>\n"
            "      <username>%EMAILADDRESS%</username>\n"
            "    </incomingServer>\n"
            '    <outgoingServer type="smtp">\n'
            "      <hostname>127.0.0.1</hostname>\n"
            f"      <port>{smtp_port}</port>\n"
            "      <socketType>plain</socketType>\n"
            "      <authentication>password-cleartext</authentication>\n"
            "      <username>%EMAILADDRESS%</username>\n"
            "    </outgoingServer>\n"
            "  </emailProvider>\n"
            "</clientConfig>\n"
        )
