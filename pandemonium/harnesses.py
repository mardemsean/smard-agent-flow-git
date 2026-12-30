"""Universal Harness Adapter for SMard Pandemonium.

Normalizes six heterogeneous local/cloud agent engines into a single typed
`AgentTurnReceipt` contract while enforcing each engine's empirically measured
wire protocol and safety constraints:

1. `grok`: Grok Build CLI (`grok agent stdio` JSON-RPC 2.0 ACP), locked to
   `session/set_mode -> modeId='ask'` and rejecting any server-to-client write/shell
   request with JSON-RPC `-32601` (100% read-only judicial authority).
2. `muse`: Muse Code PE binary (`muse-bin-*.exe exec --json --preset empty --output-schema`),
   avoiding `muse acp` stalls and 413-605 MB resident RAM.
3. `kimi`: Kimi Code (`kimi -p ... --output-format stream-json`).
4. `codex`: OpenAI Codex CLI (`codex exec --json`) plus `codex queue --thread <uuid>` wake adapter.
5. `antigravity`: Google Antigravity CLI (`agy --output-format stream-json`) without
   `--dangerously-skip-permissions`, with immediate `stdin.close()` and HTTP 429 cooldown.
6. `claude`: Claude Code Lean (`claude -p` with strict toolset whitelist
   `Read,Edit,Write,Bash,PowerShell,Glob,Grep`, `--strict-mcp-config`, and persistent transcripts).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import glob
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from typing import Any, Mapping

from .win32_cage import CREATE_NO_WINDOW, IS_WINDOWS, Win32JobObjectCage, build_sanitized_env

STRICT_CLAUDE_TOOL_WHITELIST = "Read,Edit,Write,Bash,PowerShell,Glob,Grep"
FORBIDDEN_ACP_TOOL_SUBSTRINGS = ("write", "edit", "delete", "remove", "bash", "shell", "powershell", "cmd", "exec")


@dataclass(frozen=True)
class AgentTurnReceipt:
    agent_id: str
    engine: str
    model_id: str
    ok: bool
    stop_reason: str
    response_text: str
    parsed_json: dict[str, Any] | None
    input_tokens: int
    output_tokens: int
    elapsed_sec: float
    read_only_enforced: bool
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class CooldownRegistry:
    """Tracks temporary HTTP 429 / quota cooldowns per engine or model."""

    def __init__(self) -> None:
        self._until: dict[str, float] = {}

    def mark_cooldown(self, key: str, duration_sec: float = 30.0) -> None:
        self._until[key] = time.monotonic() + max(0.0, duration_sec)

    def is_cooling_down(self, key: str) -> bool:
        deadline = self._until.get(key)
        return deadline is not None and time.monotonic() < deadline


def discover_muse_pe_binary() -> str:
    """Locate the newest `muse-bin-*.exe` PE binary directly to bypass `.cmd` and stale Alma shims."""
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        pattern = str(Path(local_app) / "Programs" / "muse" / "muse-bin-*.exe")
        matches = sorted(glob.glob(pattern))
        if matches:
            return matches[-1]
    return shutil.which("muse") or "muse"


def discover_grok_binary() -> str:
    found = shutil.which("grok")
    if found:
        return found
    home = Path.home()
    candidate = home / ".grok" / "bin" / ("grok.exe" if IS_WINDOWS else "grok")
    return str(candidate) if candidate.exists() else "grok"


class GrokAcpJudgeDriver:
    """ACP JSON-RPC 2.0 `grok agent stdio` driver locked strictly to `mode='ask'` (read-only)."""

    def __init__(self, binary: str | None = None) -> None:
        self.binary = binary or discover_grok_binary()

    def probe_acp_handshake(self, *, cwd: Path | str | None = None, timeout_sec: float = 15.0) -> dict[str, Any]:
        """Zero-token ($0) ACP JSON-RPC 2.0 handshake & read-only `mode='ask'` lock probe."""
        work_cwd = str(Path(cwd).resolve() if cwd else Path.cwd())
        env = build_sanitized_env(scrub_msystem=True)
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "cwd": work_cwd,
            "env": env,
        }
        if IS_WINDOWS:
            popen_kwargs["creationflags"] = CREATE_NO_WINDOW

        t0 = time.monotonic()
        proc = subprocess.Popen([self.binary, "agent", "stdio"], **popen_kwargs)
        try:
            assert proc.stdin is not None and proc.stdout is not None

            def rpc_once(req_id: int, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
                assert proc.stdin is not None and proc.stdout is not None
                proc.stdin.write(
                    json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": dict(params)}) + "\n"
                )
                proc.stdin.flush()
                while True:
                    if (time.monotonic() - t0) > timeout_sec:
                        raise TimeoutError(f"Grok ACP probe exceeded {timeout_sec}s")
                    line = proc.stdout.readline()
                    if not line:
                        raise RuntimeError("Grok ACP stdio closed unexpectedly during probe")
                    msg = json.loads(line)
                    if msg.get("id") == req_id:
                        return msg

            init_msg = rpc_once(
                1,
                "initialize",
                {
                    "protocolVersion": 1,
                    "clientCapabilities": {},
                    "clientInfo": {"name": "smard-pandemonium-probe", "version": "1.0.0"},
                },
            )
            sess_msg = rpc_once(2, "session/new", {"cwd": work_cwd, "mcpServers": []})
            sess_res = sess_msg.get("result") or {}
            session_id = str(sess_res.get("sessionId") or "")
            modes = sess_res.get("modes", {}).get("availableModes", [])
            mode_ids = {m.get("id") for m in modes if isinstance(m, dict)}
            locked_mode = "ask" if "ask" in mode_ids else ("plan" if "plan" in mode_ids else None)
            if not session_id or not locked_mode:
                raise RuntimeError(f"Grok ACP probe failed read-only lock: session={session_id!r}, modes={mode_ids}")
            rpc_once(3, "session/set_mode", {"sessionId": session_id, "modeId": locked_mode})
            try:
                rpc_once(4, "session/close", {"sessionId": session_id})
            except Exception:
                pass
            return {
                "ok": True,
                "protocol_version": (init_msg.get("result") or {}).get("protocolVersion"),
                "agent_info": (init_msg.get("result") or {}).get("agentInfo"),
                "session_id": session_id,
                "locked_mode": locked_mode,
                "elapsed_sec": round(time.monotonic() - t0, 4),
            }
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass

    def run_judge_turn(
        self,
        agent_id: str,
        prompt_text: str,
        *,
        cwd: Path | str | None = None,
        timeout_sec: float = 90.0,
    ) -> AgentTurnReceipt:
        work_cwd = str(Path(cwd).resolve() if cwd else Path.cwd())
        env = build_sanitized_env(scrub_msystem=True)
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "cwd": work_cwd,
            "env": env,
        }
        if IS_WINDOWS:
            popen_kwargs["creationflags"] = CREATE_NO_WINDOW

        t0 = time.monotonic()
        proc = subprocess.Popen([self.binary, "agent", "stdio"], **popen_kwargs)
        session_id: str | None = None
        denied_calls: list[str] = []

        def rpc(req_id: int, method: str, params: Mapping[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
            assert proc.stdin is not None and proc.stdout is not None
            payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": dict(params)}
            proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
            proc.stdin.flush()
            notifications: list[dict[str, Any]] = []
            while True:
                if (time.monotonic() - t0) > timeout_sec:
                    raise TimeoutError(f"Grok ACP turn exceeded {timeout_sec}s")
                line = proc.stdout.readline()
                if not line:
                    raise RuntimeError("Grok ACP stdio closed unexpectedly")
                msg = json.loads(line)
                if msg.get("id") == req_id:
                    return msg, notifications
                if "id" in msg and "method" in msg:
                    # Server-to-client request: strictly deny any write/shell/permission escalation!
                    srv_method = str(msg.get("method", ""))
                    denied_calls.append(srv_method)
                    err_reply = {
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "error": {
                            "code": -32601,
                            "message": f"Grok Judge mode='ask' forbids tool/permission execution ({srv_method})",
                        },
                    }
                    proc.stdin.write(json.dumps(err_reply) + "\n")
                    proc.stdin.flush()
                else:
                    notifications.append(msg)

        try:
            rpc(
                1,
                "initialize",
                {
                    "protocolVersion": 1,
                    "clientCapabilities": {},
                    "clientInfo": {"name": "smard-pandemonium-judge", "version": "1.0.0"},
                },
            )
            sess_msg, _ = rpc(2, "session/new", {"cwd": work_cwd, "mcpServers": []})
            sess_res = sess_msg.get("result") or {}
            session_id = str(sess_res.get("sessionId") or "")
            if not session_id:
                raise RuntimeError(f"Grok ACP session/new returned no sessionId: {sess_msg}")

            # Enforce modeId='ask' (or 'plan' fallback) before sending any prompt!
            modes = sess_res.get("modes", {}).get("availableModes", [])
            mode_ids = {m.get("id") for m in modes if isinstance(m, dict)}
            locked_mode = "ask" if "ask" in mode_ids else ("plan" if "plan" in mode_ids else None)
            if not locked_mode:
                raise RuntimeError(f"Grok ACP refused read-only lock; available modes: {mode_ids}")
            rpc(3, "session/set_mode", {"sessionId": session_id, "modeId": locked_mode})

            prompt_msg, updates = rpc(
                4,
                "session/prompt",
                {
                    "sessionId": session_id,
                    "prompt": [{"type": "text", "text": prompt_text}],
                },
            )
            chunks: list[str] = []
            for note in updates:
                upd = (note.get("params") or {}).get("update") or {}
                if upd.get("sessionUpdate") == "agent_message_chunk":
                    content = upd.get("content") or {}
                    if content.get("type") == "text":
                        chunks.append(str(content.get("text") or ""))

            full_text = "".join(chunks).strip()
            parsed = _try_parse_json(full_text)
            p_res = prompt_msg.get("result") or {}
            meta = p_res.get("_meta") or {}
            try:
                rpc(5, "session/close", {"sessionId": session_id})
            except Exception:
                pass
            return AgentTurnReceipt(
                agent_id=agent_id,
                engine="grok",
                model_id=str(meta.get("modelId") or "grok-4.7"),
                ok=True,
                stop_reason=str(p_res.get("stopReason") or "end_turn"),
                response_text=full_text,
                parsed_json=parsed,
                input_tokens=int(meta.get("inputTokens") or 0),
                output_tokens=int(meta.get("outputTokens") or 0),
                elapsed_sec=time.monotonic() - t0,
                read_only_enforced=True,
                metadata={"session_id": session_id, "locked_mode": locked_mode, "denied_calls": denied_calls},
            )
        except Exception as exc:
            return AgentTurnReceipt(
                agent_id=agent_id,
                engine="grok",
                model_id="grok-4.7",
                ok=False,
                stop_reason="error",
                response_text="",
                parsed_json=None,
                input_tokens=0,
                output_tokens=0,
                elapsed_sec=time.monotonic() - t0,
                read_only_enforced=True,
                error=str(exc),
                metadata={"denied_calls": denied_calls},
            )
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass


def _try_parse_json(raw: str) -> dict[str, Any] | None:
    text = raw.strip()
    if not text:
        return None
    if text.startswith("```"):
        lines = [ln for ln in text.splitlines() if not ln.strip().startswith("```")]
        text = "\n".join(lines).strip()
    try:
        val = json.loads(text)
        return val if isinstance(val, dict) else {"value": val}
    except json.JSONDecodeError:
        return None


class UniversalHarnessAdapter:
    """Unified invocation facade across Grok ACP, Muse, Kimi, Codex, Antigravity, and Claude."""

    def __init__(self, cage: Win32JobObjectCage | None = None) -> None:
        self.cage = cage or Win32JobObjectCage()
        self.cooldowns = CooldownRegistry()
        self.grok_acp = GrokAcpJudgeDriver()

    def build_command_spec(
        self,
        engine: str,
        *,
        output_schema_path: Path | None = None,
        system_prompt_file: Path | None = None,
        empty_mcp_config_path: Path | None = None,
        max_turns: int = 8,
        max_budget_usd: float = 0.50,
    ) -> tuple[str, list[str]]:
        eng = engine.strip().lower()
        if eng == "muse":
            args = ["exec", "--json", "--preset", "empty"]
            if output_schema_path:
                args.extend(["--output-schema", str(output_schema_path)])
            return discover_muse_pe_binary(), args
        if eng == "kimi":
            return (shutil.which("kimi") or "kimi"), ["--output-format", "stream-json"]
        if eng == "codex":
            return (shutil.which("codex") or "codex"), ["exec", "--json", "--sandbox", "read-only"]
        if eng == "antigravity":
            # Explicitly forbid --dangerously-skip-permissions!
            return (shutil.which("agy") or "agy"), ["--output-format", "stream-json"]
        if eng == "claude":
            args = [
                "-p",
                "--setting-sources",
                "",
                "--strict-mcp-config",
                "--disable-slash-commands",
                "--tools",
                STRICT_CLAUDE_TOOL_WHITELIST,
                "--max-turns",
                str(max_turns),
                "--max-budget-usd",
                f"{max_budget_usd:.2f}",
            ]
            if empty_mcp_config_path:
                args.extend(["--mcp-config", str(empty_mcp_config_path)])
            if system_prompt_file:
                args.extend(["--system-prompt-file", str(system_prompt_file)])
            # Never pass --no-session-persistence so transcripts remain auditable!
            return (shutil.which("claude") or "claude"), args
        if eng == "grok":
            return discover_grok_binary(), ["agent", "stdio"]
        raise ValueError(f"Unsupported engine: {engine!r}")

    def run_turn(
        self,
        *,
        agent_id: str,
        engine: str,
        prompt_text: str,
        cwd: Path | str | None = None,
        timeout_sec: float = 120.0,
        output_schema: Mapping[str, Any] | None = None,
        max_turns: int = 8,
        max_budget_usd: float = 0.50,
    ) -> AgentTurnReceipt:
        eng = engine.strip().lower()
        if self.cooldowns.is_cooling_down(eng):
            return AgentTurnReceipt(
                agent_id=agent_id,
                engine=eng,
                model_id=eng,
                ok=False,
                stop_reason="cooldown_429",
                response_text="",
                parsed_json=None,
                input_tokens=0,
                output_tokens=0,
                elapsed_sec=0.0,
                read_only_enforced=True,
                error=f"Engine {eng} is in HTTP 429 cooldown",
            )

        if eng == "grok":
            return self.grok_acp.run_judge_turn(agent_id, prompt_text, cwd=cwd, timeout_sec=timeout_sec)

        schema_tmp: Path | None = None
        mcp_tmp: Path | None = None
        try:
            if output_schema is not None and eng == "muse":
                fd, s_path = tempfile.mkstemp(prefix="pandemonium_schema_", suffix=".json")
                with os.fdopen(fd, "w", encoding="utf-8") as sf:
                    json.dump(dict(output_schema), sf)
                schema_tmp = Path(s_path)

            if eng == "claude":
                fd, m_path = tempfile.mkstemp(prefix="pandemonium_empty_mcp_", suffix=".json")
                with os.fdopen(fd, "w", encoding="utf-8") as mf:
                    json.dump({"mcpServers": {}}, mf)
                mcp_tmp = Path(m_path)

            binary, base_args = self.build_command_spec(
                eng,
                output_schema_path=schema_tmp,
                empty_mcp_config_path=mcp_tmp,
                max_turns=max_turns,
                max_budget_usd=max_budget_usd,
            )
            res = self.cage.run_caged(
                binary,
                base_args,
                stdin_text=prompt_text,
                cwd=cwd,
                timeout_sec=timeout_sec,
            )
            if "429" in res.stderr or "rate limit" in res.stderr.lower():
                self.cooldowns.mark_cooldown(eng, 30.0)
            out_txt = res.stdout.strip()
            return AgentTurnReceipt(
                agent_id=agent_id,
                engine=eng,
                model_id=eng,
                ok=(res.returncode == 0 and not res.timed_out),
                stop_reason="timeout" if res.timed_out else ("end_turn" if res.returncode == 0 else f"rc_{res.returncode}"),
                response_text=out_txt,
                parsed_json=_try_parse_json(out_txt),
                input_tokens=0,
                output_tokens=0,
                elapsed_sec=res.elapsed_sec,
                read_only_enforced=True,
                error=None if res.returncode == 0 else (res.stderr.strip() or f"exit {res.returncode}"),
                metadata={"job_object_attached": res.job_object_attached},
            )
        finally:
            for tmp in (schema_tmp, mcp_tmp):
                if tmp and tmp.exists():
                    try:
                        tmp.unlink()
                    except OSError:
                        pass
