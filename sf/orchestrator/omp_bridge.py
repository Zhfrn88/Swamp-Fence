"""Headless tool-free OMP JSON bridge with strict token accounting and balanced JSON repair."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from ..novelty.blind_guard import BlindModeViolationError
from .discovery import OMPDiscoveryError, discover_omp_models, locate_omp_binary
from .launcher import repair_session_tail

_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)
_THINK_BLOCK_RE = re.compile(r"<(?:think|reasoning|thought)>.*?</(?:think|reasoning|thought)>", re.DOTALL | re.IGNORECASE)


def _try_parse_json_dict(blob: str) -> dict[str, Any] | None:
    cleaned = blob.strip()
    if not cleaned:
        return None
    variants = (
        cleaned,
        re.sub(r",(\s*[}\]])", r"\1", cleaned),
        _CTRL_CHARS_RE.sub("", cleaned),
        re.sub(r",(\s*[}\]])", r"\1", _CTRL_CHARS_RE.sub("", cleaned)),
    )
    for cand in variants:
        try:
            parsed = json.loads(cand)
            if isinstance(parsed, dict):
                return parsed
            if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                return parsed[0]
        except Exception:
            continue
    return None


def _scan_balanced_json_objects(text: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] != "{":
            i += 1
            continue
        depth = 0
        in_str = False
        escaped = False
        j = i
        end_idx = -1
        while j < n:
            ch = text[j]
            if in_str:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end_idx = j
                    break
            j += 1

        if end_idx == -1:
            break
        candidate = _try_parse_json_dict(text[i : end_idx + 1])
        if candidate is not None:
            found.append(candidate)
        i = end_idx + 1
    return found


# Keys that identify the *decision/answer* object when a model emits several top-level JSON objects.
_DECISION_KEYS: tuple[str, ...] = (
    "decision",
    "track_status",
    "analysis_summary",
    "experiments",
    "next_plan",
    "verification_spec",
)


def extract_first_json_object(text: str) -> dict[str, Any] | None:
    """Extract the primary decision JSON object from raw, `<think>`-wrapped, fenced, or prose model output."""
    raw = (text or "").strip()
    if not raw:
        return None

    stripped_think = _THINK_BLOCK_RE.sub("", raw).strip()
    search_order = [stripped_think, raw] if stripped_think and stripped_think != raw else [raw]

    for target in search_order:
        direct = _try_parse_json_dict(target)
        if direct is not None:
            return direct

        fenced_candidates: list[dict[str, Any]] = []
        for match in _FENCE_RE.finditer(target):
            fenced = _try_parse_json_dict(match.group(1))
            if fenced is not None:
                fenced_candidates.append(fenced)
        if fenced_candidates:
            for fc in reversed(fenced_candidates):
                if any(k in fc for k in _DECISION_KEYS):
                    return fc
            # No semantic marker: the model's final answer is the last block it wrote, not the first.
            return fenced_candidates[-1]

        balanced = _scan_balanced_json_objects(target)
        if balanced:
            for bc in reversed(balanced):
                if any(k in bc for k in _DECISION_KEYS):
                    return bc
            # Final answer normally comes last; returning balanced[0] silently took an early example
            # or partial object (the deep-research round schema carries no `decision` key).
            return balanced[-1]

    return None


_FORBIDDEN_TOOL_PATH_TOKENS = (
    "wordfence_index",
    ".wordfence_api_key",
    "llm_cache",
    "cache/downloads",
    "cache\\downloads",
    "wordfence.py",
)


_LINE_RANGE_SUFFIX_RE = re.compile(r"(?::\d+(?:-\d+)?(?::raw)?|:raw|#L\d+(?:-L?\d+)?)$", re.IGNORECASE)


def _strip_line_range_suffix(path_str: str) -> str:
    """Strip OMP `:start-end` or `#L10-L20` line-range annotations without stripping Windows drive letters."""
    s = (path_str or "").strip()
    if len(s) >= 2 and s[1] == ":" and s[0].isalpha():
        return s[:2] + _LINE_RANGE_SUFFIX_RE.sub("", s[2:])
    return _LINE_RANGE_SUFFIX_RE.sub("", s)


def _check_tool_args_blind_sandbox(args: Any, blind_root: Path | None) -> None:
    """Block read/grep/glob calls attempting to leave the isolated plugin directory or inspect advisory stores."""
    if blind_root is None:
        return
    resolved_root = blind_root.resolve()
    serialized = json.dumps(args, ensure_ascii=False)
    low = serialized.lower()
    for tok in _FORBIDDEN_TOOL_PATH_TOKENS:
        if tok in low:
            raise BlindModeViolationError(
                f"Agen Blind Discovery mencoba mengakses path/advisory terlarang ({tok})!"
            )

    def _walk(val: Any) -> None:
        if isinstance(val, dict):
            for k, v in val.items():
                if k in ("path", "file", "dir", "directory", "cwd") and isinstance(v, str) and v.strip():
                    raw_p = Path(_strip_line_range_suffix(v.strip()))
                    cand = (resolved_root / raw_p).resolve() if not raw_p.is_absolute() else raw_p.resolve()
                    try:
                        cand.relative_to(resolved_root)
                    except ValueError as exc:
                        raise BlindModeViolationError(
                            f"Agen Blind Discovery mencoba keluar dari direktori plugin terisolasi: {v!r}"
                        ) from exc
                _walk(v)
        elif isinstance(val, list):
            for item in val:
                _walk(item)

    _walk(args)


def _parse_omp_json_stream_rich(
    stdout: str,
) -> tuple[str, str, list[dict[str, Any]], dict[str, int], str]:
    """Extract text, thinking blocks, tool call traces, usage, and session_id from `omp --mode json` NDJSON."""
    final_msg: dict[str, Any] | None = None
    usage_raw: dict[str, Any] = {}
    thinking_chunks: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    session_id = ""
    seen_thinking_hashes: set[str] = set()
    # OMP emits incremental `message_update` events before the final
    # `message_end`.  A hard timeout can terminate the process between those
    # events, so retain the deltas as a recoverable partial response.
    text_deltas: list[str] = []
    thinking_deltas: list[str] = []

    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        ev_type = ev.get("type")
        if ev_type == "session" and ev.get("id"):
            session_id = str(ev["id"])
        elif ev_type == "message_update":
            update = ev.get("assistantMessageEvent")
            if isinstance(update, dict):
                update_type = str(update.get("type") or "")
                delta = str(update.get("delta") or "")
                if update_type == "text_delta" and delta:
                    text_deltas.append(delta)
                elif update_type == "thinking_delta" and delta:
                    thinking_deltas.append(delta)
        elif ev_type == "tool_execution_start":
            tool_calls.append(
                {
                    "tool": str(ev.get("toolName") or ev.get("tool") or ""),
                    "args": ev.get("args") if isinstance(ev.get("args"), dict) else {},
                }
            )
        elif ev_type in ("turn_end", "message_end"):
            msg = ev.get("message")
            if isinstance(msg, dict) and (ev_type == "turn_end" or msg.get("role") == "assistant"):
                final_msg = msg
                if isinstance(msg.get("usage"), dict):
                    usage_raw = msg["usage"]
                for blk in msg.get("content") or []:
                    if isinstance(blk, dict) and blk.get("type") == "thinking":
                        th = str(blk.get("thinking") or blk.get("text") or "").strip()
                        if th:
                            h = hashlib.sha256(th.encode("utf-8", errors="ignore")).hexdigest()[:16]
                            if h not in seen_thinking_hashes:
                                seen_thinking_hashes.add(h)
                                thinking_chunks.append(th)

    if final_msg is None:
        return (
            "".join(text_deltas).strip(),
            "\n\n".join(thinking_chunks) or "".join(thinking_deltas).strip(),
            tool_calls,
            {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
            session_id,
        )

    parts = [
        str(blk.get("text") or "")
        for blk in (final_msg.get("content") or [])
        if isinstance(blk, dict) and blk.get("type") == "text"
    ]
    joined = "\n".join(parts).strip()
    if not joined and text_deltas:
        joined = "".join(text_deltas).strip()
    if not thinking_chunks and thinking_deltas:
        thinking_chunks.append("".join(thinking_deltas).strip())
    if not joined and final_msg.get("errorMessage"):
        joined = f"[OMP_ERROR] {final_msg['errorMessage']}"

    in_tok = int(
        usage_raw.get("inputTokens")
        or usage_raw.get("input")
        or usage_raw.get("prompt_tokens")
        or 0
    )
    out_tok = int(
        usage_raw.get("outputTokens")
        or usage_raw.get("output")
        or usage_raw.get("completion_tokens")
        or 0
    )
    tot_tok = int(
        usage_raw.get("totalTokens")
        or usage_raw.get("total_tokens")
        or (in_tok + out_tok)
    )
    usage = {
        "input_tokens": max(0, in_tok),
        "output_tokens": max(0, out_tok),
        "total_tokens": max(0, tot_tok),
    }
    return joined, "\n\n".join(thinking_chunks), tool_calls, usage, session_id


def _parse_omp_json_stream(stdout: str) -> tuple[str, dict[str, int]]:
    """Extract assistant message text and normalized token counts from `omp -p --mode json` NDJSON stream."""
    text, _, _, usage, _ = _parse_omp_json_stream_rich(stdout)
    return text, usage


@dataclass(frozen=True)
class LLMResponse:
    """Normalized result of a single tool-free structured LLM call."""

    call_id: str
    role: str
    model: str
    gateway: str
    parsed_json: dict[str, Any] | None
    raw_text: str
    prompt_sha256: str
    response_sha256: str
    input_tokens: int
    output_tokens: int
    total_tokens: int
    latency_ms: int
    cached: bool = False
    error: str = ""
    fatal_gateway_error: bool = False
    thinking_text: str = ""
    tool_calls: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    session_path: str = ""
    # Every selector tried for this turn, including a live-catalog replacement.
    # This is intentionally additive so deterministic transports and older callers remain compatible.
    attempted_models: tuple[str, ...] = field(default_factory=tuple)


class LLMTransport(Protocol):
    """Protocol implemented by `OMPHeadlessBridge` and deterministic offline test transports."""

    def ask_structured(
        self,
        *,
        role: str,
        model: str,
        system_prompt: str,
        user_prompt: str,
        use_cache: bool = True,
    ) -> LLMResponse: ...


class OMPHeadlessBridge:
    """Executes resilient OMP turns with strict token accounting, session tail repair, and fallback models."""

    def __init__(
        self,
        cache_dir: Path,
        *,
        timeout_sec: int = 180,
        max_json_retries: int = 2,
        fallback_models: tuple[str, ...] = (),
        transient_retries: int = 2,
    ) -> None:
        self.cache_dir = Path(cache_dir).resolve()
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.timeout_sec = timeout_sec
        self.max_json_retries = max(0, int(max_json_retries))
        self.fallback_models = tuple(dict.fromkeys(str(m).strip() for m in fallback_models if str(m).strip()))
        self.transient_retries = max(0, int(transient_retries))
        self._omp_bin: str | None = None

    @staticmethod
    def _is_transient_gateway_failure(err_msg: str, rc: int) -> bool:
        low = (err_msg or "").lower()
        return rc in (124,) or any(
            tok in low
            for tok in ("429", "502", "503", "504", "timeout", "rate limit", "temporar", "reset", "econnreset", "overloaded", "unavailable")
        )

    def _model_candidates(self, primary_model: str) -> list[str]:
        out = [primary_model]
        for fb in self.fallback_models:
            if fb not in out:
                out.append(fb)
        return out

    @staticmethod
    def _model_family_key(selector: str) -> str:
        """Build a tolerant family key for matching a stale selector to the live catalog."""
        tail = selector.lower().rsplit("/", 1)[-1].split(":", 1)[0]
        tail = re.sub(r"[^a-z0-9]+", "-", tail)
        tail = re.sub(r"(?:^|-)(?:free|flash|mini|nano|preview|latest|pro)(?=-|$)", "-", tail)
        tail = re.sub(r"(?:^|-)[0-9]+(?:-[0-9]+)*(?=-|$)", "-", tail)
        return re.sub(r"-+", "-", tail).strip("-") or tail

    @classmethod
    def _live_model_candidates(cls, primary_model: str, models: list[Any]) -> list[str]:
        """Rank live selectors so a rejected Harbor/Zen alias can recover without operator input."""
        primary_low = primary_model.lower()
        family = cls._model_family_key(primary_model)

        def rank(model: Any) -> tuple[int, int, int, str]:
            selector = str(getattr(model, "selector", ""))
            low = selector.lower()
            same_family = 0 if cls._model_family_key(selector) == family else 1
            preferred_gateway = 0 if "/zen/" in low else (1 if "/harbor/" in low else 2)
            same_root = 0 if low.startswith(primary_low.split("/", 1)[0] + "/") else 1
            # Keep the stable selector order as the final tie breaker.
            return same_family, preferred_gateway, same_root, low

        ranked: list[str] = []
        for model in sorted(models, key=rank):
            selector = str(getattr(model, "selector", "")).strip()
            if selector and selector.lower() != primary_low and selector not in ranked:
                ranked.append(selector)
        # A stale selector should not turn one turn into a sweep of the entire catalog.
        # Keep enough diversity for recovery while bounding worst-case latency.
        return ranked[:8]

    def _discover_fallback_models(self, primary_model: str) -> list[str]:
        """Discover currently enabled selectors after an unsupported-model response."""
        try:
            live = discover_omp_models(timeout_sec=20)
        except (OMPDiscoveryError, OSError):
            return []
        return self._live_model_candidates(primary_model, live)

    @staticmethod
    def _is_model_selection_failure(err_msg: str) -> bool:
        low = (err_msg or "").lower()
        return any(
            phrase in low
            for phrase in (
                "model is not enabled",
                "unsupported model",
                "model not found",
                "unknown model",
                "invalid model",
                "model does not exist",
                "no such model",
            )
        )

    def _binary(self) -> str:
        if self._omp_bin is None:
            self._omp_bin = locate_omp_binary()
        return self._omp_bin

    def ask_structured(
        self,
        *,
        role: str,
        model: str,
        system_prompt: str,
        user_prompt: str,
        use_cache: bool = True,
    ) -> LLMResponse:
        call_id = f"call_{role}_{uuid.uuid4().hex[:14]}"
        gateway = model.split("/", 1)[0] if "/" in model else "default"
        prompt_hash = hashlib.sha256(
            json.dumps([model, system_prompt, user_prompt], sort_keys=True).encode("utf-8")
        ).hexdigest()

        cache_file = self.cache_dir / f"{prompt_hash[:36]}.json"
        if use_cache and cache_file.is_file():
            try:
                cached_doc = json.loads(cache_file.read_text(encoding="utf-8"))
                raw_txt = str(cached_doc.get("raw_text") or "")
                return LLMResponse(
                    call_id=call_id,
                    role=role,
                    model=model,
                    gateway=gateway,
                    parsed_json=cached_doc.get("parsed_json"),
                    raw_text=raw_txt,
                    prompt_sha256=prompt_hash,
                    response_sha256=hashlib.sha256(raw_txt.encode("utf-8")).hexdigest(),
                    input_tokens=int(cached_doc.get("input_tokens") or 0),
                    output_tokens=int(cached_doc.get("output_tokens") or 0),
                    total_tokens=int(cached_doc.get("total_tokens") or 0),
                    latency_ms=0,
                    cached=True,
                    thinking_text=str(cached_doc.get("thinking_text") or ""),
                )
            except (OSError, json.JSONDecodeError):
                pass

        active_user_prompt = user_prompt
        acc_in = 0
        acc_out = 0
        acc_tot = 0
        start_ns = time.perf_counter_ns()
        last_raw = ""
        last_err = ""
        last_thinking = ""

        active_model = model
        model_pool = self._model_candidates(model)
        pool_idx = 0
        gw_failures = 0
        attempted_models: list[str] = []
        live_discovered = False

        attempt = 0
        max_total_attempts = self.max_json_retries + 1 + ((self.transient_retries + 1) * max(1, len(model_pool)))
        while attempt < max_total_attempts:
            attempt += 1
            if active_model not in attempted_models:
                attempted_models.append(active_model)
            raw_txt, th_txt, _, usage, rc, stderr, _ = self._invoke_omp_popen(
                model=active_model,
                system_prompt=system_prompt,
                user_prompt=active_user_prompt,
                tools=(),
                timeout_sec=self.timeout_sec,
            )
            last_raw = raw_txt
            if th_txt:
                last_thinking = th_txt

            # Fallback token estimation ONLY if gateway omitted usage metadata on non-empty execution
            in_t = usage["input_tokens"]
            out_t = usage["output_tokens"]
            tot_t = usage["total_tokens"]
            if tot_t == 0 and raw_txt and not raw_txt.startswith("[OMP_ERROR]"):
                in_t = max(1, (len(system_prompt) + len(active_user_prompt)) // 4)
                out_t = max(1, len(raw_txt) // 4)
                tot_t = in_t + out_t

            acc_in += in_t
            acc_out += out_t
            acc_tot += tot_t

            if rc == 124:
                # Timeout with or without partial output is non-fatal. Retrying
                # would spend another full timeout for the same turn, while the
                # caller can preserve the session and decide how to continue.
                elapsed_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)
                return LLMResponse(
                    call_id=call_id,
                    role=role,
                    model=active_model,
                    gateway=gateway,
                    parsed_json=None,
                    raw_text=raw_txt,
                    prompt_sha256=prompt_hash,
                    response_sha256=hashlib.sha256(raw_txt.encode("utf-8")).hexdigest(),
                    input_tokens=acc_in,
                    output_tokens=acc_out,
                    total_tokens=acc_tot,
                    latency_ms=elapsed_ms,
                    error=(
                        f"omp turn timeout ({self.timeout_sec}s)"
                        + (" (partial output recovered)" if raw_txt.strip() else " (no output)")
                    ),
                    fatal_gateway_error=False,
                    attempted_models=tuple(attempted_models),
                )

            if raw_txt.startswith("[OMP_ERROR]") or (rc != 0 and not raw_txt.strip()):
                err_msg = raw_txt if raw_txt.startswith("[OMP_ERROR]") else f"omp rc={rc}: {stderr[:240]}"
                gw_failures += 1
                if self._is_model_selection_failure(err_msg) and not live_discovered:
                    live_discovered = True
                    for candidate in self._discover_fallback_models(model):
                        if candidate not in model_pool:
                            model_pool.append(candidate)
                    max_total_attempts = max(
                        max_total_attempts,
                        self.max_json_retries + 1 + ((self.transient_retries + 1) * max(1, len(model_pool))),
                    )
                    # Unsupported selectors should not consume transient retries.
                    gw_failures = self.transient_retries
                if gw_failures <= self.transient_retries and self._is_transient_gateway_failure(err_msg, rc):
                    time.sleep(min(6.0, 1.5 * gw_failures))
                    continue
                if pool_idx + 1 < len(model_pool):
                    prev_model = active_model
                    pool_idx += 1
                    active_model = model_pool[pool_idx]
                    gateway = active_model.split("/", 1)[0] if "/" in active_model else "default"
                    gw_failures = 0
                    if stream_callback is not None:
                        stream_callback(
                            {
                                "kind": "thinking",
                                "text": f"[MODEL FALLBACK] {prev_model} -> {active_model} (err={err_msg[:120]})",
                            }
                        )
                    time.sleep(1.0)
                    continue
                elapsed_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)
                return LLMResponse(
                    call_id=call_id,
                    role=role,
                    model=active_model,
                    gateway=gateway,
                    parsed_json=None,
                    raw_text=raw_txt,
                    prompt_sha256=prompt_hash,
                    response_sha256=hashlib.sha256(raw_txt.encode("utf-8")).hexdigest(),
                    input_tokens=acc_in,
                    output_tokens=acc_out,
                    total_tokens=acc_tot,
                    latency_ms=elapsed_ms,
                    error=err_msg,
                    fatal_gateway_error=True,
                    thinking_text=last_thinking,
                    attempted_models=tuple(attempted_models),
                )

            parsed = extract_first_json_object(raw_txt)
            if parsed is not None:
                elapsed_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)
                resp_sha = hashlib.sha256(raw_txt.encode("utf-8")).hexdigest()
                if use_cache:
                    tmp = cache_file.with_suffix(".json.tmp")
                    tmp.write_text(
                        json.dumps(
                            {
                                "parsed_json": parsed,
                                "raw_text": raw_txt,
                                "thinking_text": last_thinking,
                                "input_tokens": acc_in,
                                "output_tokens": acc_out,
                                "total_tokens": acc_tot,
                            },
                            ensure_ascii=False,
                        ),
                        encoding="utf-8",
                    )
                    os.replace(tmp, cache_file)

                return LLMResponse(
                    call_id=call_id,
                    role=role,
                    model=active_model,
                    gateway=gateway,
                    parsed_json=parsed,
                    raw_text=raw_txt,
                    prompt_sha256=prompt_hash,
                    response_sha256=resp_sha,
                    input_tokens=acc_in,
                    output_tokens=acc_out,
                    total_tokens=acc_tot,
                    latency_ms=elapsed_ms,
                    thinking_text=last_thinking,
                    attempted_models=tuple(attempted_models),
                )

            last_err = f"Output model tidak mengandung objek JSON valid (preview={raw_txt[:160]!r})"
            active_user_prompt = (
                user_prompt
                + "\n\n[FORMAT ERROR] Respons sebelumnya gagal di-parse sebagai JSON. "
                "Keluarkan HANYA satu objek JSON valid sesuai skema tanpa teks tambahan dan tanpa tool call."
            )

        elapsed_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)
        return LLMResponse(
            call_id=call_id,
            role=role,
            model=active_model,
            gateway=gateway,
            parsed_json=None,
            raw_text=last_raw,
            prompt_sha256=prompt_hash,
            response_sha256=hashlib.sha256(last_raw.encode("utf-8")).hexdigest(),
            input_tokens=acc_in,
            output_tokens=acc_out,
            total_tokens=acc_tot,
            latency_ms=elapsed_ms,
            error=last_err,
            thinking_text=last_thinking,
            attempted_models=tuple(attempted_models),
        )

    def ask_agentic(
        self,
        *,
        role: str,
        model: str,
        system_prompt: str,
        user_prompt: str,
        cwd: Path,
        tools: tuple[str, ...] = ("read", "grep", "glob"),
        session_dir: Path | None = None,
        resume_session: Path | None = None,
        thinking_level: str = "high",
        timeout_sec: int = 420,
        blind_root: Path | None = None,
        require_json: bool = True,
        stream_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> LLMResponse:
        """Execute a tool-enabled, thinking-enabled, session-persisted OMP agent turn with live streaming."""
        call_id = f"call_{role}_{uuid.uuid4().hex[:14]}"
        gateway = model.split("/", 1)[0] if "/" in model else "default"
        prompt_hash = hashlib.sha256(
            json.dumps([model, system_prompt, user_prompt], sort_keys=True).encode("utf-8")
        ).hexdigest()

        acc_in = 0
        acc_out = 0
        acc_tot = 0
        all_tools: list[dict[str, Any]] = []
        all_thinking: list[str] = []
        active_prompt = user_prompt
        active_resume = resume_session
        start_ns = time.perf_counter_ns()
        last_raw = ""
        last_err = ""
        latest_sess = str(resume_session) if resume_session else ""

        active_model = model
        model_pool = self._model_candidates(model)
        pool_idx = 0
        gw_failures = 0
        attempted_models: list[str] = []
        live_discovered = False
        json_retries_left = self.max_json_retries if require_json else 0
        max_total_attempts = 1 + json_retries_left + ((self.transient_retries + 1) * max(1, len(model_pool)))

        attempt = 0
        while attempt < max_total_attempts:
            attempt += 1
            if active_model not in attempted_models:
                attempted_models.append(active_model)
            if active_resume is not None and active_resume.is_file():
                repair_session_tail(active_resume)
            raw_txt, th_txt, t_calls, usage, rc, stderr, sess_path = self._invoke_omp_popen(
                model=active_model,
                system_prompt=system_prompt,
                user_prompt=active_prompt,
                tools=tools,
                cwd=cwd,
                session_dir=session_dir,
                resume_session=active_resume,
                thinking_level=thinking_level,
                timeout_sec=timeout_sec,
                blind_root=blind_root,
                stream_callback=stream_callback,
            )
            last_raw = raw_txt
            if th_txt:
                all_thinking.append(th_txt)
            if t_calls:
                all_tools.extend(t_calls)
            if sess_path:
                latest_sess = sess_path
                active_resume = Path(sess_path)

            in_t = usage["input_tokens"]
            out_t = usage["output_tokens"]
            tot_t = usage["total_tokens"]
            if tot_t == 0 and raw_txt and not raw_txt.startswith("[OMP_ERROR]"):
                in_t = max(1, (len(system_prompt) + len(active_prompt)) // 4)
                out_t = max(1, len(raw_txt) // 4)
                tot_t = in_t + out_t
            acc_in += in_t
            acc_out += out_t
            acc_tot += tot_t

            if rc == 124:
                # Turn timeout: NOT a gateway failure and NOT worth retrying inside the same round (a retry
                # would spend another full `timeout_sec`). Return whatever the turn produced, non-fatally, and
                # let the caller decide whether to pivot or stop after repeated empty rounds.
                elapsed_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)
                return LLMResponse(
                    call_id=call_id,
                    role=role,
                    model=active_model,
                    gateway=gateway,
                    parsed_json=extract_first_json_object(raw_txt) if require_json else None,
                    raw_text=raw_txt,
                    prompt_sha256=prompt_hash,
                    response_sha256=hashlib.sha256(raw_txt.encode("utf-8")).hexdigest(),
                    input_tokens=acc_in,
                    output_tokens=acc_out,
                    total_tokens=acc_tot,
                    latency_ms=elapsed_ms,
                    error=(
                        f"omp turn timeout ({timeout_sec}s)"
                        + (" (partial output recovered)" if raw_txt.strip() else " (no output)")
                    ),
                    fatal_gateway_error=False,
                    thinking_text="\n\n".join(all_thinking),
                    tool_calls=tuple(all_tools),
                    session_path=latest_sess,
                    attempted_models=tuple(attempted_models),
                )

            if raw_txt.startswith("[OMP_ERROR]") or (rc != 0 and not raw_txt.strip()):
                err_msg = raw_txt if raw_txt.startswith("[OMP_ERROR]") else f"omp rc={rc}: {stderr[:280]}"
                gw_failures += 1
                if self._is_model_selection_failure(err_msg) and not live_discovered:
                    live_discovered = True
                    for candidate in self._discover_fallback_models(model):
                        if candidate not in model_pool:
                            model_pool.append(candidate)
                    max_total_attempts = max(
                        max_total_attempts,
                        1 + json_retries_left + ((self.transient_retries + 1) * max(1, len(model_pool))),
                    )
                    gw_failures = self.transient_retries
                if gw_failures <= self.transient_retries and self._is_transient_gateway_failure(err_msg, rc):
                    time.sleep(min(8.0, 2.0 * gw_failures))
                    continue
                if pool_idx + 1 < len(model_pool):
                    prev_model = active_model
                    pool_idx += 1
                    active_model = model_pool[pool_idx]
                    gateway = active_model.split("/", 1)[0] if "/" in active_model else "default"
                    gw_failures = 0
                    if stream_callback is not None:
                        stream_callback(
                            {
                                "kind": "thinking",
                                "text": f"[MODEL FALLBACK] {prev_model} -> {active_model} (err={err_msg[:120]})",
                            }
                        )
                    time.sleep(1.0)
                    continue
                elapsed_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)
                return LLMResponse(
                    call_id=call_id,
                    role=role,
                    model=active_model,
                    gateway=gateway,
                    parsed_json=None,
                    raw_text=raw_txt,
                    prompt_sha256=prompt_hash,
                    response_sha256=hashlib.sha256(raw_txt.encode("utf-8")).hexdigest(),
                    input_tokens=acc_in,
                    output_tokens=acc_out,
                    total_tokens=acc_tot,
                    latency_ms=elapsed_ms,
                    error=err_msg,
                    fatal_gateway_error=True,
                    thinking_text="\n\n".join(all_thinking),
                    tool_calls=tuple(all_tools),
                    session_path=latest_sess,
                    attempted_models=tuple(attempted_models),
                )

            parsed = extract_first_json_object(raw_txt) if require_json else None
            if (not require_json) or parsed is not None:
                elapsed_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)
                return LLMResponse(
                    call_id=call_id,
                    role=role,
                    model=active_model,
                    gateway=gateway,
                    parsed_json=parsed,
                    raw_text=raw_txt,
                    prompt_sha256=prompt_hash,
                    response_sha256=hashlib.sha256(raw_txt.encode("utf-8")).hexdigest(),
                    input_tokens=acc_in,
                    output_tokens=acc_out,
                    total_tokens=acc_tot,
                    latency_ms=elapsed_ms,
                    thinking_text="\n\n".join(all_thinking),
                    tool_calls=tuple(all_tools),
                    session_path=latest_sess,
                    attempted_models=tuple(attempted_models),
                )

            last_err = f"Output agen tidak mengandung JSON valid (preview={raw_txt[:160]!r})"
            if json_retries_left <= 0:
                break
            json_retries_left -= 1
            active_prompt = (
                "[FORMAT REMINDER] Respons sebelumnya belum memuat satu objek JSON valid sesuai skema. "
                "Berikan kesimpulan risetmu sekarang dalam SATU objek JSON valid tanpa mengubah hasil analisis kodemu."
            )

        elapsed_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)
        return LLMResponse(
            call_id=call_id,
            role=role,
            model=active_model,
            gateway=gateway,
            parsed_json=None,
            raw_text=last_raw,
            prompt_sha256=prompt_hash,
            response_sha256=hashlib.sha256(last_raw.encode("utf-8")).hexdigest(),
            input_tokens=acc_in,
            output_tokens=acc_out,
            total_tokens=acc_tot,
            latency_ms=elapsed_ms,
            error=last_err,
            thinking_text="\n\n".join(all_thinking),
            tool_calls=tuple(all_tools),
            session_path=latest_sess,
            attempted_models=tuple(attempted_models),
        )

    def _invoke_omp_once(self, model: str, system_prompt: str, user_prompt: str) -> tuple[str, dict[str, int], int, str]:
        text, _, _, usage, rc, stderr, _ = self._invoke_omp_popen(
            model=model,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            tools=(),
            timeout_sec=self.timeout_sec,
        )
        return text, usage, rc, stderr

    def _invoke_omp_popen(
        self,
        *,
        model: str,
        system_prompt: str,
        user_prompt: str,
        tools: tuple[str, ...] = (),
        cwd: Path | None = None,
        session_dir: Path | None = None,
        resume_session: Path | None = None,
        thinking_level: str = "",
        timeout_sec: int = 180,
        blind_root: Path | None = None,
        stream_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> tuple[str, str, list[dict[str, Any]], dict[str, int], int, str, str]:
        temp_dir: Path | None = None
        proc: subprocess.Popen[str] | None = None
        timed_out = False
        blind_violation: BlindModeViolationError | None = None
        try:
            if len(user_prompt) <= 3000 and "\n" not in user_prompt and "\x00" not in user_prompt:
                prompt_arg = user_prompt
            else:
                temp_dir = Path(tempfile.mkdtemp(prefix="sf_omp_"))
                pfile = temp_dir / "user_prompt.txt"
                pfile.write_text(user_prompt, encoding="utf-8")
                prompt_arg = f"@{pfile}"

            argv: list[str] = [
                self._binary(),
                "-p",
                "--mode",
                "json",
            ]
            if tools:
                argv.extend(["--tools", ",".join(tools)])
            else:
                argv.extend(["--no-tools", "--tools", ""])

            if session_dir is not None:
                Path(session_dir).mkdir(parents=True, exist_ok=True)
                argv.extend(["--session-dir", str(Path(session_dir).resolve())])
                if resume_session is not None and Path(resume_session).is_file():
                    argv.extend(["--resume", str(Path(resume_session).resolve())])
            else:
                argv.append("--no-session")

            argv.extend(
                [
                    "--no-context-files",
                    "--no-skills",
                    "--no-rules",
                    "--no-lsp",
                    "--no-extensions",
                    "--no-pty",
                ]
            )
            # Let OMP stop the turn gracefully at the same boundary as the
            # watchdog.  This gives print/json mode a chance to emit a final
            # event and makes timeout recovery deterministic.
            argv.extend(["--max-time", str(max(5, int(timeout_sec)))])
            if thinking_level:
                argv.extend(["--thinking", thinking_level])

            argv.extend(
                [
                    "--system-prompt",
                    system_prompt,
                    "--model",
                    model,
                    prompt_arg,
                ]
            )

            proc = subprocess.Popen(
                argv,
                cwd=str(cwd) if cwd else None,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
            )

            def _on_timeout() -> None:
                nonlocal timed_out
                timed_out = True
                if proc is not None and proc.poll() is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass

            # Give OMP's own --max-time deadline a short grace period to emit
            # its final NDJSON events before the external watchdog kills it.
            timer = threading.Timer(max(5, int(timeout_sec) + 3), _on_timeout)
            timer.daemon = True
            timer.start()

            stdout_lines: list[str] = []
            stderr_chunks: list[str] = []

            def _drain_stderr() -> None:
                assert proc is not None and proc.stderr is not None
                for ln in proc.stderr:
                    stderr_chunks.append(ln)

            err_thread = threading.Thread(target=_drain_stderr, daemon=True)
            err_thread.start()

            try:
                assert proc.stdout is not None
                for raw_line in proc.stdout:
                    stdout_lines.append(raw_line)
                    line = raw_line.strip()
                    if not line.startswith("{"):
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    ev_type = ev.get("type")
                    if ev_type == "tool_execution_start":
                        tname = str(ev.get("toolName") or ev.get("tool") or "")
                        targs = ev.get("args") if isinstance(ev.get("args"), dict) else {}
                        try:
                            _check_tool_args_blind_sandbox(targs, blind_root)
                        except BlindModeViolationError as b_err:
                            blind_violation = b_err
                            proc.kill()
                            break
                        if stream_callback is not None:
                            stream_callback({"kind": "tool_start", "tool": tname, "args": targs})
                    elif ev_type == "message_end":
                        msg = ev.get("message")
                        if isinstance(msg, dict) and msg.get("role") == "assistant" and stream_callback is not None:
                            for blk in msg.get("content") or []:
                                if isinstance(blk, dict) and blk.get("type") == "thinking":
                                    th = str(blk.get("thinking") or "").strip()
                                    if th:
                                        stream_callback({"kind": "thinking", "text": th})
                                elif isinstance(blk, dict) and blk.get("type") == "text":
                                    tx = str(blk.get("text") or "").strip()
                                    if tx:
                                        stream_callback({"kind": "assistant_text", "text": tx})

                rc = proc.wait(timeout=10)
            finally:
                timer.cancel()
                err_thread.join(timeout=2)

            if blind_violation is not None:
                raise blind_violation

            if timed_out:
                # A killed turn is not an empty turn. Recover whatever the agent already streamed (thinking,
                # tool calls, and the final assistant text if it had been emitted) so the research loop keeps
                # the session and the round's work instead of throwing it away.
                recovered_text, recovered_thinking, recovered_tools, recovered_usage, recovered_sid = _parse_omp_json_stream_rich(
                    "".join(stdout_lines)
                )
                # Resolve the session file even though the turn was killed: without it the next round would
                # start a FRESH conversation, re-reading the same files and never converging.
                recovered_session = ""
                if session_dir is not None and recovered_sid:
                    matches = list(Path(session_dir).rglob(f"*{recovered_sid}*.jsonl"))
                    if matches:
                        recovered_session = str(matches[0])
                if not recovered_session and session_dir is not None and resume_session is not None and Path(resume_session).is_file():
                    recovered_session = str(Path(resume_session).resolve())
                return (
                    recovered_text,
                    recovered_thinking,
                    recovered_tools,
                    recovered_usage,
                    124,
                    f"timeout {timeout_sec}s",
                    recovered_session,
                )

            raw_stdout = "".join(stdout_lines)
            text, thinking_text, tool_calls, usage, session_id = _parse_omp_json_stream_rich(raw_stdout)
            # OMP exits with rc=1 when --max-time aborts an in-flight turn.
            # Normalize that provider-specific result to our timeout contract
            # so it is recoverable instead of being marked fatal.
            normalized_rc = int(rc)
            if "deadline exceeded" in raw_stdout.lower() or "deadline exceeded" in "".join(stderr_chunks).lower():
                normalized_rc = 124
            saved_session_path = ""
            if session_dir is not None and session_id:
                matches = list(Path(session_dir).rglob(f"*{session_id}*.jsonl"))
                if matches:
                    saved_session_path = str(matches[0])
            elif session_dir is not None and resume_session is not None and Path(resume_session).is_file():
                saved_session_path = str(Path(resume_session).resolve())

            return text, thinking_text, tool_calls, usage, normalized_rc, "".join(stderr_chunks).strip(), saved_session_path
        finally:
            if proc is not None and proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
            if temp_dir is not None:
                shutil.rmtree(temp_dir, ignore_errors=True)
