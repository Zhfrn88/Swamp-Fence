"""Headless tool-free OMP JSON bridge with strict token accounting and balanced JSON repair."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .discovery import locate_omp_binary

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
                if "decision" in fc:
                    return fc
            return fenced_candidates[-1]

        balanced = _scan_balanced_json_objects(target)
        if balanced:
            for bc in reversed(balanced):
                if "decision" in bc:
                    return bc
            return balanced[0]

    return None


def _parse_omp_json_stream(stdout: str) -> tuple[str, dict[str, int]]:
    """Extract assistant message text and normalized token counts from `omp -p --mode json` NDJSON stream."""
    final_msg: dict[str, Any] | None = None
    usage_raw: dict[str, Any] = {}

    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        ev_type = ev.get("type")
        if ev_type == "turn_end":
            msg = ev.get("message")
            if isinstance(msg, dict):
                final_msg = msg
                if isinstance(msg.get("usage"), dict):
                    usage_raw = msg["usage"]
        elif ev_type == "message_end":
            msg = ev.get("message")
            if isinstance(msg, dict) and msg.get("role") == "assistant":
                final_msg = msg
                if isinstance(msg.get("usage"), dict):
                    usage_raw = msg["usage"]

    if final_msg is None:
        return "", {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}

    parts = [
        str(blk.get("text") or "")
        for blk in (final_msg.get("content") or [])
        if isinstance(blk, dict) and blk.get("type") == "text"
    ]
    joined = "\n".join(parts).strip()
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
    return joined, {
        "input_tokens": max(0, in_tok),
        "output_tokens": max(0, out_tok),
        "total_tokens": max(0, tot_tok),
    }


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
    """Executes tool-disabled (`--no-tools`) OMP turns so agents cannot browse repos wildly or bypass gates."""

    def __init__(
        self,
        cache_dir: Path,
        *,
        timeout_sec: int = 180,
        max_json_retries: int = 1,
    ) -> None:
        self.cache_dir = Path(cache_dir).resolve()
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.timeout_sec = timeout_sec
        self.max_json_retries = max(0, int(max_json_retries))
        self._omp_bin: str | None = None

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

        for attempt in range(self.max_json_retries + 1):
            raw_txt, usage, rc, stderr = self._invoke_omp_once(model, system_prompt, active_user_prompt)
            last_raw = raw_txt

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

            if raw_txt.startswith("[OMP_ERROR]") or (rc != 0 and not raw_txt.strip()):
                elapsed_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)
                err_msg = raw_txt if raw_txt.startswith("[OMP_ERROR]") else f"omp rc={rc}: {stderr[:240]}"
                return LLMResponse(
                    call_id=call_id,
                    role=role,
                    model=model,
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
                    model=model,
                    gateway=gateway,
                    parsed_json=parsed,
                    raw_text=raw_txt,
                    prompt_sha256=prompt_hash,
                    response_sha256=resp_sha,
                    input_tokens=acc_in,
                    output_tokens=acc_out,
                    total_tokens=acc_tot,
                    latency_ms=elapsed_ms,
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
            model=model,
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
        )

    def _invoke_omp_once(self, model: str, system_prompt: str, user_prompt: str) -> tuple[str, dict[str, int], int, str]:
        temp_dir: Path | None = None
        try:
            if len(user_prompt) <= 5000 and "\x00" not in user_prompt:
                prompt_arg = user_prompt
            else:
                temp_dir = Path(tempfile.mkdtemp(prefix="sf_omp_", dir=str(self.cache_dir)))
                pfile = temp_dir / "user_prompt.txt"
                pfile.write_text(user_prompt, encoding="utf-8")
                prompt_arg = f"@{pfile}"

            argv = [
                self._binary(),
                "-p",
                "--mode",
                "json",
                "--no-tools",
                "--tools",
                "",
                "--no-session",
                "--no-context-files",
                "--no-skills",
                "--no-rules",
                "--no-lsp",
                "--no-extensions",
                "--no-pty",
                "--system-prompt",
                system_prompt,
                "--model",
                model,
                prompt_arg,
            ]
            proc = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_sec,
                shell=False,
            )
            text, usage = _parse_omp_json_stream(proc.stdout)
            return text, usage, proc.returncode, (proc.stderr or "").strip()
        except subprocess.TimeoutExpired:
            return "", {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}, 124, f"timeout {self.timeout_sec}s"
        finally:
            if temp_dir is not None:
                shutil.rmtree(temp_dir, ignore_errors=True)
