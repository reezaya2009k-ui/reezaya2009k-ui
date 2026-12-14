"""Heuristic static analysis engine (Python standard library only).

Approach, deliberately kept small and readable for teaching:

1. Strip comments and string literals while preserving line/column offsets,
   so labels in comments never trigger findings.
2. Collect contract-level state variable names and function bodies
   (brace matching).
3. Apply one detector per rule in :mod:`analyzer.rules`.

Known limits (documented in the README): this is pattern matching, not a
compiler front end. It does not resolve inheritance, aliases, inline
assembly, or cross-contract call graphs, so both false positives and false
negatives are possible. Treat every finding as a prompt to review, not proof.
"""

from __future__ import annotations

import re
from pathlib import Path

from .models import Finding
from .rules import RULES

_EXTERNAL_CALL = re.compile(r"\.(call|send|transfer)\b")
_DELEGATECALL = re.compile(r"\.delegatecall\b")
_TX_ORIGIN = re.compile(r"\btx\.origin\b")
_TIMESTAMP = re.compile(r"\bblock\.timestamp\b")
_FUNCTION = re.compile(r"\b(?:function\s+(\w+)|constructor|receive|fallback)\s*\(")
_GUARD_TOKENS = re.compile(
    r"\b(nonReentrant|_locked|_status|_reentrancyGuard|mutex)\b"
)
_STATE_DECL = re.compile(
    r"^\s*(?:mapping\s*\(.*\)|[A-Za-z_][\w]*(?:\[\])?)\s+"
    r"(?:(?:public|private|internal|constant|immutable|override)\s+)*"
    r"([A-Za-z_]\w*)\s*(?:=|;)"
)
_NOT_STATE = {"function", "event", "error", "modifier", "struct", "enum", "using"}


def strip_comments_and_strings(source: str) -> str:
    """Blank out comments and string literals, preserving offsets/newlines."""
    out = list(source)
    i, n = 0, len(source)
    while i < n:
        two = source[i : i + 2]
        if two == "//":
            while i < n and source[i] != "\n":
                out[i] = " "
                i += 1
        elif two == "/*":
            out[i] = out[i + 1] = " "
            i += 2
            while i < n and source[i : i + 2] != "*/":
                if source[i] != "\n":
                    out[i] = " "
                i += 1
            if i < n:
                out[i] = out[i + 1] = " "
                i += 2
        elif source[i] in "\"'":
            quote = source[i]
            out[i] = " "
            i += 1
            while i < n and source[i] != quote:
                if source[i] == "\\" and i + 1 < n:
                    out[i] = out[i + 1] = " "
                    i += 2
                    continue
                if source[i] != "\n":
                    out[i] = " "
                i += 1
            if i < n:
                out[i] = " "
                i += 1
        else:
            i += 1
    return "".join(out)


class _Source:
    def __init__(self, text: str, filename: str) -> None:
        self.original_lines = text.splitlines()
        self.code = strip_comments_and_strings(text)
        self.filename = filename
        self._line_starts = [0]
        for match in re.finditer("\n", self.code):
            self._line_starts.append(match.end())

    def line_col(self, offset: int) -> tuple[int, int]:
        lo, hi = 0, len(self._line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self._line_starts[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1, offset - self._line_starts[lo] + 1

    def snippet(self, line: int) -> str:
        if 1 <= line <= len(self.original_lines):
            return self.original_lines[line - 1].strip()[:160]
        return ""

    def finding(
        self, rule_id: str, offset: int, message: str, severity: str | None = None
    ) -> Finding:
        rule = RULES[rule_id]
        line, column = self.line_col(offset)
        return Finding(
            rule_id=rule_id,
            title=rule.title,
            severity=severity or rule.severity,
            category=rule.category,
            file=self.filename,
            line=line,
            column=column,
            snippet=self.snippet(line),
            message=message,
            recommendation=rule.recommendation,
        )


def _state_variables(code: str) -> set[str]:
    """Names declared at contract-body depth (brace depth 1)."""
    names: set[str] = set()
    depth = 0
    for line in code.splitlines():
        if depth == 1:
            match = _STATE_DECL.match(line)
            if match and match.group(1) not in _NOT_STATE:
                first_word = line.strip().split(None, 1)[0] if line.strip() else ""
                if first_word not in _NOT_STATE:
                    names.add(match.group(1))
        depth += line.count("{") - line.count("}")
        depth = max(depth, 0)
    return names


def _functions(code: str) -> list[dict]:
    """Function spans: name, header text, body start/end offsets."""
    functions = []
    for match in _FUNCTION.finditer(code):
        brace = code.find("{", match.end())
        semicolon = code.find(";", match.end())
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue  # interface declaration without a body
        depth, i = 0, brace
        while i < len(code):
            if code[i] == "{":
                depth += 1
            elif code[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        functions.append(
            {
                "name": match.group(1) or "constructor/fallback",
                "header": code[match.start() : brace],
                "body_start": brace,
                "body_end": i,
            }
        )
    return functions


def _statements(code: str) -> list[tuple[int, int, str]]:
    """(start, end, text) for each ;-terminated statement."""
    statements, start = [], 0
    for match in re.finditer(";", code):
        statements.append((start, match.end(), code[start : match.end()]))
        start = match.end()
    return statements


def _write_after(code: str, start: int, end: int, state_vars: set[str]) -> str | None:
    segment = code[start:end]
    for name in sorted(state_vars):
        pattern = re.compile(
            r"(?:\bdelete\s+)?\b" + re.escape(name) + r"\b"
            r"(?:\s*\[[^\]]*\])?\s*(?:\+\+|--|\+=|-=|\*=|/=|=(?!=))"
        )
        if pattern.search(segment):
            return name
    return None


def _is_checked(statement: str, following: str) -> bool:
    """Whether a low-level call statement checks its success flag."""
    # require/if only checks the call when the call sits inside its
    # parentheses. A wrapping header (`if (go) { x.call(...); }`) is
    # control flow, not a result check.
    call_match = _EXTERNAL_CALL.search(statement)
    call_pos = call_match.start() if call_match else len(statement)
    for keyword in re.finditer(r"\b(?:require|assert|if|while)\s*\(", statement):
        if keyword.end() > call_pos:
            continue
        depth = 1
        for char in statement[keyword.end() : call_pos]:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    break
        if depth > 0:
            return True
    if re.search(r"\breturn\b", statement) or "?" in statement:
        return True
    assigned = re.search(r"\(\s*bool\s+(\w+)", statement) or re.search(
        r"\bbool\s+(\w+)\s*=", statement
    ) or re.search(r"(?<![=!<>])\b(\w+)\s*=(?!=)[^=]*\.(?:call|send)\b", statement)
    if assigned:
        var = re.escape(assigned.group(1))
        check = re.compile(
            r"\b(?:require|assert)\s*\(\s*!?\s*" + var + r"\b"
            r"|\bif\s*\(\s*!\s*" + var + r"\b"
            r"|\bif\s*\(\s*" + var + r"\s*==\s*false\b"
        )
        return bool(check.search(following))
    return False


def scan_text(source: str, filename: str = "<memory>") -> list[Finding]:
    src = _Source(source, filename)
    code = src.code
    findings: list[Finding] = []
    state_vars = _state_variables(code)
    functions = _functions(code)
    statements = _statements(code)

    def enclosing_function(offset: int) -> dict | None:
        for fn in functions:
            if fn["body_start"] <= offset <= fn["body_end"]:
                return fn
        return None

    # SCS002 tx.origin / SCS003 delegatecall: direct pattern matches.
    for match in _TX_ORIGIN.finditer(code):
        findings.append(
            src.finding(
                "SCS002",
                match.start(),
                "tx.origin used; it identifies the transaction starter, "
                "not the immediate caller, and must not authorize actions.",
            )
        )
    for match in _DELEGATECALL.finditer(code):
        findings.append(
            src.finding(
                "SCS003",
                match.start(),
                "delegatecall executes foreign code against this contract's "
                "storage; a hostile or upgraded target can take it over.",
            )
        )

    # SCS005 timestamp dependence, graded by context.
    for match in _TIMESTAMP.finditer(code):
        stmt = next(
            (text for s, e, text in statements if s <= match.start() < e), ""
        )
        if re.search(r"keccak256|sha256|%|==|!=", stmt):
            severity, note = (
                "medium",
                "block.timestamp feeds randomness, modulo, or an exact "
                "comparison; a block producer can bias the result.",
            )
        elif re.search(r">=|<=|>|<", stmt):
            severity, note = (
                "info",
                "block.timestamp used in a deadline-style comparison. "
                "Usually acceptable with a generous window; review that "
                "seconds of producer drift cannot change the outcome.",
            )
        else:
            severity, note = (
                "low",
                "block.timestamp influences contract logic; review whether "
                "producer drift within the tolerance window matters here.",
            )
        findings.append(src.finding("SCS005", match.start(), note, severity))

    # SCS001 reentrancy + SCS004 unchecked call: statement-level analysis.
    for start, end, text in statements:
        call = _EXTERNAL_CALL.search(text)
        if not call:
            continue
        offset = start + call.start()
        fn = enclosing_function(offset)
        if call.group(1) in ("call", "send"):
            following = code[end : end + 800]
            if not _is_checked(text, following):
                findings.append(
                    src.finding(
                        "SCS004",
                        offset,
                        f"Return value of .{call.group(1)} is not checked; "
                        "failure would be silently ignored.",
                    )
                )
        if fn is not None:
            guarded = bool(_GUARD_TOKENS.search(fn["header"])) or bool(
                _GUARD_TOKENS.search(code[fn["body_start"] : offset])
            )
            written = _write_after(code, end, fn["body_end"], state_vars)
            if written and not guarded:
                findings.append(
                    src.finding(
                        "SCS001",
                        offset,
                        f"In {fn['name']}(), an external call happens before "
                        f"state variable '{written}' is updated and no "
                        "reentrancy guard was found; the receiver can "
                        "re-enter with stale state.",
                    )
                )

    findings.sort(key=lambda f: (f.file, f.line, f.column, f.rule_id))
    # One finding per rule per line is enough signal for a teaching tool.
    seen: set[tuple[str, int, str]] = set()
    unique = []
    for finding in findings:
        key = (finding.file, finding.line, finding.rule_id)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def scan_file(path: str | Path) -> list[Finding]:
    path = Path(path)
    return scan_text(path.read_text(encoding="utf-8"), str(path))


def collect_solidity_files(paths: list[str | Path]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            files.extend(sorted(path.rglob("*.sol")))
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(f"path not found: {path}")
    return files


def scan_paths(paths: list[str | Path]) -> tuple[list[Path], list[Finding]]:
    files = collect_solidity_files(paths)
    findings: list[Finding] = []
    for file in files:
        findings.extend(scan_file(file))
    findings.sort(key=lambda f: (f.file, f.line, f.column, f.rule_id))
    return files, findings
