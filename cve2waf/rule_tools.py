"""Deterministic ModSecurity v2.x rule finalisation, linting and offline self-testing."""

from __future__ import annotations

import base64
import html
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Iterable, List, Tuple

RULE_STATUS = 406
MAX_SAMPLES = 8
MAX_SAMPLE_CHARS = 800

_RX_PATTERN_RE = re.compile(r'"@rx\s(.*?)(?<!\\)"(?:\s+"|\s*$)')


@dataclass
class ParsedRule:
    line_no: int
    targets: List[str]
    operator: str
    argument: str
    transforms: List[str]
    multi_match: bool
    rule_id: str
    has_chain: bool
    raw: str


@dataclass
class SelfTestSample:
    sample: str
    matched: bool
    matches: List[dict] = field(default_factory=list)

    def public(self) -> dict:
        return {"sample": self.sample, "matched": self.matched, "matches": self.matches}


@dataclass
class SelfTestResult:
    passed: bool
    attack_results: List[SelfTestSample]
    benign_results: List[SelfTestSample]
    lint_warnings: List[str]
    unsupported_transforms: List[str]
    notes: List[str]

    def public(self) -> dict:
        return {
            "passed": self.passed,
            "attack_results": [item.public() for item in self.attack_results],
            "benign_results": [item.public() for item in self.benign_results],
            "lint_warnings": self.lint_warnings,
            "unsupported_transforms": self.unsupported_transforms,
            "notes": self.notes,
            "attacks_matched": sum(1 for item in self.attack_results if item.matched),
            "attacks_total": len(self.attack_results),
            "benign_clean": sum(1 for item in self.benign_results if not item.matched),
            "benign_total": len(self.benign_results),
        }


# --------------------------------------------------------------------------- #
# Normalisation
# --------------------------------------------------------------------------- #


def normalize_rule_format(text: str) -> str:
    """Rewrite into CRS one-line style: join continuations, de-indent, drop spaces after commas."""
    out: List[str] = []
    acc = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip():
            if not acc:
                out.append("")
            continue
        cont = line.endswith("\\")
        if cont:
            line = line[:-1].rstrip()
        piece = line.strip()
        acc = (acc + ("" if acc.endswith(",") else " ") + piece) if acc else piece
        if not cont:
            out.append(acc)
            acc = ""
    if acc:
        out.append(acc)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()


def _compact_action_commas(line: str) -> str:
    """Remove spaces after commas inside the action list only (never inside @rx)."""
    quotes = list(re.finditer(r'"(?:[^"\\]|\\.)*"', line))
    is_secaction = line.lstrip().startswith("SecAction")
    if not quotes:
        return line
    if is_secaction:
        target = quotes[0]
    elif len(quotes) >= 2:
        target = quotes[-1]
    else:
        return line
    segment = target.group(0)
    compacted = re.sub(r",[ \t]+", ",", segment)
    return line[: target.start()] + compacted + line[target.end() :]


def enforce_status_406(rule_text: str) -> str:
    """Force every chain starter / SecAction to deny with status:406."""
    out = []
    for line in rule_text.splitlines():
        stripped = line.lstrip()
        if not stripped.startswith(("SecRule", "SecAction")):
            out.append(line)
            continue

        line = re.sub(r"status:\s*'?\d+'?", f"status:{RULE_STATUS}", line)

        # Chained links have no id and are not disruptive. Only enforce on starters and
        # SecAction directives, but still normalise any explicit deny/block/pass on a link.
        is_starter = stripped.startswith("SecAction") or "id:" in line
        has_deny = re.search(r"(?<![A-Za-z])deny(?![A-Za-z])", line) is not None
        has_block = re.search(r"(?<![A-Za-z])block(?![A-Za-z])", line) is not None
        has_pass = re.search(r"(?<![A-Za-z])pass(?![A-Za-z])", line) is not None

        if has_deny:
            if f"status:{RULE_STATUS}" not in line:
                line = re.sub(
                    r"(?<![A-Za-z])deny(?![A-Za-z])",
                    f"deny,status:{RULE_STATUS}",
                    line,
                    count=1,
                )
        elif has_block:
            line = re.sub(
                r"(?<![A-Za-z])block(?![A-Za-z])",
                f"deny,status:{RULE_STATUS}",
                line,
                count=1,
            )
        elif has_pass and is_starter:
            line = re.sub(
                r"(?<![A-Za-z])pass(?![A-Za-z])",
                f"deny,status:{RULE_STATUS}",
                line,
                count=1,
            )
        elif is_starter and f"status:{RULE_STATUS}" not in line:
            # Last resort: add the disruptive action to a rule that omitted it entirely.
            # Only touch an actual action list (third quoted string), never an @rx pattern.
            quote_count = len(re.findall(r'"(?:[^"\\]|\\.)*"', line))
            match = re.search(r'"((?:[^"\\]|\\.)*)"\s*$', line)
            if match and (stripped.startswith("SecAction") or quote_count >= 2):
                existing = match.group(1).rstrip()
                actions = existing + ("," if existing else "") + f"deny,status:{RULE_STATUS}"
                line = line[: match.start(1)] + actions + line[match.end(1) :]
        out.append(_compact_action_commas(line))
    return "\n".join(out)


def clean_fences(text: str) -> str:
    return re.sub(r"^```.*$|^```$", "", text, flags=re.MULTILINE).strip()


def finalize_rule(raw_rule: str) -> str:
    return enforce_status_406(normalize_rule_format(clean_fences(raw_rule)))


# --------------------------------------------------------------------------- #
# Lint (ported from the internship skill's finalize_rule.py)
# --------------------------------------------------------------------------- #


def extract_rx_patterns(text: str) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        match = _RX_PATTERN_RE.search(line)
        if match:
            out.append((lineno, match.group(1)))
    return out


def lint_regexes(text: str) -> List[str]:
    warnings: List[str] = []
    for lineno, raw_pattern in extract_rx_patterns(text):
        pattern = raw_pattern.replace('\\"', '"')
        if re.search(r"\\\{\d", pattern):
            warnings.append(
                f"line {lineno}: `\\{{<digit>` is a literal brace, not a repetition "
                f"quantifier. Use `.{{0,2}}`, not `.\\{{0,2}}`. Pattern: {raw_pattern[:160]}"
            )
        try:
            re.compile(pattern)
        except re.error as exc:
            if "look-behind" in str(exc) or "lookbehind" in str(exc):
                warnings.append(
                    f"line {lineno}: Python's re rejects this lookbehind ({exc}); PCRE may "
                    f"accept it. Double-check the intent. Pattern: {raw_pattern[:160]}"
                )
            else:
                warnings.append(
                    f"line {lineno}: pattern fails to compile ({exc}). "
                    f"Pattern: {raw_pattern[:160]}"
                )
    return warnings


def lint_rule_structure(text: str) -> List[str]:
    warnings: List[str] = []
    rule_lines = [
        line for line in text.splitlines() if line.strip().startswith(("SecRule", "SecAction"))
    ]
    if not rule_lines:
        warnings.append("No SecRule/SecAction lines were found in the generated rule.")
    if any(line.rstrip().endswith("\\") for line in text.splitlines()):
        warnings.append(
            "The rule still contains backslash line continuations; use one physical line per "
            "SecRule/SecAction."
        )
    if "status:406" not in text:
        warnings.append("The rule does not contain an explicit `status:406` disruptive action.")

    for group in _rule_groups(parse_modsec_rules(text)):
        starter = group[0]
        if not starter.rule_id:
            warnings.append(f"line {starter.line_no}: chain starter has no id action.")
        if "phase:" not in starter.raw:
            warnings.append(f"line {starter.line_no}: chain starter has no explicit phase action.")
    return warnings


# --------------------------------------------------------------------------- #
# ModSecurity parsing + transforms
# --------------------------------------------------------------------------- #


def _split_actions(actions: str) -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    quote = False
    escape = False
    for char in actions:
        if escape:
            buf.append(char)
            escape = False
            continue
        if char == "\\":
            buf.append(char)
            escape = True
            continue
        if char == "'":
            quote = not quote
            buf.append(char)
            continue
        if char == "," and not quote:
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(char)
    if buf:
        parts.append("".join(buf).strip())
    return [part for part in parts if part]


def _unescape_quoted(value: str) -> str:
    return value.replace('\\"', '"')


def parse_modsec_rules(rule_text: str) -> List[ParsedRule]:
    rules: List[ParsedRule] = []
    for lineno, line in enumerate(rule_text.splitlines(), 1):
        stripped = line.strip()
        if not stripped.startswith("SecRule "):
            continue
        match = re.match(
            r'^SecRule\s+(\S+)\s+"((?:[^"\\]|\\.)*)"\s+"((?:[^"\\]|\\.)*)"\s*$',
            stripped,
        )
        if not match:
            # Tolerate a missing action list on chained links.
            match = re.match(
                r'^SecRule\s+(\S+)\s+"((?:[^"\\]|\\.)*)"\s*$', stripped
            )
            if not match:
                continue
            targets_raw, operator_raw = match.group(1), match.group(2)
            actions_raw = ""
        else:
            targets_raw, operator_raw, actions_raw = match.group(1), match.group(2), match.group(3)

        operator_raw = _unescape_quoted(operator_raw)
        actions_raw = _unescape_quoted(actions_raw)
        action_list = _split_actions(actions_raw) if actions_raw else []
        transforms = [a.split(":", 1)[1] for a in action_list if a.startswith("t:")]
        multi_match = any(a.lower() == "multimatch" for a in action_list)
        rule_id = ""
        for action in action_list:
            if action.startswith("id:"):
                rule_id = action.split(":", 1)[1].strip("'\"")
                break
        has_chain = any(a.lower() == "chain" for a in action_list)

        operator = ""
        argument = ""
        op_match = re.match(r"^(@\w+)\s*(.*)$", operator_raw, re.DOTALL)
        if op_match:
            operator = op_match.group(1)
            argument = op_match.group(2)
        else:
            operator = "@rx"
            argument = operator_raw

        rules.append(
            ParsedRule(
                line_no=lineno,
                targets=[t for t in targets_raw.split("|") if t],
                operator=operator.lower(),
                argument=argument,
                transforms=transforms,
                multi_match=multi_match,
                rule_id=rule_id,
                has_chain=has_chain,
                raw=stripped,
            )
        )
    return rules


def _url_decode_uni(value: str) -> str:
    value = re.sub(
        r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), value
    )
    try:
        return urllib.parse.unquote_plus(value)
    except Exception:
        return value


def _url_decode(value: str) -> str:
    try:
        return urllib.parse.unquote_plus(value)
    except Exception:
        return value


def _slash_decode(value: str) -> str:
    def replace(match: re.Match) -> str:
        try:
            if match.group("ub"):
                return chr(int(match.group("ub"), 16))
            if match.group("u"):
                return chr(int(match.group("u"), 16))
            if match.group("x"):
                return chr(int(match.group("x"), 16))
            if match.group("css"):
                return chr(int(match.group("css"), 16))
            if match.group("simple"):
                return {
                    "n": "\n",
                    "r": "\r",
                    "t": "\t",
                    "v": "\v",
                    "f": "\f",
                    "0": "\0",
                    "'": "'",
                    '"': '"',
                    "\\": "\\",
                }.get(match.group("simple"), match.group("simple"))
        except Exception:
            return match.group(0)
        return match.group(0)

    return re.compile(
        r"\\u\{(?P<ub>[0-9a-fA-F]{1,6})\}|\\u(?P<u>[0-9a-fA-F]{4})|\\x(?P<x>[0-9a-fA-F]{2})"
        r"|\\(?P<css>[0-9a-fA-F]{2,6})\s?|\\(?P<simple>[nrtvf0'\"\\])"
    ).sub(replace, value)


def _base64_decode_ext(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9+/=]", "", value)
    try:
        decoded = base64.b64decode(cleaned + "=" * (-len(cleaned) % 4), validate=False)
        return decoded.decode("utf-8", "ignore")
    except Exception:
        return value


def _normalize_path(value: str) -> str:
    value = value.replace("\\", "/")
    while "/./" in value:
        value = value.replace("/./", "/")
    while "//" in value:
        value = value.replace("//", "/")
    previous = None
    while previous != value:
        previous = value
        value = re.sub(r"/[^/]+/\.\./", "/", value)
    return value


def _css_decode(value: str) -> str:
    return re.sub(
        r"\\([0-9a-fA-F]{1,6})\s?",
        lambda m: chr(int(m.group(1), 16)) if int(m.group(1), 16) < 0x110000 else m.group(0),
        value,
    )


def _cmd_line(value: str) -> str:
    return re.sub(r"\s+", " ", value.replace("\\", "").replace('"', "").replace("'", ""))


TRANSFORMS = {
    "none": lambda value: value,
    "identity": lambda value: value,
    "lowercase": lambda value: value.lower(),
    "uppercase": lambda value: value.upper(),
    "urldecodeuni": _url_decode_uni,
    "urldecode": _url_decode,
    "htmlentitydecode": lambda value: html.unescape(value),
    "jsdecode": _slash_decode,
    "escapeSeqDecode".lower(): _slash_decode,
    "cssdecode": _css_decode,
    "base64decodeext": _base64_decode_ext,
    "base64decode": _base64_decode_ext,
    "compresswhitespace": lambda value: re.sub(r"\s+", " ", value),
    "removenulls": lambda value: value.replace("\x00", ""),
    "replacenulls": lambda value: value.replace("\x00", " "),
    "normalizepath": _normalize_path,
    "normalizepathwin": _normalize_path,
    "trim": lambda value: value.strip(),
    "trimleft": lambda value: value.lstrip(),
    "trimright": lambda value: value.rstrip(),
    "removewhitespace": lambda value: re.sub(r"\s+", "", value),
    "trimnulls": lambda value: value.strip("\x00"),
    "utf8tounicode": lambda value: value,
    "replacecomments": lambda value: re.sub(r"/\*.*?\*/", " ", value, flags=re.DOTALL),
    "cmdline": _cmd_line,
}


def apply_transforms(value: str, transforms: Iterable[str]) -> Tuple[str, List[str]]:
    unsupported = []
    current = value
    for name in transforms:
        key = name.lower()
        if key in {"none", "identity"}:
            continue
        func = TRANSFORMS.get(key)
        if func is None:
            unsupported.append(name)
            continue
        try:
            current = func(current)
        except Exception:
            unsupported.append(name)
    return current, unsupported


# --------------------------------------------------------------------------- #
# Offline self-test
# --------------------------------------------------------------------------- #


def _prepare_samples(values: Any) -> List[str]:
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list):
        values = [values]
    out = []
    for value in values:
        if isinstance(value, (dict, list)):
            text = json.dumps(value, ensure_ascii=False)
        else:
            text = str(value)
        text = text.strip()
        if text and text not in out:
            out.append(text[:MAX_SAMPLE_CHARS])
        if len(out) >= MAX_SAMPLES:
            break
    return out


SCOPE_ONLY_TARGETS = {
    "REQUEST_FILENAME",
    "REQUEST_URI",
    "REQUEST_URI_RAW",
    "REQUEST_BASENAME",
    "REQUEST_METHOD",
    "REQUEST_PROTOCOL",
    "REQUEST_LINE",
    "QUERY_STRING",
}


def _base_target(target: str) -> str:
    return target.lstrip("!&").split(":", 1)[0].strip().upper()


def _is_scope_only(rule: ParsedRule) -> bool:
    targets = [_base_target(target) for target in rule.targets if target]
    return bool(targets) and all(target in SCOPE_ONLY_TARGETS for target in targets)


def _rule_groups(rules: List[ParsedRule]) -> List[List[ParsedRule]]:
    """Split parsed rules into chain groups: starter plus its chained links."""
    groups: List[List[ParsedRule]] = []
    current: List[ParsedRule] = []
    for rule in rules:
        current.append(rule)
        if not rule.has_chain:
            groups.append(current)
            current = []
    if current:
        groups.append(current)
    return groups


def _testable_rule_sets(rules: List[ParsedRule]) -> List[List[ParsedRule]]:
    """Return chain groups with pure scope links removed when a payload rule exists.

    The LLM supplies samples for the value carried by the vulnerable field, not for the
    request path or method. Evaluating a URI scope link against a body payload would create
    bogus false positives, so a chain is tested on its content rules. A rule whose only
    target is the path/URI is still evaluated (path traversal and fixed-path exploits).
    """
    testable = []
    for group in _rule_groups(rules):
        content = [rule for rule in group if not _is_scope_only(rule)]
        testable.append(content or group)
    return [group for group in testable if group]


def _operator_matches(rule: ParsedRule, value: str) -> bool:
    if rule.operator == "@rx":
        try:
            return re.search(rule.argument, value, re.DOTALL) is not None
        except re.error:
            return False
    if rule.operator in {"@pm", "@pmfromfile"}:
        phrases = rule.argument.split()
        low = value.lower()
        return any(phrase.lower() in low for phrase in phrases)
    if rule.operator == "@contains":
        return rule.argument.lower() in value.lower()
    if rule.operator == "@beginswith":
        return value.lower().startswith(rule.argument.lower())
    if rule.operator == "@endswith":
        return value.lower().endswith(rule.argument.lower())
    if rule.operator == "@streq":
        return value == rule.argument
    # Unknown operator: don't claim a match.
    return False


def _sample_matches(
    rule_sets: List[List[ParsedRule]], sample: str
) -> Tuple[bool, List[dict], List[str]]:
    matches: List[dict] = []
    unsupported: List[str] = []
    for rule_set in rule_sets:
        set_matches: List[dict] = []
        all_matched = True
        for rule in rule_set:
            stages = [sample]
            transformed, missing = apply_transforms(sample, rule.transforms)
            unsupported.extend(missing)
            if transformed != sample:
                stages.append(transformed)
            candidates = stages if rule.multi_match else [transformed]
            found = any(_operator_matches(rule, candidate) for candidate in candidates)
            if found:
                set_matches.append(
                    {
                        "line": rule.line_no,
                        "id": rule.rule_id or "n/a",
                        "operator": rule.operator,
                        "pattern": rule.argument[:220],
                    }
                )
            else:
                all_matched = False
        if all_matched and set_matches:
            starter = rule_set[0]
            matches.append(
                {
                    "line": starter.line_no,
                    "id": starter.rule_id or "n/a",
                    "operator": "chain" if len(rule_set) > 1 else starter.operator,
                    "pattern": " AND ".join(
                        item["pattern"] for item in set_matches
                    )[:220],
                    "links": [item["line"] for item in set_matches],
                }
            )
    return bool(matches), matches, sorted(set(unsupported))


def run_self_test(
    rule_text: str,
    *,
    attack_samples: Iterable[str],
    benign_samples: Iterable[str],
) -> SelfTestResult:
    rules = [r for r in parse_modsec_rules(rule_text) if r.operator != "@pmfromfile"]
    rule_sets = _testable_rule_sets(rules)
    attacks = _prepare_samples(list(attack_samples))
    benign = _prepare_samples(list(benign_samples))
    lint_warnings = lint_regexes(rule_text) + lint_rule_structure(rule_text)

    attack_results = []
    benign_results = []
    unsupported_all = set()
    for sample in attacks:
        matched, matches, unsupported = _sample_matches(rule_sets, sample)
        unsupported_all.update(unsupported)
        attack_results.append(SelfTestSample(sample, matched, matches))
    for sample in benign:
        matched, matches, unsupported = _sample_matches(rule_sets, sample)
        unsupported_all.update(unsupported)
        benign_results.append(SelfTestSample(sample, matched, matches))

    notes = []
    if not rules:
        notes.append("No parseable SecRule operators were found, so the self-test could not run.")
    if not attacks:
        notes.append("The model did not supply attack samples; coverage could not be positively verified.")
    if not benign:
        notes.append(
            "The model did not supply benign samples; run a DetectionOnly replay before enforcing."
        )

    passed = (
        bool(rules)
        and bool(attacks)
        and bool(benign)
        and all(item.matched for item in attack_results)
        and all(not item.matched for item in benign_results)
    )
    return SelfTestResult(
        passed=passed,
        attack_results=attack_results,
        benign_results=benign_results,
        lint_warnings=lint_warnings,
        unsupported_transforms=sorted(unsupported_all),
        notes=notes,
    )


def merge_self_test(
    first: SelfTestResult, second: SelfTestResult
) -> SelfTestResult:
    """Combine results from the original and repaired rules (repair should only improve)."""
    return second if second.passed else first


def rule_summary(rule_text: str) -> dict:
    parsed = parse_modsec_rules(rule_text)
    return {
        "rules": len(parsed),
        "ids": [rule.rule_id for rule in parsed if rule.rule_id],
        "chained": sum(1 for rule in parsed if rule.has_chain),
    }
