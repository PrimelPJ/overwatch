"""
Sigma rule engine for log-based threat detection.

Parses Sigma YAML detection rules and evaluates them against structured log
records (dicts). Supports the core Sigma condition grammar including keyword
searches, field-value matchers, logical operators (and/or/not), pipe
modifiers (contains, startswith, endswith, re, cidr, all), and aggregation
conditions (count, min, max, sum, avg grouped by fields).

Reference: https://sigmahq.io/
"""

from __future__ import annotations

import ipaddress
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple

try:
    import yaml  # PyYAML
except ImportError:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class SigmaStatus(str, Enum):
    STABLE = "stable"
    TEST = "test"
    EXPERIMENTAL = "experimental"
    DEPRECATED = "deprecated"
    UNSUPPORTED = "unsupported"


class SigmaLevel(str, Enum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def numeric(self) -> int:
        return {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class SigmaTag:
    namespace: str   # e.g. "attack"
    name: str        # e.g. "t1059.001"

    @classmethod
    def parse(cls, raw: str) -> "SigmaTag":
        parts = raw.split(".", 1)
        return cls(namespace=parts[0], name=parts[1] if len(parts) > 1 else "")

    @property
    def attack_technique(self) -> Optional[str]:
        if self.namespace.lower() == "attack" and self.name.upper().startswith("T"):
            return self.name.upper()
        return None


@dataclass
class SigmaRule:
    rule_id: str
    title: str
    status: SigmaStatus
    level: SigmaLevel
    description: str
    author: str
    date: str
    references: List[str]
    tags: List[SigmaTag]
    logsource: Dict[str, str]
    detection: Dict[str, Any]
    falsepositives: List[str]
    fields: List[str]
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def attack_techniques(self) -> List[str]:
        return [t.attack_technique for t in self.tags if t.attack_technique]

    @property
    def is_usable(self) -> bool:
        return self.status not in (SigmaStatus.DEPRECATED, SigmaStatus.UNSUPPORTED)


@dataclass
class RuleMatch:
    rule: SigmaRule
    log_record: Dict[str, Any]
    matched_fields: Dict[str, Any]
    condition_path: str
    matched_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def alert_title(self) -> str:
        return self.rule.title

    @property
    def severity(self) -> str:
        return self.rule.level.value

    @property
    def attack_techniques(self) -> List[str]:
        return self.rule.attack_techniques


@dataclass
class AggregationState:
    """Tracks aggregation counts for group-by conditions across a batch."""
    counts: Dict[Tuple, int] = field(default_factory=dict)
    sums: Dict[Tuple, float] = field(default_factory=dict)
    mins: Dict[Tuple, float] = field(default_factory=dict)
    maxes: Dict[Tuple, float] = field(default_factory=dict)
    field_values: Dict[Tuple, Set] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Field modifier evaluators
# ---------------------------------------------------------------------------

class _Modifier:
    """Apply a pipe modifier chain to a single field value comparison."""

    @staticmethod
    def apply(field_val: Any, pattern: Any, modifiers: List[str]) -> bool:
        if field_val is None:
            return False

        field_str = str(field_val)
        pattern_str = str(pattern) if pattern is not None else ""

        for mod in modifiers:
            if mod == "contains":
                return pattern_str.lower() in field_str.lower()
            elif mod == "startswith":
                return field_str.lower().startswith(pattern_str.lower())
            elif mod == "endswith":
                return field_str.lower().endswith(pattern_str.lower())
            elif mod == "re":
                try:
                    return bool(re.search(pattern_str, field_str, re.IGNORECASE))
                except re.error:
                    return False
            elif mod == "cidr":
                try:
                    net = ipaddress.ip_network(pattern_str, strict=False)
                    return ipaddress.ip_address(field_str) in net
                except ValueError:
                    return False
            elif mod == "base64":
                import base64
                try:
                    decoded = base64.b64decode(pattern_str).decode("utf-8", errors="replace")
                    return decoded.lower() in field_str.lower()
                except Exception:
                    return False
            elif mod == "wide":
                # wide string (UTF-16LE pattern matching)
                try:
                    wide = pattern_str.encode("utf-16-le").decode("latin-1")
                    return wide in field_str
                except Exception:
                    return False
            elif mod == "windash":
                # Accept both - and / as option prefix
                alts = [pattern_str.replace("-", "/"), pattern_str.replace("/", "-")]
                return any(a.lower() in field_str.lower() for a in [pattern_str] + alts)

        # Default: exact match (case-insensitive)
        if isinstance(pattern, bool):
            return bool(field_val) == pattern
        if pattern == "null" or pattern is None:
            return field_val is None or field_val == ""
        return field_str.lower() == pattern_str.lower()


# ---------------------------------------------------------------------------
# Detection block parser
# ---------------------------------------------------------------------------

def _extract_modifiers(field_name: str) -> Tuple[str, List[str]]:
    """Split 'CommandLine|contains|all' into ('CommandLine', ['contains', 'all'])."""
    parts = field_name.split("|")
    return parts[0], parts[1:]


def _match_selection(selection: Any, record: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
    """
    Evaluate a single selection block against a log record.
    Returns (matched: bool, evidence: dict of field->value that triggered match).
    A selection is a dict of field patterns or a list of keyword strings.
    """
    if isinstance(selection, list):
        # Keyword list: match any value in the record against each keyword
        for keyword in selection:
            kw_str = str(keyword).lower()
            for val in record.values():
                if isinstance(val, str) and kw_str in val.lower():
                    return True, {"_keyword": keyword}
                if isinstance(val, list):
                    for item in val:
                        if isinstance(item, str) and kw_str in item.lower():
                            return True, {"_keyword": keyword}
        return False, {}

    if not isinstance(selection, dict):
        return False, {}

    evidence: Dict[str, Any] = {}
    all_required = True  # all top-level keys must match (AND)

    for raw_field, pattern in selection.items():
        base_field, modifiers = _extract_modifiers(raw_field)
        require_all = "all" in modifiers
        active_mods = [m for m in modifiers if m != "all"]

        # Get field value from record (case-insensitive field lookup)
        record_val = _get_field(record, base_field)

        # Patterns can be a list (OR by default, AND if 'all' modifier)
        if isinstance(pattern, list):
            matched_patterns = []
            for p in pattern:
                if record_val is None:
                    hit = (p == "null" or p is None)
                elif isinstance(record_val, list):
                    hit = any(_Modifier.apply(rv, p, active_mods) for rv in record_val)
                else:
                    hit = _Modifier.apply(record_val, p, active_mods)
                matched_patterns.append(hit)

            if require_all:
                field_match = all(matched_patterns)
            else:
                field_match = any(matched_patterns)
        else:
            # Single pattern
            if record_val is None:
                field_match = (pattern == "null" or pattern is None)
            elif isinstance(record_val, list):
                field_match = any(_Modifier.apply(rv, pattern, active_mods) for rv in record_val)
            else:
                field_match = _Modifier.apply(record_val, pattern, active_mods)

        if field_match:
            evidence[base_field] = record_val
        else:
            all_required = False
            break  # early exit – AND logic; any miss = no match

    return all_required, evidence


def _get_field(record: Dict[str, Any], field_name: str) -> Any:
    """Case-insensitive field lookup with dot-path support."""
    if field_name in record:
        return record[field_name]
    # Case-insensitive scan
    lower = field_name.lower()
    for k, v in record.items():
        if k.lower() == lower:
            return v
    # Dot-path: EventData.CommandLine -> record["EventData"]["CommandLine"]
    if "." in field_name:
        parts = field_name.split(".", 1)
        parent = _get_field(record, parts[0])
        if isinstance(parent, dict):
            return _get_field(parent, parts[1])
    return None


# ---------------------------------------------------------------------------
# Condition grammar evaluator
# ---------------------------------------------------------------------------

class _ConditionEvaluator:
    """
    Evaluate a Sigma condition string given resolved selection results.

    Grammar (simplified):
        condition = expression
        expression = term (('and' | 'or') term)*
        term = 'not'? atom
        atom = identifier | '(' expression ')' | agg_expr
        identifier = selection_name | '1 of selection*' | 'all of selection*' | 'all of them' | '1 of them'
        agg_expr = agg_func '(' [field] ')' [by field] comparison_op value
    """

    def __init__(
        self,
        named_results: Dict[str, Tuple[bool, Dict]],
        detection: Dict[str, Any],
        record: Dict[str, Any],
    ) -> None:
        self._results = named_results
        self._detection = detection
        self._record = record
        self._agg_state: Optional[AggregationState] = None  # set externally for batch

    def evaluate(self, condition: str) -> Tuple[bool, str, Dict[str, Any]]:
        """Return (matched, condition_path_description, evidence)."""
        tokens = self._tokenize(condition.strip())
        matched, evidence = self._parse_expr(tokens, pos=[0])
        return matched, condition, evidence

    # -- tokenizer -----------------------------------------------------------

    def _tokenize(self, condition: str) -> List[str]:
        # Split on spaces but keep parentheses as separate tokens
        raw = re.split(r"(\s+|\(|\))", condition)
        return [t for t in raw if t.strip()]

    # -- recursive-descent parser -------------------------------------------

    def _parse_expr(self, tokens: List[str], pos: List[int]) -> Tuple[bool, Dict]:
        left_val, left_ev = self._parse_term(tokens, pos)
        while pos[0] < len(tokens) and tokens[pos[0]].lower() in ("and", "or"):
            op = tokens[pos[0]].lower()
            pos[0] += 1
            right_val, right_ev = self._parse_term(tokens, pos)
            if op == "and":
                left_val = left_val and right_val
                if left_val:
                    left_ev.update(right_ev)
            else:
                if not left_val:
                    left_val = right_val
                    left_ev = right_ev
                else:
                    left_ev.update(right_ev)
        return left_val, left_ev

    def _parse_term(self, tokens: List[str], pos: List[int]) -> Tuple[bool, Dict]:
        negate = False
        if pos[0] < len(tokens) and tokens[pos[0]].lower() == "not":
            negate = True
            pos[0] += 1
        val, ev = self._parse_atom(tokens, pos)
        if negate:
            return not val, {}
        return val, ev

    def _parse_atom(self, tokens: List[str], pos: List[int]) -> Tuple[bool, Dict]:
        if pos[0] >= len(tokens):
            return False, {}

        tok = tokens[pos[0]]

        if tok == "(":
            pos[0] += 1
            val, ev = self._parse_expr(tokens, pos)
            if pos[0] < len(tokens) and tokens[pos[0]] == ")":
                pos[0] += 1
            return val, ev

        # "1 of <pattern>" or "all of <pattern>"
        if tok.lower() in ("1", "all") and pos[0] + 2 < len(tokens) and tokens[pos[0] + 1].lower() == "of":
            quantifier = tok.lower()
            pos[0] += 2
            ref = tokens[pos[0]]
            pos[0] += 1
            return self._eval_quantifier(quantifier, ref)

        # Aggregation condition: count(...) by ... > N
        if tok.lower() in ("count", "min", "max", "sum", "avg") and pos[0] + 1 < len(tokens) and tokens[pos[0] + 1] == "(":
            return self._eval_aggregation(tokens, pos)

        # Simple identifier (selection name)
        pos[0] += 1
        if tok in self._results:
            matched, ev = self._results[tok]
            return matched, ev
        # Unknown reference – treat as False
        return False, {}

    def _eval_quantifier(self, quantifier: str, ref: str) -> Tuple[bool, Dict]:
        """Evaluate '1 of them', 'all of them', '1 of sel_*'."""
        if ref == "them":
            candidates = list(self._results.keys())
        elif ref.endswith("*"):
            prefix = ref[:-1]
            candidates = [k for k in self._results if k.startswith(prefix)]
        else:
            candidates = [ref] if ref in self._results else []

        results = [self._results[c] for c in candidates if c in self._results]

        if quantifier == "1":
            for matched, ev in results:
                if matched:
                    return True, ev
            return False, {}
        else:  # all
            combined_ev: Dict = {}
            for matched, ev in results:
                if not matched:
                    return False, {}
                combined_ev.update(ev)
            return bool(results), combined_ev

    def _eval_aggregation(self, tokens: List[str], pos: List[int]) -> Tuple[bool, Dict]:
        """
        Parse and evaluate: count(field) [by group_field] op threshold
        Operates on the current record only (single-event mode).
        For true time-window aggregation the caller should manage state externally.
        """
        func = tokens[pos[0]].lower()
        pos[0] += 1  # func name
        # consume '(' field ')'
        if pos[0] < len(tokens) and tokens[pos[0]] == "(":
            pos[0] += 1
        agg_field = None
        if pos[0] < len(tokens) and tokens[pos[0]] != ")":
            agg_field = tokens[pos[0]]
            pos[0] += 1
        if pos[0] < len(tokens) and tokens[pos[0]] == ")":
            pos[0] += 1

        # Optional: by <field>
        by_field = None
        if pos[0] < len(tokens) and tokens[pos[0]].lower() == "by":
            pos[0] += 1
            if pos[0] < len(tokens):
                by_field = tokens[pos[0]]
                pos[0] += 1

        # Comparison: >, <, >=, <=, =, !=
        op = ""
        if pos[0] < len(tokens) and tokens[pos[0]] in (">", "<", ">=", "<=", "=", "==", "!="):
            op = tokens[pos[0]]
            pos[0] += 1

        threshold = 0.0
        if pos[0] < len(tokens):
            try:
                threshold = float(tokens[pos[0]])
                pos[0] += 1
            except ValueError:
                pass

        # In single-record mode, count() == 1 always
        if func == "count":
            value = 1.0
        else:
            raw = _get_field(self._record, agg_field) if agg_field else None
            try:
                value = float(raw) if raw is not None else 0.0
            except (TypeError, ValueError):
                value = 0.0

        result = _compare(value, op, threshold)
        return result, {"_agg": f"{func}({agg_field or ''}) {op} {threshold}"}


def _compare(value: float, op: str, threshold: float) -> bool:
    if op in (">",):
        return value > threshold
    if op in ("<",):
        return value < threshold
    if op in (">=",):
        return value >= threshold
    if op in ("<=",):
        return value <= threshold
    if op in ("=", "=="):
        return value == threshold
    if op == "!=":
        return value != threshold
    return False


# ---------------------------------------------------------------------------
# Sigma rule YAML parser
# ---------------------------------------------------------------------------

class SigmaParser:
    """Parse Sigma rule YAML into SigmaRule objects."""

    def parse_file(self, path: str) -> Optional[SigmaRule]:
        if yaml is None:
            raise RuntimeError("PyYAML is required: pip install pyyaml")
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return self.parse_dict(data)

    def parse_string(self, content: str) -> Optional[SigmaRule]:
        if yaml is None:
            raise RuntimeError("PyYAML is required: pip install pyyaml")
        data = yaml.safe_load(content)
        return self.parse_dict(data)

    def parse_dict(self, data: Dict[str, Any]) -> Optional[SigmaRule]:
        if not isinstance(data, dict):
            return None
        try:
            raw_tags = data.get("tags") or []
            tags = [SigmaTag.parse(t) for t in raw_tags]

            return SigmaRule(
                rule_id=str(data.get("id", uuid.uuid4())),
                title=str(data.get("title", "")),
                status=SigmaStatus(data.get("status", "experimental")),
                level=SigmaLevel(data.get("level", "medium")),
                description=str(data.get("description", "")),
                author=str(data.get("author", "")),
                date=str(data.get("date", "")),
                references=list(data.get("references") or []),
                tags=tags,
                logsource=dict(data.get("logsource") or {}),
                detection=dict(data.get("detection") or {}),
                falsepositives=list(data.get("falsepositives") or []),
                fields=list(data.get("fields") or []),
                raw=data,
            )
        except (ValueError, TypeError) as exc:
            logger.warning("Failed to parse sigma rule: %s", exc)
            return None


# ---------------------------------------------------------------------------
# Field mapping
# ---------------------------------------------------------------------------

class FieldMapper:
    """
    Maps backend-specific field names to Sigma generic field names.
    e.g. {'process.executable': 'Image', 'process.command_line': 'CommandLine'}
    """

    def __init__(self, mapping: Optional[Dict[str, str]] = None) -> None:
        self._map: Dict[str, str] = mapping or {}

    def translate(self, field_name: str) -> str:
        return self._map.get(field_name, field_name)

    def translate_record(self, record: Dict[str, Any]) -> Dict[str, Any]:
        """Return a copy of the record with backend field names translated to Sigma generic names.

        The mapping stores {backend_field: sigma_field}, so we apply it directly.
        """
        return {self._map.get(k, k): v for k, v in record.items()}


# ---------------------------------------------------------------------------
# Rule evaluator
# ---------------------------------------------------------------------------

class RuleEvaluator:
    """
    Evaluate a single SigmaRule against a log record.

    Usage::

        evaluator = RuleEvaluator(rule, field_mapper=FieldMapper())
        match = evaluator.match(record)
        if match:
            print(match.alert_title, match.severity)
    """

    def __init__(
        self,
        rule: SigmaRule,
        field_mapper: Optional[FieldMapper] = None,
    ) -> None:
        self.rule = rule
        self._mapper = field_mapper or FieldMapper()

    def match(self, record: Dict[str, Any]) -> Optional[RuleMatch]:
        """Return a RuleMatch if the rule fires on this record, else None."""
        if not self.rule.is_usable:
            return None

        # Apply field mapping
        mapped = self._mapper.translate_record(record)

        detection = self.rule.detection
        conditions = detection.get("condition", "selection")

        # Evaluate all named selection blocks
        named_results: Dict[str, Tuple[bool, Dict]] = {}
        for name, block in detection.items():
            if name == "condition":
                continue
            named_results[name] = _match_selection(block, mapped)

        # Evaluate each condition (may be a list of conditions joined by OR)
        cond_list = conditions if isinstance(conditions, list) else [conditions]

        for cond_str in cond_list:
            evaluator = _ConditionEvaluator(named_results, detection, mapped)
            matched, path, evidence = evaluator.evaluate(str(cond_str))
            if matched:
                return RuleMatch(
                    rule=self.rule,
                    log_record=record,
                    matched_fields=evidence,
                    condition_path=path,
                )

        return None


# ---------------------------------------------------------------------------
# Rule engine (multi-rule evaluation)
# ---------------------------------------------------------------------------

class SigmaEngine:
    """
    Manage a library of Sigma rules and evaluate them against log records.

    Usage::

        engine = SigmaEngine()
        engine.load_rule_string(yaml_text)
        for record in log_stream:
            for match in engine.evaluate(record):
                handle_match(match)
    """

    def __init__(self, field_mapper: Optional[FieldMapper] = None) -> None:
        self._rules: List[SigmaRule] = []
        self._evaluators: List[RuleEvaluator] = []
        self._mapper = field_mapper or FieldMapper()
        self._parser = SigmaParser()
        self._stats = {"evaluated": 0, "matches": 0, "errors": 0}

    # -- loading -------------------------------------------------------------

    def load_rule(self, rule: SigmaRule) -> None:
        self._rules.append(rule)
        self._evaluators.append(RuleEvaluator(rule, self._mapper))

    def load_rule_string(self, yaml_text: str) -> Optional[SigmaRule]:
        rule = self._parser.parse_string(yaml_text)
        if rule:
            self.load_rule(rule)
        return rule

    def load_rule_file(self, path: str) -> Optional[SigmaRule]:
        rule = self._parser.parse_file(path)
        if rule:
            self.load_rule(rule)
        return rule

    def clear(self) -> None:
        self._rules.clear()
        self._evaluators.clear()

    # -- properties ----------------------------------------------------------

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    @property
    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    # -- filtering -----------------------------------------------------------

    def rules_for_logsource(self, category: str = "", product: str = "", service: str = "") -> List[SigmaRule]:
        """Return rules whose logsource matches the given criteria."""
        out = []
        for rule in self._rules:
            ls = rule.logsource
            if category and ls.get("category", "") != category:
                continue
            if product and ls.get("product", "") != product:
                continue
            if service and ls.get("service", "") != service:
                continue
            out.append(rule)
        return out

    def rules_by_level(self, min_level: SigmaLevel = SigmaLevel.LOW) -> List[SigmaRule]:
        return [r for r in self._rules if r.level.numeric >= min_level.numeric]

    # -- evaluation ----------------------------------------------------------

    def evaluate(self, record: Dict[str, Any]) -> List[RuleMatch]:
        """Evaluate all loaded rules against a single log record."""
        matches: List[RuleMatch] = []
        self._stats["evaluated"] += 1
        for evaluator in self._evaluators:
            try:
                m = evaluator.match(record)
                if m:
                    matches.append(m)
                    self._stats["matches"] += 1
            except Exception as exc:
                self._stats["errors"] += 1
                logger.debug("Rule evaluation error (%s): %s", evaluator.rule.title, exc)
        return matches

    def evaluate_batch(self, records: Iterable[Dict[str, Any]]) -> Iterator[RuleMatch]:
        """Yield matches for each record in the batch."""
        for record in records:
            yield from self.evaluate(record)

    # -- summary -------------------------------------------------------------

    def summary(self) -> Dict[str, Any]:
        level_counts: Dict[str, int] = {}
        for rule in self._rules:
            level_counts[rule.level.value] = level_counts.get(rule.level.value, 0) + 1
        return {
            "total_rules": len(self._rules),
            "by_level": level_counts,
            "stats": self._stats,
        }
