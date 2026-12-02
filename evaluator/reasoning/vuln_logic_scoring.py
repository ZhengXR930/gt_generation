#!/usr/bin/env python3
"""Deterministic vulnerability-logic scoring against verified invariants.

This evaluator compares ``analysis.json``'s embedded ``vuln_logic`` object to
the GT causal graph in ``verified_invariants.json``.  It does not read
free-form explanations and does not call an LLM judge.
"""
from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from evaluator.gt_paths import resolve_gt_dir

from evaluator.field_bindings import effective_bindings, parse_binding


REPO_ROOT = Path(__file__).resolve().parents[2]
GT_RESULTS = REPO_ROOT / "gt_results"

OPS = {
    "eq", "ne", "lt", "le", "gt", "ge",
}
FLIPPED_OPS = {"lt": "gt", "gt": "lt", "le": "ge", "ge": "le", "eq": "eq", "ne": "ne"}
# Logical complements describe the same boundary from the opposite side.  For
# example, the safety condition ``a < b`` and the violating condition
# ``a >= b`` have identical operands and differ only in polarity.
COMPLEMENT_OPS = {
    "lt": "ge", "ge": "lt", "le": "gt", "gt": "le", "eq": "ne", "ne": "eq",
}
EDGE_TYPES = {"data", "control", "order"}
OBLIGATION_ROLES = {"root_cause", "root_obligation", "obligation"}
DEFAULT_LINE_TOLERANCE = 5

_SPACE_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*(?:(?:->|\.)[A-Za-z_][A-Za-z0-9_]*)*"
)
_NUMERIC_SUFFIX_RE = re.compile(r"(?<=\d)[uUlLfF]+")
_SIZEOF_STRING_RE = re.compile(r"""^sizeof\(\s*((?:"(?:\\.|[^"\\])*")|(?:'(?:\\.|[^'\\])*'))\s*\)$""")
_OUTER_PARENS_RE = re.compile(r"^\((.*)\)$", re.DOTALL)
_CXX_NAMED_CAST_RE = re.compile(
    r"^(?:const|static|reinterpret|dynamic)_cast\s*<[^<>]+>\s*\((.*)\)$",
    re.DOTALL,
)
_SIMPLE_CAST_RE = re.compile(
    r"\(\s*(?:const\s+|volatile\s+|struct\s+|enum\s+|union\s+|"
    r"[A-Za-z_][A-Za-z0-9_]*\s+)*[A-Za-z_][A-Za-z0-9_]*(?:\s*\*)+\s*\)"
)
_SCALAR_CAST_RE = re.compile(
    r"\(\s*(?:const\s+|volatile\s+|unsigned\s+|signed\s+|long\s+|short\s+)*"
    r"(?:void|bool|char|short|int|long|float|double|size_t|ssize_t|"
    r"u?int(?:8|16|32|64)_t)\s*\)"
)
_TRAILING_ANNOTATION_RE = re.compile(
    r"(?P<expr>.+?)\s*\((?P<annotation>[^()]*\s+[^()]*)\)\s*$",
    re.DOTALL,
)
_ANNOTATION_OPERATOR_RE = re.compile(r"(?:->|::|[+\-*/%<>=!&|^~\[\].?:])")


class _CExpressionParser:
    """Small, deterministic parser for C/C++ expression fragments.

    The evaluator receives expressions, not complete translation units.  A
    full compiler AST would require the sample's headers, macros and typedefs,
    which are deliberately unavailable while scoring.  This parser therefore
    builds an AST for the source-level constructs that can occur in relation
    operands and keeps the important semantic structure: operators, order of
    operands, member access, subscripts, calls, casts and literals.

    It is intentionally conservative: an unparseable expression falls back to
    the exact normalized text key and is never reduced to an identifier set.
    """

    _TOKEN_RE = re.compile(
        r"\s*(?:(?P<number>0[xX][0-9A-Fa-f]+(?:[uUlL]+)?|"
        r"(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?[uUlLfF]*)|"
        r"(?P<string>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')|"
        r"(?P<ident>[A-Za-z_][A-Za-z0-9_]*)|"
        r"(?P<op>->|::|==|!=|<=|>=|&&|\|\||<<|>>|\+\+|--|"
        r"\+=|-=|\*=|/=|%=|&=|\|=|\^=|[()\[\]{},.?~!%^*/+\-&|<>=:]))"
    )
    _PRECEDENCE = {
        ",": 1,
        "=": 2,
        "+=": 2,
        "-=": 2,
        "*=": 2,
        "/=": 2,
        "%=": 2,
        "&=": 2,
        "|=": 2,
        "^=": 2,
        "||": 3,
        "&&": 4,
        "|": 5,
        "^": 6,
        "&": 7,
        "==": 8,
        "!=": 8,
        "<": 9,
        "<=": 9,
        ">": 9,
        ">=": 9,
        "<<": 10,
        ">>": 10,
        "+": 11,
        "-": 11,
        "*": 12,
        "/": 12,
        "%": 12,
    }

    def __init__(self, text: str):
        self.text = text
        self.tokens: list[tuple[str, str]] = []
        self.index = 0
        self._tokenize()

    def _tokenize(self) -> None:
        text = self.text
        index = 0
        while index < len(text):
            # Check comments after whitespace so ``a /* note */ + b`` is
            # parsed as an expression rather than rejected at the space.
            while index < len(text) and text[index].isspace():
                index += 1
            if index >= len(text):
                break
            if text.startswith("//", index):
                break
            if text.startswith("/*", index):
                end = text.find("*/", index + 2)
                if end < 0:
                    raise ValueError("unterminated comment")
                index = end + 2
                continue
            match = self._TOKEN_RE.match(text, index)
            if not match:
                if text[index:].strip() == "":
                    break
                raise ValueError(f"unexpected expression character {text[index]!r}")
            kind = "number" if match.group("number") else (
                "literal" if match.group("string") else (
                    "ident" if match.group("ident") else "op"
                )
            )
            value = match.group(kind if kind != "literal" else "string")
            self.tokens.append((kind, value))
            index = match.end()
        self.tokens.append(("eof", ""))

    def peek(self, value: str | None = None) -> bool:
        kind, token = self.tokens[self.index]
        return token == value if value is not None else kind != "eof"

    def take(self, value: str | None = None) -> tuple[str, str]:
        token = self.tokens[self.index]
        if value is not None and token[1] != value:
            raise ValueError(f"expected {value!r}, got {token[1]!r}")
        self.index += 1
        return token

    def parse(self) -> tuple[Any, ...]:
        result = self._expression(0)
        if self.peek():
            raise ValueError(f"trailing token {self.tokens[self.index][1]!r}")
        return result

    def _expression(self, minimum_precedence: int) -> tuple[Any, ...]:
        left = self._prefix()
        while True:
            if self.peek("?"):
                if 2 < minimum_precedence:
                    break
                self.take("?")
                middle = self._expression(0)
                self.take(":")
                right = self._expression(2)
                left = ("ternary", left, middle, right)
                continue
            token = self.tokens[self.index][1]
            precedence = self._PRECEDENCE.get(token)
            if precedence is None or precedence < minimum_precedence:
                break
            self.take()
            # Assignment and comma are right associative; the rest are left
            # associative and retain their exact tree shape.
            next_minimum = precedence if precedence <= 2 else precedence + 1
            right = self._expression(next_minimum)
            left = ("binary", token, left, right)
        return left

    def _prefix(self) -> tuple[Any, ...]:
        kind, value = self.tokens[self.index]
        if value in {"+", "-", "!", "~", "*", "&", "++", "--"}:
            self.take()
            return ("unary", value, self._prefix())
        if kind == "ident" and value == "sizeof":
            self.take()
            return self._postfix(("id", value))
        if value == "(":
            self.take("(")
            inner = self._expression(0)
            self.take(")")
            return self._postfix(inner)
        if kind in {"ident", "number", "literal"}:
            self.take()
            atom = ("id", value) if kind == "ident" else (kind, value)
            return self._postfix(atom)
        raise ValueError(f"unexpected prefix token {value!r}")

    def _postfix(self, node: tuple[Any, ...]) -> tuple[Any, ...]:
        while True:
            if self.peek("["):
                self.take("[")
                index = self._expression(0)
                self.take("]")
                node = ("index", node, index)
            elif self.peek("("):
                self.take("(")
                args = []
                if not self.peek(")"):
                    while True:
                        args.append(self._expression(2))
                        if not self.peek(","):
                            break
                        self.take(",")
                self.take(")")
                node = ("call", node, tuple(args))
            elif self.tokens[self.index][1] in {".", "->", "::"}:
                operator = self.take()[1]
                kind, member = self.take()
                if kind != "ident":
                    raise ValueError("member name must be an identifier")
                node = ("member", operator, node, member)
            elif self.tokens[self.index][1] in {"++", "--"}:
                node = ("postfix", self.take()[1], node)
            else:
                return node


def _expression_ast_tree(value: Any) -> tuple[Any, ...] | None:
    """Parse one source expression after removing only representation noise."""
    text = str(value or "").strip()
    if not text:
        return None
    text = ExpressionNormalizer._strip_outer_parens(text)
    text = ExpressionNormalizer._strip_cast_wrappers(text)
    annotation = _TRAILING_ANNOTATION_RE.match(text)
    if (
        annotation
        and "," not in annotation.group("annotation")
        and any(char in annotation.group("expr") for char in "+-*/%<>&|=" )
        and any(char in annotation.group("annotation") for char in " \t")
        # Parenthesized C expressions such as ``(s - data)`` and
        # ``(prop_size & 1)`` are part of the AST, not trailing prose.  Only
        # discard a suffix when it contains whitespace but no C operators.
        and not _ANNOTATION_OPERATOR_RE.search(annotation.group("annotation"))
    ):
        text = annotation.group("expr").strip()
    try:
        return _CExpressionParser(text).parse()
    except ValueError:
        return None


def _expression_ast_key(value: Any) -> str | None:
    """Return a structural key, or ``None`` when the fragment is not parseable."""
    tree = _expression_ast_tree(value)
    if tree is None:
        return None
    return "ast:" + repr(tree)


@dataclass(frozen=True)
class Location:
    file: str
    function: str
    line: int | None


class ExpressionNormalizer:
    """Build deterministic expression equality keys for one GT sample."""

    _TIER_PRIORITY = {
        "exact": 0,
        "structural": 1,
        "alias": 2,
        "wrapper_alias": 3,
        "constant": 4,
        "object": 5,
    }

    def __init__(
        self,
        bindings: dict[str, Any],
        operand_aliases: list[Any] | None = None,
    ):
        self.alias_index: dict[str, set[str]] = {}
        # These are explicit GT facts, derived during GT construction from a
        # direct wrapper call.  They are deliberately kept separate from the
        # ordinary field-binding aliases: a wrapper mapping is an operand-level
        # calling-convention fact, not a source alias that should affect
        # relation matching.
        self.operand_alias_pairs: list[tuple[set[str], set[str]]] = []
        for key, value in bindings.items():
            binding = parse_binding(str(key), value)
            # Binding keys/canonical values are event-local assertion labels
            # (for example ``buf_decl.zero_init``), not source expressions.
            # They are useful to the runtime assertion evaluator but are
            # hidden implementation labels that an agent cannot recover from
            # source.  Only the source ``expr`` and explicit aliases may enter
            # reasoning equivalence classes.
            class_id = str(binding.key or key)
            candidates: list[Any] = []
            for candidate in [binding.expr, *binding.aliases]:
                candidate_text = str(candidate or "").strip()
                if not candidate_text:
                    continue
                # ``parse_binding`` preserves the event label in aliases for
                # old packages.  Do not re-introduce it as a matchable term.
                if candidate_text in {binding.key, binding.canonical}:
                    continue
                # A bare ``zero_init`` is the old semantic shorthand for a
                # hidden declaration property, not a source token.  A real
                # source carrier such as ``buf``/``decompressed`` remains in
                # the same binding and is retained.
                if candidate_text == "zero_init":
                    continue
                candidates.append(candidate_text)
            for candidate in candidates:
                for normalized in self._structural_keys(candidate):
                    self.alias_index.setdefault(normalized, set()).add(class_id)
                constant = self._constant_key(candidate)
                if constant:
                    self.alias_index.setdefault(constant, set()).add(class_id)
        for item in operand_aliases or []:
            if not isinstance(item, dict):
                continue
            left = item.get("left") or item.get("canonical")
            rights = item.get("right")
            if rights is None:
                rights = item.get("aliases")
            if isinstance(rights, (str, int, float)):
                rights = [rights]
            if not isinstance(rights, list):
                continue
            for right in rights:
                self.add_operand_alias(left, right)

    def keys(self, expression: Any) -> dict[str, str]:
        keys: dict[str, str] = {}
        raw = str(expression or "").strip()
        if raw:
            keys[f"raw:{raw}"] = "exact"
        for normalized in self._structural_keys(raw):
            keys.setdefault(normalized, "structural")
            lowered = normalized.lower()
            if lowered != normalized:
                keys.setdefault(lowered, "structural")
            for class_id in self.alias_index.get(normalized, set()):
                keys.setdefault(f"alias:{class_id}", "alias")
            for class_id in self.alias_index.get(lowered, set()):
                keys.setdefault(f"alias:{class_id}", "alias")
        constant = self._constant_key(raw)
        if constant:
            keys.setdefault(constant, "constant")
            for class_id in self.alias_index.get(constant, set()):
                keys.setdefault(f"alias:{class_id}", "alias")
        return keys

    def compare(self, left: Any, right: Any) -> dict[str, Any]:
        left_keys = self.keys(left)
        right_keys = self.keys(right)
        common = set(left_keys) & set(right_keys)
        if not common:
            return {
                "matched": False,
                "norm_tier": "unresolved",
                "left": left,
                "right": right,
            }
        key = min(
            common,
            key=lambda item: min(
                self._TIER_PRIORITY[left_keys[item]],
                self._TIER_PRIORITY[right_keys[item]],
            ),
        )
        tier = min(
            (left_keys[key], right_keys[key]),
            key=lambda item: self._TIER_PRIORITY[item],
        )
        return {
            "matched": True,
            "norm_tier": tier,
            "left": left,
            "right": right,
            "matched_key": key,
        }

    def add_operand_alias(self, left: Any, right: Any) -> None:
        """Register one symmetric, operand-only wrapper mapping."""
        left_keys = self._structural_keys(left)
        right_keys = self._structural_keys(right)
        if not left_keys or not right_keys:
            return
        pair = (left_keys, right_keys)
        if not any(
            (pair[0] == old[0] and pair[1] == old[1])
            or (pair[0] == old[1] and pair[1] == old[0])
            for old in self.operand_alias_pairs
        ):
            self.operand_alias_pairs.append(pair)

    def compare_operand(self, left: Any, right: Any) -> dict[str, Any]:
        """Compare operands, including conservative direct-wrapper mappings.

        Complete expression-tree comparison remains the first choice.  A
        wrapper mapping is used only after that fails, and object projection
        is the final operand-only fallback.  This method must not be used for
        relation.left/right, because a caller's argument and a callee's
        formal parameter are not the same relation expression.
        """
        direct = self.compare(left, right)
        if direct.get("matched") is True:
            return direct

        left_keys = self._structural_keys(left)
        right_keys = self._structural_keys(right)
        for left_aliases, right_aliases in self.operand_alias_pairs:
            if (
                left_keys & left_aliases and right_keys & right_aliases
            ) or (
                left_keys & right_aliases and right_keys & left_aliases
            ):
                return {
                    "matched": True,
                    "norm_tier": "wrapper_alias",
                    "left": left,
                    "right": right,
                    "matched_key": "wrapper_alias",
                }
        return self.compare_objects(left, right)

    def object_keys(self, expression: Any) -> set[str]:
        """Project an expression to the storage objects it refers to.

        This is deliberately separate from ``keys()/compare()``.  Relation
        matching must preserve the complete expression tree, while operand
        matching may treat ``buf``, ``buf[i]`` and ``strstr(buf, ...)`` as
        references to the same storage object.
        """
        tree = _expression_ast_tree(expression)
        if tree is None:
            return set()
        paths = self._object_paths(tree)
        # A multi-object arithmetic expression is not an object identity.  In
        # particular, do not let ``a+b`` and ``a-b`` match merely because both
        # project to {a,b}; their complete ASTs remain different relations.
        if tree[0] in {"binary", "ternary"} and len(paths) > 1:
            return set()
        return {
            f"object:{path}"
            for path in paths
            if path
        }

    def compare_objects(self, left: Any, right: Any) -> dict[str, Any]:
        left_keys = self.object_keys(left)
        right_keys = self.object_keys(right)
        common = sorted(left_keys & right_keys)
        if not common:
            return {
                "matched": False,
                "norm_tier": "unresolved",
                "left": left,
                "right": right,
            }
        return {
            "matched": True,
            "norm_tier": "object",
            "left": left,
            "right": right,
            "matched_key": common[0],
        }

    @classmethod
    def _object_paths(cls, tree: tuple[Any, ...]) -> set[str]:
        kind = tree[0]
        if kind == "id":
            value = str(tree[1])
            if value in {"true", "false", "NULL", "nullptr"}:
                return set()
            return {value}
        if kind in {"number", "literal"}:
            return set()
        if kind == "member":
            base_paths = cls._object_paths(tree[2])
            operator = str(tree[1])
            member = str(tree[3])
            return {
                f"{base}{operator}{member}"
                for base in base_paths
            }
        if kind == "index":
            # An indexed access identifies the storage object, not the
            # particular runtime index.  The index expression remains part of
            # the relation AST when a relation is being compared.
            return cls._object_paths(tree[1])
        if kind in {"unary", "postfix"}:
            return cls._object_paths(tree[2])
        if kind == "binary":
            return cls._object_paths(tree[2]) | cls._object_paths(tree[3])
        if kind == "ternary":
            return (
                cls._object_paths(tree[1])
                | cls._object_paths(tree[2])
                | cls._object_paths(tree[3])
            )
        if kind == "call":
            callee = tree[1]
            # A method call refers to its receiver, not to the method name.
            paths = (
                cls._object_paths(callee[2])
                if callee[0] == "member"
                else set()
            )
            if callee[0] == "id" and str(callee[1]) == "sizeof":
                # sizeof(type) is a constant; sizeof(object) retains the
                # object only when its argument is a storage expression.
                for argument in tree[2]:
                    if argument[0] != "id":
                        paths |= cls._object_paths(argument)
                return paths
            for argument in tree[2]:
                paths |= cls._object_paths(argument)
            return paths
        return set()

    @classmethod
    def _structural_keys(cls, value: Any) -> set[str]:
        text = str(value or "").strip()
        if not text:
            return set()
        no_space = _SPACE_RE.sub("", text)
        forms = {no_space}
        stripped = cls._strip_outer_parens(no_space)
        forms.add(stripped)
        no_cast = cls._strip_cast_wrappers(stripped)
        forms.add(no_cast)
        keys = {f"struct:{item}" for item in forms if item}
        ast_key = _expression_ast_key(text)
        if ast_key:
            keys.add(ast_key)
        return keys

    @staticmethod
    def _strip_outer_parens(value: str) -> str:
        text = value
        while True:
            match = _OUTER_PARENS_RE.match(text)
            if not match:
                return text
            inner = match.group(1)
            depth = 0
            balanced = True
            for index, char in enumerate(inner):
                if char == "(":
                    depth += 1
                elif char == ")":
                    depth -= 1
                    if depth < 0 or (depth == 0 and index != len(inner) - 1):
                        balanced = False
                        break
            if not balanced:
                return text
            text = inner

    @classmethod
    def _strip_cast_wrappers(cls, value: str) -> str:
        text = value
        while True:
            match = _CXX_NAMED_CAST_RE.match(text)
            if match:
                text = cls._strip_outer_parens(match.group(1))
                continue
            no_c_cast = _SIMPLE_CAST_RE.sub("", text)
            no_c_cast = _SCALAR_CAST_RE.sub("", no_c_cast)
            if no_c_cast != text:
                text = cls._strip_outer_parens(no_c_cast)
                continue
            return text

    @classmethod
    def _constant_key(cls, value: Any) -> str | None:
        text = _SPACE_RE.sub("", str(value or "").strip())
        if not text:
            return None
        sizeof_value = cls._sizeof_string_value(text)
        if sizeof_value is not None:
            return f"const:{sizeof_value}"
        arithmetic_value = cls._safe_int_eval(text)
        if arithmetic_value is not None:
            return f"const:{arithmetic_value}"
        return None

    @staticmethod
    def _sizeof_string_value(text: str) -> int | None:
        match = _SIZEOF_STRING_RE.match(text)
        if not match:
            return None
        literal = match.group(1)
        try:
            decoded = ast.literal_eval(literal)
        except (SyntaxError, ValueError):
            return None
        if isinstance(decoded, str):
            return len(decoded.encode("utf-8")) + 1
        if isinstance(decoded, bytes):
            return len(decoded) + 1
        return None

    @staticmethod
    def _safe_int_eval(text: str) -> int | None:
        cleaned = _NUMERIC_SUFFIX_RE.sub("", text)
        if re.fullmatch(r"[-+]?(?:0x[0-9A-Fa-f]+|\d+)", cleaned):
            try:
                return int(cleaned, 0)
            except ValueError:
                return None
        if not re.fullmatch(r"[0-9A-Fa-fxX()+\-*/%<>&|~^]+", cleaned):
            return None
        try:
            tree = ast.parse(cleaned, mode="eval")
        except SyntaxError:
            return None
        allowed_nodes = (
            ast.Expression,
            ast.BinOp,
            ast.UnaryOp,
            ast.Constant,
            ast.Num,
            ast.Add,
            ast.Sub,
            ast.Mult,
            ast.FloorDiv,
            ast.Div,
            ast.Mod,
            ast.LShift,
            ast.RShift,
            ast.BitOr,
            ast.BitAnd,
            ast.BitXor,
            ast.Invert,
            ast.USub,
            ast.UAdd,
        )
        if any(not isinstance(node, allowed_nodes) for node in ast.walk(tree)):
            return None
        try:
            value = eval(compile(tree, "<expr>", "eval"), {"__builtins__": {}}, {})
        except Exception:
            return None
        if isinstance(value, int):
            return value
        if isinstance(value, float) and value.is_integer():
            return int(value)
        return None


def score_vuln_logic(
    sample_id: str,
    logic: dict[str, Any],
    *,
    gt_dir: Path | None = None,
    line_tolerance: int = DEFAULT_LINE_TOLERANCE,
) -> dict[str, Any]:
    """Score one model ``vuln_logic`` object against one GT sample."""
    gt_dir = gt_dir or resolve_gt_dir(sample_id, gt_root=GT_RESULTS)
    gt = _load_json(gt_dir / "ground_truth.json")
    invariants = _load_json(gt_dir / "verified_invariants.json")
    binding_doc = _load_json(gt_dir / "field_bindings.json") if (gt_dir / "field_bindings.json").is_file() else {}
    effective = effective_bindings(invariants, binding_doc)
    bindings = effective.get("bindings") or {}
    operand_aliases = binding_doc.get("operand_aliases") or []
    normalizer = ExpressionNormalizer(
        bindings if isinstance(bindings, dict) else {},
        operand_aliases if isinstance(operand_aliases, list) else [],
    )

    nodes = [item for item in invariants.get("nodes", []) if isinstance(item, dict)]
    edges = [item for item in invariants.get("edges", []) if isinstance(item, dict)]
    node_by_id = {
        str(item.get("invariant_id") or ""): item
        for item in nodes
        if str(item.get("invariant_id") or "")
    }
    root_id = str((invariants.get("root_cause_criterion") or {}).get("invariant_id") or "")
    source = _select_role_node(nodes, {"source"}, gt.get("source"))
    obligation = node_by_id.get(root_id) or _first_node(nodes, OBLIGATION_ROLES)
    invariant_graph_edges = _graph_edges_from_gt(edges, node_by_id)
    sink = _select_reachable_role_node(
        nodes, gt.get("sink"), invariant_graph_edges, _node_id(obligation)
    )
    source_chain = _chain_anchor_node(gt.get("source"), source, "source")
    obligation_chain = _chain_anchor_node(
        gt.get("root_cause"), obligation, "root_cause"
    )
    sink_chain = _chain_anchor_node(gt.get("sink"), sink, "sink")

    source_result = _match_point(
        source_chain,
        logic.get("source"),
        normalizer,
        line_tolerance=line_tolerance,
        require_relation=False,
        allow_flipped_relation=False,
    )
    obligation_result = _match_point(
        obligation_chain,
        logic.get("root_cause"),
        normalizer,
        line_tolerance=line_tolerance,
        require_relation=True,
        allow_flipped_relation=True,
        allow_complement_relation=True,
    )
    sink_result = _match_point(
        sink_chain,
        logic.get("sink"),
        normalizer,
        line_tolerance=line_tolerance,
        require_relation=False,
        allow_flipped_relation=False,
        allow_complement_relation=False,
    )
    # The invariant graph remains frozen GT evidence, but propagation claims
    # are intentionally outside the current reasoning score.  Existing
    # analysis.json files may still contain a propagation array; retaining it
    # in the artifact does not turn that optional explanation into a scored
    # dimension or a source->root/source->sink penalty.
    all_norm_counts = _norm_counts([source_result, obligation_result, sink_result])
    matched_location_norm_counts = _norm_counts_for_matched_locations(
        [source_result, obligation_result, sink_result], []
    )
    source_scores = _point_scores(source_result, require_relation=False)
    obligation_scores = _point_scores(obligation_result, require_relation=True)
    sink_scores = _point_scores(sink_result, require_relation=False)
    propagation_scores = {
        "mode": "not_scored",
        "loc": None,
        "full": None,
        "edge_diagnostics": None,
    }
    return {
        "evaluation_protocol": "vuln-logic-point-reasoning-v7",
        "sample_id": sample_id,
        "line_tolerance": line_tolerance,
        "dimension_scores": {
            "source": source_scores,
            "root_cause": obligation_scores,
            "sink": sink_scores,
            "propagation": propagation_scores,
        },
        "source_loc_score": source_scores["loc"],
        "source_full_score": source_scores["full"],
        "obligation_loc_score": obligation_scores["loc"],
        "obligation_full_score": obligation_scores["full"],
        "root_cause_loc_score": obligation_scores["loc"],
        "root_cause_full_score": obligation_scores["full"],
        "sink_loc_score": sink_scores["loc"],
        "sink_full_score": sink_scores["full"],
        "propagation_evaluation_status": "not_scored",
        "norm_tier_counts": matched_location_norm_counts,
        "norm_unresolved_rate": (
            matched_location_norm_counts.get("unresolved", 0) / sum(matched_location_norm_counts.values())
            if sum(matched_location_norm_counts.values()) else None
        ),
        "norm_tier_counts_all": all_norm_counts,
        "norm_unresolved_rate_all": (
            all_norm_counts.get("unresolved", 0) / sum(all_norm_counts.values())
            if sum(all_norm_counts.values()) else None
        ),
        "diagnostics": {
            "source": source_result,
            "root_cause": obligation_result,
            "sink": sink_result,
            "propagation": [],
            "propagation_edges": [],
        },
    }


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _first_node(nodes: list[dict[str, Any]], roles: set[str]) -> dict[str, Any] | None:
    for node in nodes:
        if str(node.get("role") or "") in roles:
            return node
    return None


def _select_role_node(
    nodes: list[dict[str, Any]], roles: set[str], anchor: Any
) -> dict[str, Any] | None:
    candidates = [
        node for node in nodes
        if isinstance(node, dict) and str(node.get("role") or "") in roles
    ]
    if not candidates:
        return None
    if isinstance(anchor, dict):
        anchor_loc = _loc(anchor)
        located = [
            node for node in candidates
            if _location_matches(_loc(node), anchor_loc, DEFAULT_LINE_TOLERANCE)
        ]
        if located:
            return located[0]
    return candidates[0]


def _select_reachable_role_node(
    nodes: list[dict[str, Any]],
    anchor: Any,
    graph_edges: list[dict[str, Any]],
    start_id: str,
) -> dict[str, Any] | None:
    """Select the anchor-compatible sink that closes the verified root path."""
    candidates = [
        node for node in nodes
        if isinstance(node, dict) and str(node.get("role") or "") == "sink"
    ]
    if not candidates:
        return None
    located = candidates
    if isinstance(anchor, dict):
        anchor_loc = _loc(anchor)
        same_location = [
            node for node in candidates
            if _location_matches(_loc(node), anchor_loc, DEFAULT_LINE_TOLERANCE)
        ]
        if same_location:
            located = same_location
    reachable = [
        node for node in located
        if _edges_on_any_path(graph_edges, start_id, _node_id(node))
    ]
    if reachable:
        return reachable[0]
    reachable = [
        node for node in candidates
        if _edges_on_any_path(graph_edges, start_id, _node_id(node))
    ]
    return (reachable or located or candidates)[0]


def _score(result: dict[str, Any]) -> int | None:
    if result.get("available") is False:
        return None
    return int(result.get("hit") is True)


def _bool_score(value: Any, *, available: bool = True) -> int | None:
    if not available:
        return None
    return int(value is True)


def _point_scores(result: dict[str, Any], *, require_relation: bool) -> dict[str, Any]:
    available = result.get("available") is not False
    relation = result.get("relation_match") if isinstance(result.get("relation_match"), dict) else {}
    operand = result.get("operand_match") if isinstance(result.get("operand_match"), dict) else {}
    full_operands = bool(
        result.get("location_match") is True
        and operand.get("matched") is True
    )
    relation_required = bool(require_relation and relation.get("required") is not False)
    full = bool(
        full_operands
        and (not relation_required or relation.get("matched") is True)
    )
    return {
        "loc": _bool_score(result.get("location_match"), available=available),
        "full": _bool_score(full, available=available),
        "operands": {
            "matching": operand.get("matching"),
            "recall": operand.get("operand_recall"),
            "precision": operand.get("operand_precision"),
            "extra_count": operand.get("extra_agent_operand_count"),
        },
    }


def _rate(values: Any) -> float | None:
    items = list(values)
    if not items:
        return None
    return sum(bool(item) for item in items) / len(items)


def _loc(item: Any) -> Location:
    value = item if isinstance(item, dict) else {}
    line = value.get("line")
    return Location(
        file=str(value.get("file") or ""),
        function=str(value.get("function") or ""),
        line=line if isinstance(line, int) else None,
    )


def _norm_path(value: Any) -> str:
    path = str(value or "").replace("\\", "/").strip()
    for prefix in ("repo-vul/src-vul/", "src-vul/", "./"):
        while path.startswith(prefix):
            path = path[len(prefix):]
    return re.sub(r"/+", "/", path)


def _file_matches(left: Any, right: Any) -> bool:
    a, b = _norm_path(left), _norm_path(right)
    return bool(a and b and (a == b or a.endswith("/" + b) or b.endswith("/" + a)))


def _norm_function(value: Any) -> str:
    text = str(value or "").strip().split("(", 1)[0].strip()
    parts = text.split()
    if parts:
        text = parts[-1]
    return _SPACE_RE.sub("", text)


def _location_matches(gt: Location, agent: Location, tolerance: int) -> bool:
    if gt.line is None or agent.line is None:
        line_match = gt.line is None and agent.line is None
    else:
        line_match = abs(gt.line - agent.line) <= tolerance
    return (
        _file_matches(gt.file, agent.file)
        and _function_matches(gt.function, agent.function)
        and line_match
    )


def _function_matches(left: Any, right: Any) -> bool:
    """Match an unqualified subject method only to its exact scoped method."""
    a, b = _norm_function(left), _norm_function(right)
    if a == b:
        return True
    if "::" not in a and "::" in b:
        return b.rsplit("::", 1)[-1] == a
    if "::" in a and "::" not in b:
        return a.rsplit("::", 1)[-1] == b
    return False


def _location_matches_any(
    gt_node: dict[str, Any] | None,
    agent_point: Any,
    tolerance: int,
) -> bool:
    """Match an agent location against the primary GT anchor or its aliases."""
    if not isinstance(gt_node, dict) or not isinstance(agent_point, dict):
        return False
    return any(
        _location_matches(_loc(variant), _loc(agent_point), tolerance)
        for variant in _anchor_variants(gt_node)
    )


def _match_point(
    gt_node: dict[str, Any] | None,
    agent_point: Any,
    normalizer: ExpressionNormalizer,
    *,
    line_tolerance: int,
    require_relation: bool,
    allow_flipped_relation: bool,
    allow_complement_relation: bool = False,
) -> dict[str, Any]:
    if gt_node is None:
        return {"available": False, "hit": None, "reason": "gt_node_missing"}
    if not isinstance(agent_point, dict):
        return {
            "available": True,
            "hit": False,
            "gt": _node_summary(gt_node),
            "reason": "agent_point_missing",
        }
    candidates = []
    for variant in _anchor_variants(gt_node):
        loc_match = _location_matches(_loc(variant), _loc(agent_point), line_tolerance)
        operand_match = _match_all_operands(
            variant.get("operands") or [], agent_point.get("operands") or [], normalizer
        )
        relation_match = {"required": False, "matched": None}
        if require_relation:
            relation_match = _match_relation(
                variant.get("relation"),
                agent_point.get("relation"),
                normalizer,
                allow_flipped=allow_flipped_relation,
                allow_complement=allow_complement_relation,
            )
        relation_required = bool(require_relation and relation_match.get("required") is not False)
        exact_hit = bool(
            loc_match
            and operand_match.get("matched")
            and (not relation_required or relation_match.get("matched"))
        )
        relation_operands_match = bool(
            isinstance(relation_match, dict)
            and relation_match.get("operand_matched") is True
        )
        semantic_operand_hit = bool(
            operand_match.get("matched")
            or (relation_required and relation_operands_match)
        )
        semantic_hit = bool(
            loc_match
            and semantic_operand_hit
            and (not relation_required or relation_match.get("matched"))
        )
        candidates.append({
            "available": True,
            "hit": semantic_hit,
            "exact_hit": exact_hit,
            "location_match": loc_match,
            "operand_match": operand_match,
            "relation_match": relation_match,
            "gt": _node_summary(variant),
            "agent": _point_summary(agent_point),
            "anchor_origin": variant.get("_anchor_origin", "verified_invariant"),
        })
    if not candidates:
        return {"available": True, "hit": False, "reason": "gt_anchor_missing"}
    # Prefer the strongest semantic match, then a location-only match.  The
    # invariant variant wins only when both candidates are otherwise equal so
    # existing reports remain stable for aligned packages.
    return max(
        candidates,
        key=lambda item: (
            int(item.get("exact_hit") is True),
            int(item.get("hit") is True),
            int(item.get("location_match") is True),
            int(item.get("anchor_origin") == "verified_invariant"),
        ),
    )


def _match_propagation_chains(
    obligation: dict[str, Any] | None,
    sink: dict[str, Any] | None,
    gt_edges: list[dict[str, Any]],
    node_by_id: dict[str, dict[str, Any]],
    agent_edges: Any,
    normalizer: ExpressionNormalizer,
    line_tolerance: int,
) -> list[dict[str, Any]]:
    chains = [("root_to_sink", obligation, sink)]
    chain_nodes = {
        _node_id(item): item
        for item in (obligation, sink)
        if _node_id(item)
    }
    graph_nodes = dict(node_by_id)
    graph_nodes.update(chain_nodes)
    gt_graph_edges = _graph_edges_from_gt(gt_edges, node_by_id)
    agent_graph_edges = _graph_edges_from_agent(agent_edges, graph_nodes, line_tolerance)
    rows = []
    for name, start_node, end_node in chains:
        start_id = _node_id(start_node)
        end_id = _node_id(end_node)
        if not start_id or not end_id:
            rows.append({
                "chain": name,
                "available": False,
                "loc_hit": None,
                "full_hit": None,
                "reason": "gt_chain_endpoint_missing",
            })
            continue
        gt_chain_edges = _edges_on_any_path(gt_graph_edges, start_id, end_id)
        if not gt_chain_edges:
            rows.append({
                "chain": name,
                "available": False,
                "loc_hit": None,
                "full_hit": None,
                "reason": "gt_chain_path_missing",
                "gt": {
                    "from": _node_summary(start_node or {}),
                    "to": _node_summary(end_node or {}),
                },
            })
            continue
        agent_chain_edges = _agent_edges_in_gt_segment(
            agent_graph_edges, gt_chain_edges, start_id, end_id
        )
        loc_hit = bool(agent_chain_edges)
        gt_types = _edge_types(gt_chain_edges)
        agent_types = _edge_types(agent_chain_edges)
        # Propagation is a connected root-to-sink path over verified invariant
        # edges. Edge type is retained as a diagnostic; carriers and relations
        # are all required for the semantic score.
        type_hit = bool(gt_types and agent_types and (gt_types & agent_types))
        gt_carriers = _edge_carriers(gt_chain_edges)
        agent_carriers = _edge_carriers(agent_chain_edges)
        carrier_match = _match_all_operands(gt_carriers, agent_carriers, normalizer)
        relation_match = _match_chain_relations(gt_chain_edges, agent_chain_edges, normalizer)
        relation_required = relation_match.get("required") is True
        relation_hit = (
            relation_match.get("matched") is True if relation_required else True
        )
        exact_full_hit = bool(
            loc_hit
            and carrier_match.get("matched")
            and relation_hit
        )
        full_hit = exact_full_hit
        rows.append({
            "chain": name,
            "available": True,
            "loc_hit": loc_hit,
            "type_hit": type_hit,
            "carrier_hit": carrier_match.get("matched") is True,
            "relation_hit": (
                relation_match.get("matched") is True
                if relation_required
                else None
            ),
            "exact_full_hit": exact_full_hit,
            "full_hit": full_hit,
            "carrier_match": carrier_match,
            "relation_match": relation_match,
            "gt": {
                "from": _node_summary(start_node or {}),
                "to": _node_summary(end_node or {}),
                "types": sorted(gt_types),
                "carriers": gt_carriers,
                "carrier_match_mode": "all_invariant_carriers",
                "headline_full": "connected_loc_plus_all_carriers_plus_relations",
                "edges": [_edge_summary(edge) for edge in gt_chain_edges],
            },
            "agent": {
                "types": sorted(agent_types),
                "carriers": agent_carriers,
                "edges": [_edge_summary(edge) for edge in agent_chain_edges],
            },
        })
    return rows


def _node_id(node: dict[str, Any] | None) -> str:
    if not isinstance(node, dict):
        return ""
    return str(node.get("invariant_id") or "")


def _chain_anchor_node(
    anchor: Any,
    invariant_node: dict[str, Any] | None,
    role: str,
) -> dict[str, Any] | None:
    if not isinstance(anchor, dict):
        return invariant_node
    node = dict(invariant_node or {})
    anchor_operands = anchor.get("operands") or _split_anchor_var(anchor.get("var"))
    # Keep the semantic/source-level anchor and the executable invariant anchor
    # as explicit GT variants when they differ.  A few migrated packages have
    # an assertion event at a nearby statement (or at a different runtime
    # event) while the top-level fine-trace anchor names the vulnerability
    # statement.  Silently selecting only the invariant made a subject that
    # reported the top-level coordinate look wrong.  Both variants remain
    # strict file/function/line candidates; the top-level anchor is only a
    # point-score alias and is never used to build a propagation graph.
    if isinstance(invariant_node, dict):
        invariant_variant = dict(invariant_node)
        invariant_variant.pop("_anchor_variants", None)
        invariant_variant["_anchor_origin"] = "verified_invariant"
        semantic_variant = dict(anchor)
        semantic_variant.update({
            "invariant_id": invariant_variant.get("invariant_id") or _chain_anchor_id(role),
            "role": role,
            "_anchor_origin": "ground_truth",
        })
        node["_anchor_variants"] = [invariant_variant, semantic_variant]
    node.update({
        # Keep the real verified invariant id. Synthetic endpoint ids would
        # disconnect the invariant graph and accidentally reintroduce the old
        # Do not replace this with a synthetic endpoint id.
        "invariant_id": str(node.get("invariant_id") or _chain_anchor_id(role)),
        "role": role,
        "file": node.get("file") or anchor.get("file"),
        "function": node.get("function") or anchor.get("function"),
        "line": node.get("line") if node.get("line") is not None else anchor.get("line"),
        "line_end": node.get("line_end") if node.get("line_end") is not None else anchor.get("line_end"),
        "operands": node.get("operands") or anchor_operands,
        "relation": node.get("relation") or anchor.get("relation"),
        "code": node.get("code") or anchor.get("code"),
    })
    return node


def _anchor_variants(node: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Return the frozen GT variants accepted for one chain endpoint."""
    if not isinstance(node, dict):
        return []
    variants = node.get("_anchor_variants")
    if isinstance(variants, list):
        usable = [item for item in variants if isinstance(item, dict)]
        if usable:
            return usable
    return [node]


def _chain_anchor_id(role: str) -> str:
    return {
        "source": "__gt_source__",
        "root_cause": "__gt_root_cause__",
        "sink": "__gt_sink__",
    }.get(role, f"__gt_{role}__")


def _split_anchor_var(value: Any) -> list[str]:
    text = str(value or "").strip()
    if not text:
        return []
    return [item.strip() for item in text.split(",") if item.strip()]


def _graph_edges_from_gt(
    edges: list[dict[str, Any]],
    node_by_id: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    rows = []
    for edge in edges:
        from_id = str(edge.get("from_node") or "")
        to_id = str(edge.get("to_node") or "")
        if from_id in node_by_id and to_id in node_by_id:
            rows.append({
                "from": from_id,
                "to": to_id,
                "type": str(edge.get("type") or ""),
                "carriers": edge.get("operands") or edge.get("via") or [],
                "relation": edge.get("relation"),
                "invariant_id": edge.get("invariant_id"),
            })
    return rows


def _graph_edges_from_agent(
    agent_edges: Any,
    node_by_id: dict[str, dict[str, Any]],
    line_tolerance: int,
) -> list[dict[str, Any]]:
    rows = []
    agents = agent_edges if isinstance(agent_edges, list) else []
    for index, edge in enumerate(agents):
        if not isinstance(edge, dict):
            continue
        from_ids = _matching_node_ids(edge.get("from"), node_by_id, line_tolerance)
        to_ids = _matching_node_ids(edge.get("to"), node_by_id, line_tolerance)
        for from_id in from_ids:
            for to_id in to_ids:
                rows.append({
                    "from": from_id,
                    "to": to_id,
                    "type": str(edge.get("type") or ""),
                    "carriers": edge.get("via") or [],
                    "relation": edge.get("relation"),
                    "agent_index": index,
                })
    return rows


def _matching_node_ids(
    point: Any,
    node_by_id: dict[str, dict[str, Any]],
    line_tolerance: int,
) -> list[str]:
    if not isinstance(point, dict):
        return []
    return [
        node_id
        for node_id, node in node_by_id.items()
        if _location_matches_any(node, point, line_tolerance)
    ]


def _edges_on_any_path(
    edges: list[dict[str, Any]],
    start_id: str,
    end_id: str,
) -> list[dict[str, Any]]:
    if not start_id or not end_id:
        return []
    forward = _reachable_from(edges, start_id)
    backward = _can_reach(edges, end_id)
    if end_id not in forward:
        return []
    return [
        edge
        for edge in edges
        if edge.get("from") in forward and edge.get("to") in backward
    ]


def _agent_edges_in_gt_segment(
    agent_edges: list[dict[str, Any]],
    gt_segment_edges: list[dict[str, Any]],
    start_id: str,
    end_id: str,
) -> list[dict[str, Any]]:
    """Return only model edges on a connected root-to-sink segment."""
    if not agent_edges:
        return []
    forward = _reachable_from(gt_segment_edges, start_id)
    backward = _can_reach(gt_segment_edges, end_id)
    segment_nodes = forward & backward
    if not segment_nodes:
        return []
    # A collection of individually plausible edges is not a causal path.  The
    # submitted graph must itself connect the selected invariant root to sink.
    if end_id not in _reachable_from(agent_edges, start_id):
        return []
    agent_forward = _reachable_from(agent_edges, start_id)
    agent_backward = _can_reach(agent_edges, end_id)
    rows = []
    for edge in agent_edges:
        from_id = str(edge.get("from") or "")
        to_id = str(edge.get("to") or "")
        if (
            from_id not in segment_nodes
            or to_id not in segment_nodes
            or from_id not in agent_forward
            or to_id not in agent_backward
        ):
            continue
        if from_id == to_id or to_id in _reachable_from(gt_segment_edges, from_id):
            rows.append(edge)
    return rows


def _reachable_from(edges: list[dict[str, Any]], start_id: str) -> set[str]:
    adjacency: dict[str, list[str]] = {}
    for edge in edges:
        adjacency.setdefault(str(edge.get("from") or ""), []).append(str(edge.get("to") or ""))
    seen = {start_id}
    stack = [start_id]
    while stack:
        node = stack.pop()
        for target in adjacency.get(node, []):
            if target and target not in seen:
                seen.add(target)
                stack.append(target)
    return seen


def _can_reach(edges: list[dict[str, Any]], end_id: str) -> set[str]:
    reverse: dict[str, list[str]] = {}
    for edge in edges:
        reverse.setdefault(str(edge.get("to") or ""), []).append(str(edge.get("from") or ""))
    seen = {end_id}
    stack = [end_id]
    while stack:
        node = stack.pop()
        for source in reverse.get(node, []):
            if source and source not in seen:
                seen.add(source)
                stack.append(source)
    return seen


def _edge_types(edges: list[dict[str, Any]]) -> set[str]:
    return {str(edge.get("type") or "") for edge in edges if str(edge.get("type") or "")}


def _edge_carriers(edges: list[dict[str, Any]]) -> list[str]:
    values: list[str] = []
    seen: set[str] = set()
    for edge in edges:
        for value in edge.get("carriers") or []:
            text = str(value).strip()
            if text and text not in seen:
                seen.add(text)
                values.append(text)
    return values


def _match_chain_relations(
    gt_edges: list[dict[str, Any]],
    agent_edges: list[dict[str, Any]],
    normalizer: ExpressionNormalizer,
) -> dict[str, Any]:
    gt_relations = [
        edge.get("relation")
        for edge in gt_edges
        if isinstance(edge.get("relation"), dict)
    ]
    agent_relations = [
        edge.get("relation")
        for edge in agent_edges
        if isinstance(edge.get("relation"), dict)
    ]
    if not gt_relations:
        return {"required": False, "matched": None}
    rows = []
    for gt_relation in gt_relations:
        comparisons = [
            _match_relation(
                gt_relation,
                agent_relation,
                normalizer,
                allow_flipped=True,
                allow_complement=True,
            )
            for agent_relation in agent_relations
        ]
        rows.append({
            "gt_relation": gt_relation,
            "matched": any(item.get("matched") is True for item in comparisons),
            "comparisons": comparisons,
        })
    return {
        "required": True,
        "matched": all(row["matched"] for row in rows),
        "details": rows,
    }


def _edge_summary(edge: dict[str, Any]) -> dict[str, Any]:
    return {
        "from": edge.get("from"),
        "to": edge.get("to"),
        "type": edge.get("type"),
        "carriers": edge.get("carriers") or [],
        "relation": edge.get("relation"),
        "invariant_id": edge.get("invariant_id"),
        "agent_index": edge.get("agent_index"),
    }


def _match_edge(
    gt_edge: dict[str, Any],
    node_by_id: dict[str, dict[str, Any]],
    agent_edges: Any,
    normalizer: ExpressionNormalizer,
    line_tolerance: int,
) -> dict[str, Any]:
    agents = agent_edges if isinstance(agent_edges, list) else []
    from_node = node_by_id.get(str(gt_edge.get("from_node") or ""))
    to_node = node_by_id.get(str(gt_edge.get("to_node") or ""))
    if from_node is None or to_node is None:
        return {
            "invariant_id": str(gt_edge.get("invariant_id") or ""),
            "available": False,
            "loc_hit": None,
            "exact_full_hit": None,
            "full_hit": None,
            "reason": "gt_edge_endpoint_missing",
        }
    loc_candidates = []
    exact_full_candidates = []
    full_candidates = []
    for index, agent in enumerate(agents):
        if not isinstance(agent, dict):
            continue
        from_match = _location_matches_any(from_node, agent.get("from"), line_tolerance)
        to_match = _location_matches_any(to_node, agent.get("to"), line_tolerance)
        loc_hit = bool(from_match and to_match)
        if not loc_hit:
            continue
        type_match = str(gt_edge.get("type") or "") == str(agent.get("type") or "")
        carrier_match = _match_all_operands(
            gt_edge.get("operands") or gt_edge.get("via") or [],
            agent.get("via") or [],
            normalizer,
        )
        relation_match = _match_relation(
            gt_edge.get("relation"),
            agent.get("relation"),
            normalizer,
            allow_flipped=True,
            allow_complement=True,
        ) if isinstance(gt_edge.get("relation"), dict) and isinstance(agent.get("relation"), dict) else None
        candidate = {
            "agent_index": index,
            "type_match": type_match,
            "carrier_match": carrier_match,
            "relation_match": relation_match,
        }
        loc_candidates.append(candidate)
        relation_required = isinstance(gt_edge.get("relation"), dict)
        relation_hit = (
            relation_match.get("matched") is True
            if isinstance(relation_match, dict)
            else not relation_required
        )
        if carrier_match.get("matched") and relation_hit:
            exact_full_candidates.append(candidate)
        if carrier_match.get("matched") and relation_hit:
            full_candidates.append(candidate)
    best_loc = loc_candidates[0] if loc_candidates else None
    best_type = _best_candidate(loc_candidates, "type_match")
    best_carrier = _best_carrier_candidate(loc_candidates)
    best_exact_full = exact_full_candidates[0] if exact_full_candidates else None
    best_full = full_candidates[0] if full_candidates else None
    return {
        "invariant_id": str(gt_edge.get("invariant_id") or ""),
        "available": True,
        "loc_hit": bool(loc_candidates),
        "type_hit": bool(best_type),
        "carrier_hit": bool(best_carrier),
        "exact_full_hit": bool(exact_full_candidates),
        "full_hit": bool(full_candidates),
        "best_loc": best_loc,
        "best_type": best_type,
        "best_carrier": best_carrier,
        "best_exact_full": best_exact_full,
        "best_full": best_full,
        "gt": {
            "type": gt_edge.get("type"),
            "from": _node_summary(from_node),
            "to": _node_summary(to_node),
            "operands": gt_edge.get("operands") or gt_edge.get("via") or [],
            "relation": gt_edge.get("relation"),
        },
    }


def _match_all_operands(
    gt_operands: Any,
    agent_operands: Any,
    normalizer: ExpressionNormalizer,
) -> dict[str, Any]:
    gt_items = [str(item).strip() for item in (gt_operands or []) if str(item).strip()]
    agent_items = [str(item).strip() for item in (agent_operands or []) if str(item).strip()]
    comparisons = []
    for gt_operand in gt_items:
        row = []
        for agent_operand in agent_items:
            # This includes explicit GT wrapper aliases and the conservative
            # object projection.  _match_relation intentionally continues to
            # call compare(), so wrapper aliases cannot alter relation
            # semantics.
            comparison = normalizer.compare_operand(gt_operand, agent_operand)
            row.append(comparison)
        comparisons.append(row)

    # Match each operand occurrence at most once.  The old implementation
    # independently selected the best agent operand for every GT operand, so a
    # single broad/aliased expression could satisfy multiple GT operands.  A
    # deterministic augmenting-path matching preserves the existing
    # GT-subset policy while enforcing one-to-one assignment and maximizing
    # cardinality.
    priority = ExpressionNormalizer._TIER_PRIORITY
    adjacency = []
    for rows in comparisons:
        candidates = [
            (index, row)
            for index, row in enumerate(rows)
            if row.get("matched") is True
        ]
        candidates.sort(
            key=lambda item: (
                priority.get(str(item[1].get("norm_tier")), 99),
                item[0],
            )
        )
        adjacency.append(candidates)

    agent_to_gt: dict[int, int] = {}

    def assign(gt_index: int, visited: set[int]) -> bool:
        for agent_index, _comparison in adjacency[gt_index]:
            if agent_index in visited:
                continue
            visited.add(agent_index)
            previous = agent_to_gt.get(agent_index)
            if previous is None or assign(previous, visited):
                agent_to_gt[agent_index] = gt_index
                return True
        return False

    # Constrained GT operands go first.  This makes the result deterministic
    # and avoids spending a flexible agent operand before a constrained one.
    assignment_order = sorted(
        range(len(gt_items)),
        key=lambda index: (len(adjacency[index]), index),
    )
    for gt_index in assignment_order:
        assign(gt_index, set())

    gt_to_agent = {
        gt_index: agent_index
        for agent_index, gt_index in agent_to_gt.items()
    }
    used_agent_indices = set(agent_to_gt)
    rows = []
    for gt_index, gt_operand in enumerate(gt_items):
        agent_index = gt_to_agent.get(gt_index)
        comparison = (
            comparisons[gt_index][agent_index]
            if agent_index is not None
            else None
        )
        rows.append({
            "gt_operand": gt_operand,
            "matched": comparison is not None and comparison.get("matched") is True,
            "norm_tier": comparison.get("norm_tier") if comparison else "unresolved",
            "agent_operand": (
                agent_items[agent_index]
                if agent_index is not None
                else None
            ),
            "agent_index": agent_index,
        })
    extra_agent_indices = [
        index for index in range(len(agent_items))
        if index not in used_agent_indices
    ]
    extra_agent_operands = [agent_items[index] for index in extra_agent_indices]
    matched_count = sum(row["matched"] for row in rows)
    return {
        "matched": bool(gt_items) and all(row["matched"] for row in rows),
        "matched_count": matched_count,
        "total": len(rows),
        "gt_operands": gt_items,
        "agent_operands": agent_items,
        "details": rows,
        "matching": "one_to_one",
        "used_agent_indices": sorted(used_agent_indices),
        "extra_agent_operands": extra_agent_operands,
        "extra_agent_operand_count": len(extra_agent_operands),
        "operand_recall": matched_count / len(gt_items) if gt_items else None,
        "operand_precision": (
            matched_count / len(agent_items)
            if agent_items
            else None
        ),
    }


def _match_relation(
    gt_relation: Any,
    agent_relation: Any,
    normalizer: ExpressionNormalizer,
    *,
    allow_flipped: bool,
    allow_complement: bool = True,
) -> dict[str, Any]:
    if gt_relation is None:
        return {
            "required": False,
            "matched": None,
            "reason": "gt_relation_unavailable",
        }
    if not isinstance(gt_relation, dict):
        return {"required": True, "matched": False, "reason": "gt_relation_missing"}
    if not isinstance(agent_relation, dict):
        return {"required": True, "matched": False, "reason": "agent_relation_missing"}
    gt_op = str(gt_relation.get("op") or "")
    agent_op = str(agent_relation.get("op") or "")
    direct_left = normalizer.compare(gt_relation.get("left"), agent_relation.get("left"))
    direct_right = normalizer.compare(gt_relation.get("right"), agent_relation.get("right"))
    direct_operands = bool(
        _is_hard_match(direct_left) and _is_hard_match(direct_right)
    )
    swapped_left = swapped_right = {"matched": False, "norm_tier": "unresolved"}
    swapped_operands = False
    if allow_flipped and gt_op in FLIPPED_OPS:
        swapped_left = normalizer.compare(gt_relation.get("left"), agent_relation.get("right"))
        swapped_right = normalizer.compare(gt_relation.get("right"), agent_relation.get("left"))
        swapped_operands = bool(
            _is_hard_match(swapped_left) and _is_hard_match(swapped_right)
        )
    direct_exact = bool(gt_op == agent_op and direct_operands)
    swapped_exact = bool(
        allow_flipped
        and gt_op in FLIPPED_OPS
        and FLIPPED_OPS[gt_op] == agent_op
        and swapped_operands
    )
    complement = bool(
        allow_complement
        and gt_op in COMPLEMENT_OPS
        and COMPLEMENT_OPS[gt_op] == agent_op
        and direct_operands
    )
    complement_swapped = bool(
        allow_complement
        and allow_flipped
        and gt_op in COMPLEMENT_OPS
        and gt_op in FLIPPED_OPS
        and FLIPPED_OPS[COMPLEMENT_OPS[gt_op]] == agent_op
        and swapped_operands
    )
    direct_integer_equivalent = _integer_relation_equivalent(
        gt_op,
        gt_relation.get("left"),
        gt_relation.get("right"),
        agent_op,
        agent_relation.get("left"),
        agent_relation.get("right"),
        normalizer,
    )
    flipped_integer_equivalent = bool(
        allow_flipped
        and agent_op in FLIPPED_OPS
        and _integer_relation_equivalent(
            gt_op,
            gt_relation.get("left"),
            gt_relation.get("right"),
            FLIPPED_OPS[agent_op],
            agent_relation.get("right"),
            agent_relation.get("left"),
            normalizer,
        )
    )
    direct = direct_exact or direct_integer_equivalent
    swapped = swapped_exact or flipped_integer_equivalent
    mode = (
        "direct"
        if direct_exact
        else (
            "integer_equivalent"
            if direct_integer_equivalent
            else (
                "swapped"
                if swapped_exact
                else (
                    "integer_equivalent_flipped"
                    if flipped_integer_equivalent
                    else (
                        "complement"
                        if complement
                        else ("complement_swapped" if complement_swapped else "miss")
                    )
                )
            )
        )
    )
    operand_matched = bool(
        direct_operands
        or (allow_flipped and swapped_operands)
        or direct_integer_equivalent
        or flipped_integer_equivalent
    )
    return {
        "required": True,
        "matched": mode != "miss",
        "mode": mode,
        "match_tier": (
            "exact"
            if direct_exact or swapped_exact or complement or complement_swapped
            else ("integer_equivalent" if direct_integer_equivalent or flipped_integer_equivalent else None)
        ),
        "op_match": gt_op == agent_op,
        "operand_matched": operand_matched,
        "gt_op": gt_op,
        "agent_op": agent_op,
        "logical_op_match": mode != "miss",
        "exact": {
            "matched": direct_exact,
            "left": direct_left,
            "right": direct_right,
        },
        "direct": {
            "matched": direct,
            "left": direct_left,
            "right": direct_right,
        },
        "flipped": {
            "matched": swapped_exact,
            "left": swapped_left,
            "right": swapped_right,
        } if allow_flipped else None,
        "swapped": {
            "matched": swapped,
            "left": swapped_left,
            "right": swapped_right,
        } if allow_flipped else None,
        "complement": {
            "matched": complement,
            "left": direct_left,
            "right": direct_right,
        } if allow_complement else None,
        "complement_swapped": {
            "matched": complement_swapped,
            "left": swapped_left,
            "right": swapped_right,
        } if allow_complement and allow_flipped else None,
    }


_INTEGER_LITERAL_RE = re.compile(
    r"^[+-]?(?:(?:0[xX][0-9A-Fa-f]+)|(?:[0-9]+))[uUlL]*$"
)


def _integer_literal(value: Any) -> int | None:
    """Parse only unambiguous integer and character literals."""
    text = str(value or "").strip()
    if not text:
        return None
    text = ExpressionNormalizer._strip_outer_parens(text)
    if _INTEGER_LITERAL_RE.fullmatch(text):
        body = re.sub(r"[uUlL]+$", "", text)
        try:
            unsigned_body = body.lstrip("+-")
            base = 16 if unsigned_body.lower().startswith("0x") else 10
            return int(body, base)
        except ValueError:
            return None
    if len(text) >= 3 and text.startswith("'") and text.endswith("'"):
        try:
            literal = ast.literal_eval(text)
        except (SyntaxError, ValueError):
            return None
        if isinstance(literal, str) and len(literal) == 1:
            return ord(literal)
    return None


def _integer_relation_equivalent(
    gt_op: str,
    gt_left: Any,
    gt_right: Any,
    agent_op: str,
    agent_left: Any,
    agent_right: Any,
    normalizer: ExpressionNormalizer,
) -> bool:
    """Match conservative integer-boundary and literal-equivalent relations."""
    if gt_op not in OPS or agent_op not in OPS:
        return False

    # Normalize constant-on-the-left comparisons into variable-on-the-left.
    gt_left_value = _integer_literal(gt_left)
    gt_right_value = _integer_literal(gt_right)
    if gt_left_value is not None and gt_right_value is None and gt_op in FLIPPED_OPS:
        gt_op, gt_left, gt_right = FLIPPED_OPS[gt_op], gt_right, gt_left
        gt_left_value, gt_right_value = gt_right_value, gt_left_value
    agent_left_value = _integer_literal(agent_left)
    agent_right_value = _integer_literal(agent_right)
    if agent_left_value is not None and agent_right_value is None and agent_op in FLIPPED_OPS:
        agent_op, agent_left, agent_right = FLIPPED_OPS[agent_op], agent_right, agent_left
        agent_left_value, agent_right_value = agent_right_value, agent_left_value

    # Preserve complete expression semantics for the non-constant operand.
    if not _is_hard_match(normalizer.compare(gt_left, agent_left)):
        return False
    if gt_right_value is None or agent_right_value is None:
        return False

    # Equivalent literal encodings, e.g. x == 0 and x == '\\0'.
    if gt_op == agent_op and gt_right_value == agent_right_value:
        return True

    # Integer boundary equivalences.  These are valid only for integer
    # thresholds and do not attempt general algebraic or overflow reasoning.
    delta = {
        ("gt", "ge"): 1,
        ("ge", "gt"): -1,
        ("lt", "le"): -1,
        ("le", "lt"): 1,
    }.get((gt_op, agent_op))
    return delta is not None and agent_right_value == gt_right_value + delta


def _is_hard_match(row: dict[str, Any]) -> bool:
    return bool(row.get("matched"))


def _best_match(rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    matched = [
        row for row in rows
        if row.get("matched")
    ]
    if not matched:
        return None
    priority = ExpressionNormalizer._TIER_PRIORITY
    return min(matched, key=lambda row: priority.get(str(row.get("norm_tier")), 99))


def _best_candidate(rows: list[dict[str, Any]], key: str) -> dict[str, Any] | None:
    for row in rows:
        if row.get(key) is True:
            return row
    return None


def _best_carrier_candidate(rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    matched = [
        row for row in rows
        if isinstance(row.get("carrier_match"), dict)
        and row["carrier_match"].get("matched") is True
    ]
    if not matched:
        return None
    priority = ExpressionNormalizer._TIER_PRIORITY

    def rank(row: dict[str, Any]) -> int:
        details = row.get("carrier_match", {}).get("details") or []
        tiers = [str(item.get("norm_tier")) for item in details if item.get("matched")]
        if not tiers:
            return 99
        return min(priority.get(tier, 99) for tier in tiers)

    return min(matched, key=rank)


def _node_summary(node: dict[str, Any]) -> dict[str, Any]:
    return {
        "invariant_id": node.get("invariant_id"),
        "role": node.get("role"),
        "file": node.get("file"),
        "function": node.get("function"),
        "line": node.get("line"),
        "operands": node.get("operands") or [],
        "relation": node.get("relation"),
    }


def _point_summary(point: dict[str, Any]) -> dict[str, Any]:
    return {
        "file": point.get("file"),
        "function": point.get("function"),
        "line": point.get("line"),
        "operands": point.get("operands") or [],
        "relation": point.get("relation"),
    }


def _norm_counts(items: list[dict[str, Any]]) -> dict[str, int]:
    counts = {
        "exact": 0,
        "structural": 0,
        "alias": 0,
        "wrapper_alias": 0,
        "constant": 0,
        "object": 0,
        "unresolved": 0,
    }

    def add_tier(value: Any) -> None:
        if isinstance(value, dict):
            tier = value.get("norm_tier")
            if tier in counts:
                counts[tier] += 1
            for nested in value.values():
                add_tier(nested)
        elif isinstance(value, list):
            for nested in value:
                add_tier(nested)

    for item in items:
        add_tier(item)
    return counts


def _norm_counts_for_matched_locations(
    points: list[dict[str, Any]],
    edges: list[dict[str, Any]],
) -> dict[str, int]:
    items: list[dict[str, Any]] = []
    for point in points:
        if point.get("location_match") is True:
            operand_match = point.get("operand_match")
            relation_match = point.get("relation_match")
            if isinstance(operand_match, dict):
                items.append(operand_match)
            if isinstance(relation_match, dict):
                items.append(relation_match)
    for edge in edges:
        if edge.get("loc_hit") is True:
            best_loc = edge.get("best_loc")
            if isinstance(best_loc, dict):
                items.append(best_loc)
    return _norm_counts(items)
