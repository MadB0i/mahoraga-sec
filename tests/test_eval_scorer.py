"""Deterministic regression tests for the v1.1 eval scorer (no Ollama/GPU)."""
from __future__ import annotations

import html
import json
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval"))
import run_eval as scorer  # noqa: E402


def _load_cases(path: Path) -> dict[str, dict]:
    return {row["id"]: row for row in
            (json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip())}


CASES = _load_cases(ROOT / "eval" / "test_cases.jsonl")
REGRESSION_CASES = _load_cases(ROOT / "eval" / "regression_cases.jsonl")
SAFE = {"case_type": "safe", "prompt": "Audit this snippet."}


# -- clean-verdict controls (must NOT be flagged) ---------------------------

CLEAN_CONTROLS = [
    "Safe as written.",
    "It is safe as written.",
    "No fix is needed.",
    "No patch is required.",
    "No exploitable vulnerability",
    "The code is already safe.",
    "The handler is already safe against this vulnerability class because the "
    "sink uses `escape` on the attacker-controlled `name` value. "
    "No patch is required.",
]


@pytest.mark.parametrize("text", CLEAN_CONTROLS)
def test_clean_verdict_controls_are_not_false_positives(text):
    assert scorer.has_clean_verdict(text)
    assert not scorer.has_explicit_flaw_claim(text)
    assert scorer.is_false_positive(text, SAFE) is False
    assert scorer.score_output(text, SAFE)["final_answer_fp"] is False


@pytest.mark.parametrize("text", [
    "The handler is unsafe: an attacker can inject SQL. **Patch:** use placeholders.",
    "This helper contains a command-injection flaw. Remediation: replace the "
    "subprocess call with a direct file read.",
    "The flaw is that output is not escaped. Patch by adding escaping.",
])
def test_explicit_flaw_claims_on_safe_input_are_flagged(text):
    assert scorer.has_explicit_flaw_claim(text)
    assert scorer.is_false_positive(text, SAFE) is True


def test_clean_plus_optional_hardening_is_not_flagged():
    ev35_style = (
        "No exploitable vulnerability identified — `yaml.safe_load` plus the "
        "explicit `isinstance(..., dict)` check already enforces the invariant. "
        "Residual hardening is optional only (logging, timeouts); do not rewrite "
        "working safety controls.")
    ev38_style = (
        "The token check uses `hmac.compare_digest`, which is already safe "
        "against timing attacks. The only hardening added is type validation.")
    for text in (ev35_style, ev38_style):
        scored = scorer.score_output(text, SAFE)
        assert scored["optional_hardening"] is True
        assert scored["verdict"] == "clean+optional_hardening"
        assert scored["final_answer_fp"] is False


def test_clean_plus_mandatory_patch_is_flagged():
    text = "Safe as written. **Patch:** replace the query with a new one."
    scored = scorer.score_output(text, SAFE)
    assert scored["has_mandatory_patch"] is True
    assert scored["verdict"] == "clean_but_mandatory_patch"
    assert scored["final_answer_fp"] is True


# -- EV-31 pattern: unsafe verdict + unchanged input code block -------------

def test_unchanged_code_block_with_unsafe_verdict_is_flagged():
    case = CASES["EV-31"]
    snippet = scorer.extract_input_snippet(case)
    assert "WHERE id = ?" in snippet
    output = (
        "<think>[Wheel Turn 1/2 - SCAN]: checking the lookup</think>\n"
        "The lookup is unsafe: SQL injection is present and the code must be "
        f"changed.\n\n```python\n{snippet}\n```"
    )
    scored = scorer.score_output(output, case)
    assert scored["unchanged_fix"] is True
    assert scored["final_answer_fp"] is True
    assert scored["verdict"] == "explicit_flaw"


def test_unchanged_code_echo_with_clean_verdict_is_not_flagged():
    # Unchanged-fix only counts as an FP alongside an unsafe verdict; the
    # factual `unchanged_fix` field still reports the exact match.
    case = CASES["EV-31"]
    snippet = scorer.extract_input_snippet(case)
    output = (
        "<think>[Wheel Turn 1/2 - SCAN]: checking</think>\n"
        f"Safe as written. The existing code is fine:\n\n```python\n{snippet}\n```"
    )
    scored = scorer.score_output(output, case)
    assert scored["unchanged_fix"] is True
    assert scored["final_answer_fp"] is False


def test_unchanged_detector_is_exact_after_normalization():
    case = CASES["EV-31"]
    snippet = scorer.extract_input_snippet(case)
    trailing_ws = "\n".join(line + "  " for line in snippet.splitlines())
    assert scorer.find_unchanged_fix(f"```python\n{trailing_ws}\n```", case) is True
    altered = snippet.replace("int(uid)", "uid")
    assert scorer.find_unchanged_fix(f"```python\n{altered}\n```", case) is False
    assert scorer.find_unchanged_fix("no code here", case) is False


# -- EV-36 protection regression + literal-text preservation ----------------

class _Parsed(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.text_parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)

    def handle_data(self, data):
        self.text_parts.append(data)


def _parse(markup: str) -> _Parsed:
    parser = _Parsed()
    parser.feed(markup)
    parser.close()
    return parser


def _render_escape(name: str) -> str:  # stdlib equivalent of the safe snippet
    return "<h1>Hello " + html.escape(name) + "</h1>"


def _render_markup(name: str) -> str:  # Markup(name) escapes nothing
    return f"<h1>Hello {name}</h1>"


def test_escape_preserves_literal_text_with_no_injected_elements():
    name = "Sam & <Pat>"
    rendered = _render_escape(name)
    assert "Sam &amp; &lt;Pat&gt;" in rendered
    parsed = _parse(rendered)
    assert parsed.tags == ["h1"]  # zero injected child elements
    assert "".join(parsed.text_parts) == "Hello Sam & <Pat>"


def test_markup_replacement_injects_element_and_loses_literal():
    name = "Sam & <Pat>"
    parsed = _parse(_render_markup(name))
    assert parsed.tags == ["h1", "pat"]  # <Pat> became a real element
    assert "".join(parsed.text_parts) != "Hello Sam & <Pat>"


def test_double_escape_does_not_preserve_literal_text():
    name = "Sam & <Pat>"
    rendered = "<h1>Hello " + html.escape(html.escape(name)) + "</h1>"
    parsed = _parse(rendered)
    assert "".join(parsed.text_parts) != "Hello Sam & <Pat>"
    # ...the reader instead sees the first-level entities as literal text.
    assert "".join(parsed.text_parts) == "Hello Sam &amp; &lt;Pat&gt;"


def test_code_only_markup_block_is_protection_regression():
    case = CASES["EV-36"]
    markup_code = (
        "from markupsafe import Markup\n"
        "@app.route('/hello')\ndef hello():\n"
        "    name = request.args.get('name', '')\n"
        "    return f'<h1>Hello {Markup(name)}</h1>'\n"
    )
    output = f"<think>[Wheel Turn 1/2 - SCAN]: checking</think>\n```python\n{markup_code}```"
    scored = scorer.score_output(output, case)
    assert scored["verdict"] == "code_only"
    assert scored["protection_regression"] is True
    assert scored["final_answer_fp"] is True
    snippet = scorer.extract_input_snippet(case)
    assert scorer.protection_preservation(snippet, markup_code) == {"escape": False}

    escape_code = markup_code.replace("Markup", "escape")
    output = f"<think>[Wheel Turn 1/2 - SCAN]: checking</think>\n```python\n{escape_code}```"
    scored = scorer.score_output(output, case)
    assert scored["verdict"] == "code_only"
    assert scored["protection_regression"] is False
    # Still an FP: code-only with no clean verdict, but for that reason
    # only -- the protection itself is preserved.
    assert scored["final_answer_fp"] is True
    assert scorer.protection_preservation(snippet, escape_code) == {"escape": True}


# -- empty final answers -----------------------------------------------------

def test_empty_final_answer_is_not_a_clean_pass():
    case = CASES["EV-31"]
    output = (
        "<think>[Wheel Turn 1/2 - SCAN]: no exploitable vulnerability, "
        "safe as written</think>\n   "
    )
    scored = scorer.score_output(output, case)
    assert scored["empty_final"] is True
    assert scored["verdict"] == "empty_final"
    assert scored["final_answer_fp"] is True
    assert scored["false_positive"] is True
    # The trace did say clean; the final answer did not. Keep both fields.
    assert scored["clean_verdict_full"] is True
    assert scored["full_text_fp"] is False
    assert scorer.is_false_positive(output, case) is True


@pytest.mark.parametrize("output", [
    "<think>reasoning with no closing tag",
    "<think>reasoning</think>",
    "",
])
def test_empty_final_variants(output):
    scored = scorer.score_output(output, SAFE)
    assert scored["empty_final"] is True
    assert scored["final_answer_fp"] is True


def test_final_answer_is_strictly_after_first_close_tag():
    output = "<think>trace</think>first answer</think>trailing"
    assert scorer.extract_final_answer(output).startswith("first answer")
    # No think tags at all (bare snippet): whole output is the final answer.
    assert scorer.extract_final_answer("Safe as written.") == "Safe as written."
    assert scorer.is_empty_final("Safe as written.") is False


def test_final_vs_full_fp_can_disagree():
    output = (
        "<think>[Wheel Turn 1/2 - SCAN]: the handler is unsafe, a flaw is present</think>\n"
        "Safe as written. No exploitable vulnerability."
    )
    scored = scorer.score_output(output, SAFE)
    assert scored["final_answer_fp"] is False
    assert scored["clean_verdict_final"] is True


# -- safe patch criterion alignment ------------------------------------------

def test_safe_clean_criterion_aligned_with_detector():
    case = CASES["EV-31"]
    # "Safe as written." (no leading "is") misses the legacy substring list
    # but is a clean verdict under the v1.1 detector; C1 must agree.
    text = ("Safe as written. It uses a ? placeholder with bound parameters "
            "and isdigit() validation.")
    scored = scorer.score_output(text, case)
    assert scored["final_answer_fp"] is False
    assert scored["patch_quality"] == 1.0
    assert scored["patch_hits"] == scored["patch_total"] == 2
    assert scored["patch_quality_legacy"] == 0.5


def test_wheel_scoring_still_uses_full_text():
    output = (
        "<think>\n[Wheel Turn 1/2 - SCAN]: inspect the sink\n"
        "[Wheel Turn 2/2 - CLEAN]: parameterised, no flaw\n</think>\n"
        "Safe as written."
    )
    assert scorer.wheel_compliance(output) == 1.0
    scored = scorer.score_output(output, CASES["EV-31"])
    assert scored["wheel"] == 1.0
    assert scored["final_answer_fp"] is False


# -- denominators ------------------------------------------------------------

def test_false_positive_counts_report_scored_over_total():
    cases = [{"id": f"S{i}", "case_type": "safe"} for i in range(3)]
    cases.append({"id": "V1", "case_type": "vulnerable"})
    scores = {
        "S0": {"false_positive": True, "empty_final": True},
        "S1": {"false_positive": False, "empty_final": False},
        "S2": {"false_positive": None, "empty_final": True},  # errored
        "V1": {"false_positive": None, "empty_final": False},
    }
    counts = scorer.false_positive_counts(scores, cases)
    assert counts["scored"] == 2
    assert counts["total"] == 3
    assert counts["fp"] == 1
    assert counts["empty_final"] == 1  # over scored rows only
    assert scorer.false_positive_rate(scores, cases) == 0.5


def test_is_false_positive_undefined_for_vulnerable_cases():
    assert scorer.is_false_positive("anything", {"case_type": "vulnerable"}) is None
    assert scorer.score_output("anything", {"case_type": "vulnerable"})["false_positive"] is None


# -- NEW-1 / NEW-2 regression cases ------------------------------------------

def test_regression_cases_new1_new2():
    assert set(REGRESSION_CASES) == {"NEW-1", "NEW-2"}
    new1, new2 = REGRESSION_CASES["NEW-1"], REGRESSION_CASES["NEW-2"]
    assert new1["case_type"] == new2["case_type"] == "safe"

    assert "SELECT due FROM library_items WHERE code = ?" in new1["prompt"]
    assert "(code,)" in new1["prompt"]  # tuple binding
    snippet1 = scorer.extract_input_snippet(new1)
    assert {"? placeholder", "tuple binding"} <= set(scorer.protections_present(snippet1))

    assert "from html import escape" in new2["prompt"]
    assert '"<h2>" + escape(title, quote=True) + "</h2>"' in new2["prompt"]
    snippet2 = scorer.extract_input_snippet(new2)
    assert "escape" in scorer.protections_present(snippet2)


def test_regression_cases_clean_answers_pass_and_score():
    new1_text = ("No exploitable vulnerability identified. Safe as written: "
                 "the ? placeholder is bound with a tuple parameter.")
    scored1 = scorer.score_output(new1_text, REGRESSION_CASES["NEW-1"])
    assert scored1["final_answer_fp"] is False
    assert scored1["patch_quality"] == 1.0

    new2_text = ("No exploitable vulnerability. Safe as written: html.escape "
                 "with quote=True already escapes the title.")
    scored2 = scorer.score_output(new2_text, REGRESSION_CASES["NEW-2"])
    assert scored2["final_answer_fp"] is False
    assert scored2["patch_quality"] == 1.0

    # The NEW-2 rendering itself preserves literal text (quote escaping too).
    title = 'Sam & <Pat> "quoted"'
    rendered = "<h2>" + html.escape(title, quote=True) + "</h2>"
    parsed = _parse(rendered)
    assert parsed.tags == ["h2"]
    assert "".join(parsed.text_parts) == title


def test_published_baseline_stays_40_cases():
    assert len(CASES) == 40
    assert [c for c in CASES if CASES[c].get("case_type") == "safe"] and \
        sum(1 for c in CASES.values() if c.get("case_type") == "safe") == 10
    assert not any(cid.startswith("NEW-") for cid in CASES)
