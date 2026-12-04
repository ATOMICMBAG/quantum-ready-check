import re

import pytest

from quantum_ready_check import i18n
from quantum_ready_check.i18n import DE, EN, detect_lang, placeholders, reason_text, t, t_list


def test_both_languages_have_the_same_keys():
    assert set(EN) == set(DE)


def test_placeholders_are_the_same_in_both_languages():
    for key in EN:
        assert placeholders(EN[key]) == placeholders(DE[key]), key


def test_no_text_is_empty_or_a_copy_of_its_key():
    for table in (EN, DE):
        for key, text in table.items():
            assert text.strip() and text != key


def test_numbered_steps_are_complete_in_both_languages():
    for lang in ("en", "de"):
        table = i18n.MESSAGES[lang]
        prefixes = {re.sub(r"\.\d+$", "", k) for k in table if re.search(r"\.\d+$", k)}
        for prefix in prefixes:
            numbers = sorted(int(k.rsplit(".", 1)[1]) for k in table if k.startswith(prefix + ".") and re.search(r"\.\d+$", k))
            assert numbers == list(range(1, len(numbers) + 1)), prefix


def test_wording_rules_never_claim_safety():
    """Never write "quantum-safe" or "secure" (and no German equivalents)."""
    banned = [r"quantum[- ]safe", r"\bsecure\b", r"\bsafe\b", r"quantensicher", r"\bsicher\b", r"\bsichere?[nmrs]?\b", r"future[- ]proof", r"unhackable"]
    for lang, table in i18n.MESSAGES.items():
        for key, text in table.items():
            for pattern in banned:
                assert not re.search(pattern, text, re.I), (lang, key, pattern)


def test_the_required_sentences_exist():
    assert "This test shows what the server offers to this client. It does not test for weaknesses, and it does not check signatures or certificates." == EN["footer.disclaimer"]
    assert "Only test servers you own or have permission to test." == EN["notice.permission"]
    assert "Many servers do not support this yet. This is common and not an emergency." in EN["means.tls.not_supported"]
    assert "does not log in, does not send passwords, does not change anything, and does not scan ports" in EN["help.safety"]
    assert "ML-KEM" in EN["footer.why_hybrid"] and "X25519" in EN["footer.why_hybrid"]


def test_no_claim_about_cloudflare_2027():
    for table in (EN, DE):
        assert not any("2027" in v for v in table.values())


def test_glossary_entries_have_two_sentences_at_most_three():
    for key in ("hybrid", "key_exchange", "x25519", "mlkem", "hndl", "signatures"):
        sentences = [s for s in re.split(r"(?<=[.!?])\s+", EN["explain." + key]) if s]
        assert 2 <= len(sentences) <= 3, key


def test_english_sentences_are_short():
    for key, text in EN.items():
        if key.startswith(("help.exit_codes",)):
            continue
        for sentence in re.split(r"(?<=[.!?])\s+", text):
            assert len(sentence.split()) <= 45, (key, sentence)


@pytest.mark.parametrize(
    "env,lang",
    [({"LANG": "de_DE.UTF-8"}, "de"), ({"LANG": "de"}, "de"), ({"LANG": "DE_AT"}, "de"), ({"LANG": "en_US.UTF-8"}, "en"), ({"LANG": ""}, "en"), ({}, "en"), ({"LANG": "C"}, "en")],
)
def test_detect_lang(env, lang):
    assert detect_lang(env) == lang


def test_t_fills_placeholders_and_survives_missing_ones():
    assert t("en", "found.tls.unreachable", port=443, reason="x") == "We could not connect to port 443 (x)."
    assert "{port}" in t("en", "found.tls.unreachable")  # missing value: text is returned, no crash
    assert t("xx", "badge.ok") == "OK"  # unknown language falls back to English
    assert t("en", "no.such.key") == "no.such.key"


def test_t_list_and_reason_text():
    assert len(t_list("en", "do.tls.not_supported")) == 5
    assert t_list("en", "no.such.prefix") == []
    assert reason_text("en", "timeout") == "no answer in time"
    assert reason_text("de", "nonsense") == DE["reason.unknown"]
    assert reason_text("en", None) == EN["reason.unknown"]
