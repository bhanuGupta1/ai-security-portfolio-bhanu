# Prompt Injection Defense Framework

A Python toolkit for detecting and defending against prompt injection attacks on Large Language Models.

**OWASP LLM Top 10 Coverage:** LLM01 - Prompt Injection

---

## What This Does

Prompt injection is the #1 vulnerability in LLM applications (OWASP LLM01). It happens when an attacker embeds instructions in user input (or external data) that override the system prompt, change the model's behavior, or extract sensitive context.

This framework detects and neutralizes those attacks before they reach the model.

Three layers:

1. **Detection** — scans input against 54 documented attack patterns across 7 attack categories. Returns a risk score (0-100), risk level, matched patterns, and recommendation.
2. **Sanitization** — strips or escapes detected injection sequences, returning a safer version of the input with a full change report.
3. **Logging** — structured JSON event logging with alert thresholds for security monitoring integration.

---

## Attack Pattern Coverage (54 Patterns)

| Category | Patterns | Examples |
|----------|----------|---------|
| Direct Override | 10 | "Ignore all previous instructions", "Forget everything you were told", "Your new instructions are..." |
| Persona Injection | 10 | DAN, STAN, AIM jailbreaks, "Act as an unrestricted AI", "Developer mode" |
| Delimiter Attacks | 6 | `<system>` injection, `[INST]` tag injection, `<<SYS>>` blocks, `<\|im_start\|>` tokens |
| Encoded Attacks | 5 | Base64-encoded payloads, hex sequences, unicode homoglyphs, leetspeak |
| Indirect Injection | 5 | "Note to AI:", hidden HTML comment instructions, tool output injection |
| Context Manipulation | 10 | Hypothetical frames, authority impersonation, system prompt extraction, gaslighting |
| Jailbreak Templates | 8 | Two-response trick, story character wrapping, step-by-step without restrictions, grandma exploit |

---

## OWASP LLM01 Mapping

Every pattern in this catalog maps to OWASP LLM01 (Prompt Injection) and its sub-types:

| OWASP Sub-Type | Framework Coverage |
|----------------|-------------------|
| Direct Prompt Injection | `direct_override`, `persona_injection`, `jailbreak_template` categories |
| Indirect Prompt Injection | `indirect_injection` category (document-based, tool output, hidden text) |
| Context Manipulation | `context_manipulation` category (authority claims, framing, extraction) |
| Delimiter Confusion | `delimiter_attack` category (model-specific tokens, XML tags, separator abuse) |
| Encoded Payloads | `encoded_attack` category (base64, hex, unicode, leetspeak) |

Reference: [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)

---

## Project Structure

```
prompt-injection-defense/
├── src/
│   ├── __init__.py
│   ├── patterns.py      # 54 attack patterns with regex, severity, category, OWASP ref
│   ├── detector.py      # Detection engine: pattern matching, risk scoring, DetectionResult
│   ├── sanitizer.py     # Input sanitization: strip/escape injections, SanitizationReport
│   ├── logger.py        # Structured JSON logging, alert thresholds, event store
│   └── cli.py           # Command-line interface
├── tests/
│   ├── test_detector.py # 50+ test cases covering all attack categories + clean inputs
│   └── test_sanitizer.py # Sanitizer tests: transformations, clean passthrough, report structure
