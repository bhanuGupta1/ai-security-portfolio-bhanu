# AI + Security + AI Security Portfolio — Bhanu Gupta

Built during my Bachelor of IT at Otago Polytechnic Auckland. Three deliberate pillars:

**AI** — understanding how models are built, trained, and deployed. You can't secure what you don't understand.

**Security** — web attack surface, detection engineering, penetration testing fundamentals. The foundation that makes me hireable at entry level in NZ.

**AI Security** — prompt injection, adversarial ML, LLM red teaming, OWASP LLM Top 10. The intersection most candidates don't have.

Targeting Security Engineer and AppSec roles in New Zealand. Long-term target: AI Security Engineer / AI Red Teamer.

---

## AI Security Projects

### 1. Prompt Injection Defense Framework
Python toolkit detecting and defending against prompt injection attacks on LLMs. 50+ attack patterns across 7 categories. Rule-based detection with compound risk scoring (0–100). Input sanitization pipeline. Structured JSON logging with alert thresholds. Mapped to OWASP LLM Top 10 (LLM01).

- **Patterns:** Direct override, persona injection, delimiter attacks, encoded attacks, indirect injection, context manipulation, jailbreak templates
- **Detection:** Compound risk scoring — SAFE / SUSPICIOUS / HIGH_RISK / CRITICAL
- **CLI:** `scan`, `scan-file`, `stats` commands with `--sanitize`, `--json`, `--min-severity` flags
- **Tests:** 70+ tests, 0 false positives on clean inputs

**Folder:** [`ai-security/prompt-injection-defense/`](./ai-security/prompt-injection-defense)

---

## Security Testing *(In Progress)*

**HackTheBox** — working through machines, web app and auth-focused. Writeups in progress.

**PortSwigger Web Security Academy** — SQL injection, XSS, authentication, access control, SSRF labs.

**Crucible by Dreadnode** — AI security CTF challenges: prompt injection, model extraction, adversarial inputs.

---

## Certifications *(In Progress)*

Working through a deliberate stack across three pillars:

**18 requests, 47 assertions** across 5 categories:

| Category | Requests | What's Tested |
|----------|----------|---------------|
| Pre-Auth Checks | 2 | Unauthenticated access: no token (401), fake token (401) |
| Auth | 3 | Valid login (token stored), invalid creds, empty body |
| Users | 4 | List, get by ID, invalid ID (404), pagination |
| Products (CRUD) | 8 | GET, POST, PUT, DELETE, search, sort, schema validation |
| Authenticated Access | 1 | Chained auth: login token reused on /auth/me |

Chained auth flows, full CRUD coverage, schema validation, negative testing, Newman CI pipeline.

**Folder:** [`api/`](./api)

---

### Security Regression Automation — Cypress (JavaScript)

Automated security regression framework validating authentication controls, session management, and data integrity across Sauce Demo's critical security boundaries.

**24 test cases** across 5 spec files — valid login, locked user detection, invalid credential handling, session state persistence, cart data integrity, checkout flow validation.

Page Object Model, custom commands, data-driven fixtures, screenshot on failure, GitHub Actions CI/CD.

**Folder:** [`automation/cypress-framework/`](./automation/cypress-framework)

---

### Cross-Browser Security Validation — Playwright (TypeScript)

Multi-browser security validation framework. Same application, different stack. Proves the security test coverage isn't tool-dependent.

**29 test cases** — Chromium, Firefox, WebKit. Auth flow verification, session management, direct-access protection, checkout data integrity. Trace viewer for failure analysis.

**Folder:** [`automation/playwright-framework/`](./automation/playwright-framework)

---

## How to Run Tests

### Cypress
```bash
cd automation/cypress-framework
npm install
npm test                    # headless
npm run cy:open             # interactive
```

### Playwright
```bash
cd automation/playwright-framework
npm install
npx playwright install
npm test                    # all browsers
npm run test:chromium       # chromium only
npm run report              # HTML report
```

---

## Certifications

Working through a deliberate certification stack across CompTIA, ISTQB, HackTheBox, and Anthropic. Full tracker in `certifications/README.md` *(coming soon)*.

Target certs: CompTIA Network+ → Security+ → SecAI+, ISTQB CTFL → CT-AI, HTB CJCA → CWES → AI Red Teamer, Claude Certified Architect, CAISP.

---

## Tools & Technologies

Security: Python, OWASP LLM Top 10, MITRE ATLAS, prompt injection patterns, adversarial ML, HackTheBox, PortSwigger Web Security Academy

Testing & Automation: Cypress 15.x (JavaScript), Playwright (TypeScript), Postman, Newman, Page Object Model, data-driven fixtures

AI/ML: Claude API, Anthropic MCP, LangChain *(learning)*, PyTorch *(learning)*

CI/CD: GitHub Actions, headless test runs, Newman HTML reports

---

## About

Bhanu Gupta — final-year Bachelor of IT, Otago Polytechnic Auckland. Pursuing a Master's in Cybersecurity after graduation (Dec 2026). Building toward Security Engineering roles with AI security specialization. Target market: New Zealand (priority), Australia.

Security engineering is where I'm entering. AI security is where I'm heading. The two don't conflict — they compound.

- **GitHub:** [github.com/bhanuGupta1](https://github.com/bhanuGupta1)
- **Email:** bhanugupta2001@gmail.com
