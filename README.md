# AI + Security + AI Security Portfolio — Bhanu Gupta

Portfolio built during my Bachelor of IT at Otago Polytechnic, Auckland. Three deliberate pillars:

**Pillar 1 — AI:** ML fundamentals, model pipelines, Claude API, RAG architecture, LangChain. Understanding how AI systems are built is the prerequisite for knowing how to break and defend them.

**Pillar 2 — Security:** Network+, Security+, web attack surface, SIEM, detection engineering, HackTheBox, PortSwigger. The broad security foundation that makes me hireable at entry level in NZ right now.

**Pillar 3 — AI Security:** Prompt injection defense, LLM red teaming, adversarial ML, OWASP LLM Top 10, MITRE ATLAS. The intersection most candidates don't have — and the long-term target role.

Entry-level target: Junior Security Analyst / Junior AppSec Engineer (NZ priority, AU backup).
Long-term target: AI Security Engineer / AI Red Teamer.

QA automation foundations are reframed as security testing evidence — adversarial edge-case thinking, auth flow analysis, systematic coverage, CI/CD automation. The same skills that make a good test engineer make a good security engineer.

---

## AI Security Projects *(In Progress)*

### 1. Prompt Injection Defense Framework
Python toolkit detecting and defending against prompt injection attacks on LLMs. 50+ attack patterns catalogued (direct, indirect, jailbreaks). Rule-based + embedding similarity detection. Input sanitization layer. Mapped to OWASP LLM Top 10 (LLM01).

*Building now.*

### 2. LLM Red Team Toolkit
Automated red teaming tool that probes LLMs for vulnerabilities — prompt injection, data leakage, jailbreak patterns, output manipulation. Scoring system, PDF/Markdown report generation, evidence collection.

*Planned: after Project 1.*

### 3. Secure RAG Pipeline
Retrieval-Augmented Generation system with security hardening at every layer. Document-level access control, query sanitization, data poisoning detection, PII filtering, audit logging.

*Planned: during Master's.*

### 4. Adversarial ML Attack Detection
FGSM and PGD attacks on a trained image classifier. Defense comparisons (adversarial training, input preprocessing). Full writeup with math explanations.

*Planned: during Master's.*

### 5. AI Security Audit Framework
Reusable audit checklist and automated scanning toolkit mapped to OWASP LLM Top 10 and MITRE ATLAS. Risk scoring matrix, professional report template, remediation database.

*Planned: after Project 2.*

---

## Security Testing *(In Progress)*

**HackTheBox writeups** — working through machines, starting with Easy (web app and auth-focused), progressing to Medium.

**OWASP Juice Shop lab** — 3-star+ challenges documented as a professional vulnerability assessment report, mapped to OWASP Top 10 and CWE IDs.

**PortSwigger Web Security Academy** — SQL injection, XSS, authentication, access control, SSRF labs.

---

## QA Foundations *(Completed — Reframed for Security)*

These sections demonstrate the systematic, adversarial thinking that feeds directly into security engineering work.

### Manual Security Testing — SEEK NZ

Security-focused exploratory testing of SEEK New Zealand as a guest user. Evaluated authentication gating, access control boundaries, authorization bypass attempts, and session management behavior.

14 executed test cases, 6 bug reports (severity/impact/evidence), Risk Matrix, RTM, Accessibility Checks, Test Summary Report.

**Folder:** [`manual/`](./manual)

---

### API Security Testing — DummyJSON (Postman + Newman)

API security test suite covering authentication bypass vectors, JWT token security, unauthorized access attempts, and data validation against the DummyJSON REST API.

**18 requests, 47 assertions** across 5 categories:

| Category | Requests | What's Tested |
|----------|----------|---------------|
| Pre-Auth Checks | 2 | Unauthenticated access: no token (401), fake token (401) |
| Auth | 3 | Valid login (token stored), invalid creds, empty body |
| Users | 4 | List, get by ID, invalid ID (404), pagination |
---

### 4. Automation — Playwright E2E Framework (TypeScript)

Same app (Sauce Demo), different framework. Built with Playwright + TypeScript to demonstrate tool flexibility and compare approaches. Multi-browser testing (Chromium, Firefox, WebKit), auto-wait, trace viewer.

**29 test cases** across 5 spec files:

| Spec | Tests | Coverage |
|------|-------|----------|
| `login.spec.ts` | 7 | Valid login, locked user, invalid creds, empty fields, error dismissal |
| `inventory.spec.ts` | 4 | Product count, names/prices, logout, direct access protection |
| `cart.spec.ts` | 7 | Add/remove items, cart verification, continue shopping |
| `checkout.spec.ts` | 7 | Happy path, missing fields, cancel, total verification, post-purchase |
| `sorting.spec.ts` | 4 | Name A-Z/Z-A, price low-high/high-low |

**Framework features:**

- Page Object Model — `LoginPage`, `InventoryPage`, `CartPage`, `CheckoutPage` (TypeScript)
- Data-driven fixtures — 7 user types, full product data, checkout data
- Multi-browser — Chromium, Firefox, WebKit
- Screenshot on failure, trace on retry
- GitHub Actions CI/CD pipeline

**Folder:** [`automation/playwright-framework/`](./automation/playwright-framework)

---

## How to Run Tests

### Cypress
```bash
cd automation/cypress-framework
npm install
npm test                    # headless
npm run cy:open             # interactive UI
```

### Playwright
```bash
cd automation/playwright-framework
npm install
npx playwright install      # download browsers
npm test                    # all browsers
npm run test:chromium       # chromium only
npm run test:headed         # see the browser
npm run report              # view HTML report
```

---

## Tools & Technologies

- **Manual Testing** — SEEK (NZ), structured test design, risk-based testing
- **API Testing** — Postman, Newman CLI, htmlextra reporter, CRUD testing, chained auth flows
- **Automation** — Cypress 15.x, JavaScript, Page Object Model
- **CI/CD** — GitHub Actions
- **Version Control** — Git, GitHub

---

## About Me

I'm Bhanu Gupta, a final-year Bachelor of IT student at Otago Polytechnic International Campus, New Zealand. I'm building this portfolio to demonstrate practical QA and IT skills through hands-on projects, not just theory.

This portfolio is a work in progress — more sections covering Playwright, Selenium, networking, Linux, and security testing are planned.

- **GitHub:** [github.com/bhanuGupta1](https://github.com/bhanuGupta1)
- **Email:** bhanugupta2001@gmail.com
