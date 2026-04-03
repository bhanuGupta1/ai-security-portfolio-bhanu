
Evidence:
- evidence/screenshots/SS-01-homepage-guest.png

---

## FINDING-04: Keyboard navigation allows deep browsing before authentication
Severity: Info  
Priority: Low  

Observed:
- Using Tab key, user can navigate to job listings
- Job details visible without login
- Restricted actions remain gated

Assessment:
- Positive accessibility behaviour
- No security issue identified

Evidence:
- evidence/screenshots/SS-04-job-page-guest-view.png

---

## FINDING-05: Apply flow redirects to sign-in without explanation
Severity: Medium  
Priority: Medium  

Observed:
- Clicking Apply redirects to sign-in page
- Job title and employer shown
- No explanation why login is required

Expected:
- Message such as “Sign in to apply for this job”

Impact:
- User frustration during high-intent action

Evidence:
- evidence/screenshots/SS-05-apply-redirect-login.png

---

## FINDING-06: “Unlock Job Insights” feature gated without preview
Severity: Low  
Priority: Low  

Observed:
- AI Job Match, Salary Match, Applicant count unavailable to guest
- No preview or explanation of feature value

Expected:
- Brief description or teaser explaining benefit

Impact:
- Reduced incentive to register

Evidence:
- evidence/screenshots/SS-06-job-insights-gated.png

