
> These test cases were added after observing that job pages
> can be accessed via keyboard navigation (Tab),
> while actions and insights remain gated by authentication.

---

## TC-08: Access job listing via keyboard navigation
Steps:
1. Use Tab key to navigate navigation elements
2. Reach and open a job listing

Expected:
- Job listing page opens successfully
- No authentication bypass occurs

---

## TC-09: Verify job details visibility as guest
Steps:
1. Open a job listing without logging in

Expected:
- Job title visible
- Company name visible
- Location visible
- Job description readable

---

## TC-10: Verify restricted sections on job page
Steps:
1. Scroll job listing page
2. Observe “Unlock job insights” section

Expected:
- AI Job Match, Salary Match, Applicant count gated
- Clear indication login is required

---

## TC-11: Apply action enforcement
Steps:
1. Click “Apply” on job listing

Expected:
- Redirect to sign-in page
- Job title and employer shown
- No application submission without login

---

## TC-12: Apply flow messaging clarity
Steps:
1. Observe messaging on sign-in page after clicking Apply

Expected:
- Explanation that login is required to apply

---

## TC-13: Keyboard accessibility on sign-in page
Steps:
1. Use Tab key on sign-in page

Expected:
- Logical focus order
- Focus visible on all interactive elements

---

## TC-14: Registration page required fields clarity
Steps:
1. Navigate to Register page
2. Observe form without submitting

Expected:
- Required fields clearly marked
- Instructions visible without error trigger
