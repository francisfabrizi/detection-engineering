# Case Study: Pre-launch Security Review of a Client Coaching Web App

**Type:** Authorised web application security assessment
**Scope:** One invited client account, manual testing
**Author:** Francis Fabrizi (Logiksec)
**Status:** Published with the client's permission

## The situation

A small business owner had built a web app for their coaching clients using AI coding tools. It held clients' personal details, messages and fitness information. Before inviting real clients, they wanted to know whether it was safe to launch.

## The approach

I tested with written permission, as an ordinary invited client. I used a browser and its developer tools to record the requests the app makes, then replayed and changed them to check whether the server enforces each rule, not only the app's interface.

I concentrated on the weak spots that are common in apps built quickly with AI tools:

- Whether one client can see or change another client's data
- Whether a client can give themselves extra privileges
- Whether the invite and sign-in flow can be bypassed
- Whether secrets or internal details are exposed in the front end
- Whether user input is displayed safely

I did not run automated scans or load tests, and I did not access any real client data.

## What I found

There were no critical or high severity issues. Twelve access and data-exposure checks were attempted and correctly blocked on the server, including joining without an invite, reading other clients' data, changing a role, and posting as the coach.

I reported six smaller items:

| Finding | Severity |
|---|---|
| Missing browser security headers | Medium |
| Sign-in behaviour revealed whether an email had an account | Low |
| An old hosting address still served the app | Low |
| Data processing location relevant to the privacy notice | Info |
| Technology disclosed in response headers | Info |
| Minor hardening items | Info |

I also noted compliance points outside security testing, such as the need for a privacy notice and the ICO data protection fee, clearly marked as general information and not legal advice.

## The outcome

The owner received a prioritised fix list. Most items could be fixed in under an hour and none blocked launch. The owner has since fixed all of the reported items, and I retested them.

## What I learned

- Strong results on the important controls came from the server enforcing the rules. That is more reliable than hiding options in the interface.
- Most findings were safety nets, not holes. Even so, a missing safety net matters most for the account that can see everyone.
- A small app often has one test user. That limits how far "I can only see my own data" can be trusted, so I recommended a retest with two client accounts.

## Limits of this work

This was a short, single-account assessment, not a full penetration test. It did not cover the coach's side of the app, the server code, or dependency versions, and it does not guarantee the app is free of vulnerabilities.

---

*Details that could identify the app or help an attacker have been left out, and this case study is published with the client's permission.*
