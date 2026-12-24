# From an alert to a report

Audit results go to `private/`, which git ignores. Nothing there may be committed, posted or shared.

## 1. Verify by hand

`python tools/audit.py <folder>` writes `private/review.md`. For each alert, read the code and answer:

1. Can a caller of the tool really set this value?
2. Did the scanner miss or misjudge a check?
3. Is this the documented purpose of the tool?
4. Does someone gain access they did not already have?

Only "yes, no, no, yes" is a candidate. Do not test it against a running service that is not yours.

## 2. Look for prior reports

Check the current main branch, the changelog, the project's advisories and the CVE list. It may be fixed already.

## 3. Report privately

Follow `SECURITY.md`. Without one, use GitHub's "Report a vulnerability" button, or ask the maintainer for a private
contact without giving details in public.

> **Subject:** Possible path traversal in `<tool>`, `<project>` `<version>`
>
> Hello, while reviewing the source of `<project>` at commit `<commit>`, I found that the `<parameter>` argument of the
> `<tool>` tool reaches `<file:line>`. The existing check `<describe>` does not cover `<case>`.
>
> **Impact:** `<what a caller could do, without exaggeration>`
> **How I found it:** static analysis and reading the code. I did not test any running service.
> **Suggested fix:** `<fix>`
>
> I will not publish this before a fix is available. Would 90 days suit you?

## 4. Track

Keep in `private/`: date sent, date answered, agreed deadline, fix commit, release, advisory link. If nobody answers, send
one reminder, then ask a coordinator such as CERT/CC. Ask the maintainer to request the CVE; GitHub can assign one through
an advisory.

## 5. Publish

Only after the fix is released and the maintainer has agreed on the date.
