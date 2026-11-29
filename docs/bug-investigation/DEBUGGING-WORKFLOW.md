# My debugging and remediation workflow

[Back to investigation index](README.md)

1. **Record:** assign a UT identifier, evidence, affected source revision, priority and expected behavior.
2. **Reproduce:** use an isolated development instance or CI with test data. Save sanitized expected/actual results and logs. For concurrency or deployment risks, do not claim runtime confirmation without the appropriate environment.
3. **Diagnose:** follow the route, service, model and template. Separate a proven root cause from a hypothesis. For example, the Windows file deletion failure is observed, but the handle owner needs verification.
4. **Plan:** create a dedicated feature branch; protect existing functionality, schema and private data. Back up before migration. For configuration changes, plan credential continuity and recovery.
5. **Implement:** change only relevant components and add regression tests. Avoid disabling failing tests to obtain a green build.
6. **Verify:** run the targeted test, then the full relevant suite. Verify Windows updater, Linux integration and security audit jobs when applicable. Conduct browser/manual acceptance or concurrency tests when required.
7. **Close:** record the exact fix commit, date, tests, expected versus actual behavior, and residual risk. Only then mark the issue fixed. If a test fails or cannot be run, retain an open status.

## Local commands (Windows PowerShell)

```powershell
git status
git switch -c feature/unitrack-security-hardening
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
````

Use a disposable database; never run destructive reset scripts against real records. Inspect the workflow configuration for its exact test commands. The branch command is an example for future remediation, not a claim that the branch already exists.

## Resolution template

- Issue ID:
- Reproduction and evidence:
- Confirmed root cause:
- Files changed:
- Fix commit:
- Targeted test and result:
- Full CI run and result:
- Manual acceptance evidence:
- Remaining limitations:
- Status (open / in progress / fixed and verified):

*Written from my perspective as project maintainer, with AI-assisted investigation. I distinguish my intended remediation from completed, verified work.*
