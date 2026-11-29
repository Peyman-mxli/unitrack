# Lesson 25 — Git, GitHub Actions and security auditing

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/.github/workflows/unittests.yml)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

Git tracks local source history; GitHub hosts the repository, supports collaboration and runs automation. A commit records a snapshot, a branch names a line of development, and a pull request allows review. The main branch is the source of truth for code, not a synchronization mechanism for private local SQLite records or photos.

### Commands and automation
git status shows working changes; git diff reviews them; git add <specific-path> stages intended files; git commit -m "Describe change" creates a commit; git push sends it to the remote; git fetch retrieves remote refs. Prefer reviewed, small changes and avoid destructive force resets. The repository includes .github/workflows/unittests.yml, security-audit.yml and photo-history-purge.yml. CI runs declared test steps in a controlled environment; dependency auditing helps identify known vulnerable packages but is not a complete penetration test. Photo-history cleanup is sensitive maintenance, not a routine exercise.

### Practice
Create a documentation-only feature branch in a local clone, inspect git diff and commit it. Read the workflow YAML: triggers, jobs, steps, Python setup and test command. Review a workflow result without publishing logs containing secrets. Never commit .env, unitrack.db, private_uploads, active credentials or SMTP passwords.

### Check your understanding
Q: What is CI? A: Continuous integration, automated checks on changes.
Q: Does GitHub synchronize database rows? A: No.
Q: Why audit dependencies? A: Known third-party vulnerabilities can affect the application.

## Actual source excerpt
From `.github/workflows/unittests.yml`, lines 1–35 at the reviewed revision. Excerpt may require surrounding code.

```yaml
name: UniTrack tests

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  tests:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Install Python packages
        run: python -m pip install -r requirements.txt
      - name: Prevent account-photo files from being committed publicly
        shell: bash
        run: |
          python - <<'PY'
          import subprocess
          from pathlib import Path

          directories = (
              'app/static/uploads/',
              'app/static/img/profiles/',
              'app/routes/static/uploads/',
          )
          tracked = subprocess.check_output(['git', 'ls-files', '-z']).decode().split('\0')
          exposed = [name for name in tracked if name.startswith(directories)]
          if exposed:
              raise SystemExit(f'{len(exposed)} uploaded profile images are tracked. Remove them from the Git index.')
```

## Further study
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [GitHub Actions documentation](https://docs.github.com/en/actions)

[Return to course index](README.md)
