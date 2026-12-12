# Development

```bash
pip install -e '.[dev]'
pytest -q
```

The suite is fully offline: `nxc` is never invoked. Subprocess calls are routed
through a fake `nxc` (`tests/fake_nxc.py`) that emits realistic NetExec-style
output, so the whole spray/parse/report pipeline runs without a network or a
real NetExec install.

| Test file | What it covers |
|---|---|
| `test_targets.py` | Targets-file and nmap (`.gnmap`/`.xml`) parsing, CIDR expansion bounds, host/domain validation, the XML entity-expansion guard, and the TCP probe. |
| `test_creds.py` | Credential/user-list parsing and classification, mixed-file auto-classification, bounds on hostile input, and the owner-only `SecretStore` materialisation. |
| `test_policy.py` | `--pass-pol` parsing and the lockout-safe pacing plan (including fail-closed and lockout-disabled paths). |
| `test_nxcconfig.py` | Workspace name validation, the `use_workspace` save/restore of the active workspace, `0600` config writes, and wipe path-traversal guards. |
| `test_runner.py` | `nxc` argv construction (no secrets on argv, no shell), output parsing, and result classification (valid/admin/DA, lockout detection). |
| `test_spray.py` | The domain and local passes end-to-end against the fake `nxc`, valid-cred expansion, and the result matrix. |
| `test_report.py` | The table/CSV/JSON/markdown renderers, redaction, and the golden-credentials summary. |
| `test_cli.py` | Argument parsing, `--dry-run`, exit codes, and the `workspace` subcommands. |

CI runs the suite on Python 3.9 to 3.13 on every push and pull request, plus a
`pipx install` + `--dry-run` smoke job. A separate workflow runs gitleaks over
the full history.

## Docs

The documentation site is built with MkDocs + Material:

```bash
pip install -r docs/requirements.txt
mkdocs serve           # live preview at http://127.0.0.1:8000
mkdocs build --strict  # what CI enforces; warnings fail the build
```

CI builds `--strict` on every docs change and deploys to GitHub Pages from
`main`.
