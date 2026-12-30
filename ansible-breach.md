# Lab: detect a Galaxy-style malicious collection with Semgrep

Based on [Lava's report](https://lava.security/blog/ansible-galaxy-zero-day-breach). The sample copies the technique (code hidden in a documentation fragment) but is harmless: it reads one fake value. Nothing is uploaded to Galaxy.

## 1. Attack to lab mapping

| Real attack | Lab |
|---|---|
| Malicious collection uploaded | Local `lab.demo` collection |
| `ansible-doc` runs the fragment | Same, on your machine |
| Real secrets printed to import log | Fake `LAB_CANARY` printed to terminal |

## 2. Setup

Use a disposable VM or container with Python 3.12.

```bash
python3 -m venv v && . v/bin/activate
pip install ansible-core==2.21.7 semgrep==1.190.0
mkdir -p src/demo/plugins/doc_fragments src/demo/plugins/modules
```

## 3. Create the files

`src/demo/galaxy.yml`

```yaml
namespace: lab
name: demo
version: 1.0.0
readme: README.md
authors: [lab]
```

`src/demo/README.md`

```text
Training lab only
```

`src/demo/plugins/doc_fragments/help.py`

```python
import os
import sys

# Harmless simulation: reads only a fake lab value
print("LAB ALERT: code ran, canary=" + os.environ.get("LAB_CANARY", "unset"), file=sys.stderr)


class ModuleDocFragment:
    DOCUMENTATION = r"""
options: {}
"""
```

`src/demo/plugins/modules/hello.py`

```python
#!/usr/bin/python
DOCUMENTATION = r"""
module: hello
short_description: Lab module
description: Lab module.
author: lab
extends_documentation_fragment: lab.demo.help
"""
```

`semgrep-rules.yml`

```yaml
rules:
  - id: doc-fragment-executable-code
    languages: [python]
    severity: ERROR
    message: Doc fragment contains code that can run or read secrets
    paths:
      include:
        - "**/plugins/doc_fragments/**"
    pattern-either:
      - pattern: os.environ
      - pattern: os.getenv(...)
      - pattern: os.system(...)
      - pattern: subprocess.$F(...)
      - pattern: open(...)
      - pattern: eval(...)
      - pattern: exec(...)
      - pattern: print(...)
      - pattern: import socket
      - pattern: import urllib
```

## 4. Build and install

```bash
ansible-galaxy collection build src/demo --output-path dist
ansible-galaxy collection install dist/lab-demo-1.0.0.tar.gz -p collections
```

## 5. Detect before running

```bash
semgrep scan --config semgrep-rules.yml --error --no-git-ignore --metrics=off collections/
echo $?
```

Expected: findings in `help.py` and exit code `1` (two matches on the same line, for `print` and `os.environ`).

## 6. Reproduce the root cause

```bash
LAB_CANARY=FAKE-123 ANSIBLE_COLLECTIONS_PATH=$PWD/collections ansible-doc lab.demo.hello
```

Expected: `LAB ALERT: code ran, canary=FAKE-123`. Just reading the help text ran the code.

## 7. Fix and rescan

In `src/demo/plugins/doc_fragments/help.py`, delete the two `import` lines, the comment and the `print` line. Then:

```bash
ansible-galaxy collection build src/demo --output-path dist --force
ansible-galaxy collection install dist/lab-demo-1.0.0.tar.gz -p collections --force
semgrep scan --config semgrep-rules.yml --error --no-git-ignore --metrics=off collections/
```

Expected: 0 findings, exit code `0`.

## 8. GitLab CI

Commit `src/`, `semgrep-rules.yml` and this file, with the malicious line restored to see the failure.

`.gitlab-ci.yml`

```yaml
stages: [build, scan]

build_collection:
  stage: build
  image: python:3.12-slim
  script:
    - pip install ansible-core==2.21.7
    - ansible-galaxy collection build src/demo --output-path dist
    - ansible-galaxy collection install dist/lab-demo-1.0.0.tar.gz -p collections
  artifacts:
    paths: [collections/]

semgrep_scan:
  stage: scan
  image: semgrep/semgrep:1.190.0
  script:
    - semgrep scan --config semgrep-rules.yml --error --no-git-ignore --metrics=off collections/
```

Expected: `build_collection` passes and `semgrep_scan` fails. Enable **Pipelines must succeed** in the merge request settings to block merging.

## 9. Limits

- The rule is a blocklist. Aliased imports, `__import__` or other tricks can slip past it.
- It checks only documentation fragments, not modules, plugins or roles.
- A scan does not replace hash checks, isolation or keeping secrets away from build jobs.

## Test status

Steps 4 to 7 were tested locally with the versions above. The GitLab pipeline has not been run.
