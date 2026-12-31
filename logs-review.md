# Lab: find a malicious Ansible collection from logs only

All logs and secrets here are fake. Run as a non-root user in an empty folder.

## 1. Create sample logs

```bash
mkdir -p logs
cat > logs/job101-good.log <<'LOG'
$ ansible-doc lab.demo.hello
> MODULE lab.demo.hello
  Lab module.
Job succeeded
LOG
cat > logs/job102-bad.log <<'LOG'
$ ansible-galaxy collection install lab.demo:1.0.0
$ ansible-doc lab.demo.hello
LAB ALERT: code ran, canary=FAKE-123
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
reading /proc/42/environ
AccessDenied: not authorized to perform iam:CreateAccessKey
Job succeeded
LOG
cat > logs/job103-silent.log <<'LOG'
$ ansible-doc lab.demo.hello
> MODULE lab.demo.hello
  Lab module.
Job succeeded
LOG
```

Job 103 stands for malicious code that printed nothing.

## 2. Find jobs that touched collections

```bash
grep -lE "ansible-(galaxy|doc|lint|playbook)" logs/*.log
```

Expected: all three files.

## 3. Find secret formats

```bash
grep -lE "(AKIA|ASIA)[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY|glpat-[A-Za-z0-9_-]{20}" logs/*.log
```

Expected: `job102-bad.log` only.

## 4. Find signs of the technique

```bash
grep -nE "LAB ALERT|/proc/[0-9]+/environ|AccessDenied|not authorized" logs/*.log
```

Expected: three lines from job 102.

## 5. Compare with a good run

```bash
diff logs/job101-good.log logs/job102-bad.log
```

The added lines show what changed.

## 6. Respond

Answer these for job 102:

1. Which collection and version ran? (`lab.demo:1.0.0`)
2. What was exposed? (the fake canary and AWS key ID)
3. What would you do? Stop deploys, keep the evidence, rotate the secrets and check cloud audit logs.

## 7. The blind spot

Job 103 passes steps 3 and 4. A clean log does not prove it was safe. Check the installed files with the Semgrep rule, and review network, cloud and runtime logs.
