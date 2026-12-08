# Container and infrastructure as code security assessment

## Overview

An ITECH2507 lab comparing software-component vulnerability scanning with infrastructure configuration checks. The exercise used Kali Linux, Docker, Trivy, Checkov, OWASP Juice Shop and the deliberately insecure TerraGoat training repository.

## Work documented

- Prepared a local Docker scanning environment and reviewed a Juice Shop container scan.
- Used Trivy to review dependency findings and secret-detection results in TerraGoat.
- Used Checkov to assess Terraform configuration against security checks.
- Compared dependency findings with infrastructure policy findings and discussed why the two tools produce different results.
- Considered package versions, vulnerable code paths and configuration context when evaluating scanner output.
- Proposed dependency updates, restricted network exposure, private database access and credential-management improvements.

## Evidence

Saved terminal screenshots show Trivy report summaries for Juice Shop and TerraGoat. A Checkov summary shows **203 passed checks, 467 failed checks and zero skipped checks** for the training repository at the time of the lab. These are historical results from an intentionally insecure target, not a measure of a production environment's security.

## Scope and limitations

The work assessed local training artefacts. It does not demonstrate deploying or securing a live cloud account, verifying that every finding was exploitable, or completing remediation and retesting.

The source report also includes a TryHackMe dashboard entry for Cloud Security Pitfalls, but that image does not prove room completion. It is not counted as a completed room here. The source evidence does not show the requested WebGoat image, so this summary makes no claim that every lab task was completed.

AI assistance was used to organise the original report. Student identifiers, raw secret values and full assessment instructions are omitted.
