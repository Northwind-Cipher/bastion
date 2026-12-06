---
description: Scan a directory for cryptography and rate its post-quantum risk with BASTION
argument-hint: "[path]"
allowed-tools: Bash(npx --yes github:Northwind-Cipher/bastion:*)
---
Run `npx --yes github:Northwind-Cipher/bastion scan <path> --format json` and summarise the result for the user: counts by risk, the urgent items, and the top five findings with file and line. Then suggest `/pqc-plan` or `/pqc-upgrade`.

Use <path> = `$ARGUMENTS`, or `.` if that is empty.
