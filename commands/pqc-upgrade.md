---
description: Propose post-quantum upgrades as a reviewable diff with BASTION, then apply on request
argument-hint: "[path]"
allowed-tools: Bash(npx --yes github:Northwind-Cipher/bastion:*)
---
1. Run `npx --yes github:Northwind-Cipher/bastion scan <path> --format json -o .bastion-baseline.json`.
2. Run `npx --yes github:Northwind-Cipher/bastion upgrade <path>` and show the diff.
3. Ask the user whether to apply it. Only if they say yes, run it again with `--apply`, then `npx --yes github:Northwind-Cipher/bastion validate <path> --baseline .bastion-baseline.json` and report the result. Delete `.bastion-baseline.json` afterwards.

Use <path> = `$ARGUMENTS`, or `.` if that is empty.
