---
description: Write a phased post-quantum migration plan for a directory with BASTION
argument-hint: "[path]"
allowed-tools: Bash(npx --yes github:Northwind-Cipher/bastion:*)
---
Run `npx --yes github:Northwind-Cipher/bastion plan <path>` and present the plan. Point out which items are automatable and which need an engineer.

Use <path> = `$ARGUMENTS`, or `.` if that is empty.
