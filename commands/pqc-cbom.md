---
description: Write a CycloneDX 1.6 cryptography bill of materials with BASTION
argument-hint: "[path]"
allowed-tools: Bash(npx --yes github:Northwind-Cipher/bastion:*)
---
Run `npx --yes github:Northwind-Cipher/bastion cbom <path> -o cbom.json` and tell the user how many components it lists and where the file is.

Use <path> = `$ARGUMENTS`, or `.` if that is empty.
