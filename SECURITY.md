# Security policy

## What this tool does (and does not do)

`quantum-ready-check` opens a connection to a server that **you name**. It sends one hand-built TLS handshake message (and a normal handshake and one `HEAD` request), and it reads the SSH key exchange list that every SSH server sends before login. It does not log in, does not send passwords, does not change anything, does not scan ports, has no telemetry, and writes no files.

## Reporting a problem

Please report security problems in private, not in a public issue.

- Use **"Report a vulnerability"** on the *Security* tab of this repository (GitHub private security advisory).
- Please include: the version (`quantum-ready-check --version`), your Python version and operating system, and the steps to reproduce.
- Do not send secrets, passwords or private keys.

You can expect a first answer within about one week. This is a small volunteer project, so please be patient.

### Examples of things we want to hear about

- A way to make the tool crash, hang or use a lot of memory with hostile server answers.
- A way to make the tool connect to a host other than the one the user named.
- Any case where the tool prints text from the network that could change the terminal (escape sequences).
- A wrong result that could make someone believe a server is protected when it is not.

### Not security problems

- "My server says NOT YET." This is normal today. See the README.
- Questions about how to upgrade a server. Please use a normal issue or discussion.

## Supported versions

Only the latest release is supported.

## Please test responsibly

Only test servers that you own or have permission to test.
