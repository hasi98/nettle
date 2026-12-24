# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately through **GitHub Security Advisories** (**Security → Advisories → Report a vulnerability** on the repository). Do not open public GitHub issues for unpatched security bugs.

Include:
- Affected version / commit
- Clear reproduction steps or proof of concept
- Impact assessment

## Scope

### In Scope
- Privilege escalation in `nettle-service` (`LocalSystem` service) or the NSIS installer/uninstaller
- Bypassing `127.0.0.1` binding, `Host`/`Origin` checks, or bearer token verification on the local API
- Bypassing protected-process / loopback / DNS / DHCP firewall safeguards
- SQLite injection, path traversal, or unsafe file/registry permissions in `%ProgramData%\Nettle`
- Remote control: connecting without being paired, changing anything with view-only access, guessing or reusing a pairing code, bypassing the SSH host key check, or a remote computer running code on the other side

### Out of Scope
- Attacks by malware already executing with Administrator / `SYSTEM` privileges
- Same-user processes reading `%ProgramData%\Nettle\api.token` or injecting into the unprivileged UI process (documented in `README.md` as an intentional local-session tradeoff; the `GetExtendedTcpTable` check is a speed bump, not a security boundary)
- Denial of service against the local UI or SmartScreen warnings on unsigned builds
