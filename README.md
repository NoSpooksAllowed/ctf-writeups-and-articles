# CTF Writeups & Articles

A collection of penetration testing writeups and security articles, built on lab-based walkthroughs.

**[Articles](Articles/)** — theory-then-practice series:

- [LFI](Articles/LFI%20Articles/) — File Inclusion: `str_replace` bypasses, php://filter mechanics, filter chains, LFI → RCE.
- [JWT](Articles/JWT%20Articles/) — JSON Web Tokens: fundamentals, weak-secret brute-forcing, header-parameter injection, algorithm confusion.

**[CTF](CTF/)** — box walkthroughs:

- [TryHackMe — Include](CTF/Include/include.thm.en.md) — two web apps, one chain: Mass Assignment → SSRF on the Node.js portal leaks creds for the SysMon PHP app, then LFI + SSH log poisoning via paramiko → webshell → RCE.
- [TryHackMe — Team](CTF/team/Team.md) — vhost → LFI → PHP filter chain RCE → reverse shell → SSH key hidden in `sshd_config` → `sudo` command injection → group-writable root cron → SUID bash → root, with CVSS 3.1 scoring.

---

*More articles and writeups will be added as time goes on.*
