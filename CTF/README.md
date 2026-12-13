# CTF Writeups

Walkthroughs of CTF boxes and labs (TryHackMe, Hack The Box, etc.), written up from raw session logs: recon → foothold → flag, with the dead ends left in.

- [TryHackMe — Include](CTF/Include/include.thm.en.md) — two web apps, one chain: Mass Assignment → SSRF on the Node.js portal leaks creds for the SysMon PHP app, then LFI + SSH log poisoning via paramiko → webshell → RCE.
- [TryHackMe — Team](CTF/team/Team.md) — vhost discovery exposes a dev site with an LFI, escalated to RCE via a PHP filter chain → reverse shell. FTP creds and a note lead to an SSH key hidden in `sshd_config`; then `sudo` command injection and a group-writable root cron script → SUID bash → root. Ends with CVSS 3.1 scoring of the chain.
