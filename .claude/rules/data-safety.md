# Data and safety rules

- Never use the internal systems of MRT Jakarta, any internal-network host or internal DB.
- No credentials in files, prompts, commits or logs; no real accounts, also not in tests or screenshots. Tests make their own values at run time. Run `bash ../platform/scripts/check-secrets.sh .` before each commit.
- The database is shared with api and cms: write only schema `auth`.
- Accounts are never deleted and audit rows never changed, in code or by hand.
- No network addresses are stored anywhere (decision 234).
- No MRT Jakarta brand colours, fonts or imitation on the pages, and no text that claims to be official.
- Disclaimer: every page shows the disclaimer bar (NFR-10, text unchanged); README and other docs carry "Concept/demo — not an official MRT Jakarta product. All operational data is simulated." (decision 204).
- Public repo, and its image is public too.
