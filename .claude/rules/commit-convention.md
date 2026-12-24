# Commit convention

- Conventional Commits: `feat(scope):`, `fix(scope):`, `chore:`, `docs:`, `refactor(scope):`, `test(scope):`.
- Subject under 72 characters; one logical change per commit.
- No `Co-Authored-By` lines.
- Run `bash ../platform/scripts/check-secrets.sh .` first, then commit. Changes reach `main` by a pull request (`CLAUDE.md`).
