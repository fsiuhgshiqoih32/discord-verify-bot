# Changelog

## 1.0.0 - 2026-11-27

First public release.

- Image captcha verification behind a persistent Verify button, shown only to the member.
- Channel lock:
  - Hides every channel @everyone could see until a member verifies.
  - Makes `#verify` read-only for unverified members and hides it from verified ones.
  - Keeps the log channel private.
  - Locks new channels automatically.
  - `/verify unlock-channels` restores the exact original permissions.
- `/verify setup` creates the Verified role and `#verify` if needed, then asks before locking.
- Wrong-answer lockout (3 tries, 10 minutes), minimum account age (deny or kick), raid lockdown, optional auto-kick for members who never verify.
- Audit log channel, with repeated events from the same member limited to one entry every 10 minutes.
- `/verify settings`, `lockdown`, `approve`, `revoke`, `grant-existing` and `status`.
- A server's settings are deleted when the bot is removed from it.
- Optional `.env` file for the token when self-hosting.
