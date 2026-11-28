# discord-verify-bot

A Discord bot that keeps raiders and bot accounts out. New members see only `#verify` until they solve an image captcha. When they pass, the rest of the server opens up.

![Example captcha](docs/captcha.png)

## Features

- **Image captcha.** The captcha only the member can see (an ephemeral message). Look-alike characters such as 0/O, 1/I/7 and 5/S are never used. Answers aren't case sensitive. Each code expires after 2 minutes and works once.
- **Channel lock.** Every channel @everyone could see is hidden until a member verifies. Verified members keep exactly the access they had, private channels aren't touched, and new channels are locked automatically. `/verify unlock-channels` restores the original permissions exactly.
- **Wrong-answer lockout.** 3 wrong answers lock the member out for 10 minutes.
- **Minimum account age.** Accounts younger than 7 days (adjustable) are refused, or kicked if you prefer.
- **Raid lockdown.** 10 joins within 30 seconds (adjustable) pauses verification and alerts your moderators.
- **Optional auto-kick** for members who never verify.
- **Audit log.** Joins, passes, failures, lockouts and kicks are posted to a channel you choose.

## Add it to your server

Server owners can invite the hosted bot:
<https://discord.com/oauth2/authorize?client_id=1576043941860745299&scope=bot+applications.commands&permissions=378225675346>

Then:

1. Run `/verify setup`. You can add `log_channel:#mod-log` for the audit log.
   - It creates a `Verified` role and a `#verify` channel unless you pick existing ones with `role:` and `channel:`.
   - If you pick an existing role, the bot's role has to be above it in **Server Settings > Roles**.
2. The bot posts the Verify panel, then lists exactly what locking will change. Press **Lock the server**.
3. Run `/verify status` to check for problems.

Members who were already in the server get the Verified role during the lock, so nobody loses access.

> Before removing the bot from a server, run `/verify unlock-channels`. When the bot leaves, its saved copy of your original permissions is deleted with the rest of its settings.

## Commands

All of these require Manage Server.

| Command | What it does |
|---|---|
| `/verify setup` | Posts the Verify panel and sets the role and log channel, then offers to lock the server |
| `/verify lock-channels` | Hides every channel from people who haven't verified, after a confirm step |
| `/verify unlock-channels` | Restores every channel's original permissions |
| `/verify settings` | Minimum account age, `deny` or `kick` for new accounts, auto-kick after N minutes, raid threshold, log channel, optional unverified role |
| `/verify lockdown on/off` | Pauses or resumes verification |
| `/verify approve @member` | Verifies someone by hand |
| `/verify revoke @member` | Removes the verified role; they can verify again |
| `/verify grant-existing` | Gives the verified role to everyone currently in the server |
| `/verify status` | Shows the settings and anything misconfigured |

## Run your own copy

Requires Python 3.10 or newer.

1. **Create the bot.** At <https://discord.com/developers/applications>, create an application.
   - On the **Bot** tab, press **Reset Token** and copy the token.
   - On the same tab, turn on **Server Members Intent**.
2. **Install the requirements:**
   ```
   python -m venv .venv
   .venv/bin/pip install -r requirements.txt        # Windows: .venv\Scripts\pip install -r requirements.txt
   ```
3. **Give it the token.** Either set the `VERIFY_BOT_TOKEN` environment variable, or copy `.env.example` to `.env` and paste the token there. `.env` is git-ignored; never commit it.
4. **Start it:**
   ```
   .venv/bin/python bot.py                           # Windows: .venv\Scripts\python bot.py
   ```
5. **Invite it.** Use the link above with your own application's Client ID in place of `1576043941860745299`.

Settings are stored in `data/guilds.json`. Set `VERIFY_BOT_DATA` to keep them somewhere else, and `DEV_GUILD_ID` to make slash commands show up instantly in one test server.

On Windows, keep the venv in a folder whose full path is well under 260 characters. Otherwise Pillow can't load its font engine, and the captcha falls back to a small, hard-to-read font. The bot warns about this at startup.

### Tests

```
pip install pytest
python -m pytest tests
```

## Releases

Bump `__version__` in `bot.py`, add a section to `CHANGELOG.md`, and push to `main`. The release workflow runs the tests and publishes `vX.Y.Z`.

## Legal

- [Terms of Service](TERMS.md)
- [Privacy Policy](PRIVACY.md)
- [MIT License](LICENSE)
