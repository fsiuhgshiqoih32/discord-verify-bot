# Privacy Policy

Last updated: 2026-11-27

This policy covers the hosted copy of **discord-verify-bot** (the "bot"), whose invite link is in the [README](README.md). If someone else runs their own copy of this open-source code, their copy is their responsibility, not covered by this policy.

## What the bot stores

**Saved on the host computer, per server:**
- The IDs of the roles and channels you set up: the verified role, the optional unverified role, the verify channel, the panel message and the log channel.
- Your settings: minimum account age, auto-kick time, raid threshold and so on.
- When verification was set up, and when a lockdown last ended.
- A copy of the original permission settings of each channel the bot locked, so `/verify unlock-channels` can restore them.
- The user ID of each member whose verified role was taken away, with the time it happened. The bot uses this so auto-kick gives them the full time to verify again. The entry is deleted when they verify again or leave the server.

**Kept only in memory, and gone when the bot restarts:**
- The current captcha answer for each member. Each expires after 2 minutes.
- Times of recent wrong answers and lockouts, kept for up to 10 minutes.
- Times of recent joins, used for raid detection.
- When each log entry was last posted, used so the log isn't flooded.

**Read from Discord but not saved:**
- A member's account creation date, join date and roles, used for the age check, auto-kick and verification.

**The bot does not:**
- read message content. It doesn't request Discord's Message Content intent.
- read or send direct messages.
- collect email addresses, IP addresses or anything outside Discord.
- sell, share or hand over data to anyone other than Discord.

## The audit log

If a server sets a log channel, the bot posts events there: joins, verifications, failed answers, lockouts, kicks and setting changes. These posts include the member's username, user ID and account age. They live in that server's channel on Discord and are controlled by that server's admins, who can delete them.

The host computer's console also shows these events, including server names and usernames, while the bot is running. They aren't written to a file.

## How long data is kept and how to delete it

- **Removing the bot from a server** deletes all of that server's saved settings at once.
- **A member leaving a server** deletes their entry, if they had one.
- **Anything else:** open an issue at <https://github.com/fsiuhgshiqoih32/discord-verify-bot/issues> to ask for data to be deleted, or for any privacy question.

## Changes

If this policy changes, the new version is published here, with a new date at the top.
