"""Hide every channel from members who haven't verified, and put it all back on request.

How the lock works, per channel:
- Channels @everyone can see: @everyone loses View Channel and the verified role gains it,
  so verified members keep exactly the access they had.
- Channels @everyone already can't see (mod rooms, private channels): left alone.
- The verify channel: @everyone can view it but not talk, react or open threads. The
  verified role can't see it, so it disappears once someone passes. The bot keeps access.
- The log channel: hidden from @everyone and from the verified role; the bot keeps access.

Before an overwrite is touched, its original allow/deny pair goes into `snapshot`
(channel id -> {"everyone"|"verified"|"me": [allow, deny] or None}), which unlock restores.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

import discord

VERIFY_CHANNEL_DENY = (
    "send_messages",
    "add_reactions",
    "create_public_threads",
    "create_private_threads",
    "send_messages_in_threads",
)
BOT_NEEDS_IN_VERIFY = ("view_channel", "send_messages", "embed_links", "attach_files", "read_message_history")
BOT_NEEDS_IN_LOG = ("view_channel", "send_messages", "embed_links")

Snapshot = dict[str, dict[str, Optional[list[int]]]]


@dataclass
class LockReport:
    hidden: list[str] = field(default_factory=list)
    already_private: int = 0
    failed: list[str] = field(default_factory=list)


def _label(channel) -> str:
    return f"#{channel.name}" if not isinstance(channel, discord.CategoryChannel) else f"{channel.name} (category)"


def _remember(snapshot: Snapshot, channel, key: str, target) -> None:
    entry = snapshot.setdefault(str(channel.id), {})
    if key in entry:
        return  # keep the state from before the first lock
    ow = channel.overwrites.get(target)
    if ow is None:
        entry[key] = None
    else:
        allow, deny = ow.pair()
        entry[key] = [allow.value, deny.value]


async def _apply(channel, snapshot: Snapshot, key: str, target, changes: dict, reason: str) -> None:
    if target is None or not changes:
        return
    _remember(snapshot, channel, key, target)
    ow = channel.overwrites_for(target)
    ow.update(**changes)
    if ow.is_empty():
        if target in channel.overwrites:
            await channel.set_permissions(target, overwrite=None, reason=reason)
    else:
        await channel.set_permissions(target, overwrite=ow, reason=reason)


def _allowed(have: discord.Permissions, names, value: bool) -> dict:
    # Discord only lets a bot set overwrite bits it holds itself; skip the rest instead of failing.
    return {n: value for n in names if getattr(have, n)}


def will_hide(guild, verify_channel, log_channel) -> list:
    """Channels a lock would hide right now."""
    everyone = guild.default_role
    return [ch for ch in guild.channels
            if ch != verify_channel and ch != log_channel and ch.permissions_for(everyone).view_channel]


async def hide_channel(channel, verified, snapshot: Snapshot, reason: str) -> bool:
    """Hide one channel from @everyone if it's visible; returns True if it changed."""
    everyone = channel.guild.default_role
    if not channel.permissions_for(everyone).view_channel:
        return False
    # Verified first, so verified members never lose sight of the channel mid-change.
    await _apply(channel, snapshot, "verified", verified, {"view_channel": True}, reason)
    await _apply(channel, snapshot, "everyone", everyone, {"view_channel": False}, reason)
    return True


async def lock(guild, verified, verify_channel, log_channel, snapshot: Snapshot, reason: str) -> LockReport:
    everyone, me = guild.default_role, guild.me
    have = me.guild_permissions
    report = LockReport()
    for ch in list(guild.channels):
        mine = ch.permissions_for(me)
        public = ch.permissions_for(everyone).view_channel
        if ch not in (verify_channel, log_channel) and not public:
            report.already_private += 1
            continue
        if not (mine.view_channel and mine.manage_roles):
            report.failed.append(_label(ch))
            continue
        try:
            if ch == verify_channel:
                await _apply(ch, snapshot, "me", me, _allowed(have, BOT_NEEDS_IN_VERIFY, True), reason)
                await _apply(ch, snapshot, "everyone", everyone,
                             {"view_channel": True, **_allowed(have, VERIFY_CHANNEL_DENY, False)}, reason)
                await _apply(ch, snapshot, "verified", verified, {"view_channel": False}, reason)
            elif ch == log_channel:
                await _apply(ch, snapshot, "me", me, _allowed(have, BOT_NEEDS_IN_LOG, True), reason)
                await _apply(ch, snapshot, "everyone", everyone, {"view_channel": False}, reason)
                await _apply(ch, snapshot, "verified", verified, {"view_channel": None}, reason)
            elif await hide_channel(ch, verified, snapshot, reason):
                report.hidden.append(_label(ch))
        except discord.HTTPException:
            report.failed.append(_label(ch))
    return report


async def unlock(guild, verified, snapshot: Snapshot, reason: str) -> tuple[int, list[str]]:
    """Put every saved overwrite back. Returns (channels restored, channels that failed)."""
    targets = {"everyone": guild.default_role, "verified": verified, "me": guild.me}
    restored, failed = 0, []
    for ch_id, entry in list(snapshot.items()):
        ch = guild.get_channel(int(ch_id))
        if ch is None:
            snapshot.pop(ch_id)  # channel was deleted
            continue
        try:
            # The bot's own overwrite goes last so it keeps access while restoring the others.
            for key in ("everyone", "verified", "me"):
                target = targets.get(key)
                if key not in entry or target is None:
                    continue
                saved = entry[key]
                if saved is None:
                    if target in ch.overwrites:
                        await ch.set_permissions(target, overwrite=None, reason=reason)
                else:
                    ow = discord.PermissionOverwrite.from_pair(discord.Permissions(saved[0]),
                                                               discord.Permissions(saved[1]))
                    await ch.set_permissions(target, overwrite=ow, reason=reason)
            snapshot.pop(ch_id)
            restored += 1
        except discord.HTTPException:
            failed.append(_label(ch))
    return restored, failed
