"""Verification security bot.

New members press Verify, solve an image captcha that only they can see, and get
the verified role. On top of that: every other channel can be hidden until they
pass, a minimum account age, a lockout after wrong answers, raid detection that
pauses verification, optional kicks for members who never verify, and an audit log.
"""
from __future__ import annotations

__version__ = "1.0.0"

import asyncio
import io
import json
import logging
import os
import sys
import time
from dataclasses import asdict, dataclass, field, fields
from datetime import timedelta
from pathlib import Path
from typing import Literal, Optional

import discord
from discord import app_commands
from discord.ext import tasks

import captcha
import channel_lock
from gate import Gate, Outcome, RaidDetector

log = logging.getLogger("verify-bot")

HERE = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("VERIFY_BOT_DATA") or HERE / "data")
CONFIG_PATH = DATA_DIR / "guilds.json"
MAX_KICKS_PER_SWEEP = 20
AUDIT_REPEAT_SECONDS = 600  # the same event for the same member is logged at most this often

GREEN = discord.Color.from_rgb(67, 160, 71)
RED = discord.Color.from_rgb(211, 47, 47)
AMBER = discord.Color.from_rgb(245, 166, 35)
GREY = discord.Color.from_rgb(120, 125, 135)


# ---------------------------------------------------------------- config

@dataclass
class GuildConfig:
    verified_role_id: Optional[int] = None
    unverified_role_id: Optional[int] = None
    log_channel_id: Optional[int] = None
    panel_channel_id: Optional[int] = None
    panel_message_id: Optional[int] = None
    min_account_age_days: int = 7
    young_account_action: str = "deny"        # "deny" or "kick"
    kick_unverified_after_minutes: int = 0    # 0 = off
    raid_joins: int = 10                      # 0 = off
    raid_window_seconds: int = 30
    lockdown: bool = False
    setup_at: Optional[float] = None          # members who joined before this are never auto-kicked
    lockdown_ended_at: Optional[float] = None
    channels_locked: bool = False             # every other channel hidden until people verify
    lock_snapshot: dict = field(default_factory=dict)  # original overwrites, for /verify unlock-channels
    revoked_at: dict = field(default_factory=dict)     # member id -> when they lost the verified role


class ConfigStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._data: dict[int, GuildConfig] = {}
        if path.exists():
            known = {f.name for f in fields(GuildConfig)}
            for gid, raw in json.loads(path.read_text("utf-8")).items():
                self._data[int(gid)] = GuildConfig(**{k: v for k, v in raw.items() if k in known})

    def get(self, guild_id: int) -> GuildConfig:
        return self._data.setdefault(guild_id, GuildConfig())

    def find(self, guild_id: int) -> Optional[GuildConfig]:
        return self._data.get(guild_id)

    def remove(self, guild_id: int) -> None:
        if self._data.pop(guild_id, None) is not None:
            self.save()

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        payload = {str(k): asdict(v) for k, v in self._data.items()}
        tmp.write_text(json.dumps(payload, indent=2), "utf-8")
        tmp.replace(self.path)


# ---------------------------------------------------------------- helpers

def fmt_duration(seconds: float) -> str:
    seconds = max(0, int(round(seconds)))
    if seconds < 60:
        return f"{seconds}s"
    minutes, secs = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {secs}s" if secs else f"{minutes}m"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours}h {minutes}m" if minutes else f"{hours}h"
    return f"{hours // 24}d"


def account_age(member: discord.abc.User) -> timedelta:
    return discord.utils.utcnow() - member.created_at


def joined_before_time(member: discord.Member, cutoff: float) -> bool:
    # Discord occasionally leaves joined_at empty; treat those members as long-standing.
    return member.joined_at is None or member.joined_at.timestamp() < cutoff


def role_problem(guild: discord.Guild, role: discord.Role) -> Optional[str]:
    me = guild.me
    if role.is_default():
        return "That's @everyone. Pick a dedicated role."
    if role.managed:
        return f"{role.name} is managed by an integration and can't be assigned."
    if not me.guild_permissions.manage_roles:
        return "I need the Manage Roles permission."
    if role >= me.top_role:
        return f"My role has to be above {role.name}. Drag it higher in Server Settings > Roles."
    return None


def panel_embed() -> discord.Embed:
    return discord.Embed(
        title="Verification",
        description=(
            "This server checks that new members are real people.\n\n"
            "Press **Verify**, then type the characters from the image. "
            "Only you can see the captcha. The rest of the server opens up once you pass."
        ),
        color=GREY,
    )


async def safe_reply(interaction: discord.Interaction, text: str) -> None:
    try:
        if interaction.response.is_done():
            await interaction.followup.send(text, ephemeral=True)
        else:
            await interaction.response.send_message(text, ephemeral=True)
    except discord.HTTPException:
        pass


# ---------------------------------------------------------------- UI

class VerifyPanel(discord.ui.View):
    """The persistent panel message. Its custom_id survives restarts."""

    def __init__(self, bot: "VerifyBot") -> None:
        super().__init__(timeout=None)
        self.bot = bot

    @discord.ui.button(label="Verify", style=discord.ButtonStyle.success, custom_id="verify:start")
    async def verify(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await self.bot.begin(interaction)

    async def on_error(self, interaction: discord.Interaction, error: Exception, item) -> None:
        log.exception("Panel error", exc_info=error)
        await safe_reply(interaction, "Something went wrong. Try again in a moment.")


class CaptchaView(discord.ui.View):
    def __init__(self, bot: "VerifyBot") -> None:
        super().__init__(timeout=bot.gate.ttl + 60)
        self.bot = bot

    @discord.ui.button(label="Enter code", style=discord.ButtonStyle.primary)
    async def enter(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await interaction.response.send_modal(CodeModal(self.bot))

    @discord.ui.button(label="New image", style=discord.ButtonStyle.secondary)
    async def refresh(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await self.bot.begin(interaction, edit=True)

    async def on_error(self, interaction: discord.Interaction, error: Exception, item) -> None:
        log.exception("Captcha view error", exc_info=error)
        await safe_reply(interaction, "Something went wrong. Press Verify again.")


class CodeModal(discord.ui.Modal, title="Verification"):
    answer = discord.ui.TextInput(
        label="Characters from the image",
        placeholder="Not case sensitive",
        min_length=4,
        max_length=12,
    )

    def __init__(self, bot: "VerifyBot") -> None:
        super().__init__(timeout=bot.gate.ttl + 60)
        self.bot = bot

    async def on_submit(self, interaction: discord.Interaction) -> None:
        await self.bot.finish(interaction, self.answer.value)

    async def on_error(self, interaction: discord.Interaction, error: Exception) -> None:
        log.exception("Modal error", exc_info=error)
        await safe_reply(interaction, "Something went wrong. Press Verify again.")


class LockConfirmView(discord.ui.View):
    """Confirm step before hiding every channel. Only the admin who asked can press it."""

    def __init__(self, bot: "VerifyBot", invoker_id: int) -> None:
        super().__init__(timeout=300)
        self.bot = bot
        self.invoker_id = invoker_id

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.invoker_id:
            await interaction.response.send_message("Only the person who ran the command can confirm.", ephemeral=True)
            return False
        return True

    @discord.ui.button(label="Lock the server", style=discord.ButtonStyle.danger)
    async def confirm(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await interaction.response.edit_message(
            content="Locking channels. This takes a few seconds per channel...", embed=None, view=None)
        text = await self.bot.lock_server(interaction.guild, interaction.user)
        await interaction.edit_original_response(content=text)

    @discord.ui.button(label="Not now", style=discord.ButtonStyle.secondary)
    async def cancel(self, interaction: discord.Interaction, _: discord.ui.Button) -> None:
        await interaction.response.edit_message(
            content="Channels left as they are. Run `/verify lock-channels` whenever you're ready.", view=None)

    async def on_error(self, interaction: discord.Interaction, error: Exception, item) -> None:
        log.exception("Lock view error", exc_info=error)
        await safe_reply(interaction, "Something went wrong while locking. Run `/verify status` to see where it stands.")


# ---------------------------------------------------------------- bot

class VerifyBot(discord.Client):
    def __init__(self) -> None:
        intents = discord.Intents.default()
        intents.members = True  # join events and member scans (privileged: enable it in the portal)
        super().__init__(intents=intents, allowed_mentions=discord.AllowedMentions.none())
        self.tree = app_commands.CommandTree(self)
        self.tree.on_error = self.on_tree_error
        self.tree.add_command(VerifyCommands(self))
        self.store = ConfigStore(CONFIG_PATH)
        self.gate = Gate(ttl=120, max_fails=3, lockout=600)
        self.raids = RaidDetector()
        self._last_audit: dict[tuple, float] = {}

    async def setup_hook(self) -> None:
        self.add_view(VerifyPanel(self))
        dev_guild = os.environ.get("DEV_GUILD_ID")
        if dev_guild:
            guild = discord.Object(int(dev_guild))
            self.tree.copy_global_to(guild=guild)
            await self.tree.sync(guild=guild)
        await self.tree.sync()
        self.maintenance.start()

    async def on_ready(self) -> None:
        log.info("Logged in as %s (%s) in %d server(s)", self.user, self.user.id, len(self.guilds))
        if not captcha.has_vector_font():
            log.warning("Pillow can't load FreeType, so captchas use a small bitmap font and are hard to read. "
                        "Reinstall Pillow, or on Windows move the venv to a shorter path (under 260 characters).")

    # ---- verification flow

    async def _say(self, interaction: discord.Interaction, text: str, edit: bool) -> None:
        if edit:
            await interaction.response.edit_message(content=text, embed=None, attachments=[], view=None)
        else:
            await interaction.response.send_message(text, ephemeral=True)

    async def begin(self, interaction: discord.Interaction, *, edit: bool = False) -> None:
        guild, member = interaction.guild, interaction.user
        if guild is None or not isinstance(member, discord.Member):
            return await self._say(interaction, "Use this inside the server.", edit)
        cfg = self.store.get(guild.id)
        role = guild.get_role(cfg.verified_role_id) if cfg.verified_role_id else None
        if role is None:
            return await self._say(interaction, "Verification isn't set up yet. Ask a moderator to run /verify setup.", edit)
        if role in member.roles:
            return await self._say(interaction, "You're already verified.", edit)
        if cfg.lockdown:
            return await self._say(interaction, "Verification is paused right now. Try again later.", edit)

        key = (guild.id, member.id)
        locked = self.gate.locked_for(key)
        if locked:
            return await self._say(interaction, f"Too many wrong answers. Try again in {fmt_duration(locked)}.", edit)

        minimum = timedelta(days=cfg.min_account_age_days)
        age = account_age(member)
        if age < minimum:
            me = guild.me
            if cfg.young_account_action == "kick" and me.guild_permissions.kick_members and member.top_role < me.top_role:
                await self._say(interaction, "Your account is too new to join this server.", edit)
                try:
                    await member.kick(reason=f"Account younger than {cfg.min_account_age_days} days")
                except discord.HTTPException as exc:
                    log.warning("Kick failed for %s: %s", member, exc)
                await self.audit(guild, "Kicked: account too new", member, RED, f"Account age {fmt_duration(age.total_seconds())}")
                return
            await self.audit(guild, "Blocked: account too new", member, AMBER,
                             f"Account age {fmt_duration(age.total_seconds())}", throttle=True)
            wait = fmt_duration((minimum - age).total_seconds())
            return await self._say(interaction, f"Your account is too new to verify here. Try again in {wait}.", edit)

        await self.send_captcha(interaction, key, edit=edit)

    async def send_captcha(self, interaction: discord.Interaction, key, *, edit: bool = False, note: str = "") -> None:
        code = self.gate.issue(key)
        png = await asyncio.to_thread(captcha.render, code)
        file = discord.File(io.BytesIO(png), filename="captcha.png")
        text = (
            f"Type the {len(code)} characters in the image, then press **Enter code**. "
            f"Not case sensitive. The code expires in {fmt_duration(self.gate.ttl)}."
        )
        embed = discord.Embed(title="Verification", description=f"{note}\n\n{text}" if note else text, color=GREY)
        embed.set_image(url="attachment://captcha.png")
        view = CaptchaView(self)
        if edit:
            await interaction.response.edit_message(content=None, embed=embed, attachments=[file], view=view)
        else:
            await interaction.response.send_message(embed=embed, file=file, view=view, ephemeral=True)

    async def finish(self, interaction: discord.Interaction, answer: str) -> None:
        guild, member = interaction.guild, interaction.user
        if guild is None or not isinstance(member, discord.Member):
            return await safe_reply(interaction, "Use this inside the server.")
        cfg = self.store.get(guild.id)
        role = guild.get_role(cfg.verified_role_id) if cfg.verified_role_id else None
        if role is None:
            return await safe_reply(interaction, "Verification isn't set up yet.")
        if role in member.roles:
            return await safe_reply(interaction, "You're already verified.")
        if cfg.lockdown:
            return await safe_reply(interaction, "Verification is paused right now. Try again later.")

        key = (guild.id, member.id)
        result = self.gate.check(key, answer)

        if result.outcome is Outcome.PASSED:
            await interaction.response.defer(ephemeral=True, thinking=True)
            try:
                await member.add_roles(role, reason="Passed verification captcha")
                unverified = guild.get_role(cfg.unverified_role_id) if cfg.unverified_role_id else None
                if unverified and unverified in member.roles:
                    await member.remove_roles(unverified, reason="Passed verification captcha")
            except discord.HTTPException as exc:
                detail = role_problem(guild, role) or str(exc)
                await self.audit(guild, "Error: couldn't assign role", member, RED, detail)
                return await interaction.followup.send(
                    "You passed, but I couldn't give you the role. The moderators have been told.", ephemeral=True
                )
            await self.audit(guild, "Verified", member, GREEN, f"Account age {fmt_duration(account_age(member).total_seconds())}")
            return await interaction.followup.send("You're verified. Welcome in.", ephemeral=True)

        if result.outcome is Outcome.WRONG:
            await self.audit(guild, "Wrong captcha answer", member, AMBER, f"{result.tries_left} tries left")
            tries = "1 try" if result.tries_left == 1 else f"{result.tries_left} tries"
            return await self.send_captcha(interaction, key, note=f"Wrong code. {tries} left. Here's a new image.")

        if result.outcome is Outcome.LOCKED:
            await self.audit(guild, "Locked out", member, RED, f"Too many wrong answers. Locked for {fmt_duration(result.locked_for)}.")
            return await safe_reply(interaction, f"Wrong code. Too many tries, so you're locked out for {fmt_duration(result.locked_for)}.")

        # EXPIRED
        await self.send_captcha(interaction, key, note="That code expired. Here's a new one.")

    # ---- events

    async def on_member_join(self, member: discord.Member) -> None:
        if member.bot:
            return
        guild = member.guild
        cfg = self.store.find(guild.id)
        if cfg is None or cfg.verified_role_id is None:
            return

        raid = self.raids.record_join(guild.id, cfg.raid_joins, cfg.raid_window_seconds)
        if raid and not cfg.lockdown:
            cfg.lockdown = True
            self.store.save()
            await self.audit(
                guild, "Lockdown: raid detected", None, RED,
                f"{self.raids.count(guild.id)} joins within {cfg.raid_window_seconds}s. "
                "Verification is paused. Run /verify lockdown off when it's over.",
            )

        if cfg.unverified_role_id:
            role = guild.get_role(cfg.unverified_role_id)
            if role:
                try:
                    await member.add_roles(role, reason="New member, not verified yet")
                except discord.HTTPException as exc:
                    log.warning("Couldn't add unverified role to %s: %s", member, exc)

        if not cfg.lockdown:  # don't flood the log during a raid
            age = account_age(member)
            young = age < timedelta(days=cfg.min_account_age_days)
            note = f"Account age {fmt_duration(age.total_seconds())}" + (" (under the minimum)" if young else "")
            await self.audit(guild, "Joined", member, AMBER if young else GREY, note)

    async def on_member_remove(self, member: discord.Member) -> None:
        self.gate.forget((member.guild.id, member.id))
        cfg = self.store.find(member.guild.id)
        if cfg and cfg.revoked_at.pop(str(member.id), None) is not None:
            self.store.save()

    async def on_member_update(self, before: discord.Member, after: discord.Member) -> None:
        """Notice the verified role being taken away (by /verify revoke or by hand) or given back."""
        cfg = self.store.find(after.guild.id)
        if cfg is None or cfg.verified_role_id is None or after.bot:
            return
        had = any(r.id == cfg.verified_role_id for r in before.roles)
        has = any(r.id == cfg.verified_role_id for r in after.roles)
        if had and not has:
            # Restart the auto-kick clock from now, so they get the full window to verify again.
            cfg.revoked_at[str(after.id)] = time.time()
            self.store.save()
            unverified = after.guild.get_role(cfg.unverified_role_id) if cfg.unverified_role_id else None
            if unverified and unverified not in after.roles:
                try:
                    await after.add_roles(unverified, reason="Verified role removed")
                except discord.HTTPException as exc:
                    log.warning("Couldn't add unverified role to %s: %s", after, exc)
        elif has and not had and cfg.revoked_at.pop(str(after.id), None) is not None:
            self.store.save()

    async def on_guild_remove(self, guild: discord.Guild) -> None:
        # Removed from a server: forget its settings (the privacy policy promises this).
        self.store.remove(guild.id)
        self.raids.reset(guild.id)
        log.info("Removed from %s (%s); settings deleted", guild.name, guild.id)

    async def on_guild_channel_create(self, channel: discord.abc.GuildChannel) -> None:
        guild = channel.guild
        cfg = self.store.find(guild.id)
        if cfg is None or not cfg.channels_locked:
            return
        await asyncio.sleep(3)  # let /verify setup finish registering a channel it just made
        if channel.id in (cfg.panel_channel_id, cfg.log_channel_id) or guild.get_channel(channel.id) is None:
            return
        verified = guild.get_role(cfg.verified_role_id) if cfg.verified_role_id else None
        if verified is None or not channel.permissions_for(guild.me).manage_roles:
            return
        try:
            if await channel_lock.hide_channel(channel, verified, cfg.lock_snapshot, "New channel while server is locked"):
                self.store.save()
                await self.audit(guild, "New channel locked", None, GREY,
                                 f"{channel.mention} is hidden until people verify.")
        except discord.HTTPException as exc:
            await self.audit(guild, "Couldn't lock new channel", None, RED, f"{channel.mention}: {exc}")

    # ---- channel lock

    async def grant_to_existing(self, guild: discord.Guild, role: discord.Role, actor: discord.abc.User,
                                joined_before: Optional[float] = None) -> tuple[int, int]:
        """Give `role` to current human members (optionally only those who joined before a time)."""
        done = failed = 0
        for m in list(guild.members):
            if m.bot or role in m.roles:
                continue
            if joined_before is not None and not joined_before_time(m, joined_before):
                continue
            try:
                await m.add_roles(role, reason=f"Existing member, granted by {actor}")
                done += 1
            except discord.HTTPException:
                failed += 1
        return done, failed

    def lock_preview(self, guild: discord.Guild) -> str:
        cfg = self.store.get(guild.id)
        role = guild.get_role(cfg.verified_role_id)
        verify_ch = guild.get_channel(cfg.panel_channel_id) if cfg.panel_channel_id else None
        log_ch = guild.get_channel(cfg.log_channel_id) if cfg.log_channel_id else None
        hide = channel_lock.will_hide(guild, verify_ch, log_ch)
        cutoff = cfg.setup_at or time.time()
        existing = sum(1 for m in guild.members
                       if not m.bot and role not in m.roles and joined_before_time(m, cutoff))
        names = ", ".join(f"#{c.name}" for c in hide[:15]) + (f" and {len(hide) - 15} more" if len(hide) > 15 else "")
        lines = [
            "**Lock the server?** People who haven't verified will only see "
            f"{verify_ch.mention if verify_ch else 'the verify channel'}, and can't send messages there.",
            "",
            f"- {existing} member(s) already here get {role.mention} first, so nobody loses access.",
            f"- {len(hide)} channel(s) get hidden from unverified people: {names or 'none'}.",
            "- Private channels stay as they are. New channels get locked automatically.",
            f"- Verified members stop seeing {verify_ch.mention if verify_ch else 'the verify channel'}.",
        ]
        if log_ch:
            lines.append(f"- {log_ch.mention} becomes visible only to admins and me.")
        lines += ["", "Undo it any time with `/verify unlock-channels`; the old permissions are saved."]
        return "\n".join(lines)

    async def lock_server(self, guild: discord.Guild, actor: discord.abc.User) -> str:
        cfg = self.store.get(guild.id)
        role = guild.get_role(cfg.verified_role_id) if cfg.verified_role_id else None
        verify_ch = guild.get_channel(cfg.panel_channel_id) if cfg.panel_channel_id else None
        log_ch = guild.get_channel(cfg.log_channel_id) if cfg.log_channel_id else None
        if role is None or verify_ch is None:
            return "Run `/verify setup` first."
        if problem := role_problem(guild, role):
            return problem
        granted, grant_failed = await self.grant_to_existing(guild, role, actor, joined_before=cfg.setup_at)
        report = await channel_lock.lock(guild, role, verify_ch, log_ch, cfg.lock_snapshot,
                                         reason=f"Verification lock by {actor}")
        cfg.channels_locked = True
        self.store.save()
        await self.audit(guild, "Channels locked", actor, AMBER,
                         f"{len(report.hidden)} hidden, {report.already_private} already private, "
                         f"{len(report.failed)} failed. {granted} existing member(s) given {role.name}.")
        lines = [f"Locked. Unverified people now only see {verify_ch.mention}.",
                 f"- Hid {len(report.hidden)} channel(s); {report.already_private} were already private.",
                 f"- Gave {role.mention} to {granted} existing member(s)."]
        if grant_failed:
            lines.append(f"- {grant_failed} member(s) didn't get the role (usually ranked above me).")
        if report.failed:
            shown = ", ".join(report.failed[:10]) + (" and more" if len(report.failed) > 10 else "")
            lines.append(f"- **Couldn't change:** {shown}. Usually these have permission settings I'm not "
                         "allowed to edit; hide them from @everyone by hand.")
        return "\n".join(lines)

    async def unlock_server(self, guild: discord.Guild, actor: discord.abc.User) -> str:
        cfg = self.store.get(guild.id)
        role = guild.get_role(cfg.verified_role_id) if cfg.verified_role_id else None
        restored, failed = await channel_lock.unlock(guild, role, cfg.lock_snapshot,
                                                     reason=f"Verification unlock by {actor}")
        cfg.channels_locked = False
        self.store.save()
        await self.audit(guild, "Channels unlocked", actor, GREEN, f"{restored} restored, {len(failed)} failed.")
        text = f"Unlocked. Put the original permissions back on {restored} channel(s)."
        if failed:
            text += f" Couldn't restore: {', '.join(failed[:10])}. Their saved settings are kept; run this again."
        return text

    # ---- background work

    @tasks.loop(minutes=1)
    async def maintenance(self) -> None:
        self.gate.sweep()
        for guild in self.guilds:
            cfg = self.store.find(guild.id)
            if cfg and cfg.kick_unverified_after_minutes > 0 and not cfg.lockdown:
                try:
                    await self.kick_stale(guild, cfg)
                except Exception:
                    log.exception("Stale-member sweep failed in %s", guild)

    @maintenance.before_loop
    async def _before_maintenance(self) -> None:
        await self.wait_until_ready()

    async def kick_stale(self, guild: discord.Guild, cfg: GuildConfig) -> None:
        role = guild.get_role(cfg.verified_role_id) if cfg.verified_role_id else None
        me = guild.me
        if role is None or cfg.setup_at is None or not me.guild_permissions.kick_members:
            return
        unverified = guild.get_role(cfg.unverified_role_id) if cfg.unverified_role_id else None
        grace = cfg.kick_unverified_after_minutes * 60
        now = time.time()
        kicked = 0
        for m in list(guild.members):
            if kicked >= MAX_KICKS_PER_SWEEP:
                break
            if m.bot or m.joined_at is None or role in m.roles:
                continue
            joined = m.joined_at.timestamp()
            if joined < cfg.setup_at:
                continue  # was here before verification existed
            if any(r for r in m.roles if not r.is_default() and r != unverified):
                continue  # someone gave them another role; leave them alone
            if m.top_role >= me.top_role:
                continue
            start = max(joined, cfg.lockdown_ended_at or 0, cfg.revoked_at.get(str(m.id), 0))
            if now - start < grace:
                continue
            try:
                await m.kick(reason=f"Did not verify within {cfg.kick_unverified_after_minutes} minutes")
            except discord.HTTPException as exc:
                log.warning("Couldn't kick %s: %s", m, exc)
                continue
            kicked += 1
            self.gate.forget((guild.id, m.id))
            await self.audit(guild, "Kicked: never verified", m, RED, f"Joined {discord.utils.format_dt(m.joined_at, 'R')}")

    # ---- audit log

    async def audit(self, guild: discord.Guild, title: str, member: Optional[discord.abc.User],
                    color: discord.Color, detail: Optional[str] = None, *, throttle: bool = False) -> None:
        if throttle and member is not None:
            key = (guild.id, member.id, title)
            now = time.monotonic()
            if now - self._last_audit.get(key, -AUDIT_REPEAT_SECONDS) < AUDIT_REPEAT_SECONDS:
                return
            self._last_audit[key] = now
            if len(self._last_audit) > 10_000:
                self._last_audit = {k: t for k, t in self._last_audit.items() if now - t < AUDIT_REPEAT_SECONDS}
        log.info("[%s] %s | %s | %s", guild.name, title, member, detail or "")
        cfg = self.store.find(guild.id)
        channel = guild.get_channel(cfg.log_channel_id) if cfg and cfg.log_channel_id else None
        if not isinstance(channel, (discord.TextChannel, discord.Thread)):
            return
        embed = discord.Embed(title=title, description=detail, color=color, timestamp=discord.utils.utcnow())
        if member is not None:
            embed.set_author(name=f"{member} ({member.id})", icon_url=member.display_avatar.url)
            embed.add_field(name="Member", value=member.mention)
            embed.add_field(name="Created", value=discord.utils.format_dt(member.created_at, "R"))
        try:
            await channel.send(embed=embed)
        except discord.HTTPException as exc:
            log.warning("Couldn't write to the log channel in %s: %s", guild, exc)

    async def on_tree_error(self, interaction: discord.Interaction, error: app_commands.AppCommandError) -> None:
        if isinstance(error, app_commands.MissingPermissions):
            return await safe_reply(interaction, "You don't have permission to use this.")
        if isinstance(error, app_commands.CommandInvokeError) and isinstance(error.original, discord.Forbidden):
            return await safe_reply(interaction, "Discord refused that. Check my role position and permissions.")
        log.exception("Command error", exc_info=error)
        await safe_reply(interaction, "Something went wrong running that command.")


# ---------------------------------------------------------------- commands

class VerifyCommands(app_commands.Group):
    def __init__(self, bot: VerifyBot) -> None:
        super().__init__(
            name="verify",
            description="Verification setup and moderation",
            guild_only=True,
            default_permissions=discord.Permissions(manage_guild=True),
        )
        self.bot = bot

    def _settings_embed(self, guild: discord.Guild) -> discord.Embed:
        cfg = self.bot.store.get(guild.id)

        def role(rid):
            r = guild.get_role(rid) if rid else None
            return r.mention if r else "not set"

        def chan(cid):
            c = guild.get_channel(cid) if cid else None
            return c.mention if c else "not set"

        e = discord.Embed(title="Verification settings", color=RED if cfg.lockdown else GREY)
        e.add_field(name="Verified role", value=role(cfg.verified_role_id))
        e.add_field(name="Unverified role", value=role(cfg.unverified_role_id))
        e.add_field(name="Log channel", value=chan(cfg.log_channel_id))
        e.add_field(name="Panel", value=chan(cfg.panel_channel_id))
        e.add_field(name="Minimum account age", value=f"{cfg.min_account_age_days} days" if cfg.min_account_age_days else "off")
        e.add_field(name="Too-new accounts", value=cfg.young_account_action)
        e.add_field(name="Kick if not verified after",
                    value=f"{cfg.kick_unverified_after_minutes} min" if cfg.kick_unverified_after_minutes else "off")
        e.add_field(name="Raid lockdown",
                    value=f"{cfg.raid_joins} joins in {cfg.raid_window_seconds}s" if cfg.raid_joins else "off")
        e.add_field(name="Lockdown", value="ON, verification paused" if cfg.lockdown else "off")
        e.add_field(name="Channel lock",
                    value="on: unverified people only see the verify channel" if cfg.channels_locked
                    else "off: run /verify lock-channels")

        problems = []
        vr = guild.get_role(cfg.verified_role_id) if cfg.verified_role_id else None
        if vr and (p := role_problem(guild, vr)):
            problems.append(p)
        if cfg.channels_locked and vr is None:
            problems.append("Channels are locked but the verified role is gone, so only admins can see them. "
                            "Run /verify unlock-channels, then /verify setup again.")
        if cfg.kick_unverified_after_minutes or cfg.young_account_action == "kick":
            if not guild.me.guild_permissions.kick_members:
                problems.append("Kicking is turned on but I don't have Kick Members.")
        lc = guild.get_channel(cfg.log_channel_id) if cfg.log_channel_id else None
        if lc is not None:
            perms = lc.permissions_for(guild.me)
            if not (perms.send_messages and perms.embed_links):
                problems.append(f"I can't post embeds in {lc.mention}.")
        if problems:
            e.add_field(name="Problems", value="\n".join(f"- {p}" for p in problems), inline=False)
        return e

    @app_commands.command(name="setup", description="Post the Verify panel, then lock the server behind it")
    @app_commands.describe(
        channel="Channel for the Verify button (default: creates #verify)",
        role="Role members get after passing (default: creates Verified)",
        log_channel="Channel for the audit log",
        unverified_role="Optional role given on join and removed after passing",
    )
    async def setup(self, interaction: discord.Interaction, channel: Optional[discord.TextChannel] = None,
                    role: Optional[discord.Role] = None, log_channel: Optional[discord.TextChannel] = None,
                    unverified_role: Optional[discord.Role] = None) -> None:
        guild = interaction.guild
        me = guild.me
        await interaction.response.defer(ephemeral=True, thinking=True)

        if role is None:
            role = discord.utils.get(guild.roles, name="Verified")
            if role is None:
                if not me.guild_permissions.manage_roles:
                    return await interaction.followup.send("I need the Manage Roles permission.", ephemeral=True)
                role = await guild.create_role(name="Verified", reason=f"Verification setup by {interaction.user}")
        problem = role_problem(guild, role)
        if not problem and unverified_role is not None:
            problem = "The verified and unverified roles must be different." if unverified_role == role \
                else role_problem(guild, unverified_role)
        if problem:
            return await interaction.followup.send(problem, ephemeral=True)

        if channel is None:
            channel = discord.utils.get(guild.text_channels, name="verify")
            if channel is None:
                if not me.guild_permissions.manage_channels:
                    return await interaction.followup.send(
                        "Pick a channel, or give me Manage Channels so I can create #verify.", ephemeral=True)
                channel = await guild.create_text_channel("verify", position=0,
                                                          reason=f"Verification setup by {interaction.user}")
        if log_channel is not None and log_channel == channel:
            return await interaction.followup.send("Use a different channel for the log.", ephemeral=True)
        perms = channel.permissions_for(me)
        if not (perms.view_channel and perms.send_messages and perms.embed_links):
            return await interaction.followup.send(
                f"I need View Channel, Send Messages and Embed Links in {channel.mention}.", ephemeral=True)

        cfg = self.bot.store.get(guild.id)
        if cfg.panel_channel_id and cfg.panel_message_id:
            old = guild.get_channel(cfg.panel_channel_id)
            if isinstance(old, discord.TextChannel):
                try:
                    await old.get_partial_message(cfg.panel_message_id).delete()
                except discord.HTTPException:
                    pass

        msg = await channel.send(embed=panel_embed(), view=VerifyPanel(self.bot))
        cfg.verified_role_id = role.id
        cfg.unverified_role_id = unverified_role.id if unverified_role else cfg.unverified_role_id
        if log_channel is not None:
            cfg.log_channel_id = log_channel.id
        cfg.panel_channel_id, cfg.panel_message_id = channel.id, msg.id
        if cfg.setup_at is None:
            cfg.setup_at = time.time()
        self.bot.store.save()

        if cfg.channels_locked:
            # Already locked: re-run it so a new verify or log channel gets the right permissions.
            text = await self.bot.lock_server(guild, interaction.user)
            return await interaction.followup.send(f"Panel posted in {channel.mention}.\n\n{text}", ephemeral=True)
        await interaction.followup.send(
            f"Panel posted in {channel.mention}.\n\n{self.bot.lock_preview(guild)}",
            view=LockConfirmView(self.bot, interaction.user.id), ephemeral=True)

    @app_commands.command(name="lock-channels", description="Hide every channel from people who haven't verified")
    async def lock_channels(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        cfg = self.bot.store.get(guild.id)
        role = guild.get_role(cfg.verified_role_id) if cfg.verified_role_id else None
        verify_ch = guild.get_channel(cfg.panel_channel_id) if cfg.panel_channel_id else None
        if role is None or verify_ch is None:
            return await interaction.response.send_message("Run `/verify setup` first.", ephemeral=True)
        if problem := role_problem(guild, role):
            return await interaction.response.send_message(problem, ephemeral=True)
        await interaction.response.send_message(self.bot.lock_preview(guild),
                                                view=LockConfirmView(self.bot, interaction.user.id), ephemeral=True)

    @app_commands.command(name="unlock-channels", description="Put every channel's permissions back the way they were")
    async def unlock_channels(self, interaction: discord.Interaction) -> None:
        cfg = self.bot.store.get(interaction.guild.id)
        if not cfg.channels_locked and not cfg.lock_snapshot:
            return await interaction.response.send_message("The channels aren't locked.", ephemeral=True)
        await interaction.response.defer(ephemeral=True, thinking=True)
        await interaction.followup.send(await self.bot.unlock_server(interaction.guild, interaction.user),
                                        ephemeral=True)

    @app_commands.command(name="settings", description="Change verification settings (leave blank to just view them)")
    @app_commands.describe(
        min_account_age_days="Accounts younger than this can't verify (0 = off)",
        young_account_action="What happens to accounts under the minimum age",
        kick_unverified_after_minutes="Kick new members who haven't verified after this many minutes (0 = off)",
        raid_joins="This many joins inside the window triggers a lockdown (0 = off)",
        raid_window_seconds="Window for raid_joins, in seconds",
        log_channel="Channel for the audit log",
        unverified_role="Role given on join and removed after passing",
    )
    async def settings(
        self,
        interaction: discord.Interaction,
        min_account_age_days: Optional[app_commands.Range[int, 0, 365]] = None,
        young_account_action: Optional[Literal["deny", "kick"]] = None,
        kick_unverified_after_minutes: Optional[app_commands.Range[int, 0, 10080]] = None,
        raid_joins: Optional[app_commands.Range[int, 0, 500]] = None,
        raid_window_seconds: Optional[app_commands.Range[int, 5, 3600]] = None,
        log_channel: Optional[discord.TextChannel] = None,
        unverified_role: Optional[discord.Role] = None,
    ) -> None:
        guild = interaction.guild
        cfg = self.bot.store.get(guild.id)
        if log_channel is not None and log_channel.id == cfg.panel_channel_id:
            return await interaction.response.send_message("Use a different channel for the log.", ephemeral=True)
        if unverified_role is not None:
            problem = role_problem(guild, unverified_role)
            if not problem and unverified_role.id == cfg.verified_role_id:
                problem = "The verified and unverified roles must be different."
            if problem:
                return await interaction.response.send_message(problem, ephemeral=True)
            cfg.unverified_role_id = unverified_role.id
        if min_account_age_days is not None:
            cfg.min_account_age_days = min_account_age_days
        if young_account_action is not None:
            cfg.young_account_action = young_account_action
        if kick_unverified_after_minutes is not None:
            cfg.kick_unverified_after_minutes = kick_unverified_after_minutes
        if raid_joins is not None:
            cfg.raid_joins = raid_joins
        if raid_window_seconds is not None:
            cfg.raid_window_seconds = raid_window_seconds
        relock = log_channel is not None and log_channel.id != cfg.log_channel_id and cfg.channels_locked
        if log_channel is not None:
            cfg.log_channel_id = log_channel.id
        self.bot.store.save()
        if not relock:
            return await interaction.response.send_message(embed=self._settings_embed(guild), ephemeral=True)
        # Locked server, new log channel: hide it and make sure the bot can post there.
        await interaction.response.defer(ephemeral=True, thinking=True)
        role = guild.get_role(cfg.verified_role_id) if cfg.verified_role_id else None
        verify_ch = guild.get_channel(cfg.panel_channel_id) if cfg.panel_channel_id else None
        if role is not None and verify_ch is not None:
            await channel_lock.lock(guild, role, verify_ch, log_channel, cfg.lock_snapshot,
                                    reason=f"Log channel changed by {interaction.user}")
            self.bot.store.save()
        await interaction.followup.send(embed=self._settings_embed(guild), ephemeral=True)

    @app_commands.command(name="lockdown", description="Pause or resume verification")
    @app_commands.describe(state="on pauses verification, off resumes it")
    async def lockdown(self, interaction: discord.Interaction, state: Literal["on", "off"]) -> None:
        guild = interaction.guild
        cfg = self.bot.store.get(guild.id)
        cfg.lockdown = state == "on"
        if not cfg.lockdown:
            cfg.lockdown_ended_at = time.time()
            self.bot.raids.reset(guild.id)
        self.bot.store.save()
        await self.bot.audit(guild, f"Lockdown {state}", interaction.user, RED if cfg.lockdown else GREEN,
                             f"Set by {interaction.user.mention}")
        await interaction.response.send_message(
            "Verification is paused." if cfg.lockdown else "Verification is open again.", ephemeral=True)

    @app_commands.command(name="approve", description="Verify a member by hand")
    async def approve(self, interaction: discord.Interaction, member: discord.Member) -> None:
        guild = interaction.guild
        cfg = self.bot.store.get(guild.id)
        role = guild.get_role(cfg.verified_role_id) if cfg.verified_role_id else None
        if role is None:
            return await interaction.response.send_message("Run /verify setup first.", ephemeral=True)
        if problem := role_problem(guild, role):
            return await interaction.response.send_message(problem, ephemeral=True)
        await member.add_roles(role, reason=f"Approved by {interaction.user}")
        unverified = guild.get_role(cfg.unverified_role_id) if cfg.unverified_role_id else None
        if unverified and unverified in member.roles:
            await member.remove_roles(unverified, reason=f"Approved by {interaction.user}")
        self.bot.gate.forget((guild.id, member.id))
        await self.bot.audit(guild, "Approved by hand", member, GREEN, f"By {interaction.user.mention}")
        await interaction.response.send_message(f"{member.mention} is verified.", ephemeral=True)

    @app_commands.command(name="revoke", description="Take the verified role away from a member")
    async def revoke(self, interaction: discord.Interaction, member: discord.Member) -> None:
        guild = interaction.guild
        cfg = self.bot.store.get(guild.id)
        role = guild.get_role(cfg.verified_role_id) if cfg.verified_role_id else None
        if role is None:
            return await interaction.response.send_message("Run /verify setup first.", ephemeral=True)
        if role not in member.roles:
            return await interaction.response.send_message(f"{member.mention} isn't verified.", ephemeral=True)
        await member.remove_roles(role, reason=f"Revoked by {interaction.user}")
        await self.bot.audit(guild, "Verification revoked", member, AMBER, f"By {interaction.user.mention}")
        await interaction.response.send_message(f"Removed {role.mention} from {member.mention}.", ephemeral=True)

    @app_commands.command(name="grant-existing", description="Give the verified role to every member already here")
    async def grant_existing(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        cfg = self.bot.store.get(guild.id)
        role = guild.get_role(cfg.verified_role_id) if cfg.verified_role_id else None
        if role is None:
            return await interaction.response.send_message("Run /verify setup first.", ephemeral=True)
        if problem := role_problem(guild, role):
            return await interaction.response.send_message(problem, ephemeral=True)
        targets = [m for m in guild.members if not m.bot and role not in m.roles]
        if not targets:
            return await interaction.response.send_message("Everyone already has the role.", ephemeral=True)
        await interaction.response.defer(ephemeral=True, thinking=True)
        done, failed = await self.bot.grant_to_existing(guild, role, interaction.user)
        await self.bot.audit(guild, "Granted to existing members", interaction.user, GREEN,
                             f"{done} given, {failed} failed")
        msg = f"Gave {role.mention} to {done} member(s)."
        if failed:
            msg += f" {failed} failed (usually members whose top role is above mine)."
        try:
            await interaction.followup.send(msg, ephemeral=True)
        except discord.HTTPException:
            pass  # the interaction token lasts 15 minutes; very large servers can outlast it

    @app_commands.command(name="status", description="Show settings and anything misconfigured")
    async def status(self, interaction: discord.Interaction) -> None:
        await interaction.response.send_message(embed=self._settings_embed(interaction.guild), ephemeral=True)


# ---------------------------------------------------------------- entry point

def load_dotenv(path: Path) -> None:
    """Optional .env next to bot.py (KEY=value lines). Real environment variables win."""
    if not path.is_file():
        return
    for line in path.read_text("utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip("\"'")
        if key and key not in os.environ:
            os.environ[key] = value


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    load_dotenv(HERE / ".env")
    token = os.environ.get("VERIFY_BOT_TOKEN") or os.environ.get("DISCORD_TOKEN")
    if not token:
        print("No token. Set VERIFY_BOT_TOKEN in the environment or in a .env file (see README.md).",
              file=sys.stderr)
        sys.exit(2)
    log.info("discord-verify-bot %s", __version__)
    bot = VerifyBot()
    try:
        bot.run(token, log_handler=None)
    except discord.PrivilegedIntentsRequired:
        print("Turn on Server Members Intent: Developer Portal > your app > Bot > Privileged Gateway Intents.",
              file=sys.stderr)
        sys.exit(1)
    except discord.LoginFailure:
        print("Discord rejected the token. Reset it in the Developer Portal and store it again.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
