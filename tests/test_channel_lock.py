"""Channel lock/unlock against a small model of Discord's permission rules."""
import asyncio
from types import SimpleNamespace

import discord
import pytest
from discord import PermissionOverwrite as PO
from discord import Permissions

import channel_lock

EVERYONE_BASE = Permissions(view_channel=True, send_messages=True, read_message_history=True, add_reactions=True,
                            create_public_threads=True, create_private_threads=True, send_messages_in_threads=True,
                            embed_links=True, attach_files=True)
BOT_PERMS = Permissions(378225675346)  # the invite link's permissions


class FakeRole:
    def __init__(self, id, name, perms=Permissions.none()):
        self.id, self.name, self.permissions = id, name, perms

    def __repr__(self):
        return self.name


class FakeMember:
    def __init__(self, id, roles):
        self.id, self.roles = id, roles

    @property
    def guild_permissions(self):
        value = 0
        for r in self.roles:
            value |= r.permissions.value
        return Permissions(value)


def _apply(value, ow):
    if ow is None:
        return value
    allow, deny = ow.pair()
    return (value & ~deny.value) | allow.value


class FakeChannel:
    def __init__(self, guild, id, name, overwrites=None, forbidden=False):
        self.guild, self.id, self.name = guild, id, name
        self._ow = dict(overwrites or {})
        self.forbidden = forbidden
        self.calls = 0

    @property
    def overwrites(self):
        return dict(self._ow)

    def overwrites_for(self, target):
        ow = self._ow.get(target)
        return PO.from_pair(*ow.pair()) if ow else PO()

    def permissions_for(self, target):
        everyone = self.guild.default_role
        roles = target.roles if isinstance(target, FakeMember) else ([target] if target is not everyone else [])
        value = everyone.permissions.value
        for r in roles:
            value |= r.permissions.value
        value = _apply(value, self._ow.get(everyone))
        allow = deny = 0
        for r in roles:
            if r is not everyone and r in self._ow:
                a, d = self._ow[r].pair()
                allow, deny = allow | a.value, deny | d.value
        value = (value & ~deny) | allow
        if isinstance(target, FakeMember):
            value = _apply(value, self._ow.get(target))
        return Permissions(value)

    async def set_permissions(self, target, *, overwrite, reason=None):
        self.calls += 1
        if self.forbidden:
            raise discord.Forbidden(SimpleNamespace(status=403, reason="Forbidden"), "Missing Permissions")
        if overwrite is None:
            self._ow.pop(target, None)
        else:
            self._ow[target] = PO.from_pair(*overwrite.pair())

    def state(self):
        return {t.name: tuple(p.value for p in ow.pair()) for t, ow in self._ow.items()}


class FakeGuild:
    def __init__(self, everyone, bot_role):
        self.default_role = everyone
        self.me = FakeMember(10, [everyone, bot_role])
        self.channels = []

    def add(self, name, overwrites=None, **kw):
        ch = FakeChannel(self, 100 + len(self.channels), name, overwrites, **kw)
        self.channels.append(ch)
        return ch

    def get_channel(self, id):
        return next((c for c in self.channels if c.id == id), None)


@pytest.fixture
def server():
    everyone = FakeRole(1, "@everyone", EVERYONE_BASE)
    verified = FakeRole(2, "Verified")
    mod = FakeRole(3, "Mod")
    guild = FakeGuild(everyone, FakeRole(4, "Bot", BOT_PERMS))
    s = SimpleNamespace(guild=guild, everyone=everyone, verified=verified, mod=mod)
    s.general = guild.add("general")
    s.rules = guild.add("rules", {everyone: PO(send_messages=False)})
    s.mods = guild.add("mods", {everyone: PO(view_channel=False), mod: PO(view_channel=True)})
    s.verify = guild.add("verify")
    s.log = guild.add("log")
    s.unverified_user = FakeMember(20, [everyone])
    s.verified_user = FakeMember(21, [everyone, verified])
    s.mod_user = FakeMember(22, [everyone, verified, mod])
    return s


def visible(member, guild):
    return {c.name for c in guild.channels if c.permissions_for(member).view_channel}


def run(coro):
    return asyncio.run(coro)


def test_lock_hides_everything_but_verify(server):
    s, snap = server, {}
    before = {c.name: c.state() for c in s.guild.channels}
    report = run(channel_lock.lock(s.guild, s.verified, s.verify, s.log, snap, "test"))

    assert sorted(report.hidden) == ["#general", "#rules"]
    assert report.already_private == 1 and report.failed == []

    assert visible(s.unverified_user, s.guild) == {"verify"}
    p = s.verify.permissions_for(s.unverified_user)
    assert not (p.send_messages or p.add_reactions or p.create_public_threads or p.send_messages_in_threads)
    assert p.read_message_history  # they can still read the panel

    assert visible(s.verified_user, s.guild) == {"general", "rules"}
    assert not s.rules.permissions_for(s.verified_user).send_messages  # the old send deny survives
    assert visible(s.mod_user, s.guild) == {"general", "rules", "mods"}

    bot = s.guild.me
    for ch in (s.verify, s.log):
        p = ch.permissions_for(bot)
        assert p.view_channel and p.send_messages and p.embed_links

    assert s.mods.state() == before["mods"]  # private channel untouched


def test_unlock_restores_exact_permissions(server):
    s, snap = server, {}
    before = {c.name: c.state() for c in s.guild.channels}
    run(channel_lock.lock(s.guild, s.verified, s.verify, s.log, snap, "test"))
    restored, failed = run(channel_lock.unlock(s.guild, s.verified, snap, "test"))
    assert failed == [] and restored == 4 and snap == {}
    assert {c.name: c.state() for c in s.guild.channels} == before


def test_locking_twice_keeps_the_original_snapshot(server):
    s, snap = server, {}
    before = {c.name: c.state() for c in s.guild.channels}
    run(channel_lock.lock(s.guild, s.verified, s.verify, s.log, snap, "test"))
    second = run(channel_lock.lock(s.guild, s.verified, s.verify, s.log, snap, "test"))
    assert second.hidden == []  # nothing left to hide
    run(channel_lock.unlock(s.guild, s.verified, snap, "test"))
    assert {c.name: c.state() for c in s.guild.channels} == before


def test_failed_channel_is_reported_and_others_still_lock(server):
    s, snap = server, {}
    stuck = s.guild.add("stuck", forbidden=True)
    report = run(channel_lock.lock(s.guild, s.verified, s.verify, s.log, snap, "test"))
    assert report.failed == ["#stuck"]
    assert stuck.permissions_for(s.unverified_user).view_channel  # still open, and the admin is told
    assert visible(s.unverified_user, s.guild) == {"verify", "stuck"}


def test_bot_without_thread_perms_still_locks(server):
    s, snap = server, {}
    s.guild.me.roles[1].permissions = Permissions(manage_roles=True, view_channel=True, send_messages=True,
                                                  embed_links=True, attach_files=True)
    report = run(channel_lock.lock(s.guild, s.verified, s.verify, s.log, snap, "test"))
    assert report.failed == []
    assert visible(s.unverified_user, s.guild) == {"verify"}
    assert not s.verify.permissions_for(s.unverified_user).send_messages


def test_will_hide_preview(server):
    s = server
    assert {c.name for c in channel_lock.will_hide(s.guild, s.verify, s.log)} == {"general", "rules"}


def test_hide_new_channel(server):
    s, snap = server, {}
    run(channel_lock.lock(s.guild, s.verified, s.verify, s.log, snap, "test"))
    new_public = s.guild.add("new-chat")
    new_private = s.guild.add("staff", {s.everyone: PO(view_channel=False)})
    assert run(channel_lock.hide_channel(new_public, s.verified, snap, "test"))
    assert not run(channel_lock.hide_channel(new_private, s.verified, snap, "test"))
    assert visible(s.unverified_user, s.guild) == {"verify"}
    assert "new-chat" in visible(s.verified_user, s.guild)
    run(channel_lock.unlock(s.guild, s.verified, snap, "test"))
    assert new_public.state() == {}  # back to no overwrites, as created
