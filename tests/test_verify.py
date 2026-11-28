import asyncio
import io
import logging
from types import SimpleNamespace

import pytest
from PIL import Image

import captcha
from gate import Gate, Outcome, RaidDetector


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


# ---- captcha

def test_code_uses_safe_alphabet():
    for _ in range(200):
        code = captcha.generate_code()
        assert len(code) == 6
        assert set(code) <= set(captcha.ALPHABET)
    assert not set("0O1IL72Z5S8B") & set(captcha.ALPHABET)


def test_render_is_a_png_of_the_right_size():
    png = captcha.render("ACD349")
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    img = Image.open(io.BytesIO(png))
    assert img.size == (captcha.WIDTH, captcha.HEIGHT)


def test_render_without_freetype(monkeypatch):
    monkeypatch.setattr(captcha, "_font", lambda size: __import__("PIL.ImageFont").ImageFont.load_default())
    img = Image.open(io.BytesIO(captcha.render("ACD349")))
    assert img.size == (captcha.WIDTH, captcha.HEIGHT)


def test_renders_differ_for_same_code():
    assert captcha.render("ACD349") != captcha.render("ACD349")


def test_normalize():
    assert captcha.normalize(" ac d3 47\n") == "ACD347"


# ---- gate

def test_correct_answer_passes():
    gate = Gate(clock=FakeClock())
    code = gate.issue("u")
    assert gate.check("u", code.lower()).outcome is Outcome.PASSED


def test_non_ascii_answer_counts_as_wrong_not_crash():
    gate = Gate(clock=FakeClock())
    gate.issue("u")
    assert gate.check("u", "ÄBC12😀").outcome is Outcome.WRONG


def test_code_is_single_use():
    gate = Gate(clock=FakeClock())
    code = gate.issue("u")
    assert gate.check("u", code).outcome is Outcome.PASSED
    assert gate.check("u", code).outcome is Outcome.EXPIRED


def test_wrong_answer_burns_the_code():
    gate = Gate(clock=FakeClock())
    code = gate.issue("u")
    r = gate.check("u", "WRONG1")
    assert r.outcome is Outcome.WRONG and r.tries_left == 2
    assert gate.check("u", code).outcome is Outcome.EXPIRED


def test_lockout_after_max_fails_then_expiry():
    clock = FakeClock()
    gate = Gate(max_fails=3, lockout=600, clock=clock)
    for expected in (Outcome.WRONG, Outcome.WRONG, Outcome.LOCKED):
        gate.issue("u")
        assert gate.check("u", "nope").outcome is expected
    assert gate.locked_for("u") == pytest.approx(600)
    code = gate.issue("u")
    assert gate.check("u", code).outcome is Outcome.LOCKED  # even the right code is refused
    clock.now += 601
    assert gate.locked_for("u") == 0
    code = gate.issue("u")
    assert gate.check("u", code).outcome is Outcome.PASSED


def test_old_failures_age_out():
    clock = FakeClock()
    gate = Gate(max_fails=3, lockout=600, clock=clock)
    for _ in range(2):
        gate.issue("u")
        gate.check("u", "nope")
    clock.now += 700
    gate.issue("u")
    r = gate.check("u", "nope")
    assert r.outcome is Outcome.WRONG and r.tries_left == 2


def test_code_expires():
    clock = FakeClock()
    gate = Gate(ttl=120, clock=clock)
    code = gate.issue("u")
    clock.now += 121
    assert gate.check("u", code).outcome is Outcome.EXPIRED


def test_users_are_independent():
    gate = Gate(clock=FakeClock())
    a, b = gate.issue("a"), gate.issue("b")
    assert gate.check("b", b).outcome is Outcome.PASSED
    assert gate.check("a", a).outcome is Outcome.PASSED


def test_sweep_clears_stale_state():
    clock = FakeClock()
    gate = Gate(ttl=120, lockout=600, clock=clock)
    gate.issue("a")
    for _ in range(3):
        gate.issue("b")
        gate.check("b", "nope")
    clock.now += 601
    gate.sweep()
    assert not gate._pending and not gate._locked_until and not gate._fails


# ---- raid detection

def test_raid_triggers_inside_window():
    clock = FakeClock()
    raids = RaidDetector(clock=clock)
    hits = []
    for _ in range(5):
        hits.append(raids.record_join(1, threshold=5, window=30))
        clock.now += 5
    assert hits == [False, False, False, False, True]


def test_raid_window_slides():
    clock = FakeClock()
    raids = RaidDetector(clock=clock)
    for _ in range(10):
        assert not raids.record_join(1, threshold=5, window=30)
        clock.now += 10  # one join every 10 s never puts 5 inside 30 s


def test_raid_detection_off_at_zero():
    raids = RaidDetector(clock=FakeClock())
    assert not any(raids.record_join(1, threshold=0, window=30) for _ in range(50))


# ---- bot module

@pytest.fixture
def vb(monkeypatch, tmp_path):
    import bot
    monkeypatch.setattr(bot, "CONFIG_PATH", tmp_path / "guilds.json")
    return bot


def test_fmt_duration(vb):
    assert vb.fmt_duration(45) == "45s"
    assert vb.fmt_duration(600) == "10m"
    assert vb.fmt_duration(3720) == "1h 2m"
    assert vb.fmt_duration(86400 * 5) == "5d"


def test_config_roundtrip_ignores_unknown_keys(vb, tmp_path):
    path = tmp_path / "guilds.json"
    store = vb.ConfigStore(path)
    cfg = store.get(42)
    cfg.verified_role_id = 7
    cfg.min_account_age_days = 3
    cfg.channels_locked = True
    cfg.lock_snapshot = {"123": {"everyone": None, "verified": [1024, 0]}}
    store.save()
    text = path.read_text("utf-8").replace('"lockdown": false', '"lockdown": false, "old_field": 1')
    path.write_text(text, "utf-8")
    again = vb.ConfigStore(path).get(42)
    assert again.verified_role_id == 7 and again.min_account_age_days == 3
    assert again.channels_locked and again.lock_snapshot["123"]["verified"] == [1024, 0]


def test_command_tree(vb):
    bot = vb.VerifyBot()
    cmds = {c.name: c for c in bot.tree.get_commands()}
    assert set(cmds) == {"verify"}
    subs = {c.name for c in cmds["verify"].commands}
    assert subs == {"setup", "settings", "lockdown", "approve", "revoke", "grant-existing", "status",
                    "lock-channels", "unlock-channels"}
    # Every command must serialize to a valid payload for Discord.
    for c in cmds["verify"].commands:
        c.to_dict(bot.tree)
    assert cmds["verify"].default_permissions.manage_guild


# ---- fixes found in review

def test_load_dotenv(vb, tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text('# comment\nVERIFY_BOT_TOKEN="abc.def.ghi"\nALREADY=from-file\n\nnot a pair\n', "utf-8")
    monkeypatch.delenv("VERIFY_BOT_TOKEN", raising=False)
    monkeypatch.setenv("ALREADY", "from-env")
    vb.load_dotenv(env)
    import os
    assert os.environ["VERIFY_BOT_TOKEN"] == "abc.def.ghi"
    assert os.environ["ALREADY"] == "from-env"  # real environment wins
    vb.load_dotenv(tmp_path / "missing.env")    # no file is fine


def test_joined_before_time(vb):
    from datetime import datetime, timezone
    m = SimpleNamespace(joined_at=datetime(2026, 1, 1, tzinfo=timezone.utc))
    cutoff = datetime(2026, 6, 1, tzinfo=timezone.utc).timestamp()
    assert vb.joined_before_time(m, cutoff)
    assert not vb.joined_before_time(m, m.joined_at.timestamp())
    assert vb.joined_before_time(SimpleNamespace(joined_at=None), cutoff)


def test_audit_throttle(vb, caplog):
    bot = vb.VerifyBot()
    guild = SimpleNamespace(id=1, name="g", get_channel=lambda _id: None)
    member = SimpleNamespace(id=5, mention="<@5>")
    caplog.set_level(logging.INFO, logger="verify-bot")

    async def spam():
        for _ in range(5):
            await bot.audit(guild, "Blocked: account too new", member, vb.AMBER, "x", throttle=True)
        await bot.audit(guild, "Joined", member, vb.GREY, "y")  # unthrottled events still log
    asyncio.run(spam())
    lines = [r.getMessage() for r in caplog.records]
    assert sum("Blocked" in line for line in lines) == 1
    assert sum("Joined" in line for line in lines) == 1


def _member(guild, roles, mid=5):
    return SimpleNamespace(guild=guild, bot=False, id=mid, roles=roles)


def test_revoke_restarts_kick_clock_and_regrant_clears_it(vb):
    bot = vb.VerifyBot()
    cfg = bot.store.get(1)
    cfg.verified_role_id = 7
    guild = SimpleNamespace(id=1, get_role=lambda _id: None)
    verified = SimpleNamespace(id=7)
    asyncio.run(bot.on_member_update(_member(guild, [verified]), _member(guild, [])))
    assert "5" in cfg.revoked_at
    asyncio.run(bot.on_member_update(_member(guild, []), _member(guild, [verified])))
    assert "5" not in cfg.revoked_at


def test_revoke_gives_back_unverified_role(vb):
    bot = vb.VerifyBot()
    cfg = bot.store.get(1)
    cfg.verified_role_id, cfg.unverified_role_id = 7, 8
    unverified = SimpleNamespace(id=8)
    added = []

    async def add_roles(role, reason=None):
        added.append(role)
    guild = SimpleNamespace(id=1, get_role=lambda rid: unverified if rid == 8 else None)
    after = _member(guild, [])
    after.add_roles = add_roles
    asyncio.run(bot.on_member_update(_member(guild, [SimpleNamespace(id=7)]), after))
    assert added == [unverified]


def test_leaving_a_server_deletes_its_settings(vb):
    bot = vb.VerifyBot()
    bot.store.get(1).verified_role_id = 7
    bot.store.save()
    asyncio.run(bot.on_guild_remove(SimpleNamespace(id=1, name="g")))
    assert bot.store.find(1) is None
    assert vb.ConfigStore(vb.CONFIG_PATH).find(1) is None
