#!/usr/bin/env python3
"""Backup schedule math shared by the portal scheduler, the agent API and the UI.

A schedule consists of a desired wall-clock time (hour and minute) and an
interval in hours. The desired time is the anchor of the pattern: with an
interval of 24 hours a backup is due once per day at that time, with an
interval of 6 hours it is due at the anchor and every six hours after it.

Only intervals that keep the anchor stable are allowed: either a divisor of 24
(sub-daily patterns that repeat cleanly across midnight) or a multiple of 24
(whole-day patterns that step from a fixed reference date).
"""

from __future__ import annotations

import hashlib
import os
from datetime import date, datetime, time, timedelta, timezone
from functools import lru_cache
from typing import Any
from zoneinfo import ZoneInfo


INTERVAL_CHOICES = (1, 2, 3, 4, 6, 8, 12, 24, 48, 72, 96, 120, 168)
DEFAULT_INTERVAL_HOURS = 24
MIN_INTERVAL_HOURS = 1
MAX_INTERVAL_HOURS = 168
MAX_OFFSET_MINUTES = 120

# Fixed reference date for intervals of whole days so multi-day patterns stay on
# the same days regardless of when the policy was created or edited.
SLOT_EPOCH = date(2000, 1, 3)

# The checker must not alarm before the next backup is even due. Historically the
# default was 36 hours for a daily schedule, which is exactly this factor.
CHECKER_AGE_FACTOR = 1.5


def normalized_hour(value: Any) -> int:
    hour = int(value)
    if not 0 <= hour <= 23:
        raise ValueError("Stunde muss zwischen 0 und 23 liegen")
    return hour


def normalized_minute(value: Any) -> int:
    minute = int(value)
    if not 0 <= minute <= 59:
        raise ValueError("Minute muss zwischen 0 und 59 liegen")
    return minute


def normalized_interval_hours(value: Any) -> int:
    hours = int(value)
    if not MIN_INTERVAL_HOURS <= hours <= MAX_INTERVAL_HOURS:
        raise ValueError(
            f"Intervall muss zwischen {MIN_INTERVAL_HOURS} und {MAX_INTERVAL_HOURS} Stunden liegen"
        )
    if 24 % hours and hours % 24:
        raise ValueError("Intervall muss ein Teiler von 24 Stunden oder ein Vielfaches von 24 Stunden sein")
    return hours


@lru_cache(maxsize=1)
def system_zone() -> ZoneInfo | None:
    """Return the zone of this machine, or None where it cannot be read."""
    name = os.environ.get("TZ", "").lstrip(":")
    try:
        if name:
            return ZoneInfo(name)
        with open("/etc/localtime", "rb") as handle:
            return ZoneInfo.from_file(handle)
    except (OSError, ValueError, KeyError):
        return None


def local_time(moment: datetime) -> datetime:
    """Return a moment in the zone of this machine, for the schedule functions.

    datetime.astimezone() only carries the offset valid at that moment. With it,
    the slot of a night whose clocks change would move by an hour afterwards
    and count as a new one, so the same day would be backed up twice.
    """
    return moment.astimezone(system_zone())


def _slot_at(day: date, hour: int, minute: int, tzinfo: Any) -> datetime:
    return datetime.combine(day, time(hour, minute), tzinfo)


def schedule_window(now: datetime, hour: int, minute: int, interval_hours: int) -> tuple[datetime, datetime]:
    """Return the slot that is currently open and the slot that follows it.

    The current slot is the most recent scheduled time at or before ``now``.
    Slots of whole days keep their wall-clock time when the clocks change;
    shorter intervals keep their real distance.
    """
    hour = normalized_hour(hour)
    minute = normalized_minute(minute)
    interval_hours = normalized_interval_hours(interval_hours)
    tzinfo = now.tzinfo
    if interval_hours % 24 == 0:
        step = timedelta(days=interval_hours // 24)
        offset = (now.date() - SLOT_EPOCH).days % step.days
        current = _slot_at(now.date() - timedelta(days=offset), hour, minute, tzinfo)
        if current > now:
            current = _slot_at(current.date() - step, hour, minute, tzinfo)
        return current, _slot_at(current.date() + step, hour, minute, tzinfo)
    if now.utcoffset() is not None:
        tzinfo = timezone(now.utcoffset())
        now = now.astimezone(tzinfo)
    step = timedelta(hours=interval_hours)
    current = _slot_at(now.date(), hour, minute, tzinfo)
    while current > now:
        current -= step
    while current + step <= now:
        current += step
    return current, current + step


def normalized_offset_minutes(value: Any, interval_hours: int) -> int:
    """Clamp the random start offset so neighbouring slots cannot overlap."""
    offset = int(value or 0)
    if offset < 0:
        raise ValueError("Startversatz darf nicht negativ sein")
    if offset > MAX_OFFSET_MINUTES:
        raise ValueError(f"Startversatz darf hoechstens {MAX_OFFSET_MINUTES} Minuten betragen")
    return min(offset, normalized_interval_hours(interval_hours) * 60 // 4)


def slot_jitter(seed: str, slot: datetime, offset_minutes: int) -> int:
    """Return a stable pseudo-random shift in [-offset, +offset] for one slot.

    The value only depends on the seed and the slot, so every scheduler pass
    agrees on the same start time instead of moving the target continuously.
    """
    if offset_minutes <= 0:
        return 0
    digest = hashlib.blake2b(f"{seed}|{slot.isoformat()}".encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "big") % (offset_minutes * 2 + 1) - offset_minutes


def slot_plan(
    now: datetime,
    hour: int,
    minute: int,
    interval_hours: int,
    offset_minutes: int = 0,
    seed: str = "",
) -> dict[str, Any]:
    """Return the current slot with its acceptance window and planned start.

    A slot is current from the start of its window on, not only from the desired
    time: the random shift goes both ways, so a source may have to start earlier.
    """
    offset = normalized_offset_minutes(offset_minutes, interval_hours)
    span = timedelta(minutes=offset)
    current, following = schedule_window(now + span, hour, minute, interval_hours)
    return {
        "slot": current,
        "next_slot": following,
        "offset_minutes": offset,
        # A backup started anywhere inside the window counts for this slot, so an
        # early forced run is not repeated once the planned start arrives.
        "window_start": current - span,
        "next_window_start": following - span,
        "planned_start": current + timedelta(minutes=slot_jitter(seed, current, offset)),
        "next_planned_start": following + timedelta(minutes=slot_jitter(seed, following, offset)),
    }


def is_due(
    now: datetime,
    last_success: datetime | None,
    hour: int,
    minute: int,
    interval_hours: int,
    offset_minutes: int = 0,
    seed: str = "",
) -> tuple[bool, datetime, datetime]:
    """Return whether the interval elapsed plus the current and the next window."""
    plan = slot_plan(now, hour, minute, interval_hours, offset_minutes, seed)
    due = last_success is None or last_success < plan["window_start"]
    return due, plan["window_start"], plan["next_window_start"]


def next_due_at(
    now: datetime,
    last_success: datetime | None,
    hour: int,
    minute: int,
    interval_hours: int,
    offset_minutes: int = 0,
    seed: str = "",
) -> datetime:
    """Return the point in time at which the next backup may start."""
    plan = slot_plan(now, hour, minute, interval_hours, offset_minutes, seed)
    due = last_success is None or last_success < plan["window_start"]
    return plan["planned_start"] if due else plan["next_planned_start"]


def schedule_state(
    now: datetime,
    last_success: datetime | None,
    hour: int,
    minute: int,
    interval_hours: int,
    offset_minutes: int = 0,
    seed: str = "",
) -> dict[str, Any]:
    """Return a JSON-serialisable view of the schedule for agents and templates."""
    plan = slot_plan(now, hour, minute, interval_hours, offset_minutes, seed)
    due = last_success is None or last_success < plan["window_start"]
    return {
        "hour": normalized_hour(hour),
        "minute": normalized_minute(minute),
        "interval_hours": normalized_interval_hours(interval_hours),
        "offset_minutes": plan["offset_minutes"],
        "current_slot": plan["window_start"].isoformat(),
        "next_slot": plan["next_window_start"].isoformat(),
        "planned_start": plan["planned_start"].isoformat(),
        "next_due_at": (plan["planned_start"] if due else plan["next_planned_start"]).isoformat(),
        "last_success_at": last_success.isoformat() if last_success else None,
        "due": due,
        "ready": due and now >= plan["planned_start"],
    }


def describe(hour: int, minute: int, interval_hours: int, offset_minutes: int = 0) -> str:
    """Return a short German description such as 'täglich 02:00 ± 15 min'."""
    hour = normalized_hour(hour)
    minute = normalized_minute(minute)
    interval_hours = normalized_interval_hours(interval_hours)
    offset = normalized_offset_minutes(offset_minutes, interval_hours)
    clock = f"{hour:02d}:{minute:02d}"
    if offset:
        clock += f" ± {offset} min"
    if interval_hours == 24:
        return f"täglich {clock}"
    if interval_hours < 24:
        return f"alle {interval_hours} Stunden ab {clock}"
    days = interval_hours // 24
    if days == 7:
        return f"wöchentlich {clock}"
    return f"alle {days} Tage {clock}"


def checker_max_age_hours(interval_hours: int, offset_minutes: int = 0) -> float:
    """Return the backup age after which the checker should raise an alarm."""
    hours = normalized_interval_hours(interval_hours)
    offset = normalized_offset_minutes(offset_minutes, hours)
    return round(hours * CHECKER_AGE_FACTOR + offset / 60, 2)


MAX_DAILY_TIMES = 24


def normalized_times(value: Any) -> tuple[str, ...]:
    """Return fixed clock times such as '6, 14:00 22' as sorted, unique 'HH:MM' entries."""
    found: set[tuple[int, int]] = set()
    for item in str(value or "").replace(";", ",").replace(",", " ").split():
        hour, _, minute = item.partition(":")
        if not (hour.isascii() and hour.isdigit()) or not (minute or "0").isascii() or not (minute or "0").isdigit():
            raise ValueError(f"Keine Uhrzeit: {item[:20]}")
        found.add((normalized_hour(hour), normalized_minute(minute or 0)))
    if not found:
        raise ValueError("Mindestens eine Uhrzeit angeben, zum Beispiel 06:00, 14:00, 22:00")
    if len(found) > MAX_DAILY_TIMES:
        raise ValueError(f"Hoechstens {MAX_DAILY_TIMES} Uhrzeiten je Tag")
    return tuple(f"{hour:02d}:{minute:02d}" for hour, minute in sorted(found))


def times_window(now: datetime, times: tuple[str, ...]) -> tuple[datetime, datetime]:
    """Return the most recent fixed time at or before ``now`` and the one after it.

    The times are wall-clock times, so they stay where they are when the clocks
    change. Moments are compared, not clock readings: an hour that exists twice
    or not at all must neither repeat nor lose a slot.
    """
    slots = sorted((
        _slot_at(now.date() + timedelta(days=day), *(int(part) for part in clock.split(":")), now.tzinfo)
        for day in (-1, 0, 1, 2) for clock in times
    ), key=datetime.timestamp)
    current = max((slot for slot in slots if slot.timestamp() <= now.timestamp()), key=datetime.timestamp)
    return current, next(slot for slot in slots if slot.timestamp() > now.timestamp())


def largest_gap_hours(times: tuple[str, ...]) -> float:
    """Return the longest distance between two neighbouring fixed times, across midnight too."""
    minutes = [int(clock[:2]) * 60 + int(clock[3:]) for clock in times]
    return max(
        (following - current) for current, following in zip(minutes, minutes[1:] + [minutes[0] + 24 * 60])
    ) / 60


def describe_times(times: tuple[str, ...]) -> str:
    """Return a short German description such as 'täglich 06:00, 14:00 und 22:00'."""
    return "täglich " + (times[0] if len(times) == 1 else ", ".join(times[:-1]) + " und " + times[-1])
