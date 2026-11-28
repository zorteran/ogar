"""Mission time window requests: ``last N hours`` or an explicit range, checked against scope.

The window narrows the operation's scope window for one mission. A request that does not lie
inside the scope window is refused, never clamped: an analyst who asked for "the last 48 hours"
must not silently get something else.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from ogar.domain.models import Scope, TimeRange
from ogar.hunt.service import HuntError

#: how far behind "now" a rolling scope window's end may be and still count as "now"
ROLLING_TOLERANCE = timedelta(seconds=60)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def resolve_window(
    scope: Scope,
    *,
    last_hours: int | None = None,
    window_from: datetime | None = None,
    window_to: datetime | None = None,
    now: datetime | None = None,
) -> TimeRange | None:
    """The mission window asked for, or ``None`` when nothing was asked (operation window).

    ``last_hours`` counts back from now and excludes an explicit range. With only one end of a
    range given, the other end is the operation's own. Raises :class:`HuntError` (message for
    the caller) when the request is contradictory or not inside the operation's window.
    """
    if last_hours is None and window_from is None and window_to is None:
        return None
    if last_hours is not None and (window_from is not None or window_to is not None):
        raise HuntError("give either last_hours or window_from/window_to, not both")
    if last_hours is not None:
        if last_hours < 1:
            raise HuntError("last_hours must be at least 1")
        end = _aware(now) if now else datetime.now(UTC)
        # A rolling operation window ends at the "now" of the moment the scope was resolved,
        # a few microseconds before this "now": the same instant, not a request outside scope.
        if timedelta(0) < end - scope.time_to <= ROLLING_TOLERANCE:
            end = scope.time_to
        start = end - timedelta(hours=last_hours)
    else:
        start = _aware(window_from) if window_from else scope.time_from
        end = _aware(window_to) if window_to else scope.time_to
    if start >= end:
        raise HuntError("mission window start must be before its end")
    if start < scope.time_from or end > scope.time_to:
        raise HuntError(
            f"requested window {start.isoformat()} .. {end.isoformat()} is outside the "
            f"operation's time window ({scope.time_from.isoformat()} .. "
            f"{scope.time_to.isoformat()}); it is not clamped"
        )
    return TimeRange(start=start, end=end)
