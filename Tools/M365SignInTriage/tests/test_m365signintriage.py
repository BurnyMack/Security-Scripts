"""Boundary tests for m365signintriage (the shared contract is in Tools/tests)."""

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from secscripts import testing

_DIR = Path(__file__).resolve().parents[1]
tool = testing.load_module(_DIR / "m365signintriage.py")
START = datetime(2026, 1, 1)


def _signin(hours, point=None, country=""):
    return {"time": START + timedelta(hours=hours), "point": point, "country": country}


@pytest.mark.parametrize("speed,flagged", [(901, True), (899, False)])
def test_speed_boundary(speed, flagged):
    far = (0.0, 10.0)
    hours = tool.distance_km((0.0, 0.0), far) / speed
    result = tool.travel(_signin(0, (0.0, 0.0)), _signin(hours, far), 900, 1)
    assert bool(result) is flagged


def test_nearby_places_are_not_travel():
    assert tool.travel(_signin(0, (51.5, 0.0)), _signin(0, (51.6, 0.0)), 900, 1) is None


@pytest.mark.parametrize("hours,flagged", [(0.9, True), (1.0, False)])
def test_country_fallback_boundary(hours, flagged):
    result = tool.travel(_signin(0, country="GB"), _signin(hours, country="FR"), 900, 1)
    assert bool(result) is flagged
