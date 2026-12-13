"""The disclosure created by honouring a withdrawal at the last distance.

The tests that matter here are the ones that would fail if the attack were being flattered: the
baseline control, the degeneracy check, and the threshold prediction. The first version of this module
had no baseline and reported single draws, and concluded — wrongly — that rounding never defends. These
assertions exist so that cannot happen again silently.
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from crp.differencing import (
    MEAN_SBP,
    SD_SBP,
    USEFUL_WITHIN,
    attempt,
    measured_threshold,
    predicted_threshold,
    recover_once,
    regression_leak,
)

FAST = 120  # draws; enough for the medians below to be stable, fast enough for a test suite


def test_an_unrounded_mean_gives_the_record_back_exactly() -> None:
    values = np.array([131.0, 120.0, 140.0, 118.0, 125.0])
    withdrawn, recovered, _ = recover_once(values, decimals=None)
    assert withdrawn == pytest.approx(131.0)
    assert recovered == pytest.approx(131.0, abs=1e-9)


def test_the_attack_is_total_when_the_mean_is_published_in_full() -> None:
    for n in (10, 1000, 10_000):
        result = attempt(n, decimals=None, draws=FAST)
        assert result.median_error < 1e-6, n
        assert result.success_rate == 1.0, n


def test_the_baseline_is_a_real_control_and_not_a_straw_man() -> None:
    """Guessing the published cohort mean succeeds about a quarter of the time by itself, which is
    simply how often a normal draw lands within 5 mmHg of the mean. If the baseline were near zero the
    comparison would prove nothing."""
    expected = math.erf(USEFUL_WITHIN / (SD_SBP * math.sqrt(2)))
    for n in (100, 1000):
        result = attempt(n, decimals=None, draws=FAST)
        assert result.baseline_success_rate == pytest.approx(expected, abs=0.12), n
        assert result.median_baseline_error == pytest.approx(0.6745 * SD_SBP, rel=0.25)


def test_rounding_defeats_the_attack_in_a_large_cohort() -> None:
    result = attempt(10_000, decimals=1, draws=FAST)
    assert result.success_rate == 0.0
    assert result.advantage == pytest.approx(1.0, abs=0.2), (
        "the recovery should have degenerated to the cohort mean, which is what advantage ~1 means")


def test_rounding_does_not_defend_a_small_cohort() -> None:
    result = attempt(10, decimals=1, draws=FAST)
    assert result.success_rate > 0.8
    assert result.advantage > 10


def test_the_degenerate_recovery_returns_the_cohort_mean() -> None:
    """The specific failure the first version of this module mistook for success: at large n the two
    published means round to the same value, their rounding errors cancel, and the subtraction returns
    the cohort mean. An attack that returns the mean has recovered nothing."""
    rng = np.random.default_rng(3)
    values = rng.normal(MEAN_SBP, SD_SBP, size=20_000)
    _, recovered, after_mean = recover_once(values, decimals=1)
    assert recovered == pytest.approx(after_mean, abs=1.0)


@pytest.mark.parametrize("decimals", [0, 1, 2])
def test_the_measured_threshold_matches_the_predicted_one(decimals: int) -> None:
    """The prediction n ~ sd * 10^decimals comes from the algebra, before the measurement. The grid is
    half-decade spaced, so agreement means the measured threshold is the first grid point at or above
    the prediction — not that the two numbers are equal."""
    predicted = predicted_threshold(decimals)
    measured = measured_threshold(decimals, draws=FAST)
    assert measured is not None, decimals
    assert predicted <= measured <= predicted * 3.5, (decimals, predicted, measured)


def test_thresholds_scale_with_the_rounding_unit() -> None:
    assert (measured_threshold(0, draws=FAST)
            < measured_threshold(1, draws=FAST)
            < measured_threshold(2, draws=FAST))


def test_published_sufficient_statistics_give_the_record_back_exactly() -> None:
    result = regression_leak()
    assert result["sufficient_statistics_error"] < 1e-6


def test_coefficients_alone_give_no_recovery() -> None:
    """The honest other half: a table of coefficients without sufficient statistics is not a recovery
    channel, and saying otherwise would overstate the result."""
    result = regression_leak()
    assert result["coefficients_only_error"] > USEFUL_WITHIN
