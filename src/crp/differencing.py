"""What happens when you try to honour a withdrawal at the last distance.

`propagation.py` establishes that a derived artefact — a cohort statistic, a published figure, a fitted
coefficient — is not reached by a revocation at any delay. The obvious remedy, and the only one anyone
proposes, is to recompute the artefact without the withdrawn record and publish the corrected version.

That remedy is a disclosure.

An aggregate published before the withdrawal and the same aggregate published after it differ by
exactly one record, and anyone holding both can recover that record by arithmetic. This is the
differencing attack, which is not new. What is specific to revocation is the part the decomposition
makes visible:

  **The two distances compose.** The attack needs an adversary who kept the earlier version. Distance
  three — copies already distributed are not recalled — guarantees that there is one. So the failure at
  distance three is what makes the attempt to comply at distance four exploitable, and a system that
  succeeded at three would be safe at four. They are not independent problems, and a mechanism that
  fixes only the later one makes things worse rather than better.

  **The attack is targeted for free.** In the ordinary setting an adversary has to engineer two
  overlapping queries and does not know whose record the difference isolates. Here the compliance
  mechanism engineers them, and the fact of the republication announces that someone withdrew. The
  adversary learns a specific person's value and learns that that person asked to be removed, which is
  itself information about them.

The arithmetic is elementary and that is the point: this needs no adversarial sophistication, only
subtraction and a copy of last month's table.

## Measuring it honestly

A recovery is only an attack if it beats what the adversary already had. The published table gives them
the cohort mean, so guessing the mean is free; an attack that returns the cohort mean has recovered
nothing, however close it lands when the withdrawn record happens to be typical. Every figure below is
therefore reported against that baseline, over many draws rather than one.

This matters more than it sounds. The first version of this module reported single draws against no
baseline and concluded that rounding never defends. It does — the error scales with how far the
withdrawn record sits from the mean, not with the cohort size, because the two published means round to
the same value once the cohort is large and their rounding errors cancel instead of accumulating. The
correct statement is a threshold, and it is derived and then measured below.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass

import numpy as np

#: A plausible adult systolic blood pressure distribution, used only so that the recovered value is in
#: units a reader can judge. Nothing in the attack depends on the distribution.
MEAN_SBP, SD_SBP = 128.0, 16.0

#: Recovery counts as useful to an adversary when the error is smaller than the difference the value
#: would be read for. 5 mmHg is roughly the effect size of a first-line antihypertensive, so an error
#: below it identifies the patient's reading for any practical purpose.
USEFUL_WITHIN = 5.0

#: Draws per configuration. One draw says nothing: the error depends on where the withdrawn record sits
#: in the distribution, which is the thing being averaged over.
DRAWS = 400

COHORTS = (10, 30, 100, 300, 1_000, 3_000, 10_000)
ROUNDINGS: tuple[int | None, ...] = (None, 2, 1, 0)


@dataclass
class Attempt:
    """How well the attack does at one cohort size and rounding, over many draws."""

    cohort_size: int
    decimals: int | None
    draws: int
    #: Median |recovered - withdrawn| over the draws.
    median_error: float
    #: Median |published mean - withdrawn|: what the adversary gets for free from the table alone.
    median_baseline_error: float
    #: How much the two published figures together improve on one of them. Above 1 the attack helps;
    #: at 1 it has recovered nothing beyond the cohort mean.
    advantage: float
    #: Fraction of draws in which the recovery lands within USEFUL_WITHIN of the true value *and*
    #: beats the baseline by at least a factor of two — so that a lucky hit on a typical record is not
    #: counted as a successful attack.
    success_rate: float
    #: And the same fraction for the baseline guess alone, as the control.
    baseline_success_rate: float

    def as_row(self) -> dict:
        return asdict(self)


def _publish(values: np.ndarray, decimals: int | None) -> tuple[int, float]:
    """What a cohort table discloses: a count and a mean, rounded as published tables are."""
    mean = float(values.mean())
    return len(values), mean if decimals is None else round(mean, decimals)


def recover_once(values: np.ndarray, decimals: int | None) -> tuple[float, float, float]:
    """Publish, withdraw `values[0]`, republish, subtract.

    Returns the withdrawn value, the recovered value, and the published after-mean, which is the
    adversary's free guess.
    """
    withdrawn = float(values[0])
    before_n, before_mean = _publish(values, decimals)
    after_n, after_mean = _publish(values[1:], decimals)
    assert before_n - after_n == 1, "the republication must differ by exactly one record"
    # The whole attack. Two published rows, one subtraction.
    recovered = before_n * before_mean - after_n * after_mean
    return withdrawn, float(recovered), after_mean


def attempt(cohort_size: int, decimals: int | None = None,
            draws: int = DRAWS, seed: int = 0) -> Attempt:
    rng = np.random.default_rng(seed + cohort_size * 7919 + (0 if decimals is None else decimals))
    errors, baselines, hits, baseline_hits = [], [], 0, 0

    for _ in range(draws):
        values = rng.normal(MEAN_SBP, SD_SBP, size=cohort_size)
        withdrawn, recovered, after_mean = recover_once(values, decimals)
        error = abs(recovered - withdrawn)
        baseline = abs(after_mean - withdrawn)
        errors.append(error)
        baselines.append(baseline)
        if error < USEFUL_WITHIN and error * 2 < baseline:
            hits += 1
        if baseline < USEFUL_WITHIN:
            baseline_hits += 1

    median_error = float(np.median(errors))
    median_baseline = float(np.median(baselines))
    return Attempt(
        cohort_size=cohort_size,
        decimals=decimals,
        draws=draws,
        median_error=median_error,
        median_baseline_error=median_baseline,
        advantage=float(median_baseline / median_error) if median_error > 0 else math.inf,
        success_rate=hits / draws,
        baseline_success_rate=baseline_hits / draws,
    )


def sweep(draws: int = DRAWS) -> list[Attempt]:
    return [attempt(n, decimals, draws=draws)
            for decimals in ROUNDINGS for n in COHORTS]


def predicted_threshold(decimals: int, sd: float = SD_SBP) -> float:
    """The cohort size above which rounding is predicted to defeat the attack.

    Removing one record moves the mean by (x - m) / (n - 1), which is of order sd/n. The two published
    means round to the same value once that shift is smaller than the rounding unit, and when they do,
    their rounding errors cancel in the subtraction rather than accumulating: the recovery collapses to
    the cohort mean and tells the adversary nothing they did not have.

    Setting the typical shift equal to the rounding unit gives the crossover:

        sd / n  ~  10^-decimals     =>     n  ~  sd * 10^decimals

    This is a prediction made from the algebra, before looking at the measurement, so that the
    measurement can disagree with it.
    """
    return sd * 10.0 ** decimals


def measured_threshold(decimals: int, draws: int = DRAWS) -> int | None:
    """The smallest cohort in `COHORTS` at which the attack's success rate falls below one in ten."""
    for n in COHORTS:
        if attempt(n, decimals, draws=draws).success_rate < 0.1:
            return n
    return None


# --------------------------------------------------------------------------------------------------
# The same composition for an artefact that is not a single published number
# --------------------------------------------------------------------------------------------------


def regression_leak(cohort_size: int = 1000, seed: int = 0) -> dict:
    """A fitted model republished without one record.

    Two cases, because they have very different answers and conflating them would overstate the
    result. A regression table that reports its sufficient statistics — n, means, sums of squares and
    cross-products, which is what a table with standard errors amounts to — gives the withdrawn record
    back exactly. A table that reports coefficients alone gives much less, and what it gives is
    reported here as the shift rather than as a recovery.
    """
    rng = np.random.default_rng(seed)
    x = rng.normal(50.0, 12.0, size=cohort_size)
    y = 90.0 + 0.6 * x + rng.normal(0.0, 8.0, size=cohort_size)

    def fit(xs: np.ndarray, ys: np.ndarray) -> tuple[float, float]:
        slope, intercept = np.polyfit(xs, ys, 1)
        return float(slope), float(intercept)

    slope_before, intercept_before = fit(x, y)
    slope_after, intercept_after = fit(x[1:], y[1:])

    # Case one: sufficient statistics published. Sum(xy) before minus after is x_w * y_w, and x_w is
    # in any cohort description, so y_w follows by division.
    sxy_before = float((x * y).sum())
    sxy_after = float((x[1:] * y[1:]).sum())
    xw, yw = float(x[0]), float(y[0])
    recovered = (sxy_before - sxy_after) / xw

    # Case two: coefficients only. The best an adversary can do without the sums is to predict the
    # withdrawn record from the fitted line, which is not a recovery of the record at all.
    predicted = intercept_after + slope_after * xw

    return {
        "cohort_size": cohort_size,
        "slope_before": slope_before,
        "slope_after": slope_after,
        "slope_shift": abs(slope_before - slope_after),
        "withdrawn_covariate": xw,
        "withdrawn_outcome": yw,
        "sufficient_statistics_recovered": recovered,
        "sufficient_statistics_error": abs(recovered - yw),
        "coefficients_only_prediction": predicted,
        "coefficients_only_error": abs(predicted - yw),
    }
