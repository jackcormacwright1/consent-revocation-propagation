"""Three figures. Run after 02, 03 and 06.

  fig1_distance    how far a revocation travels, and how long each distance takes
  fig2_detection   which attacks each structure catches, and what the difference actually depends on
  fig3_reach       how far ten real mechanisms reach, deployed and proposed
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

ROOT = Path(__file__).resolve().parents[1]
RESULTS, FIGURES = ROOT / "results", ROOT / "figures"

REACHED, UNREACHED = "#2b6cb0", "#c05621"
INK, MUTED, SHADE = "#1a202c", "#718096", "#e2e8f0"

plt.rcParams.update({
    "figure.dpi": 150, "savefig.dpi": 150, "font.size": 9,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.edgecolor": MUTED, "axes.labelcolor": INK, "text.color": INK,
    "xtick.color": MUTED, "ytick.color": MUTED, "axes.titlesize": 10, "legend.frameon": False,
})

#: The right-hand edge of the time axis, and where anything unreached is drawn. One week: long enough
#: that a nightly re-check has had six chances, so a marker here means never rather than not yet.
DAY = 24 * 3600.0
WEEK = 7 * DAY
MONTH = 30 * DAY
#: Where zero is drawn on a log axis, which cannot hold it. Labelled "immediate", not "0.3s".
IMMEDIATE = 0.3
#: And where infinity is drawn, in a shaded band clear of every real latency plotted — the longest of
#: which is the NHS opt-out's 20 days — so that "never" cannot be misread as "a long time".
NEVER_AT = 4 * MONTH
BAND_FROM, BAND_TO = 2 * MONTH, 9 * MONTH


def position(seconds: float) -> float:
    if math.isinf(seconds):
        return NEVER_AT
    return max(seconds, IMMEDIATE)


def figure_distance(rows: list[dict]) -> None:
    """Panel A explains one configuration; panel B compares all seven."""
    figure, (top, bottom) = plt.subplots(
        2, 1, figsize=(7.6, 6.4), gridspec_kw={"height_ratios": [1.0, 1.35], "hspace": 0.45})

    # --- A: the ordinary case, layer by layer ---
    case = next(r for r in rows if r["scenario"] == "cached store, silent consumer")
    layers = [
        ("the consent ledger", case["ledger_latency"], "records the withdrawal"),
        ("the record store", case["store_latency"], "stops releasing the record"),
        ("a consumer's own copy", case["consumer_latency"], "is purged"),
        ("what was derived from it", math.inf, "is unaffected, at any delay"),
    ]
    for index, (label, latency, verb) in enumerate(layers):
        y = len(layers) - index - 1
        reached = not math.isinf(latency)
        colour = REACHED if reached else UNREACHED
        top.plot([IMMEDIATE, position(latency)], [y, y], color=colour, linewidth=7,
                 solid_capstyle="butt", alpha=0.22, zorder=1)
        if reached:
            top.plot([position(latency)], [y], marker="o", markersize=8, color=colour, zorder=3)
            when = "immediate" if latency == 0 else f"{latency / 60:.1f} min"
            top.annotate(f"{when} — {verb}", xy=(position(latency) * 1.6, y),
                         va="center", fontsize=8.5, color=INK)
        else:
            top.annotate("", xy=(NEVER_AT * 1.5, y), xytext=(MONTH * 1.5, y),
                         arrowprops={"arrowstyle": "-|>", "color": colour, "linewidth": 1.4})
            top.annotate(f"never — {verb}  ", xy=(MONTH * 1.3, y), ha="right",
                         va="center", fontsize=8.5, color=UNREACHED)
        top.annotate(label, xy=(IMMEDIATE * 0.72, y), ha="right", va="center",
                     fontsize=9, color=INK)

    top.set_title("A.  One revocation, in a system where the store caches consent for five minutes\n"
                  "     and the downstream consumer does not re-check", loc="left", color=INK)
    top.set_ylim(-0.6, len(layers) - 0.35)
    top.set_yticks([])
    top.spines["left"].set_visible(False)

    # --- B: every configuration ---
    order = list(reversed(rows))
    labelled: set[str] = set()

    def once(label: str) -> str | None:
        """Draw each legend entry once. Direct labels would collide at this density, so the legend
        carries identity here and the marker shape carries it a second time."""
        if label in labelled:
            return None
        labelled.add(label)
        return label

    for index, row in enumerate(order):
        store, consumer = row["store_latency"], row["consumer_latency"]
        purged = not math.isinf(consumer)
        if purged:
            bottom.plot([position(store), position(consumer)], [index, index],
                        color=SHADE, linewidth=2, zorder=1, solid_capstyle="butt")
        bottom.plot([position(store)], [index], marker="o", markersize=7, color=REACHED,
                    zorder=3, label=once("store stops releasing"))
        bottom.plot([position(consumer)], [index], markersize=7, zorder=3,
                    marker="s" if purged else "X",
                    color=REACHED if purged else UNREACHED,
                    label=once("consumer purges its copy" if purged else "consumer never purges"))

    bottom.set_yticks(range(len(order)))
    bottom.set_yticklabels([row["scenario"] for row in order], fontsize=8.5, color=INK)
    bottom.set_title("B.  The same revocation under seven ordinary engineering choices, and under the\n"
                     "     NHS National Data Opt-Out's own published timescales. The artefact survives "
                     "in all nine.", loc="left", color=INK)
    bottom.set_ylim(-0.7, len(order) - 0.3)
    bottom.legend(loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=3, fontsize=8.5,
                  handletextpad=0.4, columnspacing=2.0)

    for axis in (top, bottom):
        axis.set_xscale("log")
        axis.set_xlim(IMMEDIATE * 0.6, BAND_TO)
        axis.set_xticks([IMMEDIATE, 60, 3600, DAY, WEEK, MONTH, NEVER_AT])
        axis.set_xticklabels(
            ["immediate", "1 min", "1 hour", "1 day", "1 week", "1 month", "never"], fontsize=8.5)
        axis.axvspan(BAND_FROM, BAND_TO, color=SHADE, zorder=0)
        axis.grid(axis="x", color=SHADE, linewidth=0.6, zorder=0)
        axis.set_axisbelow(True)

    bottom.set_xlabel("time since the patient withdrew consent", color=INK)
    figure.savefig(FIGURES / "fig1_distance.png", bbox_inches="tight")
    plt.close(figure)


def figure_detection(report: dict) -> None:
    """A grid of detected / not detected. The pattern is the argument."""
    rows = report["attacks"]
    columns = [
        ("log_detects_alone", "signed list"),
        ("chain_detects_alone", "hash chain"),
        ("log_detects_with_keys", "signed list\n+ known keys"),
        ("log_detects_with_anchor", "signed list\n+ one anchor"),
        ("chain_detects_with_anchor", "hash chain\n+ one anchor"),
    ]
    grid = np.array([[1.0 if row[key] else 0.0 for key, _ in columns] for row in rows])

    figure, axis = plt.subplots(figsize=(7.4, 5.0))
    axis.imshow(grid, cmap=matplotlib.colors.ListedColormap([SHADE, REACHED]),
                vmin=0, vmax=1, aspect="auto")

    for y in range(grid.shape[0]):
        for x in range(grid.shape[1]):
            detected = bool(grid[y, x])
            axis.annotate("✓" if detected else "–", xy=(x, y), ha="center", va="center",
                          color="white" if detected else MUTED,
                          fontsize=12, fontweight="bold" if detected else "normal")

    axis.set_xticks(range(len(columns)))
    axis.set_xticklabels([label for _, label in columns], fontsize=8.5, color=INK)
    axis.set_yticks(range(len(rows)))
    axis.set_yticklabels(
        [f"{row['attack']}\n  ({row['history']})" for row in rows], fontsize=8, color=INK)
    axis.set_xticks(np.arange(-0.5, len(columns), 1), minor=True)
    axis.set_yticks(np.arange(-0.5, len(rows), 1), minor=True)
    axis.grid(which="minor", color="white", linewidth=2)
    axis.tick_params(which="minor", length=0)
    for spine in axis.spines.values():
        spine.set_visible(False)

    totals = report["detected_of_total"]
    caption = "  ".join(f"{label.replace(chr(10), ' ')}: {totals[key][0]}/{totals[key][1]}"
                        for key, label in columns)
    axis.set_title("Which tampering is detected.  Every attack below changes the answer to\n"
                   "“does this patient consent to research use?” from no to yes.",
                   loc="left", color=INK, pad=14)
    figure.text(0.5, -0.02, caption, ha="center", fontsize=8, color=MUTED)
    figure.savefig(FIGURES / "fig2_detection.png", bbox_inches="tight")
    plt.close(figure)


def figure_reach(report: dict) -> None:
    """How far each real mechanism reaches along the four distances.

    The whole argument is the right-hand half of this chart being empty.
    """
    mechanisms = report["mechanisms"]
    labels = ["the register", "the custodian", "copies already out", "derived artefacts"]
    order = list(reversed(mechanisms))

    figure, axis = plt.subplots(figsize=(8.0, 5.2))
    axis.axvspan(1.5, 3.6, color=SHADE, zorder=0)

    for index, mechanism in enumerate(order):
        reached = mechanism["distances_reached"]
        colour = REACHED if mechanism["kind"] == "deployed" else UNREACHED
        axis.plot([-0.4, reached - 1], [index, index], color=colour, linewidth=9,
                  solid_capstyle="butt", alpha=0.25, zorder=1)
        for step in range(4):
            on = step < reached
            axis.plot([step], [index], marker="o" if on else "o", markersize=9 if on else 6,
                      markerfacecolor=colour if on else "white",
                      markeredgecolor=colour if on else MUTED,
                      markeredgewidth=1.2, zorder=3)

    axis.set_yticks(range(len(order)))
    axis.set_yticklabels(
        [f"{m['name']}" + ("" if m["kind"] == "deployed" else "  (proposed)") for m in order],
        fontsize=8.5, color=INK)
    axis.set_xticks(range(4))
    axis.set_xticklabels(labels, fontsize=9, color=INK)
    axis.set_xlim(-0.6, 3.6)
    axis.set_ylim(-0.7, len(order) - 0.3)
    axis.spines["left"].set_visible(False)
    axis.tick_params(axis="y", length=0)
    axis.grid(axis="x", color="white", linewidth=1.4, zorder=2)
    axis.set_axisbelow(False)

    summary = report["summary"]
    axis.annotate(f"no mechanism, deployed or proposed,\nreaches either of these\n"
                  f"({summary['reach_distributed_copies']} of {summary['mechanisms']} and "
                  f"{summary['reach_derived_artefacts']} of {summary['mechanisms']})",
                  xy=(2.52, (len(order) - 1) / 2), ha="center", va="center",
                  fontsize=9, color=UNREACHED, zorder=5,
                  bbox={"facecolor": SHADE, "edgecolor": "none", "pad": 6})
    axis.set_title("How far a withdrawal reaches, in ten real mechanisms.\n"
                   "Blue: deployed national systems.  Orange: blockchain proposals.",
                   loc="left", color=INK, pad=12)

    figure.savefig(FIGURES / "fig3_reach.png", bbox_inches="tight")
    plt.close(figure)


def main() -> None:
    FIGURES.mkdir(exist_ok=True)
    propagation = json.loads((RESULTS / "propagation.json").read_text())
    attacks = json.loads((RESULTS / "attacks.json").read_text())
    deployed = json.loads((RESULTS / "deployed.json").read_text())
    figure_distance(propagation)
    figure_detection(attacks)
    figure_reach(deployed)
    print(f"wrote {FIGURES / 'fig1_distance.png'}")
    print(f"wrote {FIGURES / 'fig2_detection.png'}")
    print(f"wrote {FIGURES / 'fig3_reach.png'}")


if __name__ == "__main__":
    main()
