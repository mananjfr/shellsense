"""Privacy-Preserving Keystroke Dynamics Analyzer.

Computes typing speed (keys/sec), average inter-key interval (ms), and
backspace/correction rate (%) strictly from timing metadata — never stores
or inspects typed characters.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class KeystrokeMetrics:
    """Computed timing-only keystroke dynamics and anomaly score."""

    has_data: bool = False
    keys_per_sec: float = 0.0
    avg_iki_ms: float = 0.0
    correction_rate_pct: float = 0.0
    total_keys: int = 0
    backspace_count: int = 0
    duration_ms: float = 0.0
    anomaly_score: int = 0
    factors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "has_data": self.has_data,
            "keys_per_sec": round(self.keys_per_sec, 2),
            "avg_iki_ms": round(self.avg_iki_ms, 2),
            "correction_rate_pct": round(self.correction_rate_pct, 2),
            "total_keys": self.total_keys,
            "backspace_count": self.backspace_count,
            "duration_ms": round(self.duration_ms, 2),
            "anomaly_score": self.anomaly_score,
            "factors": self.factors,
        }


class KeystrokeDynamicsAnalyzer:
    """Analyzes privacy-preserving timing metadata and compares against user baseline."""

    def analyze_from_timestamps(
        self,
        timestamps_ms: Optional[List[float]] = None,
        backspace_count: int = 0,
        summary_stats: Optional[Dict[str, Any]] = None,
        baseline: Optional[Dict[str, Any]] = None,
    ) -> KeystrokeMetrics:
        """Compute keystroke metrics from timestamps (ms) or pre-aggregated timing metadata."""
        if summary_stats and isinstance(summary_stats, dict):
            try:
                total_keys = int(summary_stats.get("total_keys", 0) or 0)
                duration_ms = max(0.0, float(summary_stats.get("duration_ms", 0.0) or 0.0))
                avg_iki_ms = max(0.0, float(summary_stats.get("avg_iki_ms", 0.0) or 0.0))
                keys_per_sec = max(0.0, float(summary_stats.get("keys_per_sec", 0.0) or 0.0))
                bs_count = max(0, int(summary_stats.get("backspace_count", backspace_count) or 0))
                raw_corr = summary_stats.get(
                    "correction_rate_pct",
                    (bs_count / total_keys * 100.0) if total_keys > 0 else 0.0,
                )
                correction_rate = max(0.0, min(100.0, float(raw_corr or 0.0)))
            except (TypeError, ValueError):
                return KeystrokeMetrics(has_data=False)
            if total_keys <= 0 or not all(
                math.isfinite(x) for x in (duration_ms, avg_iki_ms, keys_per_sec, correction_rate)
            ):
                return KeystrokeMetrics(has_data=False)
        elif isinstance(timestamps_ms, list) and len(timestamps_ms) >= 2:
            parsed_ts: List[float] = []
            for t in timestamps_ms:
                try:
                    ft = float(t)
                    if math.isfinite(ft):
                        parsed_ts.append(ft)
                except (TypeError, ValueError):
                    continue
            if len(parsed_ts) < 2:
                return KeystrokeMetrics(has_data=False)
            sorted_ts = sorted(parsed_ts)
            total_keys = len(sorted_ts)
            intervals = [
                max(0.0, sorted_ts[i] - sorted_ts[i - 1]) for i in range(1, len(sorted_ts))
            ]
            duration_ms = max(1.0, sorted_ts[-1] - sorted_ts[0])
            avg_iki_ms = sum(intervals) / len(intervals)
            keys_per_sec = (total_keys / duration_ms) * 1000.0
            try:
                bs_count = max(0, int(backspace_count or 0))
            except (TypeError, ValueError):
                bs_count = 0
            correction_rate = min(100.0, (bs_count / total_keys) * 100.0)
        else:
            return KeystrokeMetrics(has_data=False)

        factors: List[str] = []
        points = 0

        # Compare against stored baseline if mature (>= 5 samples)
        if baseline and int(baseline.get("samples", 0)) >= 5:
            base_kps = float(baseline.get("avg_keys_per_sec", 0.0))
            base_iki = float(baseline.get("avg_iki_ms", 0.0))
            base_corr = float(baseline.get("avg_correction_rate", 0.0))

            if base_kps > 0:
                ratio = keys_per_sec / base_kps
                if ratio >= 2.2:
                    points += 35
                    factors.append(
                        f"+35 paste/automated burst speed ({keys_per_sec:.1f} vs {base_kps:.1f} keys/s baseline)"
                    )
                elif ratio <= 0.4:
                    points += 20
                    factors.append(
                        f"+20 unusually slow typing ({keys_per_sec:.1f} vs {base_kps:.1f} keys/s baseline)"
                    )

            if base_iki > 0 and abs(avg_iki_ms - base_iki) / base_iki > 0.75:
                points += 20
                factors.append(
                    f"+20 inter-key interval shift ({avg_iki_ms:.0f}ms vs {base_iki:.0f}ms baseline)"
                )

            if correction_rate - base_corr > 20.0:
                points += 15
                factors.append(
                    f"+15 elevated correction rate ({correction_rate:.1f}% vs {base_corr:.1f}% baseline)"
                )
        else:
            # Heuristic checks when baseline is still warming up
            if keys_per_sec > 25.0 and total_keys >= 12:
                points += 30
                factors.append(
                    f"+30 sudden paste or script-injected burst ({keys_per_sec:.1f} keys/s)"
                )
            elif correction_rate > 35.0 and total_keys >= 8:
                points += 15
                factors.append(f"+15 high backspace/correction rate ({correction_rate:.1f}%)")

        return KeystrokeMetrics(
            has_data=True,
            keys_per_sec=keys_per_sec,
            avg_iki_ms=avg_iki_ms,
            correction_rate_pct=correction_rate,
            total_keys=total_keys,
            backspace_count=bs_count,
            duration_ms=duration_ms,
            anomaly_score=min(100, points),
            factors=factors,
        )

    @staticmethod
    def update_baseline(baseline: Dict[str, Any], metrics: KeystrokeMetrics) -> Dict[str, Any]:
        """Incrementally update baseline moving average without storing key characters."""
        if not metrics.has_data:
            return baseline
        samples = int(baseline.get("samples", 0))
        new_samples = samples + 1
        updated = {
            "samples": new_samples,
            "avg_keys_per_sec": round(
                ((float(baseline.get("avg_keys_per_sec", 0.0)) * samples) + metrics.keys_per_sec)
                / new_samples,
                3,
            ),
            "avg_iki_ms": round(
                ((float(baseline.get("avg_iki_ms", 0.0)) * samples) + metrics.avg_iki_ms)
                / new_samples,
                3,
            ),
            "avg_correction_rate": round(
                ((float(baseline.get("avg_correction_rate", 0.0)) * samples) + metrics.correction_rate_pct)
                / new_samples,
                3,
            ),
        }
        return updated
