"""历史测量的缺测口径；不调用模型、不执行工具。"""

from __future__ import annotations

from collections import Counter
from math import isfinite
from statistics import median


def _nonnegative(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not isfinite(value) or value < 0:
        raise ValueError("measurement must be a finite non-negative number")
    return value


def describe_ms(values):
    """保留全部分母和原值；偶数样本的中位数取中间两项均值。"""
    present = [_nonnegative(x) for x in values if x is not None]
    return dict(n=len(values), measured_n=len(present), missing_n=len(values)-len(present),
                raw_ms=list(values), min_ms=min(present) if present else None,
                median_ms=median(present) if present else None,
                max_ms=max(present) if present else None)


def interval_union_ms(intervals):
    """同一时钟域区间的并集；嵌套 Observer 区间不得再次加到 HTTP。"""
    ordered = []
    for start, end in intervals:
        _nonnegative(start)
        _nonnegative(end)
        if end < start:
            raise ValueError("interval ends before it starts")
        ordered.append((start, end))
    total, left, right = 0, None, None
    for start, end in sorted(ordered):
        if right is None or start > right:
            if right is not None:
                total += right-left
            left, right = start, end
        else:
            right = max(right, end)
    return total + (right-left if right is not None else 0)


def actual_request_count(attempts, *, complete):
    """有完整闭合日志的空集合才是 0；缺文件/不完整不是 0。"""
    return len(attempts) if attempts is not None and complete else None


def outcome_counts(outcomes):
    allowed = {"success", "failure", "denied", "not_executed", "unknown"}
    if any(x not in allowed for x in outcomes):
        raise ValueError("unknown outcome category")
    counts = Counter(outcomes)
    return dict(n=len(outcomes), **{x: counts[x] for x in sorted(allowed)})


def cost_summary(attempts, pricing, *, complete):
    """仅使用随运行保存的价格和 usage；缺失项不填零。"""
    rates = pricing.get("peak_per_million_usd") or dict(
        input_hit=pricing.get("input_cache_hit_peak_per_million_usd"),
        input_miss=pricing.get("input_cache_miss_peak_per_million_usd"),
        output=pricing.get("output_peak_per_million_usd"))
    prices_known = all(rates.get(k) is not None for k in ("input_hit", "input_miss", "output"))
    usage_keys = ("input_tokens", "output_tokens", "cache_hit_input_tokens", "cache_miss_input_tokens")
    usages = [x.get("metadata", {}).get("usage") for x in attempts]
    usage_complete = complete and all(isinstance(u, dict) and all(u.get(k) is not None for k in usage_keys) for u in usages)
    usage = {k: sum(_nonnegative(u[k]) for u in usages) for k in usage_keys} if usage_complete else None
    upper = None
    if usage is not None and prices_known:
        if usage["input_tokens"] != usage["cache_hit_input_tokens"]+usage["cache_miss_input_tokens"]:
            raise ValueError("cache token breakdown does not match total")
        upper = (usage["cache_hit_input_tokens"]*_nonnegative(rates["input_hit"])
                 + usage["cache_miss_input_tokens"]*_nonnegative(rates["input_miss"])
                 + usage["output_tokens"]*_nonnegative(rates["output"]))/1_000_000
    multiplier = pricing.get("off_peak_multiplier")
    lower = upper*_nonnegative(multiplier) if upper is not None and multiplier is not None else None
    reserves = [x.get("reserved_cost_usd") for x in attempts]
    reservation = sum(_nonnegative(x) for x in reserves) if complete and all(x is not None for x in reserves) else None
    return dict(recorded_attempts=len(attempts), actual_requests=actual_request_count(attempts, complete=complete),
                usage_complete=usage_complete, usage=usage,
                usage_missing_n=sum(u is None or any(u.get(k) is None for k in usage_keys) for u in usages),
                saved_peak_rates_per_million_usd=rates, saved_off_peak_multiplier=multiplier,
                usage_estimate_lower_usd=lower, usage_estimate_upper_usd=upper,
                reservation_usd=reservation, actual_deduction_usd=None,
                actual_deduction_reason="历史记录无供应商实际扣款；usage 估算和预算预留均不代表实付")
