"""
Memory-Bounded Multiprocessing Spatial & Permit ETL Reference Pattern.
Repository: https://github.com/jdishongh3/trajectory-gap
"""

from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor
from itertools import islice
from typing import Any, Iterable

from trajectory_gap.airlock import SanitizedPermitSignal, TwoRoomAirlock


def _chunked(iterable: Iterable[dict[str, Any]], chunk_size: int) -> Iterable[list[dict[str, Any]]]:
    iterator = iter(iterable)
    while batch := list(islice(iterator, chunk_size)):
        yield batch


def _validate_partition(records: list[dict[str, Any]]) -> dict[str, Any]:
    airlock = TwoRoomAirlock(SanitizedPermitSignal)
    accepted: list[dict[str, Any]] = []
    rejected = 0

    for row in records:
        verdict = airlock.inspect(row)
        if verdict.passed and verdict.payload is not None:
            accepted.append(verdict.payload.model_dump())
        else:
            rejected += 1

    return {"accepted": accepted, "rejected": rejected}


def reconcile_permit_batches(
    raw_rows: Iterable[dict[str, Any]],
    *,
    max_workers: int = 4,
    chunk_size: int = 250,
) -> dict[str, Any]:
    """Validate and aggregate untrusted municipal records across a bounded worker pool."""
    accepted_all: list[dict[str, Any]] = []
    rejected_total = 0

    with ProcessPoolExecutor(max_workers=max_workers) as pool:
        for res in pool.map(_validate_partition, _chunked(raw_rows, chunk_size)):
            accepted_all.extend(res["accepted"])
            rejected_total += int(res["rejected"])

    accepted_all.sort(key=lambda r: (-r["declared_valuation_usd"], r["permit_id"]))
    return {
        "accepted_count": len(accepted_all),
        "rejected_count": rejected_total,
        "top_records": accepted_all[:5],
    }


if __name__ == "__main__":
    sample_feed = [
        {
            "permit_id": f"CC-2026-{10000 + i}",
            "county_fips": "48355",
            "category": "COMMERCIAL_NEW",
            "declared_valuation_usd": 450_000 + (i * 75_000),
            "square_feet": 6_500 + (i * 400),
            "parcel_account": f"NUECES-{2000 + i}",
            "raw_free_text_remarks": "Untrusted contractor text stripped at airlock boundary",
        }
        for i in range(12)
    ]
    print(reconcile_permit_batches(sample_feed, max_workers=2, chunk_size=4))
