# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import time
from typing import Awaitable, Callable


async def run_bench(rounds: int, send_one: Callable[[int], Awaitable[str]]) -> None:
    t0 = time.perf_counter()
    last = ""
    for i in range(1, rounds + 1):
        last = await send_one(i)
        print(f"reply: {last}  round={i}")
    t1 = time.perf_counter()

    total_sec = t1 - t0
    rps = rounds / total_sec if total_sec > 0 else 0.0

    print(f"[ST144] rounds={rounds} total_sec={total_sec:.4f} rps={rps:.2f}")
