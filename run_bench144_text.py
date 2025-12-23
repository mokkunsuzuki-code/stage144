# MIT License © 2025 Motohiro Suzuki
import asyncio
import logging

from diagnostics.logging_config import setup_logging
from diagnostics.bench_runner import run_bench
from api.qsp_client_async import QSPClientAsync

setup_logging()
logging.getLogger().setLevel(logging.INFO)


async def main(rounds: int = 200) -> None:
    c = QSPClientAsync(host="127.0.0.1", port=9033)
    await c.connect()

    async def send_one(i: int) -> str:
        return await c.send_text(f"[Stage144 BENCH] round={i}")

    await run_bench(rounds=rounds, send_one=send_one)
    await c.close()


if __name__ == "__main__":
    asyncio.run(main())
