# MIT License © 2025 Motohiro Suzuki
import asyncio
import logging

from diagnostics.logging_config import setup_logging
from api.qsp_client_async import QSPClientAsync

setup_logging()
logging.getLogger().setLevel(logging.INFO)


async def main() -> None:
    c = QSPClientAsync(host="127.0.0.1", port=9033)
    await c.connect()

    r1 = await c.send_text("Hello Stage144 msg#0")
    print("[CLIENT] reply:", r1)

    r2 = await c.send_text("Hello Stage144 msg#1")
    print("[CLIENT] reply:", r2)

    await c.close()


if __name__ == "__main__":
    asyncio.run(main())
