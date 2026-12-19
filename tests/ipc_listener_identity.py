"""A loopback receiver without the listener credential gets no telemetry."""
import asyncio
import os
from pathlib import Path
import re
import sys
import tempfile


async def verify(engine, capture, directory):
    observed = []
    closed = asyncio.Event()

    async def receiver(reader, writer):
        try:
            hello = await asyncio.wait_for(reader.readline(), 2)
            writer.write(b"a"*64 + b" " + b"0"*64 + b"\n")
            await writer.drain()
            observed.append((hello, await asyncio.wait_for(reader.read(1), 2)))
        finally:
            writer.close()
            await writer.wait_closed()
            closed.set()

    async with await asyncio.start_server(receiver, "127.0.0.1", 0) as listener:
        port = listener.sockets[0].getsockname()[1]
        process = await asyncio.create_subprocess_exec(engine, capture, directory/"out.pcap",
            "--ipc-port", str(port), env=dict(os.environ, DPI_IPC_KEY="qa-only", DASH_MODE="production"),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        try:
            await asyncio.wait_for(closed.wait(), 10)
            assert await asyncio.wait_for(process.wait(), 20) == 0
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
    assert observed and all(re.fullmatch(b"[0-9a-f]{64}\n", hello) and data == b""
                            for hello, data in observed), "unverified receiver got an unexpected frame"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(verify(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(tmp)))
