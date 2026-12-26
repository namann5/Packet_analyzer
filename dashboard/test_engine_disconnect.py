import asyncio
from unittest.mock import AsyncMock, Mock

import pytest

from dashboard import server


@pytest.mark.parametrize("configured", [False, True])
def test_peer_reset_during_engine_cleanup(monkeypatch, configured):
    monkeypatch.setenv("DASH_MODE", "production")
    monkeypatch.setenv("DPI_IPC_KEY", "fixture" if configured else "")
    reader = asyncio.StreamReader
    async def disconnect():
        stream = reader()
        stream.feed_eof()
        writer = Mock()
        writer.wait_closed = AsyncMock(side_effect=ConnectionResetError("fixture disconnect"))
        await server.handle_engine_connection(stream, writer)
        writer.close.assert_called_once()
        writer.wait_closed.assert_awaited_once()
    asyncio.run(disconnect())
