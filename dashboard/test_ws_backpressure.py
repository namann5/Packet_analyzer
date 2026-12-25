import asyncio
from unittest.mock import AsyncMock

from dashboard.server import ConnectionManager


def test_stalled_client_is_removed_and_healthy_client_receives_updates():
    async def run():
        manager = ConnectionManager(max_clients=2, send_timeout=.1)
        slow, fast, extra = AsyncMock(), AsyncMock(), AsyncMock()
        async def stalled(_):
            await asyncio.Event().wait()
        slow.send_json.side_effect = stalled
        assert await manager.connect(slow)
        assert await manager.connect(fast)
        assert not await manager.connect(extra)
        extra.close.assert_awaited_once_with(code=1013)
        await asyncio.wait_for(manager.broadcast({"id":1}), 2)
        slow.close.assert_awaited_once_with(code=1013)
        await manager.broadcast({"id":2})
        assert [call.args[0] for call in fast.send_json.await_args_list] == [{"id":1},{"id":2}]
        assert slow.send_json.await_count == 1
        assert await manager.connect(extra)
    asyncio.run(run())
