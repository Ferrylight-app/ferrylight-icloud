"""Run with python -I to avoid shadowing the SDK with tests/mcp.py."""
import asyncio
import json
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def check():
    async with stdio_client(StdioServerParameters(command=sys.argv[1])) as pipes:
        async with ClientSession(*pipes) as session:
            await session.initialize()
            await session.send_ping()
            assert [tool.name for tool in (await session.list_tools()).tools] == ["read_sample_page", "read_page"]
            page = {"zone": "my-zone", "status": 200, "records": [], "continuationMarker": "x"}
            result = await session.call_tool("read_page", {"page": page})
            assert not result.isError and json.loads(result.content[0].text) == {"items": [], "next": "c:0:x"}
            bad = await session.call_tool("read_page", {"page": {"token": "SENTINEL"}})
            assert bad.isError and "SENTINEL" not in str(bad)
            print("PASS MCP SDK lifecycle and inline pages")


asyncio.run(asyncio.wait_for(check(), timeout=20))
