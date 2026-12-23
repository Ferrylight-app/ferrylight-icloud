# Read normalized pages over MCP

The example embeds the fixture file at compile time. It reads newline-delimited JSON-RPC on stdin
and writes replies on stdout. It has no account, environment configuration, network, shell or file-reading tools.
Never pass credentials, private records, paths or URLs.

## Build and smoke test

Install Rust with Cargo, a linker and Python 3.11+ for the smoke test. From the repository root run

~~~sh
cargo build --locked
python3 tests/mcp.py target/debug/ferrylight-mcp
~~~

The test launches the executable, initializes it, lists tools, calls the Rust reader, checks rejected arguments
and closes stdin. To run it manually use `./target/debug/ferrylight-mcp`. It waits for one message per line.
End the stream with EOF. On Windows append .exe to the executable name.

## Codex

From the repository root on Linux or macOS register the absolute path and inspect the server list.

~~~sh
codex mcp add ferrylight -- "$PWD/target/debug/ferrylight-mcp"
codex mcp list
~~~

Alternatively use this entry in ~/.codex/config.toml, replacing the example path.

~~~toml
[mcp_servers.ferrylight]
command = "/absolute/path/ferrylight-icloud/target/debug/ferrylight-mcp"
~~~

Start a new session and ask the agent to call read_sample_page with sample short.
For clients using an mcpServers JSON configuration use the same path.

~~~json
{"mcpServers":{"ferrylight":{"command":"/absolute/path/ferrylight-icloud/target/debug/ferrylight-mcp","args":[]}}}
~~~

## Manual request sequence

Send the messages in order, waiting for the initialize result before sending the initialized notification.
Use the protocol version returned by the server if supported by your client.

~~~jsonl
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"probe","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_sample_page","arguments":{"sample":"short"}}}
~~~

The final result has one text block. Its text decodes to

~~~json
{"items":[{"id":"Ridge","live":false,"zone":"private/PrimarySync"}],"next":"r:5"}
~~~

Use tools/list for the exact enum. For example, personal includes a repeated Live Photo, shared uses a second zone
and the string "401" demonstrates an expired session. A simulated error is returned as data.

## Troubleshooting

* If the process cannot start, rebuild and verify the absolute path and executable permissions.
* If initialization hangs, run the smoke test and check that no shell wrapper writes banners to stdout.
  The example supports the 2025-11-25, 2025-06-18 and 2025-03-26 versions for this subset.
* For -32002 send the initialized notification after initialize. For -32602 pass exactly one argument matching the selected tool.
* Only stdio, ping and the listed tool operations are implemented. The server closes on lines longer than 64 KiB.
  There is no HTTP endpoint, authentication, resource browsing or support for real libraries.

See the [Codex MCP guide](https://developers.openai.com/codex/mcp/),
[MCP lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle),
[stdio transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
and [tool schema](https://modelcontextprotocol.io/specification/2025-11-25/server/tools).

## Inline pages

Call read_page with arguments like `{"page":{"status":200,"zone":"mine","records":[]}}`.
The [same page rules](../README.md) apply. The 64 KiB limit includes the whole JSON-RPC line.
Domain errors return isError and a fixed JSON error label. No tool resolves paths or URLs.
For the SDK test use a Python 3.12 virtual environment and run

~~~sh
python -m pip install -r tests/client.lock
python -I tests/sdk.py "$PWD/target/debug/ferrylight-mcp"
~~~
