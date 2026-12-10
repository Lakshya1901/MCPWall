# MCPWall

MCPWall decides whether an AI agent may call an MCP tool, filters the reply before it reaches the agent, and records enough evidence to try a different policy offline. It runs as a Java 21 process between the client and the tool server.

## Run the five-call demo

From the project directory, with JDK 21, Maven 3.9+, and a filesystem that supports POSIX file permissions:

```sh
mvn clean package
java -jar target/mcpwall-1.0.0.jar --demo
```

The demo runs entirely in process. A fixture supplies rows, a note containing a synthetic AWS key, and a simulated mail receipt. Each displayed outcome comes from a real call through the firewall.

| Call | What to look for |
| --- | --- |
| Request up to five database rows | A bounded SELECT reaches the fixture |
| Attempt a table drop | The SQL guard rejects the statement |
| Request a path above the file root | The path jail rejects the name |
| Read the fixture note | The AWS key is masked and the returned text carries an invisible canary |
| Copy that reply into an email | The canary trips before the mail tool runs |

The demo appends to `mcpwall-trace.bin`. Re-evaluate that trace using the supplied stricter policy:

```sh
java -jar target/mcpwall-1.0.0.jar replay --trace mcpwall-trace.bin --policy strict-policy.yaml
```

For one fresh demo session, the original policy blocks three of five calls. The stricter policy also blocks the five-row SELECT and the note read. Replay reports those two changes with tool names and reasons. Repeated demo runs accumulate separate sessions in the same trace.

## Request path

```text
 MCP client             MCPWall session                      MCP backend
 +------------+       +---------------------------+         +-------------+
 | stdio      +------>| negotiate + validate RPC  |         | stdio child |
 | HTTP / SSE |       | canary -> rule -> rate    |         | HTTP / SSE  |
 +-----^------+       |             -> AST / path +--allow->| fixture     |
       |              +-----------------+---------+         +------+------+
       |                                | deny                     | result
       |                       +--------v------+        +-----------v------+
       +------ JSON-RPC <------+ ordered audit |<-------+ redact, then tag |
                               +--------+------+        +------------------+
                                        v
                                length-framed trace
                                        |
                                        v
                            offline policy change report
```

Each connection owns its initialization state, backend, and token buckets. Virtual threads run independent tool calls concurrently. The trace commits them in policy-admission order, even when the backend finishes the second call first. Response IDs remain correlated across both transports.

## Connect a client

Use this as a desktop client's stdio server configuration. Replace the two paths with absolute paths on your machine. `--mock` lets you exercise the client integration before connecting a tool server.

```json
{
  "mcpServers": {
    "mcpwall": {
      "command": "java",
      "args": ["-jar", "/absolute/path/to/mcpwall-1.0.0.jar", "--stdio",
               "--policy", "/absolute/path/to/policy.yaml", "--mock"]
    }
  }
}
```

Choose the downstream backend explicitly. A child command receives the arguments following `--` directly, with no shell expansion. The SSE gateway listens on IPv4 loopback.

```sh
JAR=target/mcpwall-1.0.0.jar
java -jar "$JAR" --stdio --policy policy.yaml -- /absolute/path/to/your-mcp-server
java -jar "$JAR" --http 8787 --policy policy.yaml --mock
# From another terminal, connect to that legacy SSE server as a downstream backend.
java -jar "$JAR" --stdio --policy policy.yaml --trace bridge.bin --upstream-sse http://127.0.0.1:8787/sse
```

MCPWall negotiates protocol version `2024-11-05` and supports `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call`. Stdio carries newline-delimited JSON-RPC. HTTP uses `GET /sse`, an `endpoint` event identifying a per-session POST URL, and `message` events carrying replies. Configure an SSE-capable client. The gateway validates Host and Origin. Local processes running as the user are inside its trust boundary. [MCP transport specification](https://modelcontextprotocol.io/specification/2024-11-05/basic/transports)

## Policy and enforcement

The checked-in `policy.yaml` defaults to DENY, permits the three demo tools, and resolves `fixtures/` relative to the policy file. Without `--policy`, the JAR uses a bundled policy with the current working directory as its file root. Use an explicit narrow root when connecting a real file tool.

| Control | Enforcement |
| --- | --- |
| Tool policy | DENY hides the tool from discovery and refuses calls. INSPECT requires a recognized, tool-specific inspector. ALLOW still runs the canary and rate checks. The SQL and path checks always apply to their named tools. |
| SQL | JSqlParser validates a bounded SELECT and MCPWall rebuilds it from accepted AST nodes. The profile supports simple projections, one table, comparison predicates, and column ordering. The outer LIMIT must be an integer within `sql.maxRows`. Joins, functions, and dialect-specific extensions fall outside this profile. |
| File reads | Relative paths start at the first configured root. The jail rejects parent traversal, symlink components, dotfiles, sensitive key names and unsupported file types. It forwards the checked absolute path. A virtual leaf may be absent if its parent exists. The active trace and same-file aliases are protected. |
| Rate limits | A lock-free token bucket tracks each configured tool per session. `capacity` sets the burst, `refillPerSecond` sets the refill. Reconnecting starts a new session. |
| Outbound DLP | The text filter covers AWS keys, JWTs, PEM private keys, Luhn-valid card numbers, email, phone numbers and high-entropy token strings. It scans nested JSON values and member names. Secret and PII detection is heuristic. Unsupported media blocks fail closed. |
| Canary | Untrusted `read_file` and `fetch_url` text receives a reserved zero-width marker after redaction. A complete marker in later tool arguments, including nested keys, blocks the call. This detects verbatim propagation. Rewritten or independently generated instructions can lack that evidence. |

Treat tool servers as separately confined processes. SQL row limits bound returned rows, while database privileges and timeouts constrain query cost and data access. A file backend must honor canonical paths in the same filesystem namespace and prevent untrusted writers from replacing checked files or creating hard links inside its roots. A remote backend needs equivalent enforcement at the point where it opens files.

## What replay records

Each length-prefixed frame contains the event time, session, tool, admission verdict, latency, request, and client-visible reply. File inspections add the recorded canonical target or historical refusal. Replay reconstructs session budgets from recorded time, checks historical path evidence against the new roots, and evaluates the captured calls without invoking a backend. A previously uninspected path with no recorded evidence stays blocked. The report describes the observed calls under a new policy. An agent following different replies could choose a different sequence of calls.

Trace frames contain **original input arguments**, which can include secrets. New traces use owner-only permissions. Store traces in a private directory, keep the configured roots stable, and treat the trace file as trusted input to replay. Protection against local trace modification requires separate storage controls. A write failure suspends further routing for that session. A tool may have completed before the failed audit write.

## Verification and latency

The Maven suite contains **74 JUnit 5 test cases**, counting each parameterized case separately. It covers tool policy, SQL and path guards, secret redaction, protocol handling, transports, and audit replay.

```sh
mvn clean test
mvn package
java -cp target/mcpwall-1.0.0.jar org.openjdk.jmh.Main '.*GuardrailBenchmark.*' -wi 1 -i 2 -f 1 -w 1s -r 1s
```

| JMH workload | p50 (µs/op) | p99 (µs/op) |
| --- | ---: | ---: |
| Bounded SELECT with tracing enabled | 466.43 | 3246.04 |

Measured on an Apple M1 with 8 GB RAM, macOS 27.2.1 and Amazon Corretto 21.0.13.1. One thread, one fork, one 1-second warmup and two 1-second measurement iterations yielded 3,116 samples. The timed path includes JSON-RPC decoding and encoding, SQL inspection, an in-process fixture response, DLP, and the locked binary append. Transport latency and a real database were outside the measurement.
