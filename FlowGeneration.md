# Generate flows

`swift-packet-bench flows` turns a traffic profile and a seed into packets, together with a record of what a correct flow monitor should report for each connection. The same input gives the same bytes on every run. Scripts add exact connections and packet faults to the generated traffic, or run alone.

```sh
swift build -c release
bench="$(swift build -c release --show-bin-path)/swift-packet-bench"
"$bench" flows --profile Examples/flows-office.json --count 5000 --seed 1 \
  --script Examples/flows-script.json --truth flows.jsonl flows.pcap
```

Both files must be new. Without a capture path the command only generates and counts. Add `--json` for a machine-readable summary.

Flows are planned one at a time and merged by time. Memory follows the number of flows that are open together, not the total.

## Protocol coverage

A protocol model lists every behaviour that its specifications define, with the source of each, including those that it cannot generate. The summary divides the behaviours in the output by that list. The lists were compiled for this package from the cited documents, so the percentage measures variety against them and not against all traffic that exists.

| Model | Known behaviours | Generated | Not generated |
| --- | --- | --- | --- |
| `http` | 96 | 90 (93.8%) | gzip transfer coding, folded headers, Brotli, Zstandard, Digest authentication, WebDAV |
| `dns` | 94 | 86 (91.5%) | TSIG and its two errors, DSO and its error, STATUS, APL, HIP |
| `dns-tcp` | 96 | 88 (91.7%) | The same as `dns` |

HTTP covers nine methods, all current status codes in RFC 9110, six others, message framing, reuse, pipelining, ranges, conditions, content codings, authentication, forms, server-sent events, tunnels and WebSocket. DNS covers 42 record types, 13 response codes, updates, notifications, zone transfers, EDNS options and the change to TCP after a truncated answer.

The other 25 models have no behaviour list. `opaque` and `opaque-udp` send plain bytes in the sizes of the profile. The rest repeat one fixed exchange each. List every model and its cases with `"$bench" flows --protocols`.

DNSSEC and TLSA records have valid layouts, but their keys and signatures prove nothing. Compressed HTTP bodies use stored blocks, which every decoder accepts but which do not shrink the content.

## Profiles

[flows-office.json](Examples/flows-office.json) mixes all models with common cases first. [flows-coverage.json](Examples/flows-coverage.json) walks through every HTTP and DNS case. The weights and sizes in both files are estimates and not measurements of a real network.

| Field | Meaning |
| --- | --- |
| `clients` | Client hosts, up to 60,000 |
| `meanGapMicroseconds` | Average time between new flows |
| `ipv6Percent` | Share of flows over IPv6 |
| `roundTripMicroseconds` | Distribution of network delay |
| `services` | Protocol, port, servers, weight and shapes of each service |
| `shapes` | Requests per connection, body sizes and pauses that belong together |
| `endings` | Weights for `closed`, `closedByServer`, `reset`, `resetByServer`, `refused`, `unanswered` and `abandoned` |
| `variety` | `weighted` for common cases first or `sweep` to visit every case in order |
| `cases` | New weights for single cases. Zero removes a case |

A distribution is a list of evenly spaced percentiles, or an object with `percentiles` and `values`. A released client port rests for two minutes. The command stops with an error if a client runs out of ports.

## Scripted connections

A script describes connections exactly. See [flows-script.json](Examples/flows-script.json).

- `messages` holds text, hexadecimal bytes or filler, with a pause and the size of each TCP segment. Alternatively, name a `protocol` and its `cases`.
- `ending` accepts the same names as a profile.
- `repeat` copies a connection with steps in time and ports, for scans and thresholds.
- `edits` change single packets: `drop`, `duplicate`, `delay`, `moveAfter`, `corrupt` a checksum, `change` header fields or payload, `truncate` the capture, or `fragment` an IPv4 packet.
- `transactions` states what an analyzer should report for your own messages.

List the packet numbers for edits with

```sh
"$bench" flows --script Examples/flows-script.json --packets
```

Edits do not make the other side react. A dropped segment stays lost unless you also script its retransmission.

## Expected records

Each line of the truth file is one flow: addresses, ports, packets and bytes in each direction, first and last time, ending, transactions and behaviours. `clientAfterClose` and `serverAfterClose` count packets after the second FIN or first RST, which some monitors leave out. A flow with edits has `edited` set, because only you can say what a monitor should make of the fault.

## Check the output

[CheckFlows.py](Tools/CheckFlows.py) recomputes checksums, TCP numbering and totals. It parses HTTP with `h11` and DNS with `dnspython`, and requires every claimed behaviour to be visible in the bytes. It then damages the capture and the claims to prove that it notices.

```sh
python3 -m venv /tmp/spb-check
/tmp/spb-check/bin/python -m pip install h11 dnspython
/tmp/spb-check/bin/python -B Tools/CheckFlows.py "$bench"
```

`flow-check` feeds the generator straight into SwiftFlow, or reads a capture with its truth file, and compares every flow and transaction.

```sh
swift build --package-path FlowBench -c release
check="$(swift build --package-path FlowBench -c release --show-bin-path)/flow-check"
"$check" --profile Examples/flows-office.json --count 20000 --workers 0,4
"$check" flows.pcap flows.jsonl
```

SwiftFlow ends a flow after 60 quiet seconds, so keep pauses below that for this comparison. The check joins IP fragments first, as SwiftBeat does. SwiftFlow 0.12.0 reports the later messages of an incremental zone transfer (IXFR) as unmatched transactions, so the coverage profile needs a newer version.

On an Apple silicon Mac, one process generated 1,001,576 office flows (36,547,337 packets) in 40 seconds with at most 151 open together and 56 MiB of memory. Four separate runs of 250,000 flows with different seeds passed through the serial SwiftFlow engine. All 1,001,490 flow records matched and each process stayed below 90 MiB.

### Compare SwiftBeat's logs

[CheckSwiftBeat.py](Tools/CheckSwiftBeat.py) runs `swiftbeat logs` on both example profiles and compares `conn.log`, `http.log` and `dns.log` field by field. It also counts the `ssl.log` and `ssh.log` records of each connection. It groups the differences by kind and fails if there are any.

```sh
python3 -B Tools/CheckSwiftBeat.py "$bench" path/to/swiftbeat
```

SwiftBeat 0.38 matches every connection's state, times, packets and payload bytes, and every HTTP/1.1 request. These differences remain.

| Difference | Cause |
| --- | --- |
| DNS over TCP is missing from `dns.log` | SwiftBeat does not register SwiftFlow's DNS over TCP analyzer |
| `orig_ip_bytes` and `resp_ip_bytes` are 14 bytes too large per packet | They include the Ethernet header, which Zeek leaves out |
| An HTTP/2 connection adds a `PRI *` request to `http.log` | SwiftPacket 0.7.0 reads the HTTP/2 preface as HTTP/1.1 |
| Less common DNS types and codes appear as `TYPE37` or `RCODE-6` | SwiftPacket has no names for them |

## Limits

- TCP is orderly. There is no loss, congestion control or window limit unless a script edits packets.
- Flows are independent, apart from DNS over TCP after a truncated answer. A web request does not follow its DNS lookup.
- Host roles, daily cycles and measured distributions are not modelled.

## Roadmap

| Phase | Content | Status |
| --- | --- | --- |
| 22 | Flow engine, scripts, coverage measure, HTTP/1.1 and DNS in depth | Done |
| 23 | TLS and SSH in depth | Planned |
| 24 | Mail and file transfer: SMTP, IMAP, POP3, FTP | Planned |
| 25 | Windows and directory: SMB, LDAP, Kerberos, TACACS+ | Planned |
| 26 | HTTP/2, QUIC and HTTP/3 | Planned |
| 27 | Databases: Redis, MySQL, PostgreSQL | Planned |
| 28 | Infrastructure and devices: NTP, syslog, SIP, DHCP, BGP, Modbus, CoAP | Planned |
| 29 | TCP loss, retransmission and congestion | Planned |
| 30 | IPFIX and NetFlow records | Planned |
| 31 | Calibration with public flow data, host roles and linked flows | Planned |
| 32 | Labelled anomalies for offline tests | Planned |
| 33 | SwiftBeat log and alert validation | Started with `conn.log`, `http.log` and `dns.log` |
