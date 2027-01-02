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
| `http` | 99 | 93 (93.9%) | gzip transfer coding, folded headers, Brotli, Zstandard, Digest authentication, WebDAV |
| `dns` | 94 | 86 (91.5%) | TSIG and its two errors, DSO and its error, STATUS, APL, HIP |
| `dns-tcp` | 96 | 88 (91.7%) | The same as `dns` |
| `tls` | 117 | 107 (91.5%) | Anonymous and SRP exchanges, X448, DEFLATE, maximum fragment length, heartbeat, delegated credentials, raw public keys, accepted Encrypted ClientHello, `record_overflow` |
| `ssh` | 98 | 91 (92.9%) | zlib compression, security keys, GSSAPI key exchange and login, `UNIMPLEMENTED`, `xon-xoff`, tunnel channels |
| `smtp` | 89 | 86 (96.6%) | Implicit TLS, GSSAPI, S/MIME encryption |
| `imap` | 104 | 100 (96.2%) | The same as `smtp`, and `COMPRESS` |
| `pop3` | 60 | 57 (95.0%) | The same as `smtp` |
| `ftp` | 111 | 102 (91.9%) | Implicit TLS, EBCDIC, record structure, block and compressed modes, `CCC`, codes 110, 232 and 551 |
| `smb` | 136 | 125 (91.9%) | RDMA and QUIC transport contexts, multichannel, encrypted shares, compression, printers, trim, lease breaks, named streams, quotas |
| `ldap` | 121 | 112 (92.6%) | Transactions, absolute filters, implicit TLS, `Cancel`, `Refresh`, virtual lists, persistent search, password policy, LDAP over UDP |
| `kerberos` | 57 | 54 (94.7%) | Ticket validation, FAST errors, SPAKE |
| `kerberos-udp` | 56 | 53 (94.6%) | The same as `kerberos` |
| `tacacs` | 37 | 35 (94.6%) | `SENDAUTH`, TACACS+ over TLS |
| `http2` | 104 | 102 (98.1%) | `TRACE`, the upgrade from HTTP/1.1 |
| `h2` | 103 | 102 (99.0%) | `TRACE` |
| `redis` | 227 | 220 (96.9%) | Streamed values, replication, modules for JSON, search and time series, TLS |
| `mysql` | 118 | 110 (93.2%) | `sha256_password`, several login factors, Zstandard, GTID dumps, `CLONE`, packets above 16 MiB, format and row events |
| `postgres` | 146 | 142 (97.3%) | Channel binding, GSSAPI, SSPI |
| `quic` | 204 | 196 (96.1%) | `TRACE`, ECN counts, retransmission after loss, the preferred address of a server, four close codes |
| `ntp` | 94 | 89 (94.7%) | Broadcast and interleaved modes, Autokey, the TLS connection of NTS, messages to traps |
| `syslog` | 60 | 59 (98.3%) | Signed messages |
| `syslog-tcp` | 63 | 61 (96.8%) | Signed messages, TLS |
| `sip` | 200 | 197 (98.5%) | AKA logins, S/MIME, forked calls |
| `sip-tcp` | 200 | 195 (97.5%) | The same as `sip`, and TLS and WebSocket |
| `dhcp` | 103 | 99 (96.1%) | Broadcasts on the local link, bulk queries, `FORCERENEW`, authentication |
| `bgp` | 131 | 124 (94.7%) | BGPsec, `ATTR_SET`, VPLS, segment routing policies, TCP MD5 and TCP-AO |
| `modbus` | 61 | 60 (98.4%) | TLS |
| `coap` | 93 | 87 (93.5%) | Q-Block, multicast, DTLS, OSCORE, extended tokens |
| `dnp3` | 265 | 260 (98.1%) | Data sets, TLS |
| `dnp3-udp` | 263 | 259 (98.5%) | Data sets |
| `radius` | 27 | 23 (85.2%) | Disconnect and CoA requests, TCP, TLS |
| `radius-accounting` | 29 | 29 (100.0%) |  |
| `snmp` | 55 | 53 (96.4%) | TCP, DTLS |
| `snmp-trap` | 17 | 17 (100.0%) |  |
| `rdp` | 65 | 62 (95.4%) | RDSTLS, RDS AAD, Kerberos |
| `rdpeudp` | 18 | 16 (88.9%) | TLS and DTLS inside |
| `mqtt` | 103 | 101 (98.1%) | TLS, WebSocket |
| `rfb` | 40 | 38 (95.0%) | ZRLE, TLS |
| `irc` | 118 | 117 (99.2%) | Implicit TLS |
| `xmpp` | 91 | 89 (97.8%) | Compression, implicit TLS |
| `xmpp-server` | 22 | 21 (95.5%) | Implicit TLS |
| `ocsp` | 38 | 36 (94.7%) | Service locator, archive cutoff |
| `pe` | 34 | 34 (100.0%) |  |
| `telnet` | 37 | 32 (86.5%) | SRP, line mode, TN3270E, TLS |
| `rlogin` | 11 | 11 (100.0%) |  |
| `rsh` | 7 | 7 (100.0%) |  |
| `portmapper` | 33 | 33 (100.0%) |  |
| `portmapper-tcp` | 33 | 33 (100.0%) |  |
| `mount` | 33 | 33 (100.0%) |  |
| `nfs` | 123 | 120 (97.6%) | Callbacks, `LAYOUTGET`, `GETXATTR` |
| `nfs-udp` | 77 | 77 (100.0%) |  |
| `netbios-ns` | 20 | 19 (95.0%) | Broadcasts |
| `netbios-dgm` | 16 | 14 (87.5%) | Errors, fragments |
| `netbios-ssn` | 10 | 10 (100.0%) |  |
| `ident` | 13 | 13 (100.0%) |  |
| `finger` | 10 | 10 (100.0%) |  |
| `bittorrent` | 28 | 25 (89.3%) | Encrypted peers, uTP, hash requests |
| `bittorrent-dht` | 13 | 9 (69.2%) | IPv6 nodes, stored items, sampling |
| `bittorrent-tracker` | 18 | 16 (88.9%) | gzip, UDP |
| `gnutella` | 20 | 18 (90.0%) | UDP, TLS |
| `ncp` | 28 | 27 (96.4%) | Signatures |

HTTP covers nine methods, all current status codes in RFC 9110, six others, message framing, reuse, pipelining, ranges, conditions, content codings, authentication, forms, server-sent events, tunnels and WebSocket. DNS covers 42 record types, 13 response codes, updates, notifications, zone transfers, EDNS options and the change to TCP after a truncated answer.

TLS covers SSL 3.0 through TLS 1.3 with full and resumed handshakes, early data, client certificates, key updates, renegotiation and alerts. SSH covers version exchange, key exchange and rekeying, logins, shells, commands, file transfer, forwarding and disconnects. Each case is one whole connection.

The mail models cover logins, STARTTLS, message transfer, mailbox commands and refusals. They carry 15 kinds of MIME message, from plain text to signed mail, delivery reports, mail with five kinds of file, and mail with more than 4 MiB. Digests in logins and DKIM signatures prove nothing, but the DKIM body hash is right.

FTP opens a second connection for each transfer, from the client in passive mode and from server port 20 in active mode. The data connections have `"protocol": "ftp-data"` in the truth file. The last reply on the control connection waits for the data. Protected sessions encrypt both.

SMB covers dialects 2.0.2 through 3.1.1, all 19 commands, NTLM, Kerberos, guest and anonymous logins, signing, encryption, linked calls, waiting calls and 29 status codes. LDAP covers simple and SASL logins, STARTTLS, searches, updates, 17 controls and 39 result codes. Kerberos covers logins, service tickets, referrals, delegation and refusals. A Kerberos answer that does not fit a datagram makes the client ask again over TCP.

`dnp3` covers every function and indication, over 140 object variations, files, secure authentication, broadcasts and stations behind a gateway. `radius` and `snmp` cover logins with challenges, accounting, and SNMP 1, 2c and 3 with real signatures and encryption. `rdp` covers every kind of protection, refusals and login failures, `rdpeudp` its handshakes over UDP. What RDP's own encryption carries is random.

`mqtt`, `rfb`, `irc` and `xmpp` cover whole sessions with their logins and refusals, and IRC sends files over connections of their own. `ocsp` asks about certificates with GET and POST, with every failure and every reason of a revocation. `pe` loads Windows programs for three machines, as programs, libraries, drivers and firmware, and malformed ones.

`telnet`, `rlogin` and `rsh` log in, succeed and fail. The port mapper, `mount` and `nfs` cover ONC RPC over TCP and UDP. The NetBIOS models, `ident`, `finger`, the BitTorrent models, `gnutella` and `ncp` cover older protocols that are still seen.

`http2` is clear text with prior knowledge, and `h2` runs inside TLS. `quic` carries HTTP/3, and DNS in one case. All three cover pages, APIs, gRPC, tunnels, WebSocket, server push, header compression with dynamic tables, flow control and the errors of each specification with the mistake that causes them. QUIC adds versions 1 and 2, resumption, early data, Retry, version negotiation, key updates, new connection IDs, datagrams and stateless resets. A QUIC receiver acknowledges in growing steps, which is rarer than real clients do.

Redis covers versions 2 and 3 of its protocol, 177 commands, pipelines, blocking reads, subscriptions, client tracking and 25 kinds of error. MySQL covers five ways to log in, all common commands, text and binary rows, prepared statements, cursors, file uploads, compression and a replica that reads the binary log. PostgreSQL covers MD5 and SCRAM logins, simple and extended queries, pipelines, `COPY`, notifications, cancellation, streaming replication and 27 error codes. The login proofs are real, and MySQL and PostgreSQL also run inside TLS.

NTP covers versions 1 through 4, servers and peers, 19 reference clocks, kiss codes, signed messages, Network Time Security and the control messages of `ntpq` and `ntpdc`. Syslog covers both message formats, all facilities and severities, structured data and common contents such as CEF and JSON. SIP covers all 14 methods, 74 status codes, registrations, calls with their changes and transfers, presence and messages. It describes the media of a call but does not send them.

DHCP covers IPv4 only. A flow has two fixed hosts, so the model shows what a server sees: all messages through a relay agent on port 67, and direct ones from port 68 when a client renews or releases its address. BGP covers 11 address families, 22 path attributes, 12 capabilities and 35 error codes. Errors in messages follow from a visible mistake. Modbus covers all 19 public functions, diagnostics and exceptions. CoAP covers seven methods, 27 response codes, observation, separate answers, blocks, proxies and retransmission.

Two models have no behaviour list. `opaque` and `opaque-udp` send plain bytes in the sizes of the profile. List every model and its cases with `"$bench" flows --protocols`.

DNSSEC and TLSA records have valid layouts, but their keys and signatures prove nothing. Compressed HTTP bodies use stored blocks, which every decoder accepts but which do not shrink the content.

### Encrypted connections

TLS, SSH and QUIC connections use real key schedules and encryption with AES-GCM, and TLS and QUIC also with ChaCha20-Poly1305. TLS also uses AES-CBC, AES-CCM, Triple DES and RC4, and SSL 3.0 to TLS 1.1. A decryptor that has the secrets can open them. Three parts are not real:

- Signatures and shared secrets are random bytes with a valid layout. A client that verifies signatures would reject these connections.
- Every SSH cipher except AES-GCM carries random bytes of the exact length. The behaviour list claims nothing that would be hidden inside them.
- Certificates parse as X.509 but chain to no trusted authority.

SMB logins compute real NTLM proofs and session keys. Signatures use HMAC-SHA256, AES-CMAC or AES-GMAC, and encrypted sessions use AES-CCM or AES-GCM. TACACS+ bodies are hidden with the shared secret. LDAP sessions that Kerberos or NTLM seals are encrypted for real, with a ticket that the key of the server opens. The tickets of the `kerberos` models are random bytes.

The secrets of each connection are in `keyLog` in its truth record, in the format that Wireshark reads for TLS, QUIC and SSH. SMB adds `SMB_SESSION` with the session ID and key. RADIUS adds `RADIUS_SECRET`, SNMP `SNMP_KEYS` with the keys for signatures and encryption (`-` for none), and logins over HTTP `NTLM_HASH`. LDAP adds `KERBEROS_KEY` with the encryption type and key of the server, or `NTLM_HASH` with the password hash. There is also `NTLM_KEY` with the server challenge and response key. TACACS+ adds `TACACS_SECRET`, SIP `SIP_PASSWORD`, and NTP `NTP_KEY` for signed messages and `NTS_KEYS` with the unique identifier and both keys. Collect the TLS secrets into one file with

```sh
jq -r 'select(.protocol | IN("tls", "h2", "quic")) | .keyLog[]?' flows.jsonl > keys.txt
```

## Profiles

[flows-office.json](Examples/flows-office.json) mixes all models with common cases first. [flows-coverage.json](Examples/flows-coverage.json) walks through every case of the models with a behaviour list. The weights and sizes in both files are estimates. [flows-browsing.json](Examples/flows-browsing.json) comes from [measured flows](#measured-traffic), and [flows-roles.json](Examples/flows-roles.json) has [groups of hosts and linked flows](#hosts-and-linked-flows).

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

A distribution is a list of evenly spaced percentiles, or an object with `percentiles` and `values`. A released client port rests for two minutes. The command stops with an error if a client runs out of ports. DHCP fixes the client port, so its clients take turns, and a profile needs more clients than DHCP flows in two minutes.

## Hosts and linked flows

Without further settings all clients are alike and every flow stands alone. [flows-roles.json](Examples/flows-roles.json) models an office of 640 hosts over a day with these fields:

| Field | Meaning |
| --- | --- |
| `roles` | Groups of clients with a `name`, `clients` and `weight`. `services` gives new weights to services, and `activity` spreads the flows over the clients of the group |
| `hours` | 24 weights for the hours of the day, for the profile or for one role. The average rate over a day stays as given |
| `utcOffsetMinutes` | The local time of `hours`. Captures start at 22:13 UTC |
| `popularity` | In a service, spreads the flows over its servers |
| `before` | In a service, flows that prepare a connection: another `service`, a `percent`, and `waitMicroseconds` |
| `visit` | In a service, further `connections` that belong to the first, their `gapMicroseconds`, and `sameServerPercent` |

A DNS service in `before` looks up the server. The answer holds its address, the connection starts after it arrives, and HTTP and TLS use the name from the lookup. A visit has its own number in `visit` of the truth file, and `part` says `lookup`, `before`, `first` or `further`. `role` names the group. Linked flows come in addition to `--count`.

Lookups are single A or AAAA questions. Clients keep no cache, so `percent` stands for how often they must ask. Names in Kerberos tickets and SMB paths do not follow the lookup.

## Measured traffic

`calibrate` reads a `conn.log` of Zeek, as text or JSON, and writes a profile with the same mix.

```sh
"$bench" calibrate conn.log profile.json --client 10.0.0.0/8
"$bench" flows --profile profile.json --count 5000 --truth flows.jsonl flows.pcap
python3 Tools/CheckCalibration.py conn.log flows.jsonl --client 10.0.0.0/8
```

The profile holds only weights and percentiles, and no addresses or names. It covers services, ports, endings, bytes in both directions, durations, gaps between flows, servers and clients by activity, lookups before web connections, and connections that start within a second of each other. Hours of the day need at least 23 hours of data.

Three fields of a shape carry the measured values: `clientBytes`, `serverBytes` and `durationMicroseconds`. The generator then picks cases that fit, fills bodies, cookies and names up to the size, and stretches pauses. A long quiet connection sends a keep-alive probe every 45 seconds, as browsers do.

[CheckCalibration.py](Tools/CheckCalibration.py) shares no code with the calibration. It prints the Kolmogorov-Smirnov distance of each distribution: the largest difference between the cumulative shares, from 0 to 1. As a yardstick it compares one half of the source with the other. These are the results for three captures of normal traffic from the [Stratosphere Laboratory](https://www.stratosphereips.org/datasets-overview):

| Capture | Flows | Distributions | Median distance | Median between halves | Largest distance |
| --- | --- | --- | --- | --- | --- |
| CTU-Normal-33, a person on Windows 7 | 4,494 | 18 | 0.027 | 0.034 | 0.219, bytes from QUIC servers |
| CTU-Normal-22, scripted visits on Linux | 75,172 | 14 | 0.020 | 0.008 | 0.172, bytes of DNS queries |
| CTU-Normal-20, scripted visits on Windows | 18,838 | 14 | 0.034 | 0.010 | 0.080, duration of TLS |

The average volume of a flow depends on a few very large downloads, so short runs miss it: these reached 36% to 66% of the source. In 79,000 flows from CTU-Normal-20 it came within 9% for each service.

[flows-browsing.json](Examples/flows-browsing.json) comes from the first of them. The dataset itself is not part of this repository.

The method has limits:

- `conn.log` does not count requests. The profile assumes one for each 800 bytes from the client.
- Only a refused connection shows the round trip. With fewer than 30 of them the profile uses estimates.
- A lookup counts as linked if it ended up to one second before the connection. In busy data this also finds pairs by chance.
- Sizes and durations are related only through groups of flows with similar downloads.
- ICMP, DHCP and services with fewer than one in 1,000 flows are left out. Multicast becomes unicast.
- Unknown services become plain bytes.

## Lossy networks

Without further settings every packet arrives in order. `paths` in a profile, or `path` in a script, puts a network between the hosts of a TCP connection. Both sides then react to it as real TCP endpoints: they notice losses, send again, shrink and grow their windows, and wait for slow readers. [flows-loss.json](Examples/flows-loss.json) mixes 15 kinds of network, and [flows-loss-script.json](Examples/flows-loss-script.json) places single faults.

| Field | Meaning |
| --- | --- |
| `lossPercent`, `lossRun` | Share of lost packets, and how many are lost in a row on average |
| `duplicatePercent`, `reorderPercent`, `reorderMicroseconds` | Packets that arrive twice or late |
| `kilobitsPerSecond`, `queuePackets` | The slowest link and its queue. A full queue loses packets |
| `capture` | `client`, `middle` or `server`. Packets lost before this point are not in the capture |
| `captureLossPercent` | Packets that arrive although the capture lacks them |
| `receiveBuffer`, `readKilobitsPerSecond` | A slow reader, which closes the window |
| `congestion` | `cubic` (RFC 9438) or `reno` (RFC 5681) |
| `selectiveAcknowledgment`, `timestamps`, `windowScale`, `ecn`, `fastOpen`, `segmentSize` | TCP options and features |
| `closing` | `normal`, `half` or `simultaneous` |
| `windowProbe`, `keepAliveMicroseconds` | Probes of a closed window and of a quiet connection |
| `faults` | Only in scripts: `lose`, `duplicate`, `delay`, `mark`, `miss` or `cut` one packet, counted per side from zero |

`faults` differ from `edits`. After a fault, the connection continues as real hosts would continue it. An edit changes a finished packet, and nobody reacts.

The truth record of such a connection has a `path` with the view of a monitor, up to the close: `streamBytes` counts different payload bytes, `repeatedBytes` and `repeatedPackets` those captured before, `latePackets` new bytes from before the highest captured one, and `missingBytes` those that the capture lacks. A connection with missing bytes still lists all its transactions, although a monitor may not see them.

TCP has its own list of 46 behaviours. The profile and the script together generate 35 (76.1%): options, handshake and FIN retries, delayed, duplicate and selective acknowledgments, six kinds of retransmission, limited transmit, closed windows, probes, congestion marks and unusual closes. Not generated are multipath TCP, TCP-AO, the user timeout, simultaneous opens, challenge acknowledgments, repacketized segments, undone reductions, path MTU discovery, old duplicates, accurate ECN and urgent data.

Paths have limits:

- They apply to TCP. Datagrams, connections with linked ones such as FTP, and the linked ones themselves use the ideal network.
- A path never loses more than three copies of one segment by chance, so every connection completes. Only `cut` ends one early.
- Random capture loss spares SYN, FIN and RST.

## Flow records

An exporter can watch the generated packets like a router or probe, and send NetFlow 5, NetFlow 9, IPFIX or sFlow to a collector.

```sh
"$bench" flows --profile Examples/flows-office.json --count 5000 --exporter Examples/export-ipfix.json \
  --export export.pcap --export-truth export.jsonl flows.pcap
```

`export.pcap` holds the messages. Each line of `export.jsonl` is one flow record as the collector should read it, with `lost` if its message never arrived. The capture itself stays unchanged.

| Field | Meaning |
| --- | --- |
| `format` | `netflow5`, `netflow9`, `ipfix` or `sflow` |
| `transport`, `container` | `udp` or `tcp`, and `messages` for an IPFIX file instead of packets |
| `exporter`, `collector`, `port`, `domain` | Addresses, port and the exporter's number for itself |
| `activeSeconds`, `idleSeconds`, `closeSeconds` | When a record ends: 60 seconds after its start, 15 after its last packet, or 1 after FIN or RST |
| `cacheFlows` | Flows that fit in memory. The one that has been quiet for longest leaves early |
| `sampling` | Count only every packet with this distance. For sFlow the distance is random, with this mean |
| `bidirectional` | One record for both directions |
| `applicationNames`, `shortCounters` | Fields of variable length, and counters of four bytes |
| `optionRecords` | Records about sampling, interfaces and the exporter |
| `templateSeconds`, `firstTemplateSeconds` | How often templates are repeated, and how late the first ones are |
| `lossPercent` | Messages that never arrive |
| `headerBytes`, `packetFields` | sFlow: how much of each sampled packet is sent, and whether the switch also sends the fields that it read |
| `extendedRecords` | sFlow: VLANs, routes, AS numbers and users of a packet, and more kinds of counters |
| `expandedSamples` | sFlow: longer numbers for sources and interfaces |
| `counterSeconds` | sFlow: how often the counters are sent |

The exporter checks its timeouts once per second. A record ends with FIN once both directions have closed, or with FIN in its own direction if it has only one. Later fragments have no ports, so they form records with port 0. Octets count from the IP header on.

An sFlow switch keeps no flows. It sends sampled packets and the counters of its interfaces. A line of its truth file has the `kind` `packet` or `counters`, the time of the message, and `fields` with the names of IPFIX where there is one.

The list has 65 behaviours of flow export, and the seven examples generate 50 (76.9%). Not generated are SCTP, TLS, changed templates, structured lists, type information, anonymized records, hash sampling and mediators, and in sFlow discarded packets, MPLS, NAT, token ring and 100VG counters. Over TCP all messages stay in memory until the end.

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

Edits do not make the other side react. A dropped segment stays lost unless you also script its retransmission. Use the `faults` of a `path` for a loss with its consequences.

## Labelled incidents

A plan of incidents adds attack patterns to the traffic, and harmless traffic that looks like them. Every flow of an incident has its number in the truth file, and `--labels` writes what a detector should find. The packets exist only in files, so nothing is attacked. Hostile requests are well-known test strings, and the programs contain no code.

```sh
"$bench" flows --profile Examples/flows-roles.json --count 3000 \
  --incidents Examples/incidents-office.json --labels labels.jsonl --truth flows.jsonl flows.pcap
"$bench" flows --incidents Examples/incidents-all.json --labels labels.jsonl flows.pcap
```

```json
{"kind": "password.guessing", "startMicrosecond": 900000000, "count": 200, "service": "ssh", "targets": 1}
```

| Field | Meaning |
| --- | --- |
| `kind` | One of the names below |
| `startMicrosecond` | Time from the start of the capture |
| `count` | Connections in total. They take turns over the sources and targets |
| `everyMicroseconds`, `jitterPercent` | Time between two starts, and a random delay as a share of it |
| `sources`, `targets` | Number of hosts. They have addresses of their own, 198.19.x.x outside and 10.3.x.x inside |
| `client` | A client of the profile, from 0, that causes the incident among its other traffic |
| `service` | A service of the profile whose servers are the targets, on its port |
| `protocol` | For `password.guessing`: `ssh`, `ftp`, `smb`, `ldap`, `imap`, `pop3`, `smtp`, `redis`, `mysql`, `postgres`, `kerberos` or `http`. For `password.spraying`: `http` or `kerberos` |
| `port`, `bytes` | Another port, and the size of an upload or program |

Only `kind` is required. An incident without `client` leaves every other packet as it was, so one capture can be compared with and without attacks.

| Kind | ATT&CK | Pattern |
| --- | --- | --- |
| `scan.syn` | T1046 | Half-open connections to many ports |
| `scan.connect` | T1046 | Complete connections to many ports |
| `scan.fin` | T1046 | Segments with only FIN to many ports |
| `scan.null` | T1046 | Segments without flags to many ports |
| `scan.xmas` | T1046 | Segments with FIN, PSH and URG to many ports |
| `scan.udp` | T1046 | Datagrams to many ports |
| `sweep.hosts` | T1018 | One port on many hosts |
| `accounts.kerberos` | T1087.002 | Login names tried without a password |
| `accounts.ldap` | T1087.002, T1069.002 | Searches for all accounts, groups and computers |
| `shares.list` | T1135 | The server service asked on many hosts |
| `dns.zone-transfer` | T1590.002 | A copy of a whole DNS zone |
| `mail.addresses` | T1589.002 | A mail server asked for valid addresses |
| `password.guessing` | T1110.001 | Many passwords for one account |
| `password.spraying` | T1110.003 | One password for many accounts |
| `tickets.service` | T1558.003 | Tickets with an old cipher for many services |
| `tickets.login` | T1558.004 | Logins of many users who need no proof |
| `beacon.http` | T1071.001 | Short requests at regular times |
| `beacon.tls` | T1071.001, T1573.002 | Short sessions at regular times with a certificate that signs itself |
| `beacon.dns` | T1071.004 | Text records asked at regular times |
| `tunnel.dns` | T1071.004, T1572, T1048.003 | Data inside the names of lookups |
| `names.generated` | T1568.002 | Lookups of random names, most of them missing |
| `port.unusual` | T1571 | Known protocols on ports of others |
| `port.knocking` | T1205.001 | Closed ports in a fixed order, then a connection |
| `download.program` | T1105 | A Windows program over HTTP |
| `mining` | T1496.001 | The Stratum protocol of mining pools |
| `upload.http` | T1048.003 | A large upload in the clear |
| `upload.tls` | T1048.002 | A large encrypted upload |
| `upload.ftp` | T1048.003 | Two large files sent by FTP |
| `upload.slices` | T1030, T1048.003 | Uploads of equal size at regular times |
| `flood.syn` | T1499.001 | Connections that false addresses never complete |
| `flood.udp` | T1498.001 | Large datagrams from many hosts |
| `flood.http` | T1499.002 | Costly requests from many hosts |
| `requests.slow` | T1499.002 | Requests that never end |
| `amplification.dns` | T1498.002 | Large DNS answers to a false source |
| `amplification.ntp` | T1498.002 | Lists of NTP clients sent to a false source |
| `web.attack` | T1190 | Hostile input for web applications |
| `web.scan` | T1595.002 | A scanner that names itself |
| `web.wordlist` | T1595.003 | Many paths, most of them missing |
| `shares.program` | T1021.002 | A program copied to the administrative shares of several hosts |
| `harmless.backup` | - | A large upload to a backup server |
| `harmless.monitoring` | - | One host checks many servers in turn |
| `harmless.update-check` | - | A program asks for updates at regular times |
| `harmless.block-list` | - | A mail server looks senders up in a block list |
| `harmless.long-names` | - | Long names of storage servers |
| `harmless.wrong-password` | - | Two typing errors, then a login |
| `harmless.crawler` | - | A search engine reads many pages |
| `harmless.self-signed` | - | The settings page of a printer |

A label names the kind, the techniques of [MITRE ATT&CK](https://attack.mitre.org), whether it is an attack, first and last time, sources, targets and number of flows. `measures` holds what a detector could count, such as different ports, failed logins, missing names or bytes sent. Flows of FIN, NULL and Xmas scans are marked `edited`, because monitors name the state of a connection without SYN differently.

The 39 attack kinds show 31 techniques. ATT&CK lists analytics on network traffic for 226 techniques (data of 23 December 2026). 26 of them are covered, which is 11.5%. Many of the others need a protocol without a model, such as RDP or ARP, or look like ordinary traffic. Patterns are typical and not copies of real tools. A detector that finds all of them can still miss real attacks.

[FlowIncidents.py](Tools/FlowIncidents.py) proves each label. It recomputes the measures from the bytes and holds each incident against the rules of every other kind, since a label that fits two kinds would say little. It then damages the labels to prove that it notices.

[ScoreAlerts.py](Tools/ScoreAlerts.py) compares alerts with labels. It reads notices of SwiftBeat and Zeek, alerts of SwiftBeat's `ids` command and Suricata's `eve.json`. It lists the rules that fired for each incident, and for each rule the alerts for attacks, harmless incidents and other traffic.

```sh
python3 -B Tools/FlowIncidents.py "$bench"
python3 -B Tools/ScoreAlerts.py labels.jsonl flows.jsonl notice.log eve.json
python3 -B Tools/ScoreAlerts.py --swiftbeat "$bench" path/to/swiftbeat ../SwiftBeat
```

SwiftBeat has two sets of policies and rules. The samples show the syntax. The set for detection, `detect.policy` and `detect.rules`, comes with versions later than 0.40.

| Capture | Set | Attacks with an alert | Harmless incidents with an alert | Alerts for other flows |
| --- | --- | --- | --- | --- |
| `incidents-all.json` | Sample | 23 of 51 | 4 of 8 | No other flows |
| `incidents-all.json` | Detection | 50 of 51 | 1 of 8 | No other flows |
| `incidents-office.json` | Sample | 9 of 11 | 1 of 4 | 143,555 |
| `incidents-office.json` | Detection | 11 of 11 | 1 of 4 | 0 of 8,816 flows |

Detection misses `port.knocking`, and takes `harmless.update-check` for a beacon, because both ask at the same regular times. Its limits were chosen with this generator, so expect worse results in a real network. In about 44,500 flows of other seeds without incidents, it raised two alerts, both for real zone transfers to the outside. The script fails if a counting rule of the samples raises another number of notices than the expected flows require, if detection misses a kind that it should find, or if it raises any other alert.

## Expected records

Each line of the truth file is one flow: addresses, ports, packets and bytes in each direction, first and last time, ending, transactions and behaviours. A TLS or SSH transaction has `fields` with the values that a log should show, such as version, cipher, server name, JA3, certificate names and HASSH. In TLS 1.3 the certificate and chosen application protocol are encrypted, so they are left out. A mail transaction hides credentials as `***` and ends once the session turns to TLS. An FTP transfer has its first reply in the field `preliminary` and its last reply in `response`. `clientAfterClose` and `serverAfterClose` count packets after the second FIN or first RST, which some monitors leave out. `laterFragments` counts packets that only continue a fragmented one, because monitors that join fragments do not count them. A message without an answer, such as a syslog line or a BGP route, is a transaction with the outcome `ok` and no response. A flow with edits has `edited` set, because only you can say what a monitor should make of the fault.

A transaction can have `details`, the facts beyond its main fields that a monitor should report. Files are in `sent_file` and `received_file` as SHA-256, size and name, mail messages in `message_file`, and attachments in `attachments`. If a part of a file was never moved, `-` stands for the hash, and `seen/total` for the size.

A QUIC client can take another port, or a router can give it one. `moved` then has the new port, times and totals, because a monitor sees a second flow. A client that also changes its connection ID can only be linked with the secrets.

Each record says twice what an encrypted connection should show: without secrets, and in `decrypted` with them. For SSH, `decrypted` has the logins, channels, forwarded ports and files. For SMB it has the sealed calls, and for LDAP the sealed messages.

## Check the output

[CheckFlows.py](Tools/CheckFlows.py) recomputes checksums, TCP numbering and totals. It parses HTTP with `h11` and DNS with `dnspython`. [FlowTCP.py](Tools/FlowTCP.py) follows lossy connections. It counts repeated, late and missing bytes, rejects an acknowledgment of bytes that nobody sent, and requires evidence for each claimed TCP behaviour. [FlowSecrets.py](Tools/FlowSecrets.py) derives the TLS and SSH keys again with `cryptography`, decrypts the connections and checks the Finished values. [FlowLines.py](Tools/FlowLines.py) reads mail and FTP, parses messages with Python's `email` package and matches every FTP transfer with its data connection. [FlowDirectory.py](Tools/FlowDirectory.py) reads SMB, LDAP, Kerberos and TACACS+, checks every signature and login proof, decrypts sealed sessions, those of LDAP with [FlowKerberos.py](Tools/FlowKerberos.py), and lets Scapy read the messages that it knows. [FlowDatabase.py](Tools/FlowDatabase.py) reads Redis, MySQL and PostgreSQL, checks each login proof, and compares its reading with `hiredis` and `PyMySQL`. [FlowDevices.py](Tools/FlowDevices.py) reads NTP, syslog, SIP, DHCP, BGP, Modbus and CoAP, checks codes and digests, and compares its reading with Scapy and `aiocoap`. [FlowIndustrial.py](Tools/FlowIndustrial.py) reads DNP3 and checks every CRC. [FlowAccess.py](Tools/FlowAccess.py) reads RADIUS, SNMP and NTLM logins, [FlowRDP.py](Tools/FlowRDP.py) RDP, and [FlowMessaging.py](Tools/FlowMessaging.py) MQTT, RFB, IRC and XMPP. [FlowContents.py](Tools/FlowContents.py) reads OCSP messages and Windows programs, [FlowRemote.py](Tools/FlowRemote.py) remote shells, the port mapper, MOUNT and NFS, and [FlowPeers.py](Tools/FlowPeers.py) NetBIOS, Ident, Finger, BitTorrent, Gnutella and NCP. [FlowWeb.py](Tools/FlowWeb.py) reads HTTP/2 with `hyperframe` and `hpack`. [FlowQUIC.py](Tools/FlowQUIC.py) decrypts every QUIC packet, decodes header fields with `pylsqpack`, and checks that each error code follows from a visible mistake where the RFC requires one. The script requires every claimed behaviour to be visible in the bytes. It then damages the capture, the claims and the secrets to prove that it notices.

[FlowLinks.py](Tools/FlowLinks.py) reads what lies between flows. Each looked-up connection must go to an address from the answer, start after it and use the same name. The shares of links, roles and services must agree with the profile within the range of chance.

[FlowExport.py](Tools/FlowExport.py) meters the capture again, decodes every flow message, and compares both with the expected records. The package `netflow` reads the same messages as a second opinion, except for those with fields of variable length. [FlowSamples.py](Tools/FlowSamples.py) does the same for sFlow, where [sflowtool](https://github.com/sflow/sflowtool) gives the second opinion if it is installed.

```sh
python3 -m venv /tmp/spb-check
/tmp/spb-check/bin/python -m pip install h11 dnspython cryptography scapy==2.8.0 h2 pylsqpack hiredis pymysql aiocoap netflow
/tmp/spb-check/bin/python -B Tools/CheckFlows.py "$bench"
/tmp/spb-check/bin/python -B Tools/FlowExport.py "$bench"
/tmp/spb-check/bin/python -B Tools/FlowLinks.py "$bench"
/tmp/spb-check/bin/python -B Tools/FlowIncidents.py "$bench"
```

`flow-check` feeds the generator straight into SwiftFlow, or reads a capture with its truth file, and compares every flow and transaction.

```sh
swift build --package-path FlowBench -c release
check="$(swift build --package-path FlowBench -c release --show-bin-path)/flow-check"
"$check" --profile Examples/flows-office.json --count 20000 --workers 0,4
"$check" --incidents Examples/incidents-all.json
"$check" flows.pcap flows.jsonl
```

SwiftFlow ends a TCP connection after 5 quiet minutes and any other flow after 60 quiet seconds, so keep pauses below that for this comparison. The check joins IP fragments first, as SwiftBeat does.

The comparison needs SwiftFlow 0.19. The check knows the secret of the TACACS+ servers, because without it the sessions stay encrypted. There are no known gaps. More options:

- `--secrets` gives SwiftFlow the secrets of every connection, and expects the records of what is inside.
- `--coverage` reports the share of the generated behaviours that SwiftFlow's records show. With 8,000 flows, seed 1 and the secrets, it is all 2,808 that a monitor should report. Another 218 are left out, each with its reason: 109 are only a way to encode the same value, 106 only an order of messages, and 3 only say how a key was made.
- `--exporter FILE export.pcap export.jsonl` compares the flow records that SwiftFlow reads from NetFlow and IPFIX, and the samples and counters of sFlow, with those that were sent. The seven examples match, with the serial engine and with four workers.
- `--live SEND,RECEIVE` sends the traffic over a real link. See below.

### Live capture

[LiveCheck.sh](Tools/LiveCheck.sh) joins virtual network interfaces in pairs, sends generated traffic over them in real time and faster, and compares what SwiftFlow reports from the live capture. It needs root.

```sh
sudo Tools/LiveCheck.sh "$check" 3000
```

The [Linux workflow](.github/workflows/linux.yml) runs the same with `libpcap` and with packet sockets, and checks three profiles from memory. It needs no password, because it runs in a container with the rights.

On an Apple silicon Mac, with 3,000 flows, the serial engine and two workers gave the same result:

| Traffic | Packets | Packets/s | Mbit/s | Lost | Records |
| --- | ---: | ---: | ---: | ---: | --- |
| Office, real time | 362,038 | 3,878 | 30 | 0 | All 3,009 flows match |
| Coverage, real time | 71,107 | 553 | 2 | 0 | All 3,099 flows match |
| Office, 10 times as fast | 362,038 | 38,800 | 296 | 0 | Not compared |
| Office, 30 times as fast | 362,038 | 116,000 | 887 | 0 | Not compared |
| Office, as fast as possible | 362,038 | 510,000 | 3,900 | 0 | Not compared |

The fastest run lasts only 0.7 seconds, and no run reached a speed at which packets get lost. The interfaces are virtual, so this says nothing about a network card. `latestMilliseconds` tells how late a packet left at most. In real time it was 12 ms, and the comparison of times allows 50 ms.

On Linux, in a GitHub runner with 4 virtual processors (AMD EPYC 7763), every record matches in real time too: 3,009 office flows and 3,099 coverage flows, with both ways to capture, the serial engine and two workers. Faster office traffic shows where the loss begins:

| Office traffic | Packets/s | `libpcap`, serial | `libpcap`, 2 workers | Packet sockets, serial | Packet sockets, 2 workers |
| --- | ---: | ---: | ---: | ---: | ---: |
| 10 times as fast | 38,800 | 0 | 0 | 0 | 0 |
| 30 times as fast | 116,000 | 0 | 0 | 31,178 (8.6%) | 0 |
| As fast as possible | 209,000 to 255,000 | 18,830 (5.2%) | 0 | 27,171 (7.5%) | 0 |

These are packets lost out of 362,038. The serial engine falls behind in bursts, and two workers lost nothing. The kernel counted every lost packet. This is one run on a shared computer that also sends the traffic, so the numbers are only a rough guide.

On an Apple silicon Mac, one process generated 200,313 office flows (22,572,415 packets, 21.7 GB) in 31 seconds with at most 322 open together. It used 556 MiB of memory, because an open encrypted connection keeps its ciphertext until it ends. Runs of 25,000 and 50,000 flows used 474 MiB. In a run of 100,140 flows with another seed, every flow record matched in SwiftFlow.

### Compare SwiftBeat's logs

[CheckSwiftBeat.py](Tools/CheckSwiftBeat.py) runs `swiftbeat logs` on five example profiles and on every kind of incident, and compares these logs with the expected records field by field:

- `conn.log`, `http.log`, `dns.log`, `ssl.log`, `x509.log`, `ssh.log` and `quic.log`
- `smtp.log`, `imap.log`, `pop3.log`, `ftp.log`, `smb.log`, `kerberos.log`, `ldap.log`, `mysql.log`, `postgresql.log` and `redis.log`
- `sip.log`, `dhcp.log`, `ntp.log`, `syslog.log`, `bgp.log`, `modbus.log`, `coap.log` and `tacacs.log`
- `dnp3.log`, `radius.log`, `snmp.log`, `ntlm.log`, `rdp.log` and `rdpeudp.log`
- `mqtt.log`, `rfb.log`, `irc.log`, `irc_dcc_data.log`, `xmpp.log`, `ocsp.log` and `pe.log`
- `telnet.log`, `rlogin.log`, `rsh.log`, `portmapper.log`, `mount.log`, `nfs.log`, `netbios.log`, `ident.log`, `finger.log`, `bittorrent.log`, `bittorrent_tracker.log`, `gnutella.log` and `ncp.log`
- `dnp3.log`, `known_modbus.log` and `modbus_register_change.log` with Zeek's columns

In `weird.log`, each gap must belong to a connection that lost bytes, and valid traffic must have no other entry. The EVE file must have the same records as the logs. `files.log` is compared with the expected files of mail, FTP, SMB and SFTP, and with EVE. Each profile runs a second time with `--key-log`, and then also has `websocket.log`, `ftp_data.log` and the logs of SSH contents. `netflow.log`, `sflow.log` and `sflow_counters.log` are compared with the records of each exporter example.

```sh
python3 -B Tools/CheckSwiftBeat.py "$bench" path/to/swiftbeat
```

The script groups the differences by kind and fails if there are any. It needs SwiftBeat 0.47. With that, all records of about 40,000 flows match for the seeds 1, 7 and 11. The column `details` is only compared in SwiftFlow.

## Limits

- Only TCP connections with a `path` lose packets or react to congestion.
- A flow has one client and one server. There is no multicast or broadcast, and IPv6 datagrams are never fragmented.
- Only TCP and UDP are generated, so a closed UDP port sends no ICMP message, and there are no ping sweeps or ICMP tunnels.
- Hosts keep no state between visits, such as a DNS cache or a Kerberos ticket.

## Decode coverage

The `coverage` command reports how many of the generated behaviours SwiftPacket turns into typed values.

```sh
swift-packet-bench flows --profile Examples/flows-coverage.json --count 8000 --truth flows.jsonl flows.pcap
swift-packet-bench coverage flows.pcap flows.jsonl
```

The command decodes every flow and compares what SwiftPacket's typed values show with the truth record. It opens TLS and other encryption with the keys in the truth record. A behaviour counts as typed only if every flow that has it shows it. The command lists each difference. Behaviours that are not about decoding, such as retries, do not count, and `NotDecoding.swift` names them.

With 8,000 flows and seed 1, SwiftPacket decodes all 2,957 behaviours. Before phase 34 it was 43.4%, judged by reading the parsers. After phases 34 to 37 it was 54.0%, 73.0%, 81.8% and 93.5%. Seeds 7 and 8 also give 100%. The figure says that SwiftPacket reads what this generator writes, not that it reads everything a protocol allows. The command looks at one flow at a time, needs classic PCAP or PCAPNG with a complete truth file, and does not undo packet loss beyond sorting and repeated bytes.

## Decoder speed

The `decoders` command takes the same two files and times SwiftPacket's decoder of each protocol.

```sh
swift-packet-bench decoders flows.pcap flows.jsonl
swift-packet-bench decoders flows.pcap flows.jsonl --protocols quic,tls --repeat 20 --json
```

It reads the capture, sorts the TCP streams and opens the TLS below other protocols before the clock starts. Each round runs all flows of a protocol on one thread, and the report shows the median. The command fails if a decoder finds no messages or not the same number in each round. Add `--export` with a capture that `flows --export` wrote to time NetFlow and IPFIX records too. The weights and sizes of the profile decide what is measured, so compare only runs with the same files. [PERFORMANCE.md](PERFORMANCE.md#protocol-decoders) has results.

## Roadmap

| Phase | Content | Status |
| --- | --- | --- |
| 22 | Flow engine, scripts, coverage measure, HTTP/1.1 and DNS in depth | Done |
| 23 | TLS and SSH in depth | Done |
| 24 | Mail and file transfer: SMTP, IMAP, POP3, FTP | Done |
| 25 | Windows and directory: SMB, LDAP, Kerberos, TACACS+ | Done |
| 26 | HTTP/2, QUIC and HTTP/3 | Done |
| 27 | Databases: Redis, MySQL, PostgreSQL | Done |
| 28 | Infrastructure and devices: NTP, syslog, SIP, DHCP, BGP, Modbus, CoAP | Done |
| 29 | TCP loss, retransmission and congestion | Done |
| 30 | IPFIX and NetFlow records | Done |
| 31 | Calibration with public flow data, host roles and linked flows | Done |
| 32 | Labelled anomalies for offline tests | Done |
| 33 | SwiftBeat log and alert validation | Done |
| 34 | CoAP, TACACS+, SIP and syslog over TCP and Kerberos over UDP in SwiftPacket, and the decode coverage check | Done |
| 35 | BGP, MySQL, PostgreSQL, Modbus, NTP, DHCP and syslog contents in SwiftPacket | Done |
| 36 | SMB, LDAP, Kerberos details and the remaining DNS records in SwiftPacket | Done |
| 37 | QUIC and HTTP/3, HTTP/2 frames, SSH and the rest of TLS in SwiftPacket | Done |
| 38 | Mail, HTTP, FTP, Redis and SIP contents, NetFlow 9 and IPFIX records in SwiftPacket, and every behaviour measured | Done |
| 39 | Faster worker choice and a longer queue in `ParallelPipeline`, and a performance review | Done |
| 40 | Speed of every protocol decoder, and faster SIP and mail text | Done |
| 41 | Faster decryption of QUIC, TLS and SSH, and faster reading of large captures | Done |
| 42 | Records and logs in SwiftFlow and SwiftBeat for TACACS+, NTP, syslog, SIP, DHCP, BGP, Modbus, CoAP and compressed MySQL | Done |
| 43 | Share of the generated behaviours that SwiftFlow reports, and more expected details | Done |
| 44 | Every protocol inside TLS, and HTTP/3 inside QUIC, when keys are given | Done |
| 45 | Decrypted SMB and SSH, and signed LDAP | Done |
| 46 | Files from mail, FTP and SMB, and WebSocket and gRPC messages | Done |
| 47 | NetFlow and IPFIX as flow records in SwiftFlow | Done |
| 48 | Remaining gaps, such as DHCP across parallel workers | Done |
| 49 | Live capture, and measurements on Linux | Done |
| 50 | SSL 3.0 to TLS 1.1, and the suites of TLS 1.2 with CBC, CCM, Triple DES and RC4 | Done |
| 51 | QUIC connections that move to another port | Done |
| 52 | LDAP that Kerberos or NTLM seals | Done |
| 53 | Files of SMB and SFTP that are moved in part, out of order or more than once | Done |
| 54 | Attachments in mail of any size | Done |
| 55 | sFlow samples and counters | Done |
| 56 | Faults that Zeek's own test captures show in SwiftBeat: unread link types, QUIC on other ports, `pass` rules, and rules for SSH, SMB and other protocols | Done |
| 57 | ERSPAN type I, every service of a connection in `conn.log`, and the rule keywords `bsize`, `startswith` and `endswith` | Done |

### Zeek coverage

Phases 58 to 77 bring SwiftBeat to sections 1, 2 and 3 of its `Docs/ZeekCoverageRequirements.md`, and to the older analyzers of X-02. The IDs are those of that document. An ID in several rows is split between them.

| Phase | Content | Requirements | Status |
| --- | --- | --- | --- |
| 58 | TCP connections that stay open for 5 silent minutes, as in Zeek, not 60 seconds. An option for logs as Zeek writes them: `--layout zeek`, TSV headers that `zeek-cut` reads, and `conn.log` with all its columns except `tunnel_parents` | C-20, FMT-01, C-01 | Done |
| 59 | Zeek's columns for the web: HTTP, DNS, TLS, certificates, SSH and QUIC | C-02, C-03, C-04, C-05, C-06, C-07 | Done, except for the columns below |
| 60 | Zeek's columns for files, notices and anomalies. Needs SHA-1 and files saved to disk, and the suppression of repeated notices | C-08, C-09, C-10 | Done, except for the anomalies that only Zeek has |
| 61 | Zeek's columns for the other protocols: mail, FTP, DHCP, SIP, Kerberos, LDAP, databases, NTP, Modbus, syslog and WebSocket | C-11, C-12, C-13, C-14, C-15, C-16, C-17, C-18, C-19 | Done, except for the points below |
| 62 | Logs that Zeek splits: SMB files, shares and commands, LDAP searches, NTP control and private messages | LOG-04, LOG-05, LOG-15 | Done |
| 63 | RADIUS, NTLM and SNMP, with their logs | P-02, P-03, P-05, LOG-01 | Done, except for NTLM in DCE-RPC (phase 66) |
| 64 | SOCKS 4 and 5 with its log, and the connection inside SOCKS and HTTP `CONNECT` | P-04, LOG-01 | Open |
| 65 | RDP with its log, and RDP over UDP by name | P-01, LOG-01 | Done |
| 66 | DCE-RPC over TCP and in SMB pipes, with the names of operations and its log | P-06, LOG-01 | Open |
| 67 | The tunnels of each connection, `tunnel.log`, Teredo, PPTP, 802.11 in GRE, GRE over UDP, and skipping bytes before the first header | L-16, LOG-09, L-01, L-12, L-13, L-14, L-17 | Open |
| 68 | Inventory: known hosts, services and certificates, software versions, and logs of their own for intelligence and signature matches | LOG-06, LOG-07, LOG-08 | Open |
| 69 | Long runs: log rotation, health logs, telemetry and what is running | FMT-02, LOG-10, LOG-18, LOG-20 | Open |
| 70 | MQTT, RFB, IRC and XMPP, with their logs | P-07, P-08, P-09, P-11, LOG-02 | Done |
| 71 | SMB1 commands | P-14 | Open |
| 72 | OCSP answers and Windows programs, with their logs | P-16, LOG-11, LOG-12 | Done |
| 73 | Logs about the analysis and the network: failed analyzers, unknown protocols, traceroute, multicast and alarms | LOG-13, LOG-14, LOG-17, LOG-19 | Open |
| 74 | Industrial networks: DNP3, and Modbus devices and register changes | P-10, LOG-03, LOG-16 | Done |
| 75 | Remote shells and file sharing of Unix: Telnet, rlogin, and RPC with the port mapper, NFS and mount | X-02 | Done, except for the result of each operation in NFS 4 |
| 76 | Older protocols: NetBIOS, Ident, Finger, BitTorrent, Gnutella and NCP | X-02, P-12 | Done, except for uTP, UDP trackers and encrypted peers |
| 77 | Remaining formats: Novell 802.3, AYIYA, choice of logs and columns, and SQLite | L-08, L-09, FMT-03, FMT-04 | Open |

The layout comes first, because every new log needs its columns in it. SwiftBeat's present layout stays the default. Then come the protocols and tunnels that the document marks "Do", then "Maybe", and those marked "Skip" are in phases 73, 76 and 77.

Each new protocol gets a decoder in SwiftPacket, an analyzer in SwiftFlow, its log, policy event and rule protocol in SwiftBeat, and flows with a truth record here. A phase is done when `CheckSwiftBeat.py` finds no difference and the logs of Zeek's own captures agree with Zeek's expected logs, or the difference is explained.

| | Now | After phases 64, 66 and 67 | After phase 77 |
| --- | --- | --- | --- |
| Application protocols | 31 of 33 | 33 | 33 |
| Link and tunnel decoding | 28 of 32 | 30 | 32 |
| Logs | 43 of 74 | 46 | 67 |

The older analyzers of X-02 are not among the 33 protocols.

- Open from phase 59: `history` of QUIC, `curve` and `ssl_history` of DTLS, certificates of clients, `auth_success` and `auth_attempts` of SSH, and bodies of HTTP that are compressed or have several parts.
- Open from phase 60: the anomalies that SwiftFlow does not find, and one file for several partial answers of HTTP.
- Open from phase 61: certificates and tickets inside other protocols for Kerberos, LDAP over UDP, notices of PostgreSQL, the values in arrays of Redis, syslog without a priority, and messages of SIP, DHCP and PostgreSQL that were sent again after the answer.
- Open from phases 63 to 76: RDP's own encryption, TLS inside RDP over UDP, MQTT over WebSocket, RFB inside TLS, SNMP over TCP, RADIUS over TCP, and Zeek's anomalies for these protocols.
- In Zeek's captures, every line of its expected `radius`, `rdp`, `mqtt`, `rfb`, `irc`, `dnp3`, `ocsp` and `modbus_register_change` logs has a counterpart. `pe` has 3 of 4 and `snmp` 1 of 2. `ntlm` has 1 of 6, because the others are inside DCE-RPC.
- Zeek's 852 test captures, compared with its expected logs: 42,149 of 42,174 lines in 17 of the logs of phases 61 and 62 have a counterpart. DHCP and PostgreSQL were compared by eye. 10 of the other 25 are syslog, 8 of them from a test that decodes another protocol as syslog.
- Found in Zeek's captures and not in the document: frames of Cisco FabricPath (EtherType 0x8903), for phase 77.
- Done before phase 57: L-02 to L-07, L-10, L-11 and P-13.
- Not planned: LOG-21 and LOG-22. These 7 logs report Zeek's messages between processes, its cluster, and its control of firewalls and switches. SwiftBeat has none of these, and they belong to section 4.
- Some phases need a part of section 4: F-06 and F-11 in phase 60, F-16 in phase 68, and F-15 and F-20 in phase 69. Only what the logs need is included.
