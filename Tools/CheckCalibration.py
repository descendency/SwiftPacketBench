#!/usr/bin/env python3
"""Measure how closely generated flows follow measured ones.

Usage: CheckCalibration.py source-conn.log generated [--client ADDRESS]... [--limit DISTANCE]

`generated` is a truth file of swift-packet-bench or the conn.log that a monitor wrote from the
generated capture. This program shares no code with the calibration.

For each service it prints the Kolmogorov-Smirnov distance of the payload bytes in both directions
and of the duration: the largest difference between the two cumulative distributions, from 0 (equal)
to 1. The mix of services and of endings uses the total variation distance, which is the share of
flows that would have to change. The column `halves` compares every second flow of the source with
the rest. No generator can be expected to come closer than that.
"""

import argparse
import bisect
import collections
import csv
import ipaddress
import json
import sys

Row = collections.namedtuple("Row", "start duration client server port tcp up down ending")
LETTERS = {
    "closed": "closed", "closedByServer": "closed", "reset": "reset", "resetByServer": "reset",
    "refused": "refused", "unanswered": "unanswered", "abandoned": "open",
}
STATES = {
    "SF": "closed", "S2": "closed", "S3": "closed", "RSTO": "reset", "RSTR": "reset",
    "RSTOS0": "reset", "RSTRH": "reset", "REJ": "refused", "S0": "unanswered", "SH": "unanswered",
}


def number(text):
    return float(text) if text not in (None, "", "-", "(empty)") else 0.0


def lines(path):
    """Yield the fields of each line of a truth file or conn.log."""
    with open(path, encoding="utf-8", errors="replace", newline="") as file:
        first = file.readline()
        file.seek(0)
        if first.startswith("{"):
            for line in file:
                yield json.loads(line)
        elif first.startswith("#"):
            names = []
            for line in file:
                parts = line.rstrip("\r\n").split("\t")
                if parts[0] == "#fields":
                    names = parts[1:]
                elif not line.startswith("#") and len(parts) == len(names):
                    yield dict(zip(names, parts))
        else:
            for row in csv.DictReader(file):
                row["id.orig_h"], row["id.resp_h"] = row["src_ip_zeek"], row["dest_ip_zeek"]
                row["id.resp_p"] = row["dest_port_zeek"]
                yield row


def rows(path, clients):
    result = []
    for item in lines(path):
        if "firstMicrosecond" in item:
            tcp = item["transport"] == "tcp"
            up, down = (item[side]["payloadBytes"] for side in ("fromClient", "fromServer"))
            ending = LETTERS[item["ending"]] if tcp else "closed" if down else "unanswered"
            result.append(Row(
                item["firstMicrosecond"] / 1e6,
                (item["lastMicrosecond"] - item["firstMicrosecond"]) / 1e6, item["client"],
                item["server"], item["serverPort"], tcp, up, down, ending))
            continue
        if item["proto"] not in ("tcp", "udp"):
            continue
        tcp = item["proto"] == "tcp"
        up, down = number(item["orig_bytes"]), number(item["resp_bytes"])
        if not tcp and not up and not down:
            # Zeek gives only the IP length of a single datagram.
            headers = 48 if ":" in item["id.orig_h"] else 28
            up, down = (
                max(0, number(item[f"{side}_ip_bytes"]) - headers * number(item[f"{side}_pkts"]))
                for side in ("orig", "resp"))
        state = STATES.get(item["conn_state"], "open")
        if not tcp:
            state = "closed" if down else "unanswered"
        result.append(Row(
            number(item["ts"]), number(item["duration"]), item["id.orig_h"], item["id.resp_h"],
            int(item["id.resp_p"]), tcp, up, down, state))
    networks = [ipaddress.ip_network(text) for text in clients]
    return [row for row in result if not networks or any(
        ipaddress.ip_address(row.client) in network for network in networks)]


def smirnov(first, second):
    """The largest gap between two empirical distributions."""
    first, second = sorted(first), sorted(second)
    if not first or not second:
        return 1.0
    return max(
        abs(bisect.bisect_right(first, value) / len(first)
            - bisect.bisect_right(second, value) / len(second))
        for value in set(first) | set(second))


def variation(first, second):
    counts = collections.Counter(first), collections.Counter(second)
    return sum(
        abs(counts[0][key] / len(first) - counts[1][key] / len(second))
        for key in set(counts[0]) | set(counts[1])) / 2


def service(row):
    return f"{'tcp' if row.tcp else 'udp'}/{row.port}"


def compare(source, made):
    """Yield the name, distance, natural distance and sample size of each measure."""
    names = {service(row) for row in made}
    source = [row for row in source if service(row) in names]
    halves = source[::2], source[1::2]

    def measure(name, distance, value, *parts):
        pick = [[value(row) for row in part] for part in parts]
        return name, distance(pick[0], pick[1]), distance(pick[2], pick[3]), len(pick[0])

    yield measure("services", variation, service, source, made, *halves)
    gaps = []
    for part in (source, made):
        starts = sorted(row.start for row in part)
        gaps.append([round(b - a, 6) for a, b in zip(starts, starts[1:])])
    yield ("gaps", smirnov(*gaps), smirnov(gaps[0][::2], gaps[0][1::2]), len(gaps[0]))
    for name, count in collections.Counter(map(service, source)).most_common():
        parts = [[row for row in part if service(row) == name] for part in (source, made, *halves)]
        if count < 100:
            continue
        yield measure(f"{name} endings", variation, lambda row: row.ending, *parts)
        yield measure(f"{name} client bytes", smirnov, lambda row: row.up, *parts)
        yield measure(f"{name} server bytes", smirnov, lambda row: row.down, *parts)
        yield measure(f"{name} duration", smirnov, lambda row: round(row.duration, 4), *parts)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("source")
    parser.add_argument("generated")
    parser.add_argument("--client", action="append", default=[])
    parser.add_argument("--limit", type=float, default=0.25)
    options = parser.parse_args()
    source, made = rows(options.source, options.client), rows(options.generated, [])
    if not source or not made:
        sys.exit("One of the files has no flows")
    failed = []
    print(f"{'measure':<26}{'distance':>9}{'halves':>8}{'flows':>8}")
    for name, distance, natural, count in compare(source, made):
        print(f"{name:<26}{distance:>9.3f}{natural:>8.3f}{count:>8}")
        if distance > max(options.limit, 1.5 * natural):
            failed.append(name)
    for label, part in (("source", source), ("generated", made)):
        volume = sum(row.up + row.down for row in part) / len(part)
        print(f"{label}: {len(part)} flows with {volume:,.0f} payload bytes on average")
    if failed:
        sys.exit(f"Beyond the limit of {options.limit}: {', '.join(failed)}")


if __name__ == "__main__":
    main()
