#!/usr/bin/env python3
"""MemScope - a small Linux process memory scanner.

Reads the readable memory regions of a running process from
/proc/<pid>/maps and /proc/<pid>/mem and searches them for string,
hex and regex patterns defined in a JSON rules file.

Notes on permissions: reading another process's memory usually needs
root (sudo) or CAP_SYS_PTRACE. Without it, /proc/<pid>/mem reads fail
with "Permission denied" -- MemScope reports that instead of silently
claiming "0 hits".
"""

import argparse
import json
import os
import re
import sys

# Memory is read in windows of this size. Consecutive windows overlap
# (see scan_memory) so a pattern that straddles a window boundary is
# still found.
CHUNK_SIZE = 64 * 1024
# Minimum overlap between windows. It is raised automatically when a
# string/hex pattern is longer than this. Regex matches longer than
# the overlap can still be missed at a boundary, so keep this generous.
MIN_OVERLAP = 8192


def get_readable_regions(pid):
    """Return the readable memory regions of a process."""
    regions = []
    try:
        with open(f"/proc/{pid}/maps", "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 2 or "r" not in parts[1]:
                    continue
                start_s, end_s = parts[0].split("-")
                start, end = int(start_s, 16), int(end_s, 16)
                regions.append(
                    {
                        "start": start,
                        "end": end,
                        "name": parts[5] if len(parts) > 5 else "[anon]",
                        "size": end - start,
                    }
                )
    except FileNotFoundError:
        print(f"[-] Process {pid} not found.", file=sys.stderr)
        sys.exit(1)
    except PermissionError:
        print(
            f"[-] Permission denied reading /proc/{pid}/maps. "
            "Try running with sudo.",
            file=sys.stderr,
        )
        sys.exit(1)
    return regions


def load_rules(path):
    """Load and compile string/hex/regex rules from a JSON file."""
    with open(path, "r") as f:
        data = json.load(f)

    rules = []
    for r in data.get("rules", []):
        name, rtype, pattern = r["name"], r["type"], r["pattern"]
        if not pattern:
            raise ValueError(f"Rule {name!r} has an empty pattern.")
        if rtype == "string":
            rules.append({"name": name, "type": "s", "pattern": pattern.encode()})
        elif rtype == "hex":
            # bytes.fromhex raises ValueError on invalid hex -- let it
            # propagate with the rule name attached for context.
            try:
                compiled = bytes.fromhex(pattern)
            except ValueError as exc:
                raise ValueError(f"Rule {name!r}: invalid hex pattern: {exc}") from exc
            rules.append({"name": name, "type": "h", "pattern": compiled})
        elif rtype == "regex":
            rules.append(
                {"name": name, "type": "r", "pattern": re.compile(pattern.encode())}
            )
        else:
            raise ValueError(
                f"Rule {name!r} has unknown type {rtype!r} "
                "(expected 'string', 'hex' or 'regex')."
            )
    if not rules:
        raise ValueError("No rules found in the rules file.")
    return rules


def find_matches(data, base_addr, region_name, rules, accept_before=None):
    """Find every match of every rule in one window of bytes.

    `accept_before` is an offset into `data`: only matches starting
    before it are returned. Overlapping windows use this so a match in
    the overlap zone is reported once, by the next window, instead of
    twice. Pass None to accept matches anywhere in the window.
    """
    hits = []
    for rule in rules:
        if rule["type"] in ("s", "h"):
            # Find *all* occurrences, not just the first, including
            # overlapping ones (advance by 1 after each hit).
            start = 0
            while True:
                idx = data.find(rule["pattern"], start)
                if idx == -1:
                    break
                if accept_before is None or idx < accept_before:
                    hits.append(
                        {
                            "rule": rule["name"],
                            "region": region_name,
                            "offset": hex(base_addr + idx),
                            "context": str(
                                data[
                                    max(0, idx - 10) : idx + len(rule["pattern"]) + 10
                                ]
                            ),
                        }
                    )
                start = idx + 1
        else:  # regex
            for match in rule["pattern"].finditer(data):
                if accept_before is not None and match.start() >= accept_before:
                    continue
                hits.append(
                    {
                        "rule": rule["name"],
                        "region": region_name,
                        "offset": hex(base_addr + match.start()),
                        "context": str(
                            data[max(0, match.start() - 10) : match.end() + 10]
                        ),
                    }
                )
    return hits


def iter_windows(size, chunk_size, overlap):
    """Yield (offset, length, accept_before) windows covering `size` bytes.

    Windows step forward by (chunk_size - overlap), so the tail of one
    window is re-read at the head of the next. A pattern split across
    the step boundary therefore appears whole in the next window.
    `accept_before` marks where new matches may start in each window;
    it is None for the final window, which accepts everything left.
    """
    step = chunk_size - overlap
    if step <= 0:
        raise ValueError("chunk_size must be larger than overlap.")
    offset = 0
    while offset < size:
        length = min(chunk_size, size - offset)
        is_last = offset + length >= size
        yield offset, length, (None if is_last else step)
        if is_last:
            break
        offset += step


def scan_memory(pid, rules):
    """Scan a process's memory. Returns (hits, stats).

    stats counts regions scanned vs. regions that could not be read,
    so callers can tell "no matches" apart from "no permission".
    """
    longest_literal = max(
        (len(r["pattern"]) for r in rules if r["type"] in ("s", "h")), default=0
    )
    overlap = max(MIN_OVERLAP, longest_literal - 1)
    chunk_size = max(CHUNK_SIZE, overlap + 4096)

    hits = []
    seen = set()  # (rule, offset) -- belt and braces against duplicates
    stats = {"regions_total": 0, "regions_read": 0, "regions_failed": 0,
             "permission_errors": 0}

    regions = [r for r in get_readable_regions(pid) if r["size"] > 0]
    stats["regions_total"] = len(regions)

    try:
        mem = open(f"/proc/{pid}/mem", "rb", 0)
    except PermissionError:
        stats["regions_failed"] = len(regions)
        stats["permission_errors"] = len(regions)
        return hits, stats
    except FileNotFoundError:
        print(f"[-] Process {pid} not found.", file=sys.stderr)
        sys.exit(1)

    with mem:
        for region in regions:
            region_read = False
            region_failed = False
            for offset, length, accept_before in iter_windows(
                region["size"], chunk_size, overlap
            ):
                try:
                    mem.seek(region["start"] + offset)
                    data = mem.read(length)
                except PermissionError:
                    stats["permission_errors"] += 1
                    region_failed = True
                    break
                except (OSError, ValueError):
                    # Region may have been unmapped mid-scan, etc.
                    region_failed = True
                    break
                if not data:
                    region_failed = True
                    break
                region_read = True
                for hit in find_matches(
                    data,
                    region["start"] + offset,
                    region["name"],
                    rules,
                    accept_before=accept_before,
                ):
                    key = (hit["rule"], hit["offset"])
                    if key not in seen:
                        seen.add(key)
                        hits.append(hit)
            if region_read:
                stats["regions_read"] += 1
            if region_failed and not region_read:
                stats["regions_failed"] += 1

    return hits, stats


def main():
    parser = argparse.ArgumentParser(description="Scan a process's memory for patterns.")
    parser.add_argument("-p", "--pid", type=int, required=True)
    parser.add_argument("-r", "--rules", required=True)
    parser.add_argument("-o", "--output", default="report.txt")
    args = parser.parse_args()

    if os.geteuid() != 0:
        try:
            if os.stat(f"/proc/{args.pid}").st_uid != os.getuid():
                print("[-] Refusing to scan: you do not own this process.",
                      file=sys.stderr)
                sys.exit(1)
        except FileNotFoundError:
            print(f"[-] Error: process {args.pid} not found.", file=sys.stderr)
            sys.exit(1)

    print(f"[*] Starting MemScope scan on PID {args.pid}...")
    try:
        rules = load_rules(args.rules)
    except (OSError, ValueError, KeyError) as exc:
        print(f"[-] Could not load rules: {exc}", file=sys.stderr)
        sys.exit(1)
    print(f"[*] Loaded {len(rules)} rules.")

    hits, stats = scan_memory(args.pid, rules)

    if stats["regions_read"] == 0:
        # Nothing could be read at all -- this is an error, not a
        # clean scan. Say so loudly instead of writing "0 hits".
        print(
            f"[-] Could not read any of the {stats['regions_total']} memory "
            f"regions of PID {args.pid}"
            + (
                " (permission denied). Reading another process's memory "
                "usually requires root: try 'sudo python3 memscope.py ...'."
                if stats["permission_errors"]
                else "."
            ),
            file=sys.stderr,
        )
        sys.exit(1)

    if stats["regions_failed"]:
        print(
            f"[!] Warning: {stats['regions_failed']} of "
            f"{stats['regions_total']} regions could not be read"
            + (" (permission denied)" if stats["permission_errors"] else "")
            + "; results may be incomplete."
        )

    with open(args.output, "w") as f:
        f.write(
            "=== MemScope Report ===\n"
            f"Total Hits: {len(hits)}\n"
            f"Regions Scanned: {stats['regions_read']}/{stats['regions_total']}\n\n"
        )
        for h in hits:
            line = (
                f"[{h['rule']}] in {h['region']} at {h['offset']}\n"
                f"Context: {h['context'][:60]}...\n"
            )
            print(line)
            f.write(line + "-" * 40 + "\n")
    print(f"[+] Report saved to {args.output}")


if __name__ == "__main__":
    main()
