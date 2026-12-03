#!/usr/bin/env python3
"""Run the xt_geoip helper embedded in both scripts against sample country files."""
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SAMPLES = pathlib.Path("/Users/stephangeisler/Downloads")


def extract(path):
    text = path.read_text()
    marker = "from __future__ import print_function\n"
    start = text.index(marker)
    end = text.index("\nPYEOF", start)
    return text[start:end] + "\n"


def run(helper, countries, ipv6, mode, ips, directory):
    proc = subprocess.run(
        [sys.executable, helper, str(directory), countries, "1" if ipv6 else "0", mode],
        input="".join(ip + "\n" for ip in ips),
        text=True,
        capture_output=True,
    )
    return proc


def kept(proc):
    return proc.stdout.splitlines()


def main():
    standalone = extract(ROOT / "update_blocklist.sh")
    package = extract(ROOT / "spk/update_blocklist.sh")
    if standalone != package:
        sys.stderr.write("GeoIP helper in the two scripts differs\n")
        return 1
    if not (SAMPLES / "AI.iv4").is_file() or not (SAMPLES / "AI.iv6").is_file():
        sys.stderr.write("sample files AI.iv4 and AI.iv6 are not in %s\n" % SAMPLES)
        return 1
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as handle:
        handle.write(standalone)
        helper = handle.name

    ipv4 = ["45.125.245.10", "45.125.245.255", "45.125.246.1", "90.96.184.206", "8.8.8.8", "not-an-ip"]
    proc = run(helper, "ai", False, "blockonly", ipv4, SAMPLES)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        return 1
    expect = ["45.125.245.10", "45.125.245.255", "90.96.184.206"]
    if kept(proc) != expect:
        sys.stderr.write("ipv4 blockonly mismatch %r\n" % kept(proc))
        return 1

    proc = run(helper, "ai", False, "blockother", ipv4, SAMPLES)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        return 1
    expect = ["45.125.246.1", "8.8.8.8"]
    if kept(proc) != expect:
        sys.stderr.write("ipv4 blockother mismatch %r\n" % kept(proc))
        return 1

    ipv6 = ["2001:470:5:45::1", "2001:470:5:46::", "45.138.10.45", "gggg::1"]
    proc = run(helper, "AI", True, "blockonly", ipv6, SAMPLES)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        return 1
    expect = ["2001:470:5:45::1", "45.138.10.45"]
    if kept(proc) != expect:
        sys.stderr.write("ipv6 blockonly mismatch %r\n" % kept(proc))
        return 1

    proc = run(helper, "AI", False, "blockother", ipv6 + ["8.8.8.8"], SAMPLES)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        return 1
    expect = ["8.8.8.8"]
    if kept(proc) != expect:
        sys.stderr.write("ipv6 disabled mismatch %r\n" % kept(proc))
        return 1

    proc = run(helper, "ZZ", False, "blockonly", ["1.2.3.4"], SAMPLES)
    if proc.returncode == 0 or "missing" not in proc.stderr:
        sys.stderr.write("missing country file was accepted\n")
        return 1

    proc = run(helper, "AI", False, "nope", ["1.2.3.4"], SAMPLES)
    if proc.returncode == 0 or "bad mode" not in proc.stderr:
        sys.stderr.write("bad mode was accepted\n")
        return 1

    print("xt_geoip ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
