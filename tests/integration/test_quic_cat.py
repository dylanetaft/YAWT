#!/usr/bin/env python3
"""quic_cat integration test: two real processes, slow RX, and netcat piping.

Phase 1 (fast benchmark): client floods --bytes N, server sinks it. Both
FINAL lines must report exactly N app bytes.
Phase 2 (slow benchmark): same transfer with --rx-delay-ms 25 on the server.
The receiver sleeps 25ms per delivered STREAM frame (~1284B), so the
observed RX rate is bounded near 1284/0.025/1024 ~= 50 KB/s no matter how
fast the sender queues. This is the separate-process version of the
old in-process cc_slow_rx scenario: the sender's timers run for real here.
Phase 3 (piping): payload on the client's stdin must arrive byte-identical
on the server's stdout (netcat semantics), with matching FINAL counters.

Thresholds are deliberately loose: loopback timing varies, byte counts and
the slow-phase ceiling are the contract. Exact congestion-window halving
under loss stays with the deterministic cc_stream_window test.
"""
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

BYTES = 131072            # 128 KiB per benchmark phase
RX_DELAY_MS = "25"        # slow-phase receiver stall per STREAM frame
SLOW_CEILING_KB_S = 75.0  # theory ~50 KB/s; headroom for frame-size variance
FAST_FLOOR_KB_S = 100.0   # loopback is far faster; keep only as sanity floor

FINAL_RE = re.compile(
    r"quic_cat: FINAL dir=(rx|tx) status=(\S+) bytes=(\d+) "
    r"elapsed_s=([0-9.]+) kb_s=([0-9.]+)"
)

COUNTERS_RE = re.compile(
    r"max_data_tx=(\d+) max_data_rx=(\d+) "
    r"max_stream_data_tx=(\d+) max_stream_data_rx=(\d+) "
    r"rx_ooo_stream_frames=(\d+) tx_retransmit_frames=(\d+)"
)


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("", 0))
        return s.getsockname()[1]


def generate_certs(tmpdir):
    cert = os.path.join(tmpdir, "cert.pem")
    key = os.path.join(tmpdir, "key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key, "-out", cert,
            "-days", "1", "-nodes",
            "-subj", "/CN=localhost",
        ],
        check=True, capture_output=True,
    )
    return cert, key


def parse_final(text, phase):
    """Return {(dir): {status, bytes, elapsed_s, kb_s, counters}} from FINAL lines."""
    out = {}
    for m in FINAL_RE.finditer(text):
        tail = text[m.end():].split("\n", 1)[0]
        counters = COUNTERS_RE.search(tail)
        if not counters:
            raise AssertionError(
                f"{phase}: FINAL line missing connection counters: {tail}")
        out[m.group(1)] = {
            "status": m.group(2),
            "bytes": int(m.group(3)),
            "elapsed_s": float(m.group(4)),
            "kb_s": float(m.group(5)),
            "max_data_tx": int(counters.group(1)),
            "max_data_rx": int(counters.group(2)),
            "max_stream_data_tx": int(counters.group(3)),
            "max_stream_data_rx": int(counters.group(4)),
            "rx_ooo_stream_frames": int(counters.group(5)),
            "tx_retransmit_frames": int(counters.group(6)),
        }
    if "rx" not in out or "tx" not in out:
        raise AssertionError(f"{phase}: missing FINAL line(s) in:\n{text[-3000:]}")
    return out


def start_server(server_bin, tmpdir, phase, port, cert, key, extra,
                 stdout_target):
    """Launch quic_cat server. Stats go to a log FILE (never an undrained
    PIPE: verbose library logging would deadlock it, as in test_wt.py)."""
    log_path = os.path.join(tmpdir, f"server-{phase}.log")
    log = open(log_path, "w+")
    proc = subprocess.Popen(
        [server_bin, "--listen", str(port), "--cert", cert, "--key", key,
         "--timeout-sec", "30"] + extra,
        stdin=subprocess.DEVNULL,
        stdout=stdout_target,
        stderr=log,
    )
    return proc, log, log_path


def finish_server(proc, log, log_path, phase):
    """Wait for the server to exit on its own; fall back to terminate."""
    try:
        rc = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        log.close()
        raise AssertionError(f"{phase}: server did not exit on its own")
    log.flush()
    log.seek(0)
    text = log.read()
    log.close()
    if rc != 0:
        raise AssertionError(f"{phase}: server exit {rc}; log tail:\n{text[-3000:]}")
    return text


def run_benchmark(server_bin, client_bin, cert, key, tmpdir, phase,
                  server_extra):
    port = find_free_port()
    server_proc, server_log, server_log_path = start_server(
        server_bin, tmpdir, phase, port, cert, key,
        ["--bytes", str(BYTES)] + server_extra,
        stdout_target=subprocess.DEVNULL,
    )
    try:
        # Give the server a moment to bind before the client connects.
        time.sleep(0.3)
        result = subprocess.run(
            [client_bin, "--connect", f"localhost:{port}", "--ca", cert,
             "--bytes", str(BYTES), "--timeout-sec", "30"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, text=True, timeout=25,
        )
    finally:
        server_text = finish_server(server_proc, server_log, server_log_path,
                                    phase)

    if result.returncode != 0:
        raise AssertionError(
            f"{phase}: client exit {result.returncode}; "
            f"stderr tail:\n{result.stderr[-3000:]}\n"
            f"server log tail:\n{server_text[-3000:]}")

    client_final = parse_final(result.stderr, f"{phase} client")
    server_final = parse_final(server_text, f"{phase} server")

    for who, final in (("client", client_final), ("server", server_final)):
        if final["tx"]["status"] != "ok" or final["rx"]["status"] != "ok":
            raise AssertionError(f"{phase}: {who} FINAL not ok: {final}")

    assert client_final["tx"]["bytes"] == BYTES, (
        f"{phase}: client queued {client_final['tx']['bytes']} != {BYTES}")
    assert server_final["rx"]["bytes"] == BYTES, (
        f"{phase}: server received {server_final['rx']['bytes']} != {BYTES}")
    assert client_final["rx"]["bytes"] == 0, (
        f"{phase}: unexpected client RX {client_final['rx']['bytes']}")

    return server_final["rx"]


def run_piping(server_bin, client_bin, cert, key, tmpdir):
    phase = "piping"
    payload = bytes((i * 7 + 13) % 256 for i in range(65537))
    port = find_free_port()
    received_path = os.path.join(tmpdir, "received.bin")
    received = open(received_path, "wb")
    server_proc, server_log, server_log_path = start_server(
        server_bin, tmpdir, phase, port, cert, key,
        ["--no-stdin", "--to-stdout"],
        stdout_target=received,
    )
    try:
        time.sleep(0.3)
        result = subprocess.run(
            [client_bin, "--connect", f"localhost:{port}", "--ca", cert,
             "--timeout-sec", "30"],
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=25,
        )
    finally:
        server_text = finish_server(server_proc, server_log, server_log_path,
                                    phase)
        received.close()

    if result.returncode != 0:
        raise AssertionError(
            f"{phase}: client exit {result.returncode}; "
            f"stderr tail:\n{result.stderr.decode(errors='replace')[-3000:]}\n"
            f"server log tail:\n{server_text[-3000:]}")

    with open(received_path, "rb") as f:
        got = f.read()
    assert got == payload, (
        f"{phase}: server stdout mismatch ({len(got)} of {len(payload)} bytes)")

    client_final = parse_final(result.stderr.decode(), f"{phase} client")
    server_final = parse_final(server_text, f"{phase} server")
    assert client_final["tx"]["bytes"] == len(payload), client_final
    assert server_final["rx"]["bytes"] == len(payload), server_final
    assert client_final["tx"]["status"] == "ok", client_final
    assert server_final["rx"]["status"] == "ok", server_final


def main():
    build_dir = os.environ.get(
        "YAWT_BUILD_DIR",
        os.path.join(os.path.dirname(__file__), "..", "..", "build"))
    examples_dir = os.environ.get(
        "YAWT_EXAMPLES_DIR",
        os.path.join(build_dir, "yawt-prefix", "src", "yawt-build", "examples"))
    server_bin = os.path.join(examples_dir, "quic_cat")
    client_bin = server_bin  # single binary, --listen / --connect modes

    if not os.path.isfile(server_bin):
        print(f"FAIL: quic_cat not found at {server_bin}", file=sys.stderr)
        print("      hint: run `make -C build` first, or set YAWT_EXAMPLES_DIR",
              file=sys.stderr)
        return 1

    try:
        with tempfile.TemporaryDirectory(prefix="yawt_quic_cat_") as tmpdir:
            cert, key = generate_certs(tmpdir)

            fast_rx = run_benchmark(server_bin, client_bin, cert, key, tmpdir,
                                    "fast", ["--no-stdin"])
            print(f"fast: {fast_rx['kb_s']:.2f} KB/s "
                  f"({fast_rx['bytes']} bytes in {fast_rx['elapsed_s']:.2f}s)")
            assert fast_rx["kb_s"] > FAST_FLOOR_KB_S, (
                f"fast phase suspiciously slow: {fast_rx['kb_s']:.2f} KB/s")

            slow_rx = run_benchmark(server_bin, client_bin, cert, key, tmpdir,
                                    "slow", ["--no-stdin",
                                             "--rx-delay-ms", RX_DELAY_MS])
            print(f"slow (rx-delay {RX_DELAY_MS}ms): {slow_rx['kb_s']:.2f} KB/s "
                  f"({slow_rx['bytes']} bytes in {slow_rx['elapsed_s']:.2f}s)")
            assert 0.0 < slow_rx["kb_s"] <= SLOW_CEILING_KB_S, (
                f"slow phase {slow_rx['kb_s']:.2f} KB/s outside (0, "
                f"{SLOW_CEILING_KB_S}]")
            # 131072 bytes at ~1284B/frame needs ~102 sleeps ~= 2.6s; demand
            # only a loose lower bound so frame-size variance can't flake it.
            assert slow_rx["elapsed_s"] >= 1.0, (
                f"slow phase finished in {slow_rx['elapsed_s']:.2f}s; "
                "the receiver delay did not apply")

            run_piping(server_bin, client_bin, cert, key, tmpdir)
            print("piping: payload byte-identical through stdin/stdout")
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired as e:
        print(f"FAIL: subprocess timed out: {e}", file=sys.stderr)
        return 1

    print("PASS: quic_cat integration test "
          f"(fast {fast_rx['kb_s']:.2f} KB/s, slow {slow_rx['kb_s']:.2f} KB/s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
