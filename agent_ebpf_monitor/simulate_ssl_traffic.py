#!/usr/bin/env python3
import argparse
import socket
import ssl
import time


def parse_args():
    parser = argparse.ArgumentParser(
        description="Generate HTTPS traffic to trigger SSL_write/SSL_read uprobes"
    )
    parser.add_argument("--host", default="example.com", help="HTTPS host")
    parser.add_argument("--port", type=int, default=443, help="HTTPS port")
    parser.add_argument("--count", type=int, default=3, help="Number of requests")
    parser.add_argument(
        "--interval-ms", type=int, default=400, help="Sleep milliseconds between requests"
    )
    return parser.parse_args()


def one_request(host, port):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=3) as tcp:
        with ctx.wrap_socket(tcp, server_hostname=host) as tls:
            req = (
                f"GET / HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: ebpf-agent-monitor/1.0\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8")
            tls.sendall(req)
            _ = tls.recv(2048)


def main():
    args = parse_args()
    for idx in range(args.count):
        try:
            one_request(args.host, args.port)
            print(f"request {idx + 1}/{args.count} ok")
        except OSError as exc:
            print(f"request {idx + 1}/{args.count} failed: {exc}")
        time.sleep(max(0, args.interval_ms) / 1000.0)


if __name__ == "__main__":
    main()
