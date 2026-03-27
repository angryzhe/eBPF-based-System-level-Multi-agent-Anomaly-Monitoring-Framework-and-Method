#!/usr/bin/env python3
import os
import socket
import tempfile
import time


def trigger_shell_exec():
    os.system("/bin/sh -c 'echo anomaly-shell >/dev/null'")


def trigger_sensitive_open():
    try:
        with open("/etc/passwd", "r", encoding="utf-8", errors="ignore") as f:
            _ = f.readline()
    except OSError:
        pass


def trigger_connect_burst(n=40):
    for _ in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.1)
        try:
            s.connect(("1.1.1.1", 443))
        except OSError:
            pass
        finally:
            s.close()


def trigger_repetitive_file_loop(n=60):
    fd, path = tempfile.mkstemp(prefix="loop-", suffix=".tmp")
    os.close(fd)
    for _ in range(n):
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write("x")
            os.unlink(path)
            with open(path, "w", encoding="utf-8") as f:
                f.write("y")
        except OSError:
            pass
    try:
        os.unlink(path)
    except OSError:
        pass


def main():
    trigger_shell_exec()
    time.sleep(0.2)
    trigger_sensitive_open()
    time.sleep(0.2)
    trigger_connect_burst()
    time.sleep(0.2)
    trigger_repetitive_file_loop()


if __name__ == "__main__":
    main()
