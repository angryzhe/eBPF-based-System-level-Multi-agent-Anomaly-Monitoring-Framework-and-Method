#!/usr/bin/env python3
import os
import socket
import tempfile
import threading
import time


def one_agent(agent_id):
    marker = f"agent-{agent_id}"

    # File operations: open/unlink
    fd, path = tempfile.mkstemp(prefix=f"{marker}-", suffix=".txt")
    os.write(fd, b"hello\n")
    os.close(fd)
    os.unlink(path)

    # Network operation: connect
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1)
    try:
        sock.connect(("1.1.1.1", 443))
    except OSError:
        pass
    finally:
        sock.close()

    # Process operation: execve (through os.system)
    os.system("true")


def main():
    threads = []
    for i in range(5):
        t = threading.Thread(target=one_agent, args=(i,))
        t.start()
        threads.append(t)
        time.sleep(0.05)
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
