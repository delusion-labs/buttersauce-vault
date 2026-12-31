#!/usr/bin/python3
import fcntl
import os
import signal
import socket
import subprocess
import sys
import termios
import threading

BUF = 65536


def copy_stream(src, dst):
    try:
        while True:
            data = src.recv(BUF)
            if not data:
                break
            dst.sendall(data)
    except Exception:
        pass
    # Fully shut down the destination so the peer observes EOF, not a half-close.
    try:
        dst.shutdown(socket.SHUT_RDWR)
    except Exception:
        try:
            dst.shutdown(socket.SHUT_WR)
        except Exception:
            pass
    try:
        src.shutdown(socket.SHUT_RD)
    except Exception:
        pass


def relay_one(client, sock_path):
    upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        upstream.connect(sock_path)
    except Exception:
        try:
            client.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            client.close()
        except Exception:
            pass
        try:
            upstream.close()
        except Exception:
            pass
        return
    t1 = threading.Thread(target=copy_stream, args=(client, upstream), daemon=True)
    t2 = threading.Thread(target=copy_stream, args=(upstream, client), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    try:
        client.shutdown(socket.SHUT_RDWR)
    except Exception:
        pass
    try:
        upstream.shutdown(socket.SHUT_RDWR)
    except Exception:
        pass
    try:
        client.close()
    except Exception:
        pass
    try:
        upstream.close()
    except Exception:
        pass


def relay_loop(server, sock_path):
    while True:
        try:
            client, _ = server.accept()
        except Exception:
            break
        threading.Thread(target=relay_one, args=(client, sock_path), daemon=True).start()


def setup_controlling_tty():
    if not sys.stdin.isatty():
        return False
    try:
        os.setsid()
    except OSError:
        pass
    try:
        fcntl.ioctl(sys.stdin.fileno(), termios.TIOCSCTTY, 0)
    except OSError:
        pass
    return sys.stdin.isatty()


def main():
    args = sys.argv[1:]
    sock = "/run/bsv/proxy.sock"
    port = 17890
    cmd = []
    i = 0
    while i < len(args):
        if args[i] == "--sock":
            sock = args[i + 1]
            i += 2
        elif args[i] == "--port":
            port = int(args[i + 1])
            i += 2
        elif args[i] == "--":
            cmd = args[i + 1 :]
            break
        else:
            sys.stderr.write("bsv-inner: unknown argument\n")
            sys.exit(127)
    if not cmd:
        sys.stderr.write("bsv-inner: missing user command\n")
        sys.exit(127)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(128)
    threading.Thread(target=relay_loop, args=(server, sock), daemon=True).start()

    tty = setup_controlling_tty()
    try:
        # The child shares our foreground process group, so the terminal
        # delivers Ctrl-C and resize signals to it directly.
        proc = subprocess.Popen(cmd)
    except OSError as exc:
        sys.stderr.write(f"bsv-inner: exec failed: {exc}\n")
        sys.exit(127)

    def forward_signal(signum, _frame):
        try:
            if not tty or signum == signal.SIGTERM:
                proc.send_signal(signum)
        except Exception:
            try:
                proc.send_signal(signum)
            except Exception:
                pass

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGWINCH):
        try:
            signal.signal(sig, forward_signal)
        except Exception:
            pass
    rc = proc.wait()
    sys.exit(rc if rc >= 0 else 128 + (-rc))


if __name__ == "__main__":
    main()
