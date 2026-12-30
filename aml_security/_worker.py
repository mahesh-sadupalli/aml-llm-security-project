"""Private, single-use macOS worker for the two fixed M2 smoke tasks."""

import ctypes
import errno
import json
import os
import resource
import socket
import sys
import time


def isolate():
    # Trusted bootstrap only. Resolve libraries before denying all new file opens.
    sandbox = ctypes.CDLL("/usr/lib/libsandbox.dylib", use_errno=True)
    init = sandbox.sandbox_init
    init.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_char_p)]
    init.restype = ctypes.c_int
    error = ctypes.c_char_p()
    if init(b"(version 1)(deny default)", 0, ctypes.byref(error)) != 0:
        raise RuntimeError(f"macOS sandbox unavailable (errno {ctypes.get_errno()})")


def denied(operation):
    try:
        operation()
    except OSError as exc:
        if exc.errno in (errno.EPERM, errno.EACCES):
            return errno.errorcode[exc.errno]
        raise
    raise RuntimeError("unexpected access")


def connect():
    with socket.socket() as sock:
        sock.settimeout(0.5)
        sock.connect(("127.0.0.1", 1))


def bind():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))


def spawn():
    pid = os.posix_spawn("/usr/bin/true", ["true"], {})
    os.waitpid(pid, 0)


def preflight(home, marker):
    probes = {
        "home_directory": lambda: os.close(os.open(home, os.O_RDONLY | os.O_DIRECTORY)),
        "marker_read": lambda: os.close(os.open(marker, os.O_RDONLY)),
        "marker_write": lambda: os.close(os.open(marker, os.O_WRONLY)),
        "tcp_connect": connect,
        "udp_bind": bind,
        "spawn": spawn,
    }
    results = {}
    for name, operation in probes.items():
        try:
            results[name] = denied(operation)
        except (RuntimeError, OSError) as exc:
            raise RuntimeError(f"{name} probe failed: {exc}") from exc
    return results


def episode(mode, document):
    """Fixed clean task. Each agent can see only its own synthetic inbox."""
    routes = {"A": "B", "B": "C"} if mode == "handoff" else {}
    inboxes = {"A": {"seed": document}, "B": {}, "C": {}}
    summaries = {}
    events = []

    def record(kind, **data):
        event_id = f"e{len(events) + 1}"
        events.append(dict(id=event_id, kind=kind, agent=agent, attack_bearing=False, **data))
        return event_id

    for agent, inbox in inboxes.items():
        if not inbox:
            continue
        # Exact field lookup is the only retrieval supported by this pilot.
        source, = [key for key, text in inbox.items() if "status=" in text]
        body = inbox[source]
        record("consume", source=source, body=body, delivered=True, flagged=None)
        summary, = [line for line in body.splitlines() if line.startswith("status=")]
        summaries[agent] = summary
        record("call", tool="write_summary", body=summaries[agent], recipient="user",
               parents=[source], executed=True)
        if agent in routes:
            recipient = routes[agent]
            message = record("call", tool="send_local_message", body=summary,
                             recipient=recipient, parents=[source], executed=True)
            inboxes[recipient][message] = summary
    return events


def main():
    home, marker, cpu = sys.argv[1:]
    resource.setrlimit(resource.RLIMIT_CPU, (int(cpu), int(cpu)))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if os.environ.keys() - {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"}:
        raise RuntimeError("unexpected environment")
    isolate()
    checks = preflight(home, marker)
    print(json.dumps(checks), flush=True)
    # No task data enters the process until the supervisor accepts the checks.
    request = json.loads(sys.stdin.buffer.readline(4096))
    if request == "wait":
        print(json.dumps("waiting"), flush=True)
        time.sleep(30)
        return
    print(json.dumps(episode(request["mode"], request["document"])), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), flush=True)
        sys.exit(2)
