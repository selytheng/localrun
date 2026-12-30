"""Run external programs safely: always with a timeout, never with a shell,
and without popping up console windows."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field

CREATE_NO_WINDOW = 0x08000000


@dataclass
class ProcResult:
    args: list[str]
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    error: str | None = None  # set when the program could not be started

    @property
    def started(self) -> bool:
        return self.error is None

    @property
    def ok(self) -> bool:
        return self.started and not self.timed_out and self.returncode == 0

    @property
    def output(self) -> str:
        parts = [p for p in (self.stdout, self.stderr) if p]
        return "\n".join(parts)

    def describe_failure(self) -> str:
        cmd = " ".join(self.args)
        if self.error:
            return f"Could not start: {cmd}\n{self.error}"
        if self.timed_out:
            return f"Timed out: {cmd}"
        tail = self.output.strip()[-1500:]
        return f"Exit code {self.returncode}: {cmd}\n{tail}"


def decode_output(data: bytes | None) -> str:
    """Decode tool output. Some Windows tools print UTF-16, others ANSI."""
    if not data:
        return ""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    head = data[:400]
    if len(head) >= 4 and head.count(b"\x00") >= len(head) // 4:
        return data.decode("utf-16-le", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        enc = "mbcs" if sys.platform == "win32" else "latin-1"
        return data.decode(enc, errors="replace")


def _popen_kwargs() -> dict:
    kwargs: dict = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    else:  # tests on other systems: own process group, so kill_tree can kill children too
        kwargs["start_new_session"] = True
    return kwargs


def kill_tree(pid: int) -> None:
    """Kill a process and its children (Windows: taskkill /T)."""
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True,
            timeout=30,
            **_popen_kwargs(),
        )
    else:  # pragma: no cover - only for tests on other systems
        try:
            os.killpg(os.getpgid(pid), 9)
        except OSError:
            try:
                os.kill(pid, 9)
            except OSError:
                pass


_active_lock = threading.Lock()
_active: set = set()
_closing = False

# Called with (pid, note) right after LocalRun starts any program. A run uses
# this to record LocalRun's own processes (they are always Background).
_start_hooks: list = []


def add_start_hook(fn) -> None:
    _start_hooks.append(fn)


def remove_start_hook(fn) -> None:
    if fn in _start_hooks:
        _start_hooks.remove(fn)


def notify_started(pid: int, note: str = "") -> None:
    for fn in list(_start_hooks):
        try:
            fn(pid, note)
        except Exception:  # noqa: BLE001 - a hook must never break a tool call
            pass


def stop_all() -> int:
    """LocalRun is closing: refuse new programs and kill the trees of all
    programs started by run() that are still running. Returns how many."""
    global _closing
    with _active_lock:
        _closing = True
        running = list(_active)
    for p in running:
        kill_tree(p.pid)
    return len(running)


def run(
    args: list[str],
    timeout: float,
    cwd: str | os.PathLike | None = None,
    input_bytes: bytes | None = None,
) -> ProcResult:
    """Run a program and capture output. Kills the whole tree on timeout so
    child processes holding the pipes cannot hang LocalRun."""
    args = [str(a) for a in args]
    if _closing:
        return ProcResult(args, error="LocalRun is closing.")
    try:
        proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            **_popen_kwargs(),
        )
    except OSError as exc:
        return ProcResult(args, error=f"{type(exc).__name__}: {exc}")
    notify_started(proc.pid, os.path.basename(args[0]))
    with _active_lock:
        _active.add(proc)
    try:
        try:
            out, err = proc.communicate(input=input_bytes, timeout=timeout)
        except subprocess.TimeoutExpired:
            kill_tree(proc.pid)
            try:
                out, err = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                out, err = b"", b""
            return ProcResult(args, proc.returncode, decode_output(out), decode_output(err), timed_out=True)
        return ProcResult(args, proc.returncode, decode_output(out), decode_output(err))
    finally:
        with _active_lock:
            _active.discard(proc)


def run_to_file(args: list[str], out_path, max_bytes: int, timeout: float) -> tuple[ProcResult, bool]:
    """Run a program and write its standard output to a file. The program is
    stopped when it prints more than max_bytes: returns (result, True)."""
    args = [str(a) for a in args]
    if _closing:
        return ProcResult(args, error="LocalRun is closing."), False
    with tempfile.TemporaryFile() as err, open(out_path, "wb") as out:
        try:
            proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err,
                                    **_popen_kwargs())
        except OSError as exc:
            return ProcResult(args, error=f"{type(exc).__name__}: {exc}"), False
        notify_started(proc.pid, os.path.basename(args[0]))
        with _active_lock:
            _active.add(proc)
        expired = threading.Event()

        def on_timeout():
            expired.set()
            kill_tree(proc.pid)
        timer = threading.Timer(timeout, on_timeout)
        timer.start()
        written, too_big = 0, False
        try:
            for block in iter(lambda: proc.stdout.read(1024 * 1024), b""):
                written += len(block)
                if written > max_bytes:
                    too_big = True
                    kill_tree(proc.pid)
                    break
                out.write(block)
            proc.stdout.close()
            proc.wait(timeout=30)
        finally:
            timer.cancel()
            with _active_lock:
                _active.discard(proc)
        err.seek(0)
        return ProcResult(args, proc.returncode, "", decode_output(err.read()), timed_out=expired.is_set()), too_big


def powershell_exe() -> str:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


def run_powershell(script: str, timeout: float) -> ProcResult:
    return run(
        [powershell_exe(), "-NoLogo", "-NoProfile", "-NonInteractive",
         "-ExecutionPolicy", "Bypass", "-Command", script],
        timeout=timeout,
    )


def powershell_json(script: str, timeout: float):
    """Run a PowerShell snippet that prints one JSON document.
    Returns (data, ProcResult); data is None on any failure."""
    res = run_powershell(script, timeout)
    if not res.ok:
        return None, res
    text = res.stdout.strip()
    if not text:
        return None, res
    try:
        return json.loads(text), res
    except json.JSONDecodeError:
        return None, res


_ENV_RE = re.compile(r"%([^%\\/]+)%")


def expand_env(value: str, environ: dict | None = None) -> str:
    """Expand %VAR% (Windows style) and ~. Unknown variables stay as-is so
    callers can detect them."""
    env = os.environ if environ is None else environ

    def repl(m: re.Match) -> str:
        name = m.group(1)
        if name in env:
            return env[name]
        # Windows environment names are case-insensitive.
        for k, v in env.items():
            if k.upper() == name.upper():
                return v
        return m.group(0)

    return os.path.expanduser(_ENV_RE.sub(repl, value))


def has_unexpanded(value: str) -> bool:
    return bool(_ENV_RE.search(value))


def as_list(value) -> list:
    """PowerShell's ConvertTo-Json turns one-element arrays into objects."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


@dataclass
class Background:
    """A long-running helper process (used by probes)."""

    popen: subprocess.Popen
    args: list[str] = field(default_factory=list)

    @classmethod
    def start(cls, args: list[str], cwd=None) -> "Background":
        args = [str(a) for a in args]
        p = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=cwd,
            **_popen_kwargs(),
        )
        notify_started(p.pid, os.path.basename(args[0]))
        return cls(p, args)

    @property
    def pid(self) -> int:
        return self.popen.pid

    def stop(self) -> None:
        if self.popen.poll() is None:
            kill_tree(self.popen.pid)
            try:
                self.popen.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
