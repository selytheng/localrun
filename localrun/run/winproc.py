"""Windows process functions (ctypes): create the ROOT process suspended,
unelevated or elevated, resume it, read its start time and integrity level,
list processes, check and end processes safely (PID plus start time).

Unelevated launch: LocalRun runs as Administrator, so a plain launch would
inherit Administrator rights. LocalRun duplicates the token of the logged-in
user's explorer.exe and calls CreateProcessWithTokenW. If that token is itself
elevated (UAC turned off), it is reduced with SaferComputeTokenFromLevel
(normal user) and set to Medium integrity. The ROOT's integrity level is read
back before it is resumed: if an unelevated run would start at High or System
integrity, the process is ended and the run is refused.
"""

from __future__ import annotations

import ctypes
import datetime as dt
import os
import sys
from ctypes import wintypes
from dataclasses import dataclass

IS_WINDOWS = sys.platform == "win32"

CREATE_SUSPENDED = 0x00000004
CREATE_NEW_CONSOLE = 0x00000010
CREATE_UNICODE_ENVIRONMENT = 0x00000400
LOGON_WITH_PROFILE = 0x00000001
PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SYNCHRONIZE = 0x00100000
STILL_ACTIVE = 259
TOKEN_DUPLICATE = 0x0002
TOKEN_QUERY = 0x0008
TOKEN_ADJUST_DEFAULT = 0x0080
TOKEN_ASSIGN_PRIMARY = 0x0001
MAXIMUM_ALLOWED = 0x02000000
SECURITY_IMPERSONATION = 2
TOKEN_PRIMARY = 1
TOKEN_ELEVATION_CLASS = 20
TOKEN_INTEGRITY_LEVEL_CLASS = 25
SE_GROUP_INTEGRITY = 0x00000020
TH32CS_SNAPPROCESS = 0x00000002
SAFER_SCOPEID_USER = 2
SAFER_LEVELID_NORMALUSER = 0x20000
SAFER_LEVEL_OPEN = 1
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

INTEGRITY_NAMES = {0x0000: "Untrusted", 0x1000: "Low", 0x2000: "Medium", 0x2100: "Medium Plus",
                   0x3000: "High", 0x4000: "System", 0x5000: "Protected"}
MEDIUM_RID = 0x2000
HIGH_RID = 0x3000

FILETIME_EPOCH = dt.datetime(1601, 1, 1)


class LaunchError(Exception):
    pass


def filetime_to_datetime(value: int) -> dt.datetime:
    """FILETIME (100 ns ticks since 1601, UTC) -> naive UTC datetime."""
    return FILETIME_EPOCH + dt.timedelta(microseconds=value // 10)


def integrity_name(rid: int) -> str:
    if rid in INTEGRITY_NAMES:
        return INTEGRITY_NAMES[rid]
    below = [k for k in INTEGRITY_NAMES if k <= rid]
    return f"{INTEGRITY_NAMES[max(below)] if below else 'Unknown'} (0x{rid:X})"


@dataclass
class Created:
    pid: int
    tid: int
    process_handle: int
    thread_handle: int
    start_utc: dt.datetime
    integrity_rid: int
    integrity: str
    elevated: bool
    user_note: str = ""


@dataclass
class ProcEntry:
    pid: int
    parent_pid: int
    name: str


if IS_WINDOWS:  # pragma: no cover - Windows only
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    uenv = ctypes.WinDLL("userenv", use_last_error=True)

    class STARTUPINFOW(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR), ("lpDesktop", wintypes.LPWSTR),
                    ("lpTitle", wintypes.LPWSTR), ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
                    ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
                    ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD),
                    ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                    ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
                    ("lpReserved2", ctypes.c_void_p), ("hStdInput", wintypes.HANDLE),
                    ("hStdOutput", wintypes.HANDLE), ("hStdError", wintypes.HANDLE)]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
                    ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class TOKEN_MANDATORY_LABEL(ctypes.Structure):
        _fields_ = [("Label", SID_AND_ATTRIBUTES)]

    H = wintypes.HANDLE
    k32.OpenProcess.restype = H
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.CloseHandle.argtypes = [H]
    k32.ResumeThread.argtypes = [H]
    k32.ResumeThread.restype = wintypes.DWORD
    k32.TerminateProcess.argtypes = [H, wintypes.UINT]
    k32.GetExitCodeProcess.argtypes = [H, ctypes.POINTER(wintypes.DWORD)]
    k32.GetProcessTimes.argtypes = [H] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    k32.CreateToolhelp32Snapshot.restype = H
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.Process32FirstW.argtypes = [H, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32NextW.argtypes = [H, ctypes.POINTER(PROCESSENTRY32W)]
    k32.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    k32.GetCurrentProcess.restype = H
    k32.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
                                   wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
                                   ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION)]
    adv.OpenProcessToken.argtypes = [H, wintypes.DWORD, ctypes.POINTER(H)]
    adv.DuplicateTokenEx.argtypes = [H, wintypes.DWORD, ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                                     ctypes.POINTER(H)]
    adv.GetTokenInformation.argtypes = [H, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                        ctypes.POINTER(wintypes.DWORD)]
    adv.SetTokenInformation.argtypes = [H, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    adv.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
    adv.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
    adv.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)
    adv.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    adv.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    adv.GetLengthSid.argtypes = [ctypes.c_void_p]
    adv.GetLengthSid.restype = wintypes.DWORD
    adv.CreateProcessWithTokenW.argtypes = [H, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
                                            ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(STARTUPINFOW),
                                            ctypes.POINTER(PROCESS_INFORMATION)]
    adv.SaferCreateLevel.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(H),
                                     ctypes.c_void_p]
    adv.SaferComputeTokenFromLevel.argtypes = [H, H, ctypes.POINTER(H), wintypes.DWORD, ctypes.c_void_p]
    adv.SaferCloseLevel.argtypes = [H]
    uenv.CreateEnvironmentBlock.argtypes = [ctypes.POINTER(ctypes.c_void_p), H, wintypes.BOOL]
    uenv.DestroyEnvironmentBlock.argtypes = [ctypes.c_void_p]
    k32.LocalFree.argtypes = [ctypes.c_void_p]


def _err(what: str) -> LaunchError:
    code = ctypes.get_last_error()
    return LaunchError(f"{what} failed: [WinError {code}] {ctypes.FormatError(code).strip()}")


def _close(h) -> None:
    if h:
        k32.CloseHandle(h)


# ------------------------------------------------------------ processes
def list_processes() -> list[ProcEntry]:
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        raise _err("CreateToolhelp32Snapshot")
    out = []
    try:
        e = PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = k32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            out.append(ProcEntry(e.th32ProcessID, e.th32ParentProcessID, e.szExeFile))
            ok = k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        _close(snap)
    return out


def running_by_name(exe_name: str) -> list[int]:
    name = exe_name.lower()
    return [p.pid for p in list_processes() if p.name.lower() == name]


def session_of(pid: int) -> int | None:
    sid = wintypes.DWORD()
    return sid.value if k32.ProcessIdToSessionId(pid, ctypes.byref(sid)) else None


def _creation_time(h) -> dt.datetime:
    c, e, k, u = (wintypes.FILETIME() for _ in range(4))
    if not k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
        raise _err("GetProcessTimes")
    return filetime_to_datetime((c.dwHighDateTime << 32) | c.dwLowDateTime)


def process_start(pid: int) -> dt.datetime | None:
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        return _creation_time(h)
    except LaunchError:
        return None
    finally:
        _close(h)


def _same_start(a: dt.datetime | None, b: dt.datetime | None, tol: float = 2.0) -> bool:
    return a is not None and b is not None and abs((a - b).total_seconds()) <= tol


def is_alive(pid: int, start: dt.datetime | None) -> bool:
    """True if the process with this PID AND this start time still runs
    (protects against a reused PID)."""
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return False
    try:
        code = wintypes.DWORD()
        if not k32.GetExitCodeProcess(h, ctypes.byref(code)) or code.value != STILL_ACTIVE:
            return False
        return start is None or _same_start(_creation_time(h), start)
    except LaunchError:
        return False
    finally:
        _close(h)


def terminate(pid: int, start: dt.datetime | None) -> str:
    """End one process, only if its start time matches. Returns '' or an error."""
    h = k32.OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return f"cannot open PID {pid} (already ended?)"
    try:
        if start is not None and not _same_start(_creation_time(h), start):
            return f"PID {pid} now belongs to another process; not ended"
        if not k32.TerminateProcess(h, 1):
            return str(_err(f"TerminateProcess({pid})"))
        return ""
    finally:
        _close(h)


# ---------------------------------------------------------------- tokens
def _token_dword(token, cls: int) -> int:
    val = wintypes.DWORD()
    size = wintypes.DWORD()
    if not adv.GetTokenInformation(token, cls, ctypes.byref(val), ctypes.sizeof(val), ctypes.byref(size)):
        raise _err("GetTokenInformation")
    return val.value


def token_integrity(token) -> int:
    size = wintypes.DWORD()
    adv.GetTokenInformation(token, TOKEN_INTEGRITY_LEVEL_CLASS, None, 0, ctypes.byref(size))
    buf = ctypes.create_string_buffer(size.value)
    if not adv.GetTokenInformation(token, TOKEN_INTEGRITY_LEVEL_CLASS, buf, size, ctypes.byref(size)):
        raise _err("GetTokenInformation(TokenIntegrityLevel)")
    tml = ctypes.cast(buf, ctypes.POINTER(TOKEN_MANDATORY_LABEL)).contents
    sid = tml.Label.Sid
    count = adv.GetSidSubAuthorityCount(sid).contents.value
    return adv.GetSidSubAuthority(sid, count - 1).contents.value


def token_elevated(token) -> bool:
    return bool(_token_dword(token, TOKEN_ELEVATION_CLASS))


def _set_medium(token) -> None:
    sid = ctypes.c_void_p()
    if not adv.ConvertStringSidToSidW("S-1-16-8192", ctypes.byref(sid)):
        raise _err("ConvertStringSidToSidW")
    try:
        tml = TOKEN_MANDATORY_LABEL()
        tml.Label.Sid = sid
        tml.Label.Attributes = SE_GROUP_INTEGRITY
        size = ctypes.sizeof(tml) + adv.GetLengthSid(sid)
        if not adv.SetTokenInformation(token, TOKEN_INTEGRITY_LEVEL_CLASS, ctypes.byref(tml), size):
            raise _err("SetTokenInformation(TokenIntegrityLevel)")
    finally:
        k32.LocalFree(sid)


def process_integrity(process_handle) -> int:
    tok = H()
    if not adv.OpenProcessToken(process_handle, TOKEN_QUERY, ctypes.byref(tok)):
        raise _err("OpenProcessToken")
    try:
        return token_integrity(tok)
    finally:
        _close(tok)


def _explorer_pid() -> int:
    mine = session_of(os.getpid())
    candidates = [p.pid for p in list_processes() if p.name.lower() == "explorer.exe"]
    for pid in candidates:
        if session_of(pid) == mine:
            return pid
    if candidates:
        return candidates[0]
    raise LaunchError("explorer.exe (the logged-in user's desktop) is not running, so LocalRun cannot start the "
                      "sample as the normal user. Log in to the desktop, or choose \"Run elevated\".")


def user_token() -> tuple[int, str]:
    """Primary token of the logged-in user (from explorer.exe), unelevated.
    Returns (token handle, note). The caller closes the handle."""
    pid = _explorer_pid()
    hp = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not hp:
        raise _err(f"OpenProcess(explorer.exe PID {pid})")
    tok, prim = H(), H()
    try:
        if not adv.OpenProcessToken(hp, TOKEN_DUPLICATE | TOKEN_QUERY, ctypes.byref(tok)):
            raise _err("OpenProcessToken(explorer.exe)")
        if not adv.DuplicateTokenEx(tok, MAXIMUM_ALLOWED, None, SECURITY_IMPERSONATION, TOKEN_PRIMARY,
                                    ctypes.byref(prim)):
            raise _err("DuplicateTokenEx")
    finally:
        _close(tok)
        _close(hp)
    note = f"token of explorer.exe (PID {pid})"
    if token_elevated(prim) or token_integrity(prim) >= HIGH_RID:
        level, restricted = H(), H()
        try:
            if not adv.SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN,
                                        ctypes.byref(level), None):
                raise _err("SaferCreateLevel")
            if not adv.SaferComputeTokenFromLevel(level, prim, ctypes.byref(restricted), 0, None):
                raise _err("SaferComputeTokenFromLevel")
        finally:
            if level:
                adv.SaferCloseLevel(level)
            _close(prim)
        _set_medium(restricted)
        prim = restricted
        note += (", reduced to a normal-user token at Medium integrity (explorer.exe itself runs elevated, "
                 "so UAC is probably off)")
    return prim.value, note


def _environment(token) -> ctypes.c_void_p:
    env = ctypes.c_void_p()
    if not uenv.CreateEnvironmentBlock(ctypes.byref(env), token, False):
        raise _err("CreateEnvironmentBlock")
    return env


def own_token() -> int:
    tok = H()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, ctypes.byref(tok)):
        raise _err("OpenProcessToken(self)")
    return tok.value


# --------------------------------------------------------------- launch
def create_suspended(application: str, command_line: str, cwd: str, elevated: bool) -> Created:
    """Create the ROOT process suspended. Nothing of the sample runs until
    resume() is called."""
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    si.lpDesktop = "winsta0\\default"
    pi = PROCESS_INFORMATION()
    cmd = ctypes.create_unicode_buffer(command_line, max(len(command_line) + 1, 32768))
    flags = CREATE_SUSPENDED | CREATE_NEW_CONSOLE | CREATE_UNICODE_ENVIRONMENT
    note = ""
    if elevated:
        tok = H(own_token())
        env = _environment(tok)
        _close(tok)
        try:
            if not k32.CreateProcessW(application, cmd, None, None, False, flags, env, cwd, ctypes.byref(si),
                                      ctypes.byref(pi)):
                raise _err("CreateProcessW")
        finally:
            uenv.DestroyEnvironmentBlock(env)
        note = "elevated (as Administrator, your choice)"
    else:
        tok_value, note = user_token()
        tok = H(tok_value)
        try:
            env = _environment(tok)
            try:
                if not adv.CreateProcessWithTokenW(tok, LOGON_WITH_PROFILE, application, cmd, flags, env, cwd,
                                                   ctypes.byref(si), ctypes.byref(pi)):
                    code = ctypes.get_last_error()
                    hint = ""
                    if code in (1058, 1068):
                        hint = ("\nThe Secondary Logon service (seclogon) is disabled. Set it to Manual: "
                                "sc.exe config seclogon start= demand")
                    raise LaunchError(f"CreateProcessWithTokenW failed: [WinError {code}] "
                                      f"{ctypes.FormatError(code).strip()}{hint}")
            finally:
                uenv.DestroyEnvironmentBlock(env)
        finally:
            _close(tok)
    try:
        start = _creation_time(pi.hProcess)
        rid = process_integrity(pi.hProcess)
    except LaunchError:
        k32.TerminateProcess(pi.hProcess, 1)
        _close(pi.hThread)
        _close(pi.hProcess)
        raise
    created = Created(pid=pi.dwProcessId, tid=pi.dwThreadId, process_handle=pi.hProcess,
                      thread_handle=pi.hThread, start_utc=start, integrity_rid=rid,
                      integrity=integrity_name(rid), elevated=elevated, user_note=note)
    if not elevated and rid >= HIGH_RID:
        abandon(created)
        raise LaunchError(f"The sample would have started at {integrity_name(rid)} integrity although an "
                          "unelevated run was chosen. LocalRun ended it before it ran.")
    return created


def resume(created: Created) -> None:
    if k32.ResumeThread(created.thread_handle) == 0xFFFFFFFF:
        raise _err("ResumeThread")


def abandon(created: Created) -> None:
    """End a ROOT that was created but must not run."""
    k32.TerminateProcess(created.process_handle, 1)
    close(created)


def close(created: Created) -> None:
    _close(created.thread_handle)
    _close(created.process_handle)
    created.thread_handle = created.process_handle = 0


def exit_code(created: Created) -> int | None:
    code = wintypes.DWORD()
    if not created.process_handle or not k32.GetExitCodeProcess(created.process_handle, ctypes.byref(code)):
        return None
    return None if code.value == STILL_ACTIVE else code.value
