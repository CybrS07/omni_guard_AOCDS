"""Administrator rights for every program that starts from this folder.
Windows: when not elevated, ask Windows once (the normal UAC question), start the same program again elevated and stop this copy.
Set SOC_NO_ELEVATE=1 to skip (npm run dev:noadmin).  Linux/macOS: nothing to do."""
import os
import subprocess
import sys


def is_admin() -> bool:
    if sys.platform == "win32":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (OSError, AttributeError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def require_admin() -> None:
    """Call at the top of a program's entry point. Returns when already elevated (or elevation is switched off)."""
    if sys.platform != "win32" or is_admin() or os.environ.get("SOC_NO_ELEVATE"):
        return
    import ctypes

    if getattr(sys, "frozen", False):  # the packaged service: start the exe itself
        exe, args, show = sys.executable, subprocess.list2cmdline(sys.argv[1:]), 0
    else:  # a script: keep the new window open (/k) so its output can be read
        exe = os.environ.get("ComSpec", "cmd.exe")
        args = "/k " + subprocess.list2cmdline([sys.executable, os.path.abspath(sys.argv[0]), *sys.argv[1:]])
        show = 1
    print("needs administrator rights, asking Windows ...")
    if ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, args, os.getcwd(), show) > 32:
        sys.exit(0)  # the elevated copy takes over
    print("administrator rights were refused; continuing without them (some features will be limited)")
    os.environ["SOC_NO_ELEVATE"] = "1"
