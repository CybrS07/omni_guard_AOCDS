"""Windows account for every dashboard account.

When someone registers in the dashboard, a real Windows account is made too, in a group that has the same rights as
Administrators:
  * PC in a domain with the ActiveDirectory PowerShell module (RSAT) and rights to add users: the account and the group
    "OmniGuardAdmins" are made in Active Directory, and that group is added to this PC's local Administrators group.
  * Any other PC (home / workgroup, the usual case for this project): a local account in Local Users and Groups; the group
    "OmniGuardAdmins" is a member of the local Administrators group.
Only accounts that Omni Guard made (their description says so) are ever changed or removed; an existing Windows account with the
same name is left alone and reported. The password goes to PowerShell through an environment variable, never on the command line.
Needs administrator rights (the service has them). Elsewhere (Linux, no admin, SOC_NO_WINDOWS_ACCOUNT=1) it does nothing.
"""
import os
import re
import subprocess
import sys

import admin

GROUP = "OmniGuardAdmins"
MARK = "Omni Guard AOCDS account"
RESERVED = {"administrator", "guest", "system", "defaultaccount", "wdagutilityaccount", "krbtgt", "admin", "root", "omniguardadmins"}

_HEAD = r"""
$ErrorActionPreference = 'Stop'
$n = $env:OG_USER; $g = $env:OG_GROUP; $mark = $env:OG_MARK
$pw = ConvertTo-SecureString $env:OG_PW -AsPlainText -Force
$adm = (Get-LocalGroup -SID 'S-1-5-32-544').Name
function InLocal($grp, $name) { [bool](Get-LocalGroupMember -Group $grp -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*\$name" }) }
"""

_AD = _HEAD + r"""
$cs = Get-CimInstance Win32_ComputerSystem
if (-not ($cs.PartOfDomain -and (Get-Module -ListAvailable -Name ActiveDirectory))) { Write-Output 'no-ad'; exit 0 }
Import-Module ActiveDirectory
if (-not (Get-ADGroup -Filter "SamAccountName -eq '$g'")) { New-ADGroup -Name $g -SamAccountName $g -GroupScope Global -GroupCategory Security -Description $mark }
$u = Get-ADUser -Filter "SamAccountName -eq '$n'" -Properties Description
if ($u -and $u.Description -ne $mark) { throw "An Active Directory account named $n already exists and was not made by Omni Guard; left untouched." }
if (-not $u) { New-ADUser -Name $n -SamAccountName $n -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true -Description $mark }
else { Set-ADAccountPassword -Identity $n -Reset -NewPassword $pw }
Add-ADGroupMember -Identity $g -Members $n -ErrorAction SilentlyContinue
if (-not (InLocal $adm $g)) { Add-LocalGroupMember -Group $adm -Member ($cs.Domain + '\' + $g) }
Write-Output 'ad'
"""

_LOCAL = _HEAD + r"""
if (-not (Get-LocalGroup -Name $g -ErrorAction SilentlyContinue)) { New-LocalGroup -Name $g -Description $mark | Out-Null }
if (-not (InLocal $adm $g)) { Add-LocalGroupMember -Group $adm -Member $g }
$u = Get-LocalUser -Name $n -ErrorAction SilentlyContinue
if ($u -and $u.Description -ne $mark) { throw "A Windows account named $n already exists and was not made by Omni Guard; left untouched." }
if (-not $u) { New-LocalUser -Name $n -Password $pw -Description $mark -PasswordNeverExpires -AccountNeverExpires | Out-Null }
else { Set-LocalUser -Name $n -Password $pw }
if (-not (InLocal $g $n)) { Add-LocalGroupMember -Group $g -Member $n }
Write-Output 'local'
"""

_SET_PW = _HEAD + r"""
$u = Get-LocalUser -Name $n -ErrorAction Stop
if ($u.Description -ne $mark) { throw "Not an Omni Guard account; password not changed." }
Set-LocalUser -Name $n -Password $pw
Write-Output 'local'
"""

_REMOVE = _HEAD.replace("$pw = ConvertTo-SecureString $env:OG_PW -AsPlainText -Force", "") + r"""
$u = Get-LocalUser -Name $n -ErrorAction SilentlyContinue
if ($u -and $u.Description -eq $mark) { Remove-LocalUser -Name $n; Write-Output 'removed' } else { Write-Output 'skipped' }
"""


def enabled() -> bool:
    return sys.platform == "win32" and not os.environ.get("SOC_NO_WINDOWS_ACCOUNT") and admin.is_admin()


def name_problem(name: str) -> str:
    """Why this name cannot be a Windows account name (empty when fine)."""
    if not re.fullmatch(r"[a-z0-9_-]{2,20}", name):
        return "Windows account names are 2-20 letters, numbers, - or _"
    if name in RESERVED:
        return f"'{name}' is a reserved Windows name"
    return ""


def _ps(script: str, name: str, password: str = "") -> tuple[bool, str]:
    env = {**os.environ, "OG_USER": name, "OG_GROUP": GROUP, "OG_MARK": MARK, "OG_PW": password}
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                           env=env, capture_output=True, text=True, timeout=90, creationflags=0x08000000)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    out = (r.stdout or "").strip().splitlines()
    if r.returncode == 0 and out:
        return True, out[-1].strip()
    return False, ((r.stderr or "").strip().splitlines() or ["PowerShell gave no answer"])[0][:300]


def create(name: str, password: str) -> dict:
    """Make the Windows (or Active Directory) account in the admin-equal group. Never raises."""
    if not enabled():
        return {"ok": False, "where": "none", "message": "Windows account not made (needs Windows and administrator rights)."}
    bad = name_problem(name)
    if bad:
        return {"ok": False, "where": "none", "message": bad}
    ok, out = _ps(_AD, name, password)
    if ok and out == "ad":
        return {"ok": True, "where": "active-directory", "message": f"Active Directory account {name} made in group {GROUP} (admin rights)."}
    ad_note = "" if (ok and out == "no-ad") else f" (Active Directory not used: {out})"
    ok, out = _ps(_LOCAL, name, password)
    if ok:
        return {"ok": True, "where": "local", "message": f"Windows account {name} made in group {GROUP} (admin rights).{ad_note}"}
    return {"ok": False, "where": "none", "message": f"Windows account not made: {out}"}


def set_password(name: str, password: str) -> dict:
    if not enabled() or name_problem(name):
        return {"ok": False, "where": "none", "message": ""}
    ok, out = _ps(_SET_PW, name, password)
    return {"ok": ok, "where": "local" if ok else "none", "message": "" if ok else out}


def remove(name: str) -> dict:
    """Delete the Windows account only if Omni Guard made it."""
    if not enabled() or name_problem(name):
        return {"ok": False, "where": "none", "message": ""}
    ok, out = _ps(_REMOVE, name)
    return {"ok": ok and out == "removed", "where": "local", "message": "" if ok else out}
