"""Checks shown in the STEP 4 warning before a run."""

from __future__ import annotations

from localrun.util import proc

MSIX_TRUST_SCRIPT = r"""
$sig = Get-AuthenticodeSignature -LiteralPath {path}
$dev = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' `
  -Name AllowDevelopmentWithoutDevLicense -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense
[pscustomobject]@{{ Status = $sig.Status.ToString(); Message = $sig.StatusMessage; DevMode = [int]($dev -eq 1) }} |
  ConvertTo-Json -Compress
"""


def evaluate_msix_trust(data: dict | None) -> str:
    """'' when fine, otherwise the text to show."""
    if not data:
        return "Could not check the package signature."
    status = str(data.get("Status") or "")
    dev = bool(data.get("DevMode"))
    if status == "Valid":
        return ""
    why = f"signature status {status or 'unknown'}" + (f": {data.get('Message')}" if data.get("Message") else "")
    if not dev:
        return (f"The package is not signed by a trusted certificate ({why}) and developer mode is off. "
                "Add-AppxPackage will most likely refuse to install it; the run log will show the error.")
    return (f"The package is not signed by a trusted certificate ({why}). Developer mode is on, but Windows may "
            "still refuse an untrusted package.")


def msix_trust_note(path: str, timeout: float) -> str:
    quoted = "'" + str(path).replace("'", "''") + "'"
    data, res = proc.powershell_json(MSIX_TRUST_SCRIPT.format(path=quoted), timeout=timeout)
    if data is None:
        return "Could not check the package signature: " + res.describe_failure()[:300]
    return evaluate_msix_trust(data)
