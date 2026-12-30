"""Monitoring tools used during a run (STEP 5 / 6): Procmon, tshark,
Autorunsc, PE-sieve / HollowsHunter, PowerShell Script Block Logging, the
FakeNet-NG log and the Sysmon .evtx export.

Each module keeps its parsing in pure functions (unit tested anywhere); the
parts that start Windows tools are only used on FLARE-VM."""
