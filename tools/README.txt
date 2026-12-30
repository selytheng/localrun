LocalRun tools folder
=====================

Tools you put here are used BEFORE the tools installed on the system.
If a tool is not here, LocalRun uses the system one (FLARE-VM's C:\Tools, PATH, ...).
A path you set with the Browse button always comes first.

The "Source" column in LocalRun shows where each tool was found:
  Browse                  - you selected it by hand
  LocalRun tools folder   - found in this folder
  System                  - installed on the computer

Only download tools from their official pages. LocalRun runs them as Administrator.
After adding or removing a tool here, press "Check again".


Where to put each tool (copy the WHOLE release folder, not only the .exe)
-------------------------------------------------------------------------

tools\
  capa\capa.exe
  floss\floss.exe
  yara\yara64.exe
  die\diec.exe                  + everything else from the Detect It Easy zip (db, DLLs)
  pdfid\pdfid.py                (runs with LocalRun's own Python)
  7zip\7za.exe                  (standalone)  - or 7z.exe together with 7z.dll
  lecmd\LECmd.exe
  sysinternals\Sysmon64.exe
  sysinternals\Procmon64.exe
  sysinternals\autorunsc64.exe
  fakenet-ng\fakenet.exe        + everything else from the FakeNet-NG release zip
  wireshark\tshark.exe          + everything else from the Wireshark folder (DLLs)
  pe-sieve\pe-sieve64.exe
  hollows_hunter\hollows_hunter64.exe
  SumatraPDF\SumatraPDF.exe     (optional portable PDF reader, for .pdf files)
  innounp\innounp.exe           (optional: unpacks Inno Setup installers in the static scan)
  innoextract\innoextract.exe   (optional: the same, used when innounp is missing or fails)

For NSIS installers, msi and iso files 7-Zip must be 7z.exe together with 7z.dll; the
standalone 7za.exe cannot read them.

The folder names above are looked at first (they are the "local:" entries in
config\tools.yaml). If a tool is somewhere else inside tools\ (up to 3 folder
levels deep), LocalRun still finds it.


What CANNOT be made portable (must be installed on the system)
---------------------------------------------------------------

  Npcap            - a network driver. Install it (choco install npcap.vm -y).
                     tshark from this folder still needs Npcap installed.
  Sysmon service   - Sysmon64.exe can live here, but Sysmon must still be
                     INSTALLED as a service with it. LocalRun's "Fix..." button
                     uses the Sysmon64.exe it found (here, if present).
  .NET runtime     - LECmd needs the .NET runtime it was built for.
  Microsoft Office - must be installed normally (only needed for Office files).
  oletools,        - Python packages. They are already local to LocalRun: they
  yara-python        live in LocalRun's .venv folder (pip install -r requirements.txt).
