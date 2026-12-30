# LocalRun

LocalRun is a local malware analysis sandbox in the style of ANY.RUN, for **defensive analysis only**.
It runs **only** inside a Windows 10/11 x64 **FLARE-VM** virtual machine, as Administrator. It refuses to
start anywhere else.

> **Current build: 1.0.0 (all phases)**: startup checks, file picker, static scan, evasion check, the run
> (unelevated by default) with Sysmon, Procmon, FakeNet-NG, tshark, Autorunsc, PE-sieve / HollowsHunter and
> PowerShell script block logging, run detection rules, one final score and verdict, the **5. Results** tabs and
> the offline **report** folder (report.html, report.json, iocs.csv, screenshots, captures, raw logs, dropped files zip).

---

## Safety rules (read once)

- Use LocalRun only inside a virtual machine that you can restore from a snapshot. Never use it on your real computer.
- The sample is never uploaded anywhere. LocalRun makes no online lookups.
- Install everything (steps 1–8) **while the VM still has internet**. Then cut the network and take the clean snapshot (step 10).
- After every analysis: copy the report out of the VM, then restore the clean snapshot.

---

## Step-by-step setup (beginner)

Do every step in order. "Admin PowerShell" means: click Start, type `powershell`, right-click
**Windows PowerShell**, choose **Run as administrator**, then click **Yes**.

### Step 1 – Install FLARE-VM

1. Create a new Windows 10 or 11 x64 virtual machine (VMware, VirtualBox or Hyper-V). Give it at least 4 CPU cores, 8 GB RAM and 100 GB disk.
2. Install FLARE-VM in it by following the official instructions at https://github.com/mandiant/flare-vm.
3. When FLARE-VM has finished and restarted, take a snapshot named `FLARE-VM installed`.

### Step 2 – Install the tools LocalRun needs

Some of these may already be installed by FLARE-VM. Installing them again does no harm.

1. Open **Admin PowerShell**.
2. Copy and paste this line, then press Enter:

   ```
   choco install capa.vm floss.vm die.vm yara.vm 7zip.vm lecmd.vm sysinternals.vm fakenet-ng.vm wireshark.vm npcap.vm pesieve.vm hollowshunter.vm -y
   ```

   These package names were checked against the FLARE-VM package list (December 2026).
   `sysinternals.vm` contains Sysmon, Procmon and Autorunsc.
3. **pdfid** has no package of its own in the FLARE-VM list. Try:

   ```
   choco install didier-stevens-suite.vm -y
   ```

   This is *not verified*. If LocalRun still shows pdfid as Missing afterwards, download `pdfid.py` from
   Didier Stevens' website, save it in `C:\Tools\pdfid\`, then use LocalRun's **Browse** button to select it.
4. **Npcap** must support loopback capture. If LocalRun later says "No Npcap loopback adapter", run the
   Npcap installer again and tick **Support loopback traffic**.

### Step 2b – (Optional) Use LocalRun's own `tools\` folder instead

You can put tools inside LocalRun's `tools\` folder instead of, or as well as, installing them on the system.
**For every tool, LocalRun looks in this order:**

1. a path you set with the **Browse...** button
2. the LocalRun `tools\` folder (`tools\<tool folder>\` first, then anywhere inside `tools\`, up to 3 folder levels)
3. the system: FLARE-VM's tool folders, Program Files, and so on (the `search:` entries in `config\tools.yaml`)
4. PATH

So a tool in `tools\` is used if it is there. Otherwise the system one is used. The **Source** column in
LocalRun shows which one was picked (Browse / LocalRun tools folder / System).

Example layout (copy the **whole** release folder of each tool, not only the .exe):

```
tools\capa\capa.exe
tools\floss\floss.exe
tools\yara\yara64.exe
tools\die\diec.exe              (+ the rest of the Detect It Easy folder)
tools\pdfid\pdfid.py
tools\7zip\7za.exe              (or 7z.exe together with 7z.dll)
tools\lecmd\LECmd.exe
tools\sysinternals\Sysmon64.exe, Procmon64.exe, autorunsc64.exe
tools\fakenet-ng\fakenet.exe    (+ the rest of the FakeNet-NG folder)
tools\wireshark\tshark.exe      (+ the rest of the Wireshark folder)
tools\pe-sieve\pe-sieve64.exe
tools\hollows_hunter\hollows_hunter64.exe
tools\SumatraPDF\SumatraPDF.exe (optional portable PDF reader)
tools\innounp\innounp.exe      (optional: unpacks Inno Setup installers in the static scan)
```

Some things can never be portable and must still be installed on the system: **Npcap** (a driver),
the **Sysmon service** (Sysmon64.exe can be in `tools\`, but it must be installed as a service with it, see step 7),
the **.NET runtime** LECmd needs, and **Microsoft Office**. The Python packages (oletools, yara-python) are
already local to LocalRun, in its `.venv` folder. Full details: `tools\README.txt`.

To move the folder somewhere else, change `local_tools_dir` in `config\config.yaml`.

### Step 3 – Copy LocalRun into the VM

1. Copy the whole `LocalRun` folder (the one with this README) to `C:\LocalRun` inside the VM.
   (Any folder works. These steps use `C:\LocalRun`.)

### Step 4 – Install Python packages

LocalRun needs **64-bit Python 3.12 or 3.13**.

1. Open **Admin PowerShell** and type:

   ```
   py -0p
   ```

   This lists the installed Python versions. You need a line with `3.12` or `3.13` (64-bit).
   If there is none, download Python 3.13 (Windows installer, 64-bit) from https://www.python.org/downloads/windows/,
   install it, and tick **Add python.exe to PATH**.
2. Create LocalRun's own Python environment and install the packages (use `-3.12` if you have 3.12):

   ```
   cd C:\LocalRun
   py -3.13 -m venv .venv
   .venv\Scripts\python -m pip install --upgrade pip
   .venv\Scripts\python -m pip install -r requirements.txt
   ```

### Step 5 – (Optional) Office and a PDF reader

These are needed **only** to run document files. Without them, LocalRun blocks "Run now" for those file types only.

**Don't need them?** Skip this step. In LocalRun, select **Microsoft Word**, **Microsoft Excel**, **Microsoft PowerPoint** or **PDF reader**
under *Document apps* and press **Skip (not needed)**. For an Office app you can skip all of Microsoft Office at once.
A skipped app is shown in gray as *Skipped* and is no longer checked. Its file types can still be selected and
scanned, but "Run now" stays blocked for them. Press **Don't skip** to undo. The choice is saved at the end of
`config\config.yaml` (`skipped_apps`).

- Microsoft Office (licensed, not part of FLARE-VM): Word is needed for doc, docx, docm and rtf, Excel for xls,
  xlsx, xlsm and xlsb, PowerPoint for ppt, pptx and pptm.
- A PDF reader, for example `choco install adobereader -y` (Chocolatey community package): needed for pdf.

### Step 6 – Install the YARA rule set (YARA-Forge)

1. Open https://github.com/YARAHQ/yara-forge/releases in the VM's browser.
2. Under the newest release, download the **core** rule package (a `.zip`).
3. Open the zip and extract the `.yar` file into `C:\LocalRun\rules\yara\forge\`.
4. In that folder, create a text file named `VERSION.txt` containing only the release tag shown on the
   release page (for example `20261220`). LocalRun shows this as the rule set's release date.

### Step 7 – Install Sysmon with the LocalRun config

You can do this from LocalRun with the **Fix...** button (step 9), or by hand:

1. Open **Admin PowerShell**.
2. Find Sysmon64.exe (usually under `C:\Tools\sysinternals\`), then run, for example:

   ```
   C:\Tools\sysinternals\Sysmon64.exe -accepteula -i C:\LocalRun\sysmon\localrun-sysmon.xml
   ```

3. Make the Sysmon event log big enough (1 GB) so events are not lost:

   ```
   wevtutil sl Microsoft-Windows-Sysmon/Operational /e:true /ms:1073741824
   ```

### Step 8 – Turn on PowerShell Script Block Logging

Use LocalRun's **Fix...** button (step 9), or by hand in **Admin PowerShell**:

```
New-Item -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging -Force
Set-ItemProperty -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging -Name EnableScriptBlockLogging -Value 1 -Type DWord
```

If PowerShell 7 is installed, LocalRun also turns it on for PowerShell 7 and registers its event log.

### Step 9 – Start LocalRun and fix everything until Ready

1. Open `C:\LocalRun` in Explorer and double-click **run_localrun.bat**.
2. Click **Yes** when Windows asks for Administrator rights.
3. LocalRun first checks Windows, Administrator, the VM and FLARE-VM. If any of these fails, it shows why and closes.
4. The **Startup checks** tab then lists every item as **Ready**, **Missing** or **Broken**. Click an item to see its
   path, version, details and install command.
   - **Copy install command** puts the install command on the clipboard.
   - **Browse...** lets you select a tool by hand if it was not found. The path is saved in `config\config.yaml`.
   - **Fix...** (when shown) explains exactly what it will change, and does it only after you click **Yes**.
   - **Check again** re-runs every check after you install or fix something.
5. **Select file...** is enabled only when every Platform, System and Static tool item is Ready.
   Run tools must all be Ready before "Run now" (later phases).

### Step 10 – Cut the network and take the clean snapshot

1. In your hypervisor, disconnect the VM's network adapter, or set it to host-only.
2. In LocalRun press **Check again**. The top right should show **Network: Isolated**.
   (A host-only adapter has no gateway but can still reach your host. LocalRun reminds you about this.)
3. Close LocalRun, shut the VM down, and take a snapshot named `LocalRun clean`.

### Step 11 – Analyze a file (static scan and evasion check)

1. Start the VM from the `LocalRun clean` snapshot, then start LocalRun (step 9).
2. Click **Select file...** and pick the file.
3. LocalRun detects the real type **from the file content**:
   - If the extension does not match (for example an .exe named `invoice.pdf`), it warns you and asks whether to continue.
   - For text scripts with a wrong extension it asks which script type to use, because content cannot reliably tell bat from cmd or js from vbs.
   - A **zip, 7z or iso** is opened: LocalRun lists the files inside and you pick **one**. A password-protected archive
     is tried with `infected` first (`archive_passwords` in `config.yaml`), then LocalRun asks for the password.
     An archive inside the archive is opened the same way.
   - **.sh** files are scanned only: Run now stays disabled, because Windows does not run them by itself.
   - Unsupported types (Office templates, unknown data) are refused with the reason.
4. The file is copied to `%USERPROFILE%\Downloads\LocalRun\<yyyymmddhhmmss>-<name>\` with a cleaned file
   name (if the extension was wrong, the real one is appended, e.g. `invoice.pdf.exe`). It is **not** opened or executed.
5. The **static scan** starts by itself and LocalRun switches to tab **3. Static scan**. It reads the file with the
   tools below; it never runs it. While it runs, the bottom of the tab shows every step with its status, the time
   it has taken so far and its timeout, and the **scan log** (each step's start, end and duration). Results are saved
   in `<working folder>\static\` (`static_scan.json`, `scan_log.txt`, plus the raw `capa.json`, `floss.json`,
   `die.json`, `pdfid.txt` when those tools ran).
   For a **large program** LocalRun first shows the estimated time and asks: **Full analysis** or **Quick scan**
   (see "Large programs" below).
6. Read the result at the top: verdict (**No threats found / Suspicious / Malicious / Inconclusive**), score 0–100,
   the reason for every point, and the **evasion check** result.
7. If a step **failed or timed out**, a red box lists it with how long it ran. The verdict is then Inconclusive
   (never "No threats found") and **Run now** is disabled. Raise **Timeout x** if it timed out, then press
   **Retry failed steps** (only the failed steps run again). If capa or FLOSS timed out you can also press
   **Retry in quick mode**.
8. Extra checkboxes appear when needed:
   - **Evasion detected** (a strong indicator): tick *"This file may hide its behavior in a VM"*.
   - **Evasion check limited** (packed, obfuscated or unreadable parts): tick
     *"I understand the evasion check could not see inside this file"*.
9. **Run now** is enabled only when: no step failed, all Run tools are Ready, the document app for this file type is
   Ready (Word, Excel or PowerPoint for Office files, the PDF reader for pdf), and the needed checkboxes are ticked. The text next to
   the button says what is still missing. **Run now** opens the STEP 4 warning (step 12).
   **Exit** asks for confirmation and closes LocalRun (the working copy stays in the working folder).

### Step 12 – Run the sample

**Only from the clean snapshot. One run per VM start:** after a run, Run now and Select file stay disabled until you
restore the snapshot and start LocalRun again.

1. Press **Run now**. The warning (STEP 4) shows the file name, SHA256, static verdict, evasion result and the exact
   command LocalRun will start.
2. Choose the **network mode**:
   - **Simulated** (default): LocalRun starts FakeNet-NG before the sample; FakeNet-NG answers DNS, HTTP and other
     traffic inside the VM.
   - **Real internet**: FakeNet-NG is not started. A red warning appears and you must tick
     *"I accept that this sample can reach the internet"*.
3. Tick *"I took a clean VM snapshot"* and *"I understand this file may be malware"*. Options:
   - **Run elevated (as Administrator)** – off by default (see "How the sample is started").
   - **Enable macros for this run** (Office files only).
   - **Maximum run time** – default from `max_run_minutes` in `config.yaml` (10 minutes).
   - dll: choose the **export** to call (from the list found in STEP 3, or an ordinal such as `#1`).
   - lnk: if the target is not a program (a document, URL or other file), tick *"Open this shortcut target"*.
   - Documents: if the Office app or PDF reader is already running, LocalRun asks you to close it first.
4. Press **Run**. LocalRun switches to tab **4. Run** and, in this order:
   Office preparation → **Autorunsc baseline** (takes 1–3 minutes) → Sysmon collection → **Procmon** (raw PML) →
   FakeNet-NG (Simulated; waits until it listens) → **tshark** (all Npcap adapters) → creates the sample's process
   **suspended** → reads its PID, start time and integrity level → resumes it. Each tool must be running before the
   next one starts; if one cannot start, nothing of the sample runs and the error is shown in full.
5. Use the sample by hand. Tab 4 shows, live:
   - the **process tree** (the ROOT at the top, its children below; linked processes with their reason),
   - the **event list** (Sample-side events; tick *Show Background events* to see the rest),
   - the **timer** (elapsed / maximum) and the **run log** (every step LocalRun took).
   1 minute before the maximum run time LocalRun warns you, then stops the run by itself.
   During the run PE-sieve scans every Sample process every 30 seconds and each new one within 2 seconds
   (no dumps are written, only its JSON report). LocalRun looks at the screen every 2 seconds and keeps a
   **screenshot** when it changed (at most 30; changes in LocalRun's own window do not count).
6. Press **Stop**. LocalRun asks whether to **kill the sample's remaining processes** (listed), then:
   **final PE-sieve scan and HollowsHunter (before any process is killed)** → kills (if you said Yes) → reads the
   last Sysmon events → Procmon `/Terminate` → stops FakeNet-NG with its stop-flag file (force-closes it after 30 s)
   and checks that the DNS and network settings are back → stops tshark → **Autorunsc again** (differences) →
   restores the Office macro setting → reads PowerShell event 4104 → exports the run's Sysmon events to `.evtx` →
   exports Procmon to CSV and reads it → summarizes the capture → saves dropped files (AES-256 zip) → saves the logs →
   runs the detection rules → writes the report. The progress line at the top shows which step is running.
7. A green box on tab 4 says **Run COMPLETE**, or a red one says **INCOMPLETE** with the reason (see below).
   LocalRun opens tab **5. Results** (step 13) and reminds you to **copy the report out of the VM, then restore the
   snapshot**. The run's own files are in `<working folder>\run\`:

| File | Content |
|---|---|
| `run.json` | Status (COMPLETE / INCOMPLETE + reasons), options, launch command, ROOT (PID, ProcessGuid, integrity), Sysmon record range and lost events, network settings before/after FakeNet-NG, dropped files, Autorunsc differences, memory scan findings, monitoring notes, warnings. |
| `results.json` | The final verdict, score, every detection and the tables of tab 5. |
| `sysmon.evtx` | The run's Sysmon events (record range of the run), for Event Viewer. |
| `procmon.pml` / `procmon.csv` | Procmon's raw log and its CSV export. |
| `capture.pcapng` | tshark capture of all adapters (all processes). |
| `autoruns_before.csv` / `autoruns_after.csv` | Autorunsc output before the launch and after Stop. |
| `scriptblocks.json` | PowerShell script blocks (event 4104) of Sample processes. |
| `memscan\` | PE-sieve and HollowsHunter reports (JSON / text; no dumps). |
| `screenshots\` | Pictures of the screen during the run. |
| `processes.json` | Every shown process (Sample / Linked / Injected / Possibly linked) and LocalRun's own, with the link reason. |
| `sysmon_events.jsonl` | Every Sysmon event of the run (Sample and Background), one JSON per line, with its origin and label. |
| `run_log.txt` | The run log. |
| `dropped_files.zip` | Copies of files the sample created or deleted. **Password: `infected`.** Never unzip it outside the VM. |
| `dropped_files.json` | Original path, process, SHA256 and how each file was saved; files that could not be saved, and why. |
| `fakenet\` | FakeNet-NG's log, console output and capture files. |

**INCOMPLETE** means the run must not be trusted as a full picture. It happens when:
- a monitoring tool fails during the run (the watchdog checks the Sysmon service and driver, the Sysmon reader,
  Procmon, FakeNet-NG and tshark every 2 seconds). LocalRun then alerts you, kills the sample's processes without asking, saves what was
  collected and names the tool and the time;
- Sysmon events were lost (a gap in the event record IDs, or the log rolled over), or Sysmon logged an error
  (event 255);
- the ROOT process was not found in the Sysmon events.

#### How the sample is started (the ROOT process)

LocalRun runs as Administrator, but the sample runs as the **normal logged-in user at Medium integrity**: LocalRun
copies the token of your `explorer.exe` and starts the sample with `CreateProcessWithTokenW`. If `explorer.exe` itself
runs elevated (UAC turned off), LocalRun reduces the token to a normal-user token at Medium integrity. It reads the
new process's integrity level **before** resuming it, and refuses the run if it would be High. Choose **Run elevated**
to start it with LocalRun's Administrator rights instead.

| Type | ROOT process |
|---|---|
| exe | the sample itself |
| dll | `SysWOW64\rundll32.exe` (32-bit DLL) or `System32\rundll32.exe` (64-bit DLL) `"<dll>",<export>` |
| msi | `msiexec.exe /i "<msi>"` |
| msix | PowerShell running `run\msix_launch.ps1`: `Add-AppxPackage`, then starts `shell:AppsFolder\<family>!<app>` |
| ps1 | `powershell.exe -ExecutionPolicy Bypass -File <ps1>` |
| bat / cmd | `cmd.exe /d /s /c ""<file>""` |
| vbs / vbe / js / jse / wsf | `wscript.exe <file>` |
| hta | `mshta.exe <file>` |
| Office files, pdf | the program that opens it (WINWORD, EXCEL, POWERPNT, the PDF reader) with the file path |
| sh | not run (static scan only) |
| lnk | the shortcut's target, started directly with its arguments and working folder (not through the Windows shell) |

#### Which processes belong to the sample

- **Sample**: the ROOT (found by its PID **and** start time in Sysmon event 1, never by name) and every process
  started from it (ProcessGuid → ParentProcessGuid).
- **Linked via ...**: only these proven links:
  - the **Windows Installer service** while an `msiexec` client of the sample is running (an msi, or an exe that
    wraps an msi). The files and registry keys it writes in that time, and the custom actions it starts, count as the
    sample's work. It is never offered for killing;
  - msix (image inside the installed package folder);
  - a service or scheduled task the sample created with a command (`sc.exe create`, the service `ImagePath` registry
    value, `schtasks /create /tr`, `New-ScheduledTaskAction`) and then a process starting from that program, or one
    created through the Windows API that runs a file the sample wrote (or the sample itself);
  - a WMI command-line consumer.

  Sysmon's WMI events (19–21) do not record which process created the subscription, so a subscription created during
  the run while the sample was running is labeled *"Linked via timing"*.
- **Injected by sample**: a process the sample opened with `CreateRemoteThread` (event 8) or with injection rights
  (event 10, masks in `config.yaml` → `run: tracking: injection_access_masks`). Its events after that moment are
  Sample events. Injected processes are never offered for killing at Stop.
- **Possibly linked**: a process started during the run by `WmiPrvSE.exe` or `dllhost.exe` with no proven link.
  Shown, adds no points, and the run verdict can then never be "No threats found".
- **LocalRun** / **Background**: LocalRun's own processes (FakeNet-NG and every helper it starts, recognized by the
  PID and time recorded when it started them, never by name) and everything else.

#### Monitors you can turn off

`config.yaml` → `monitors:` turns Procmon, tshark, Autorunsc, the memory scans, the 4104 reading or the screenshots off. A monitor
that is off (or not found) is listed under **Monitoring notes** in the results and the report, so you know which
part of the picture is missing.

### Step 13 – Results and the report

Tab **5. Results** has these tabs:

| Tab | Content |
|---|---|
| Summary | Verdict, score, detections per severity, the **reason for every point**, the evasion result, INCOMPLETE / Inconclusive reasons, warnings and monitoring notes. |
| ATT&CK | The MITRE ATT&CK techniques of all detections (static scan and run), by tactic. |
| Timeline | What the sample did, in order: programs, notable files and registry changes, network, scripts, screenshots. |
| Screenshots | Pictures of the screen, taken when it changed. |
| Process tree | ROOT first; PID, severity, how it is linked, user, integrity, times, path, command line. |
| Files | Path, action (created / deleted / renamed / written / credential read), SHA256, process, label, severity. |
| Registry & persistence | Autorunsc differences (added / changed / removed, and whether a Sample event made the change) and the sample's registry changes. |
| Network | DNS and connections of the sample (Sysmon 22 / 3), FakeNet-NG DNS and HTTP requests; each row says **Simulated (FakeNet-NG)** or **Real internet**. Below: the tshark capture of **all processes** (packets carry no process ID). |
| Detections | Sorted by severity, with a severity filter: rule, severity, evidence, MITRE ATT&CK, source and origin. |
| IOCs | Hashes, domains, IPs, URLs and file paths, each with a severity and a reason. |
| Scripts & memory | PowerShell script blocks of Sample processes; PE-sieve / HollowsHunter findings. |
| Events | Sample, Linked, Injected and Possibly linked events; Background events are hidden until you tick the box. |

Every item carries the **highest severity** of the detections linked to it.

The **report** is saved in `report\<yyyymmddhhmmss>-<file name>\` inside the LocalRun folder (`report_dir` in
`config.yaml`):

| File | Content |
|---|---|
| `report.html` | Everything above in one offline page. Every value is escaped and a Content-Security-Policy blocks all scripts, so the page cannot run code from the sample. The screenshots are inside the page; it loads nothing from outside. |
| `report.json` | The same data for scripts. |
| `iocs.csv` | type, value, severity, reason (cells that start with `=`, `+`, `-` or `@` get a leading `'`, so a spreadsheet does not run them as formulas). |
| `screenshots\` | The screenshots as JPG files. |
| `network\` | `capture.pcapng` and FakeNet-NG's capture files. |
| `logs\` | `sysmon.evtx`, `procmon.pml` / `.csv`, `fakenet.log`, `autoruns_before/after.csv`, the run log, events, memory scan reports, script blocks. |
| `static\` | The static scan results. |
| `dropped_files.zip` | The dropped files, 7-Zip **AES-256**, password **`infected`**. Dropped files are never copied unzipped. |

**Then:** copy the whole report folder out of the VM (for example through a shared folder you turn on only for this),
then **restore the clean snapshot** before the next file.

---

## What the static scan does

| File type | Steps (each with a timeout from `config.yaml` → `timeouts`) |
|---|---|
| all files | MD5, SHA1, SHA256, size, entropy; files **padded** with empty data to look big; strings (the first 64 MB and the last 16 MB); URLs and IPs (invalid IPs and version numbers such as `FileVersion 1.0.0.1` are skipped); YARA-Forge rules; `evasion.yar` |
| exe, dll | digital signature (PowerShell `Get-AuthenticodeSignature`); pefile: 32/64-bit, sections with entropy, imports, exports (dll), overlay, packer signs; Detect It Easy; capa; FLOSS |
| msi, msix | signature (msi); Detect It Easy; 7-Zip lists and **extracts** the package into `static\extracted\` (cabinets inside an msi too) and scans every extracted file with YARA, strings and the evasion rules. Nothing extracted is run. |
| exe installers | the same, and the files inside: NSIS and self-extracting 7-Zip / zip / cab installers are unpacked like an msi, and so is an msi or 7z inside them. **Inno Setup** needs `innounp` or `innoextract` in `tools\` (optional); without it the report says that the files were not unpacked. |
| doc, docx, docm, xls, xlsx, xlsm, xlsb, ppt, pptx, pptm | oletools: VBA and Excel 4.0 macros, auto-run triggers (AutoOpen, Workbook_Open...), suspicious keywords, VBA stomping; remote templates and external objects; DDE; embedded files; slides that start a program |
| rtf | embedded files and objects, object types used by exploits (Equation Editor, OLE2Link), DDE, remote template |
| pdf | pdfid keyword counts (/JS, /OpenAction, /Launch, /EmbeddedFile...); LocalRun decodes Flate streams to read the JavaScript |
| lnk | LECmd and LocalRun's own parser: target, arguments, working folder, window state |
| bat, cmd, ps1, vbs, vbe, js, jse, wsf, hta, sh | script text; encoded commands (`-enc`, `FromBase64String`, long base64, encoded VBScript / JScript, decoded up to 2 levels); download commands; obfuscation |

Limits for packages and installers (`config.yaml` → `static_scan`): at most 2,000 files / 1 GB are unpacked and 500 files
are scanned. Above that LocalRun takes **programs and scripts first** and says how many files were left out.

### Large programs (why capa and FLOSS can take a long time)

capa and FLOSS **disassemble every function** of a program (with vivisect) before they analyze it. Their time grows
with the amount of **code**, not the file size: a 13 MB test program with 0.5 MB of code took about 4–5 minutes, and
an installer such as `ChromeSetup.exe` holds several MB of code and needs **an hour or more**. With the old fixed
600 s timeout, both tools were stopped, so the scan was Inconclusive.

Now:

- LocalRun measures the program's code size and raises the capa / FLOSS timeout to
  `base + 2 x seconds_per_mb x MB of code` (max 4 hours). `config.yaml` → `code_analysis` holds these numbers.
- If the estimate is longer than `ask_above_minutes` (15), it asks first:
  - **Full analysis** – complete results; wait for it (the step table shows the progress of time).
  - **Quick scan** – about a minute: capa is skipped, FLOSS reads static strings only. Capabilities and hidden
    strings can be missed, so the evasion check is **limited** (extra checkbox) and the verdict is never
    "No threats found".
- .NET programs are fast (capa and FLOSS do not disassemble them) and are never asked about.
- FLOSS is started with `-L`, so files over 16 MB are no longer refused.

### Run detections (rules\run_rules.yaml)

About 40 rules read what the run recorded: Sysmon events of Sample processes, Procmon (file writes, renames,
deletes, credential-file reads), PowerShell script blocks and FakeNet-NG's log. Examples: Run keys, Startup folder,
services, scheduled tasks, WMI subscriptions, IFEO, UAC bypass keys, Defender / firewall tampering, log clearing,
shadow copy deletion, mass renames, ransom notes, LSASS access, credential dumping commands, browser credential
reads, encoded PowerShell, download cradles, LOLBins, Office / PDF reader / script host children, raw disk access,
ADS, attack-tool pipes, AMSI bypass and more. Built-in checks add: a file the sample wrote and then started, injection
(event 8 / 10), PE-sieve / HollowsHunter findings, new autostart entries and Possibly linked processes.
Each rule is counted once.

**Installers:** "wrote and ran a file", "added a service" and the new autostart entry of that service get fewer points
(`signed_severity` in the rules file) only when the sample **and** that file have a valid signature from the same
publisher, the file is the same one Sysmon saw running (SHA256), and the sample did not change a certificate store. They
are still listed. Unsigned installers score as before. LocalRun is offline, so it cannot see whether a certificate was
revoked.

**Browser credentials:** only a successful read is Critical. Checking whether a browser profile exists is Low.

**Only Sample events (including Linked and Injected) add points**; Possibly linked and
Background never do (a HollowsHunter finding in a Background process is shown with no points).
The **final score** = static detections + run detections, at most 100.

### Scoring (rules\scoring.yaml)

Critical 60, High 30, Medium 15, Low 5, Info 0 points. Score = total, max 100, each rule counted once.
0–14 No threats found, 15–59 Suspicious, 60–100 Malicious. **Inconclusive** replaces "No threats found" when a step
failed or strong evasion was found. capa matches default to Info and YARA matches to Medium; change single rules under
`capa: overrides:` / `yara: overrides:`.

### Evasion check (rules\evasion.yaml and rules\yara\evasion.yar)

- Sources: capa anti-analysis namespaces (anti-vm and anti-emulation = strong, anti-debugging = weak; capa rules
  with "sandbox" or "virtual machine" in the name = strong), `evasion.yar` (each rule's `strength`), and the text
  indicators in `evasion.yaml` searched in FLOSS strings, macros, scripts, decoded commands, PDF JavaScript and
  shortcut arguments.
- **strong** → "Evasion detected", needs the checkbox. **weak** (for example `IsDebuggerPresent` alone) → warning only.
- **limited** → packed program (DIE packer, capa packer, UPX-style sections, high-entropy code, very few imports),
  VBA stomping, remote template, encrypted or undecodable PDF parts, obfuscated scripts, package problems.
- Evasion indicators are also detections: strong = Medium, weak = Info (`severity_by_strength`), MITRE T1497 and related.

### Editing the rules

All rule files are plain YAML. After editing, select the file again (or press **Scan again** on tab 2): the files are
read at every scan. A mistake (bad regex, unknown severity, duplicate id) stops the scan with a message naming the rule.
In YAML, put patterns that contain `:` or start with `[`, `{`, `*`, `&`, `!`, `%`, `@` or `` ` `` in quotes.

| File | What it holds |
|---|---|
| `rules\scoring.yaml` | points, colors, verdict thresholds, capa/YARA default severity and per-rule overrides |
| `rules\static_rules.yaml` | static detections (feature facts and text patterns) with severity and MITRE IDs |
| `rules\evasion.yaml` | evasion indicators (strong / weak), capa namespace mapping, long-sleep thresholds |
| `rules\yara\evasion.yar` | YARA evasion rules; `meta: strength = "strong"` or `"weak"` |

---

## Test checklist for installers, new file types and the new report (please report back)

Start each run from the clean snapshot.

1. **A signed installer** you trust (exe): "Runs a file it wrote itself" and "service" show fewer points and name the
   publisher. An unsigned installer still scores as before.
2. **An msi**: the Windows Installer service and its custom actions are *Linked*, and the files and Run keys it writes are
   in the Files and Registry tabs.
3. **A PDF or Office file**: tab 5 shows screenshots of it, the timeline and the ATT&CK table; `report.html` shows them too.
4. **An NSIS or 7-Zip installer**: the static scan lists the files inside.
5. **A zip with a password**: LocalRun lists the files and you pick one.

## Test checklist for phases 3 and 4 (please report back)

Start each test from the clean snapshot. Send me screenshots of tab 5 and, for problems, `run\run_log.txt`,
`data\logs\localrun.log` and the report folder.

1. **notepad.exe**, Simulated: the run log shows, in order, Autorunsc (before), Sysmon, Procmon, FakeNet-NG, tshark,
   ROOT resumed. Stop → Yes. Expected: tab 5 opens, verdict **No threats found** or a low score, the reminder dialog,
   and a report folder with `report.html`, `report.json`, `iocs.csv`, `logs\sysmon.evtx`, `logs\procmon.pml`,
   `network\capture.pcapng`.
2. **Watchdog**: during a run end `tshark.exe` (or `Procmon64.exe`) in Task Manager: INCOMPLETE with the tool name and
   time, and the verdict is never "No threats found".
3. Open `report.html` in a browser: everything readable, no script runs (the browser's console shows the CSP).

## Phase 2 test checklist (run part, still to confirm)

Start each test from the clean snapshot (one run per VM start). Send me a screenshot of tab 4 and, for problems,
`<working folder>\run\run_log.txt`, `run.json` and `data\logs\localrun.log`.

1. **notepad.exe** – copy `C:\Windows\System32\notepad.exe` to the Desktop, scan it, Run now, Simulated. Tab 4:
   ROOT `notepad.exe`, **Medium integrity**. Press Stop → "Kill ... notepad.exe?" → Yes. Expected: Run COMPLETE,
   "Network settings after FakeNet-NG match the saved ones".
2. **Run elevated** – repeat test 1 with *Run elevated* ticked: integrity **High**.
3. **Real internet** – choose it: the red warning and the third checkbox appear; FakeNet-NG is not started.
4. **Auto-stop** – set *Maximum run time* to 2 min: the 1-minute warning appears, then the run stops by itself.
5. **Watchdog** – during a Simulated run, end `fakenet.exe` in Task Manager: LocalRun alerts, kills the sample's
   processes and shows **INCOMPLETE: FakeNet-NG failed at ...**. Check the DNS warning, if any.
6. **Office** (if installed) – a docm with *Enable macros for this run*: `data\state\office_macro_backup.json`
   exists during the run and is gone after Stop, and the macro setting is back. Crash test: end LocalRun's
   `python.exe` in Task Manager during such a run, start LocalRun again: the startup checks offer to restore.
7. **One of each type you have**: dll (export list), msi, msix, pdf, lnk, vbs/js. Tell me what the tree shows.

## Phase 1B test checklist (done)

Run these on FLARE-VM and send me the results (a screenshot of tab 3 is enough; for problems also send
`<working folder>\static\static_scan.json` and `data\logs\localrun.log`).

1. **Update packages** (new: `pefile`), before cutting the network:
   ```
   cd C:\LocalRun
   .venv\Scripts\python -m pip install -r requirements.txt
   ```
2. **Clean program** – scan `C:\Windows\System32\notepad.exe`. Expected: signature Valid, no failed steps, only weak
   evasion warnings (debugger/timing APIs), verdict **No threats found**.
3. **Packed program** – scan any UPX-packed exe (for example pack a copy of a small tool with `upx.exe` from FLARE-VM).
   Expected: **Evasion check limited** + the "could not see inside" checkbox.
4. **Timeout / Retry** – set `capa: 5` under `timeouts:` and `seconds_per_mb: 0` under `code_analysis:` in
   `config.yaml`, scan a small exe: capa fails with "timed out", verdict Inconclusive, Run now disabled. Press
   **Retry in quick mode** (capa skipped, limited checkbox), or set Timeout x to 10 and **Retry failed steps**.
   Put `capa: 600` and `seconds_per_mb: 600` back afterwards.
4b. **ChromeSetup.exe again** – LocalRun should ask Full analysis / Quick scan and show the estimate. Try
   **Quick scan** first (about a minute). If you try **Full analysis**, send me the scan log: the real duration tells
   me the right `seconds_per_mb` for your VM.
5. **One of each type you have**: dll (exports listed), msi or msix (contents extracted and listed), docm/xlsm with
   macros, pdf, lnk (target and arguments from LECmd), bat/vbs/js.
6. **Exit** – asks for confirmation and closes.

### Things I could not verify without your FLARE-VM

These are built from documentation, but please confirm them, because each one changes how a check behaves:

| Item | What LocalRun assumes |
|---|---|
| FLARE-VM signals | Environment variables `VM_COMMON_DIR`, `TOOL_LIST_DIR`, `RAW_TOOLS_DIR` and Chocolatey `*.vm` packages exist (names in `config.yaml`). |
| Sysmon config marker | `Sysmon64.exe -c` prints rule values, so the marker `LocalRun-Config-Marker-v1` appears in its output. If not, LocalRun also accepts the config file path in that output. |
| HollowsHunter / PE-sieve | PE-sieve accepts `/pid <PID> /ofilter 2 /json /dir <folder>` and prints a JSON report with `scanned` → `modified` → `total`; HollowsHunter accepts `/ofilter 2 /json /dir <folder>` and prints a JSON summary with a `suspicious` list of `pid` / `name`. |
| Procmon | `/AcceptEula /Quiet /Minimized /BackingFile <pml>` starts capturing, `/WaitForIdle` waits until it is ready, `/Terminate` stops it, `/OpenLog <pml> /SaveAs <csv>` exports with the default columns (Time of Day, Process Name, PID, Operation, Path, Result, Detail). |
| Autorunsc | `autorunsc64 -accepteula -nobanner -a * -c -h` prints CSV (UTF-16) with `Entry Location`, `Entry`, `Image Path`, `Launch String`. |
| tshark | `tshark -D` lists `\Device\NPF_...` adapters; capture with `-i` per adapter `-w capture.pcapng`. |
| Sysmon export | `wevtutil epl <channel> <file> /q:"*[System[(EventRecordID>N) and (EventRecordID<=M)]]"`. |
| FakeNet-NG log | DNS lines `Received A request for domain 'x'` (the requesting process is matched when FakeNet-NG adds `from <name> (<pid>)`), HTTP request lines and `Host:` lines. |
| FakeNet-NG | `fakenet.exe -h` prints help and exits without starting redirection. |
| Detect It Easy | The console tool is `diec.exe`. |
| pdfid | Comes from `didier-stevens-suite.vm` (unverified). |
| YARA-Forge | The core package is a single `.yar` file; the release date comes from `VERSION.txt`. |
| capa / FLOSS / diec | `-j` prints JSON to stdout (verified with capa 9.3, FLOSS 3.1.1, diec 3.10 on Linux; please confirm with your Windows versions). |
| LECmd | `LECmd.exe -f <file> --csv <dir> --csvf lecmd.csv -q` writes a CSV with columns `LocalPath`, `Arguments`, `WorkingDirectory`, `IconLocation` (LocalRun's own .lnk parser fills any gap). |
| Signature | `Get-AuthenticodeSignature` works for exe, dll and msi (not used for msix). |
| 7-Zip | `7z x` opens msi, msix, zip, 7z, iso, NSIS and self-extracting files and the .cab files inside an msi. `7za.exe` alone cannot open msi, iso and NSIS. |
| innounp / innoextract | `innounp -x -b -d<folder> <setup.exe>` and `innoextract -s -d <folder> <setup.exe>` unpack without asking. |
| Unelevated launch | `CreateProcessWithTokenW` with the explorer.exe token works from an elevated LocalRun (needs the Secondary Logon service not Disabled). |
| Sysmon reader | Two ways: pywin32 `EvtQuery` / `EvtNext` / `EvtRender`, or `wevtutil qe`. Before every run LocalRun starts a marker process (`cmd /c rem LocalRun-Reader-Test-...`) and uses the first way that returns its Sysmon event (`sysmon: reader_modes` in `config.yaml`). The run log says which one. |
| FakeNet-NG | Options `--stop-flag`, `--log-file`, `--no-pause` (and `--config-file`), used only if `fakenet.exe -h` lists them. With its default config it listens on TCP 80 and UDP 53 (`fakenet: ready_tcp_ports / ready_udp_ports` in `config.yaml`). |
| Sysmon archive | Deleted files are in `C:\LocalRunArchive` with the SHA256 in the file name; LocalRun copies them with `robocopy /B` (the folder is SYSTEM-only). |
| Office macros | `HKCU\Software\Microsoft\Office\16.0\<Word, Excel or PowerPoint>\Security\VBAWarnings = 1` enables macros (Office 2016–2021 / 365). Change `office_macros:` in `config.yaml` for other versions. |

---

## Sysmon exclusions (with reasons)

The config (`sysmon\localrun-sysmon.xml`) logs events 1, 3, 5, 7, 8, 10, 11, 12–14, 15, 17–18, 19–21, 22, 23, 25 and 26.
These are **all** of its exclusions:

| Event | Excluded | Reason |
|---|---|---|
| 1, 8, 25 | nothing | Process creation, remote threads and process tampering are always logged. |
| 7 (image load) | DLLs under `C:\Windows\System32\` or `C:\Windows\SysWOW64\` that are **validly signed** by "Microsoft Windows", "Microsoft Corporation" or "Microsoft Windows Publisher" | Thousands of system DLL loads per second; allowed by the spec for event 7 only. Unsigned or non-Microsoft DLLs in those folders are still logged. |
| 10 (process access) | Source process is `csrss.exe`, `wininit.exe`, `smss.exe`, `lsass.exe` or `services.exe` (full System32 path) | These core processes open other processes constantly. Access **to** any process, including lsass, is always logged. |
| 11, 12–14, 23, 26 | Process is `SearchIndexer.exe`, `SearchProtocolHost.exe`, `SearchFilterHost.exe` or `CompatTelRunner.exe` (full System32 path) | Windows Search and telemetry write and delete large numbers of files and registry values in the background. |
| 17–18 (pipes) | Pipe named `\LocalRun-Config-Marker-v1` | Not noise: a marker LocalRun looks for in `sysmon -c` output to confirm its config is loaded. No real program uses it. |

There are no exclusions by file location: Temp, AppData, ProgramData, Downloads and Startup are always recorded.
Script hosts, rundll32, msiexec, svchost and WmiPrvSE are never excluded. LocalRun's own tools are not excluded in
Sysmon; they are filtered out later by the process ID LocalRun records when it starts them.

Other settings: `CheckRevocation` and `DnsLookup` are off (the VM is offline and these would create traffic).
Deleted files are kept in `C:\LocalRunArchive` (event 23). This folder can grow; restoring the snapshot clears it.
Events 2, 6, 9 and 24 are turned off. Events 27–29 (blocking) are not configured on purpose, because blocking would change the sample's behavior.

---

## Project layout

```
config\config.yaml        settings (timeouts, VM/FLARE-VM signals, document apps, Browse paths)
config\tools.yaml         required tools: file names, tools\ sub-folders, system search folders, install commands
localrun\checks\          STEP 1 startup checks (platform, tools, YARA, settings, network, fixes)
localrun\static_scan\     STEP 2 file type + copy; STEP 3 static scan (scanner, tool runners, pe/office/pdf/lnk/script readers, results view)
localrun\evasion\         STEP 3B evasion check engine
localrun\run\             STEP 4-6: launch plans, ROOT creation (de-elevated, suspended), Sysmon reader, process
                          tracking and links, FakeNet-NG, Office macro override, dropped files, the run session
localrun\monitors\        screenshots, Procmon, tshark, Autorunsc, PE-sieve / HollowsHunter, PowerShell 4104, FakeNet-NG log, Sysmon .evtx export
localrun\detection\       severity, scoring, the static and run rule engines, the final results, MITRE ATT&CK names (attack\)
localrun\report\          report folder: report.html (CSP, escaped), report.json, iocs.csv, logs, captures
localrun\gui\             PySide6 window (all slow work runs in worker threads)
localrun\util\            process runner with timeouts, registry wrapper, file name cleaning
rules\scoring.yaml        points, colors, verdict thresholds, capa/YARA severities
rules\static_rules.yaml   static scan detections
rules\run_rules.yaml      run detections (Sysmon, Procmon, script blocks, FakeNet-NG) and built-in checks
rules\evasion.yaml        evasion indicators (strong / weak)
rules\yara\evasion.yar    YARA evasion rules (strong / weak), checked at startup
rules\yara\forge\         put the YARA-Forge rule set here
tools\                    optional portable tools, used before system tools (see tools\README.txt)
sysmon\localrun-sysmon.xml  Sysmon config for this sandbox
tests\                    automatic tests (they start no sample): .venv\Scripts\python -m pytest
data\                     logs, temporary probe files, saved state (created at runtime)
report\                   one folder per run (created at runtime): copy it out of the VM
```

## Troubleshooting

| Problem | What to do |
|---|---|
| "LocalRun runs only on Windows" | You started it outside the VM. |
| "No known hypervisor found" | If this is a VM, add its Manufacturer/Model (shown in the message) to `vm_signatures` in `config.yaml`. |
| "FLARE-VM detected: Broken" | Click the item to see which signals are missing. Fix the names under `flarevm:` in `config.yaml` if your FLARE-VM uses others. |
| Defender is Broken | Turn off Tamper Protection, then Real-time protection, in Windows Security. |
| A tool is Missing but installed | Put it in LocalRun's `tools\` folder, use **Browse...** to select its .exe, or add its folder to `search:` in `tools.yaml`. |
| A tool from `tools\` is Broken | You probably copied only the .exe. Copy the whole release folder (DLLs, databases, configs). |
| A tool is Broken | Read the details box: it shows the exact command LocalRun ran and the tool's output. |
| LECmd is Broken | It needs the .NET runtime that its version targets. Reinstall `lecmd.vm`. |
| `pip install` fails for yara-python | Use Python 3.12 or 3.13 (64-bit), not 3.14. |
| A static scan step failed | Read the red box and the "Failed steps" table. "timed out": raise **Timeout x** and press **Retry failed steps**, or raise the value under `timeouts:` in `config.yaml`. Other errors show the tool's own output. |
| "The static scan could not run" | Usually a mistake in a file under `rules\`. The message names the rule. |
| Run: "CreateProcessWithTokenW failed ... 1058" | The Secondary Logon service is disabled: `sc.exe config seclogon start= demand`. Or tick *Run elevated*. |
| Run: "explorer.exe ... is not running" | Log in to the desktop normally (the sample runs as that user). |
| Run: "The run could not start" | The dialog now shows the full error (press **Show Details...**) and tab 4 shows the run log. For FakeNet-NG its own error lines are shown first (its ASCII banner is hidden). Send me `run\run_log.txt` and `run\fakenet\fakenet_console.txt`. |
| Run: "FakeNet-NG did not start listening" | Read the output shown. Start `fakenet.exe` once by hand to see its errors; check `ready_tcp_ports` / `ready_udp_ports` if you use your own FakeNet config. |
| Run: "Autorunsc baseline failed" | Run `autorunsc64.exe -accepteula -nobanner -a * -c -h` by hand. To run without it set `monitors: autorunsc: false`. |
| Run: "Procmon did not become ready" | Close every Procmon window, then try again. `Procmon64.exe` must be allowed to load its driver (Administrator). |
| Run: "tshark -D lists no Npcap adapters" | Reinstall Npcap with "Support loopback traffic" ticked. |
| Results: "The report could not be written" | The run files are still in `<working folder>\run\`. Check that the LocalRun folder is writable. |
| Run: "FakeNet-NG is already running" | Close the FakeNet-NG you started yourself: LocalRun starts and stops its own for each run. |
| Warning: DNS servers ... are now 127.0.0.1 | FakeNet-NG did not restore the DNS settings. Run the command shown, or restore the snapshot. |
| Run is INCOMPLETE: events lost | The Sysmon log rolled over. Raise its size (startup check "Sysmon event log size"), or keep runs shorter. |
| Run: ROOT "waiting for its Sysmon event" | Sysmon is slow or not logging event 1: check `Sysmon64.exe -c`. Every 15 s the run log says how many Sysmon events were read so far. |
| Run: "LocalRun cannot read new Sysmon events" | Neither reader saw the marker process. Open Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational and check that new events appear. The `Sysmon reader self-test FAILED` lines in the run log say why each reader failed. |
| INCOMPLETE: "ROOT process was not found ... more than 2 s apart" | Sysmon logged the ROOT with another start time. Send the run log; as a test raise `run: tracking: root_match_tolerance_seconds`. |
| capa / FLOSS timed out | They disassemble all program code; big programs take long (see "Large programs"). The scan log shows each step's time. Retry with a higher **Timeout x**, use **Retry in quick mode**, or raise `code_analysis: seconds_per_mb` in `config.yaml` if your VM is slower than the estimate. |
