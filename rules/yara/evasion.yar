/*
  LocalRun starter evasion rules (STEP 3B).

  meta.strength:
    strong = clear sign the sample checks for a VM / sandbox / analysis tool.
             Run now then needs an extra checkbox.
    weak   = common in normal programs too. Shown as a warning only.

  These rules look at raw file bytes. Packed files hide their strings, so
  "no match" does NOT mean "no evasion". Edit freely; LocalRun checks that this
  file compiles at startup.
*/

rule LocalRun_Evasion_VM_Registry_Artifacts
{
    meta:
        description = "References registry keys that only exist in VirtualBox / VMware guests"
        strength = "strong"
        mitre = "T1497.001"
    strings:
        $vbox1 = "HARDWARE\\ACPI\\DSDT\\VBOX__" ascii wide nocase
        $vbox2 = "HARDWARE\\ACPI\\FADT\\VBOX__" ascii wide nocase
        $vbox3 = "HARDWARE\\ACPI\\RSDT\\VBOX__" ascii wide nocase
        $vbox4 = "SOFTWARE\\Oracle\\VirtualBox Guest Additions" ascii wide nocase
        $vbox5 = "SYSTEM\\CurrentControlSet\\Services\\VBoxGuest" ascii wide nocase
        $vbox6 = "SYSTEM\\CurrentControlSet\\Services\\VBoxSF" ascii wide nocase
        $vmw1 = "SOFTWARE\\VMware, Inc.\\VMware Tools" ascii wide nocase
        $vmw2 = "SYSTEM\\CurrentControlSet\\Services\\vmhgfs" ascii wide nocase
        $vmw3 = "SYSTEM\\CurrentControlSet\\Services\\vmmouse" ascii wide nocase
    condition:
        any of them
}

rule LocalRun_Evasion_VM_Process_Names
{
    meta:
        description = "Lists two or more VM guest tool process names"
        strength = "strong"
        mitre = "T1497.001"
    strings:
        $p1 = "vmtoolsd.exe" ascii wide nocase
        $p2 = "vmwaretray.exe" ascii wide nocase
        $p3 = "vmwareuser.exe" ascii wide nocase
        $p4 = "vboxservice.exe" ascii wide nocase
        $p5 = "vboxtray.exe" ascii wide nocase
        $p6 = "vmsrvc.exe" ascii wide nocase
        $p7 = "vmusrvc.exe" ascii wide nocase
        $p8 = "xenservice.exe" ascii wide nocase
        $p9 = "qemu-ga.exe" ascii wide nocase
        $p10 = "prl_tools.exe" ascii wide nocase
    condition:
        2 of them
}

rule LocalRun_Evasion_Analysis_Tool_Names
{
    meta:
        description = "Lists three or more analysis tool process names (tool hunting)"
        strength = "strong"
        mitre = "T1497.001, T1518.001"
    strings:
        $t1 = "procmon.exe" ascii wide nocase
        $t2 = "procmon64.exe" ascii wide nocase
        $t3 = "procexp.exe" ascii wide nocase
        $t4 = "wireshark.exe" ascii wide nocase
        $t5 = "x64dbg.exe" ascii wide nocase
        $t6 = "x32dbg.exe" ascii wide nocase
        $t7 = "ollydbg.exe" ascii wide nocase
        $t8 = "ida64.exe" ascii wide nocase
        $t9 = "idaq.exe" ascii wide nocase
        $t10 = "processhacker.exe" ascii wide nocase
        $t11 = "fiddler.exe" ascii wide nocase
        $t12 = "tcpview.exe" ascii wide nocase
        $t13 = "pestudio.exe" ascii wide nocase
        $t14 = "fakenet.exe" ascii wide nocase
        $t15 = "immunitydebugger.exe" ascii wide nocase
        $t16 = "dumpcap.exe" ascii wide nocase
        $t17 = "sysmon64.exe" ascii wide nocase
    condition:
        3 of them
}

rule LocalRun_Evasion_Sandbox_DLLs
{
    meta:
        description = "Checks for two or more DLLs injected by sandboxes"
        strength = "strong"
        mitre = "T1497.001"
    strings:
        $d1 = "SbieDll.dll" ascii wide nocase
        $d2 = "cuckoomon.dll" ascii wide nocase
        $d3 = "cmdvrt32.dll" ascii wide nocase
        $d4 = "cmdvrt64.dll" ascii wide nocase
        $d5 = "api_log.dll" ascii wide nocase
        $d6 = "dir_watch.dll" ascii wide nocase
        $d7 = "snxhk.dll" ascii wide nocase
        $d8 = "SxIn.dll" ascii wide nocase
        $d9 = "avghookx.dll" ascii wide nocase
        $d10 = "avghooka.dll" ascii wide nocase
    condition:
        2 of them
}

rule LocalRun_Evasion_CPUID_Hypervisor_Vendor
{
    meta:
        description = "Contains a CPUID hypervisor vendor string (compares CPU vendor to known hypervisors)"
        strength = "strong"
        mitre = "T1497.001"
    strings:
        $h1 = "VMwareVMware" ascii wide
        $h2 = "KVMKVMKVM" ascii wide
        $h3 = "XenVMMXenVMM" ascii wide
        $h4 = "VBoxVBoxVBox" ascii wide
        $h5 = "TCGTCGTCGTCG" ascii wide
        $h6 = " lrpepyh vr" ascii wide
        $h7 = "prl hyperv  " ascii wide
    condition:
        any of them
}

rule LocalRun_Evasion_VM_MAC_Prefixes
{
    meta:
        description = "Contains two or more VM network card MAC prefixes"
        strength = "strong"
        mitre = "T1497.001"
    strings:
        $m1 = "00:0C:29" ascii wide nocase
        $m2 = "00:50:56" ascii wide nocase
        $m3 = "00:05:69" ascii wide nocase
        $m4 = "00:1C:14" ascii wide nocase
        $m5 = "08:00:27" ascii wide nocase
        $m6 = "00-0C-29" ascii wide nocase
        $m7 = "00-50-56" ascii wide nocase
        $m8 = "08-00-27" ascii wide nocase
        $m9 = "00:16:3E" ascii wide nocase
        $m10 = "00:1C:42" ascii wide nocase
    condition:
        2 of them
}

rule LocalRun_Evasion_WMI_Model_With_VM_Name
{
    meta:
        description = "Queries hardware through WMI and compares with VM product names"
        strength = "strong"
        mitre = "T1497.001, T1047"
    strings:
        $w1 = "Win32_ComputerSystem" ascii wide nocase
        $w2 = "Win32_BIOS" ascii wide nocase
        $w3 = "Win32_DiskDrive" ascii wide nocase
        $w4 = "Win32_BaseBoard" ascii wide nocase
        $w5 = "Win32_VideoController" ascii wide nocase
        $v1 = "VMware" ascii wide nocase
        $v2 = "VirtualBox" ascii wide nocase
        $v3 = "VBOX" ascii wide
        $v4 = "QEMU" ascii wide nocase
        $v5 = "Virtual Machine" ascii wide nocase
        $v6 = "Hyper-V" ascii wide nocase
    condition:
        any of ($w*) and any of ($v*)
}

rule LocalRun_Evasion_WMI_Hardware_Query
{
    meta:
        description = "Queries hardware details through WMI (also done by inventory software)"
        strength = "weak"
        mitre = "T1082"
    strings:
        $w1 = "Win32_PortConnector" ascii wide nocase
        $w2 = "MSAcpi_ThermalZoneTemperature" ascii wide nocase
        $w3 = "Win32_CacheMemory" ascii wide nocase
        $w4 = "Win32_Fan" ascii wide nocase
        $w5 = "Win32_ComputerSystem" ascii wide nocase
        $w6 = "Win32_BIOS" ascii wide nocase
    condition:
        any of them
}

rule LocalRun_Evasion_Debugger_Check_APIs
{
    meta:
        description = "Imports or names debugger-detection APIs (very common in normal programs)"
        strength = "weak"
        mitre = "T1622"
    strings:
        $a1 = "IsDebuggerPresent" ascii wide
        $a2 = "CheckRemoteDebuggerPresent" ascii wide
        $a3 = "NtQueryInformationProcess" ascii wide
        $a4 = "OutputDebugStringA" ascii wide
    condition:
        any of them
}

rule LocalRun_Test_Evasion_Marker
{
    meta:
        description = "Marker used by LocalRun's harmless evasion test file"
        strength = "strong"
        mitre = "T1497"
    strings:
        $m = "LOCALRUN-EVASION-TEST-STRONG" ascii wide
    condition:
        $m
}
