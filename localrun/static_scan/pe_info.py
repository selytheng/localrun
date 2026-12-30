"""PE details with pefile: architecture, sections, imports, exports, packing
signs. Reads the file only; pure Python."""

from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass, field

from localrun.static_scan.textutil import shannon_entropy

MACHINES = {0x14C: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0xAA64: "ARM64", 0x1C4: "ARM"}
BITS = {0x14C: 32, 0x8664: 64, 0xAA64: 64, 0x1C4: 32}

# Section names left by common packers and protectors.
PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".aspack": "ASPack", ".adata": "ASPack",
    ".petite": "Petite", ".nsp0": "NsPack", ".nsp1": "NsPack", ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".themida": "Themida", ".winlice": "WinLicense", ".vmp0": "VMProtect", ".vmp1": "VMProtect",
    ".vmp2": "VMProtect", ".enigma1": "Enigma", ".enigma2": "Enigma", ".packed": "generic packer",
    ".perplex": "Perplex", "pebundle": "PEBundle", ".yp": "Y0da", ".rlpack": "RLPack", "pec2": "PECompact",
    "pec2to": "PECompact", ".ccg": "CCG", "kkrunchy": "kkrunchy", ".spack": "Simple Pack",
}
HIGH_ENTROPY = 7.2


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    entropy: float
    executable: bool
    writable: bool


@dataclass
class PEInfo:
    machine: str
    bits: int
    is_dll: bool
    is_dotnet: bool
    subsystem: str
    timestamp: str
    entry_point: int
    entry_section: str
    imphash: str
    sections: list[Section] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)
    exports: list[dict] = field(default_factory=list)
    has_signature_data: bool = False
    has_tls_callbacks: bool = False
    overlay_size: int = 0
    warnings: list[str] = field(default_factory=list)

    @property
    def import_count(self) -> int:
        return sum(len(v) for v in self.imports.values())

    def to_dict(self) -> dict:
        d = asdict(self)
        d["import_count"] = self.import_count
        return d


def analyze_pe(path) -> PEInfo:
    import pefile  # type: ignore

    pe = pefile.PE(str(path), fast_load=True)
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
        ])
        fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        machine = fh.Machine
        try:
            ts = dt.datetime.fromtimestamp(fh.TimeDateStamp, tz=dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OverflowError, OSError, ValueError):
            ts = f"invalid (0x{fh.TimeDateStamp:08X})"
        sections = []
        entry = oh.AddressOfEntryPoint
        entry_section = ""
        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
            data = s.get_data()
            sec = Section(name, s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData,
                          round(shannon_entropy(data), 3),
                          bool(s.Characteristics & 0x20000000), bool(s.Characteristics & 0x80000000))
            sections.append(sec)
            if s.VirtualAddress <= entry < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
                entry_section = name

        imports: dict[str, list[str]] = {}
        for imp in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = imp.dll.decode("latin-1", "replace") if imp.dll else "?"
            names = []
            for f in imp.imports:
                names.append(f.name.decode("latin-1", "replace") if f.name else f"ordinal {f.ordinal}")
            imports.setdefault(dll, []).extend(names)

        exports = []
        exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        if exp is not None:
            for sym in exp.symbols:
                exports.append({"name": sym.name.decode("latin-1", "replace") if sym.name else "",
                                "ordinal": sym.ordinal,
                                "forwarder": sym.forwarder.decode("latin-1", "replace") if sym.forwarder else ""})

        dirs = oh.DATA_DIRECTORY
        sec_dir = dirs[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        com_dir = dirs[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
        tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        overlay_start = pe.get_overlay_data_start_offset()
        overlay = 0
        if overlay_start is not None:
            overlay = max(0, len(pe.__data__) - overlay_start)
            if sec_dir.VirtualAddress and sec_dir.VirtualAddress >= overlay_start:
                overlay = max(0, overlay - sec_dir.Size)  # the signature itself is not "extra" data
        try:
            imphash = pe.get_imphash() or ""
        except Exception:  # noqa: BLE001
            imphash = ""
        return PEInfo(
            machine=MACHINES.get(machine, f"0x{machine:04X}"), bits=BITS.get(machine, 0),
            is_dll=bool(fh.Characteristics & 0x2000), is_dotnet=bool(com_dir.VirtualAddress and com_dir.Size),
            subsystem=pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, str(oh.Subsystem)), timestamp=ts,
            entry_point=entry, entry_section=entry_section, imphash=imphash, sections=sections,
            imports=imports, exports=exports, has_signature_data=bool(sec_dir.VirtualAddress and sec_dir.Size),
            has_tls_callbacks=bool(tls and getattr(tls.struct, "AddressOfCallBacks", 0)),
            overlay_size=overlay, warnings=list(pe.get_warnings())[:20])
    finally:
        pe.close()


def packing_signs(info: PEInfo) -> list[str]:
    """Reasons to believe the PE is packed (static analysis cannot see the
    real code). Each reason is a short sentence."""
    reasons = []
    for s in info.sections:
        packer = PACKER_SECTIONS.get(s.name.lower())
        if packer:
            reasons.append(f"Section '{s.name}' is typical of {packer}.")
    hi = [s for s in info.sections if s.executable and s.entropy >= HIGH_ENTROPY]
    for s in hi:
        reasons.append(f"Executable section '{s.name}' has very high entropy ({s.entropy}).")
    if info.entry_section and not any(s.name == info.entry_section and s.executable for s in info.sections):
        reasons.append(f"Entry point is in a non-executable section '{info.entry_section}'.")
    funcs = {f for names in info.imports.values() for f in names}
    if not info.is_dotnet and info.import_count < 10 and {"LoadLibraryA", "GetProcAddress"} & funcs:
        reasons.append(f"Only {info.import_count} imports, resolved at run time (LoadLibrary/GetProcAddress).")
    if any(s.raw_size == 0 and s.virtual_size > 0x10000 and s.executable for s in info.sections):
        reasons.append("An executable section is empty on disk but large in memory (unpacked at run time).")
    return reasons


def code_size(path) -> tuple[int, bool]:
    """(bytes of executable code, is .NET). capa and FLOSS disassemble all
    code with vivisect, so their run time grows with this number."""
    import pefile  # type: ignore

    pe = pefile.PE(str(path), fast_load=True)
    try:
        com = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
        is_dotnet = bool(com.VirtualAddress and com.Size)
        code = sum(s.SizeOfRawData for s in pe.sections if s.Characteristics & 0x20000000)
        if code == 0:  # packed or odd files: count every section
            code = sum(s.SizeOfRawData for s in pe.sections)
        return code, is_dotnet
    finally:
        pe.close()
