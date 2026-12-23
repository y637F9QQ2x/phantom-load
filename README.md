# phantom-load

Architecture-mismatch SEC_IMAGE code execution.  Runs x64 shellcode
from MEM_IMAGE memory without any VirtualProtect call, so no
PROTECTVM_LOCAL ETW-TI event is logged.

## Primitive

Writes a minimal ARM64 PE32+ stub containing x64 shellcode in .text
to a temp file, then loads it via `NtCreateSection(SEC_IMAGE,
PAGE_READONLY)`.  The kernel:

1. Accepts the ARM64 binary on the x64 host (architecture mismatch
   is informational, not fatal)
2. Creates a MEM_IMAGE section and applies PE section characteristics
   to individual pages
3. Grants PAGE_EXECUTE_READ to .text automatically from the
   CNT_CODE | MEM_EXECUTE | MEM_READ section characteristics

`NtMapViewOfSection` returns `STATUS_IMAGE_MACHINE_TYPE_MISMATCH`
(0x4000000E) which is an informational success (NT_SUCCESS = TRUE).
The mapped memory type is MEM_IMAGE (0x1000000), appearing as
legitimate file-backed image memory in forensic tools.

## Undocumented behaviors exploited

- ARM64 PE32+ passes `NtCreateSection(SEC_IMAGE)` validation on x64
  hosts despite architecture mismatch
- A SEC_IMAGE view takes its page protections from the PE section
  characteristics, not from the PAGE_READONLY value passed as
  SectionPageProtection.  This is not a CI bypass: the unsigned image
  maps only because no signing requirement is in force (it reads
  signing level 0, Unchecked), and PAGE_READONLY does not disable CI
- Kernel applies .text section characteristics to grant
  PAGE_EXECUTE_READ without VirtualProtect
- `PsCallImageNotifyRoutines` does not call callbacks registered via
  the original `PsSetLoadImageNotifyRoutine`, or via the `Ex` variant
  without the PS_IMAGE_NOTIFY_CONFLICTING_ARCHITECTURE flag, for an
  architecture-mismatched image; only callbacks registered with that
  flag are called
- Works identically as standard user (no elevation required)

## Usage

```
phantom-load <mode:int> <shellcode:binary>
```

**Arguments:**

| # | Type | Description |
|---|------|-------------|
| 1 | int | Mode (reserved, pass 0) |
| 2 | binary | x64 shellcode (must be return-safe) |

**Output on success:** `ok 0x<base_address> <shellcode_size>`

The BOF handles temp file creation, SEC_IMAGE loading, execution, and
cleanup internally.  The temp file is deleted after execution.

**Loader invocation:**

```
COFFLoader64.exe go phantom_load.x64.o <packed_hex_args>
cli4bofs exec phantom_load.x64.o i:0 file:/path/to/shellcode.bin
```

**cli4bofs note:** cli4bofs packs `file:` arguments as indirect
pointers rather than inline Beacon wire-format binary data.  When
`file:` is the sole argument, cli4bofs crashes due to a buffer sizing
bug.  The `i:0` prefix works around this.  Functional shellcode
execution is validated via COFFLoader; cli4bofs validates COFF
loading and argument parsing (loader quirk per cross-validation rule).

## Telemetry profile

### ETW-TI kernel events generated

| Event | Trigger | Notes |
|-------|---------|-------|
| None | NtCreateSection(SEC_IMAGE) | ETW-TI has no section-creation event |
| None | NtMapViewOfSection (self) | Local mapping, not cross-process |
| None | Execution | No thread creation, no VirtualProtect |

### ETW events (non-TI)

| Event | Trigger |
|-------|---------|
| ImageLoad (EventID 5) | NtMapViewOfSection with SEC_IMAGE -- fires with full filename |

### Minifilter IRPs generated

| IRP | Trigger |
|-----|---------|
| IRP_MJ_CREATE | NtCreateFile (temp PE creation + reopen) |
| IRP_MJ_WRITE | NtWriteFile (PE header + shellcode) |
| IRP_MJ_CLEANUP | Handle close |
| IRP_MJ_CREATE | NtDeleteFile (temp file deletion) |

### Kernel callbacks triggered

| Callback | Notes |
|----------|-------|
| PsCallImageNotifyRoutines | Runs for the SEC_IMAGE mapping.  Only callbacks registered with the PS_IMAGE_NOTIFY_CONFLICTING_ARCHITECTURE flag are called for the ARM64 mismatch |
| ObRegisterCallbacks | Not triggered (no cross-process handle opens) |

### Handle access masks used

| Handle | Access mask | Purpose |
|--------|-------------|---------|
| File (write) | GENERIC_WRITE \| SYNCHRONIZE | Temp PE creation |
| File (read) | FILE_READ_DATA \| FILE_EXECUTE \| SYNCHRONIZE | SEC_IMAGE section creation |
| Section | SECTION_MAP_READ \| SECTION_MAP_EXECUTE | Image mapping |

### User-mode hook evasion

All NT API calls go through indirect syscalls (Hell's Hall SSN
resolution + syscall;ret gadget in ntdll).  Return-address spoofing
applied to 1-10 arg syscalls; NtCreateFile (11 args) uses unspoofed
indirect syscall.

### Events NOT generated

- ALLOCVM_REMOTE (no cross-process allocation)
- WRITEVM_REMOTE (no cross-process write)
- PROTECTVM_LOCAL (no VirtualProtect -- key advantage)
- SetContextThread (no thread context manipulation)
- QueueApcThread (no APC injection)
- CreateThread (no thread creation)

## Build

```
make            # phantom_load.x64.o
make test       # phantom_load.exe (standalone test harness)
make verify     # check for CRT helpers, DFR symbols, sensitive strings
make clean
```

## Validation environment

Windows 11, Build 29716, HVCI enabled (audit mode), VBS enabled, CI
enabled + TESTSIGN.  Tested under both an Administrator account and a
standard user account with identical results.

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
