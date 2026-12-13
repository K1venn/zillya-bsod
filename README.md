# Zef.sys NULL Pointer Dereference

| Field | Value |
|---|---|
| Vendor | Zillya! Internet Security |
| Product | Zillya Antivirus 3.1.13.0 |
| Filename | Zef.sys, Zillya Engine Filter |
| Driver version | 1.0.0.7 |
| SHA256 | `13c987d0381b7c035a52edd7c1fec4dd2f8f4ac63d9ec2d7e6c0b91884cf7606` |
| Device | `\\.\EvFilterTest` |
| Vulnerable IOCTL | 0x9C402414, METHOD_BUFFERED, FILE_ANY_ACCESS |
| Vulnerable function | Zef.sys+0x2690, FUN_140002690 |
| Tested OS | Windows 10/11 x64 |
| Vulnerability class | NULL pointer dereference, CWE-476 |
| Impact | Denial of service / BSOD |

![BSOD demo](demo.gif)

## Description

Zef.sys is a filesystem minifilter driver shipped with Zillya Antivirus. It creates a control device at `\\.\EvFilterTest` that any user-mode process can open and send IOCTLs to.

IOCTL 0x9C402414 accepts a serialized array of UNICODE_STRING structures. The body deserializer at FUN_140002690 / RVA 0x2690 reads a count field from the input, allocates `count * 16` bytes via ExAllocatePoolWithTag, does not check the return value, and immediately enters a loop that writes through the pointer.

Sending count = 0x10000000, or 256 million, requests a 4 GB allocation that fails. The function stores NULL and writes to NULL + 0x08, causing an immediate BSOD.

## Root cause

### Step 1: User opens the device

Any user-mode process calls CreateFile on \\.\EvFilterTest and gets a handle to the device.

### Step 2: User sends IOCTL 0x9C402414

The process calls DeviceIoControl with control code 0x9C402414. The input buffer is METHOD_BUFFERED, the I/O Manager copies user data into Irp->AssociatedIrp.SystemBuffer.

The dispatch function routes to FUN_1400025a0, which delegates parsing to a vtable chain:

```
dispatch_ioctl
  FUN_1400025a0, context parser
    vtable[2] at PTR_FUN_1400082c0 -> FUN_140001DBC, header parser
    vtable[2] at PTR_FUN_140008210 -> FUN_140002690, body deserializer <- BUG HERE
```

### Step 3: Deserializer reads count from input

FUN_140002690 receives the input buffer after the 4-byte header and reads the first 4 bytes as count:

```
140002711:  41 8B 07        mov eax, [r15]          ; eax = *(uint32_t*)input = count
140002724:  89 47 10        mov [rdi+0x10], eax     ; object->count = count
```

With our PoC input, count = 0x10000000 = 268,435,456.

### Step 4: Allocation of count * 16 bytes

The function computes the array size and calls ExAllocatePoolWithTag:

```
140002727:  48 C1 E1 04     shl rcx, 4              ; rcx = count * 16 = 0x100000000, 4 GB
14000272B:  E8 20 35 00 00  call FUN_140005c50      ; ExAllocatePoolWithTag NonPagedPool, 4GB, 'Zill'
```

0x10000000 * 16 = 0x100000000 = 4,294,967,296 bytes, 4 GB. The kernel cannot satisfy this allocation. ExAllocatePoolWithTag returns NULL.

### Step 5: NULL stored without check

The return value, NULL, is stored directly into the object with no NULL check:

```
140002739:  48 89 47 08     mov [rdi+0x08], rax     ; object->array = NULL, rax = 0
```

The function then checks if count > 0:

```
14000273D:  44 39 77 10     cmp [rdi+0x10], r14d    ; count vs 0
140002741:  0F 86 B2 00 00 00  jbe 0x1400027F9      ; skip loop if count == 0
```

Since count = 0x10000000, non-zero, execution enters the parse loop.

### Step 6: Write through NULL pointer, BSOD

The first loop iteration initializes the array entry at index 0:

```
140002747:  33 D2           xor edx, edx            ; edx = 0
14000274F:  4A 89 54 F1 08  mov [rcx+r14*8+8], rdx  ; *(NULL + 0*8 + 8) = 0
```

This writes to virtual address 0x0000000000000008. On Windows x64, the first 64 KB of address space is always unmapped as a NULL guard page. The write triggers a page fault in kernel mode:

```
Bugcheck:    SYSTEM_SERVICE_EXCEPTION 0x3B
Parameter 1: 0xC0000005, STATUS_ACCESS_VIOLATION
Parameter 2: Zef.sys+0x274F
Parameter 3: trap frame
Parameter 4: 0x0000000000000000
```

## Input format

The PoC sends a minimal 32-byte buffer to IOCTL 0x9C402414:

```
Offset  Size  Value         Purpose
0x00    4     0x00000000    Header value, parsed by header vtable
0x04    4     0x10000000    Count = 268,435,456 entries
0x08    2     0x0004        Dummy MaximumLength, never reached
0x0A    2     0x0004        Dummy Length, never reached
0x0C    4     0x41414141    Dummy data, never reached
0x10    16    0x00...       Padding
```

Only the first 8 bytes matter. The count at offset 4 triggers the failed allocation. The remaining bytes exist to meet the IOCTL's minimum InputBufferLength check, 4 bytes for the header + 4 bytes for the count.

## Proof of concept

See `zef_bsod.c`.

```
cl /W4 zef_bsod.c /Fe:zef_bsod.exe
zef_bsod.exe
```

## Why this happens

The root cause is a missing NULL check after a kernel pool allocation:

```c
ptr = ExAllocatePoolWithTag(type, size, tag);
// missing: if (ptr == NULL) return STATUS_INSUFFICIENT_RESOURCES;
ptr->field = value;  // BSOD if ptr is NULL
```

Microsoft's documentation for ExAllocatePoolWithTag states that it returns NULL when the request cannot be satisfied. The fix is a single line:

```c
void *array = ExAllocatePoolWithTag(NonPagedPool, count * 16, 'Zill');
if (array == NULL) {
    return STATUS_INSUFFICIENT_RESOURCES;
}
```

## Impact

Any user-mode process can crash the entire system instantly with one DeviceIoControl call and 32 bytes of input.

## Timeline

| Date | Event |
|------|-------|
| 2026-12-11 | Vulnerability discovered |
| 2026-12-12 | CVE requested |

## Disclaimer

This research is for authorized security testing and educational purposes only. Use only on systems you own or have explicit authorization to test. Running this PoC will crash the target system.
