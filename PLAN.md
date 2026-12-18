# IGMP kwritebuf Weaponization Plan

## Goal
Convert the IGMP UAF fixed-offset write gadget into a general `kwritebuf` compatible with `gPrimitives.kwritebuf`.

## CVE Doc Verification Findings

### CVE-2026-65350 (IGMP UAF) — Errors Found
1. **igi_v2q offset WRONG**: Doc says write targets at [igi+0x80/0x88/0x90]. These are
   NON-PAC offsets (lock=0x10). ARM64e (lock=0x40) igi_v2q is at **+0xB0**:
   ifq_head=+0xB0, ifq_tail=+0xB8, ifq_len=+0xC0.
   iPad-Air-M2-Research.md says +0xBC — also WRONG (doesn't match any layout).

2. **in_multi offsets are NON-PAC**: Doc table uses +0x58 for inm_igi, +0x50 for
   inm_in_nrele, +0x70 for inm_nrelecnt. ARM64e (PAC) offsets are +0x78, +0x74,
   +0x98 respectively — these are correct in info.h and igmp.h.

3. **igi_version self-contradiction**: Line 62 says igi+0x30 (non-PAC), line 68 says
   igi+0x60 (arm64e, verified). The corrected +0x60 value is correct.

4. **in_multi size 216 bytes**: This is the non-PAC size. ARM64e is larger (~280+ bytes)
   due to 0x38-byte lock vs 0x10-byte lock.

5. **igmp.h IGI_V2Q_OFFSET was 0xBC**: WRONG. Fixed to 0xB0.
6. **igmp.h IGI_RELINMLIST_OFFSET was 0x7C**: WRONG (that's igi_qri). Fixed to 0x88.
7. **igmp.h struct igmp_ifqueue**: WRONG layout (used uint64_t for int fields,
   included nonexistent ifq_ifp). Fixed to match XNU if_var.h.

### CVE-2026-112477 (IOSurface) — Mostly Correct
- Trigger mechanism: sel17/sel18 race was WRONG (sel17 is IOGPU, not IOSurface). Fixed to sel 40/37/39.
- Patch description (+0xf1 sticky flag) is plausible
- kwrite research (143+ paths dead) is consistent with code comments
- No offset errors found in doc

### Code Bugs Fixed
- `WRITE_GADGET_TARGET_*` comments said "relative to fake igi" but values are
  in_multi field offsets for flush_relq writes. Fixed comments.

## UAF Mechanism (Verified from XNU Source)

The actual vulnerability flow:
1. Leave group A → A placed on `igi_relinmhead` deferred release list
2. Join group B → B reclaims A's freed zone slot (same-zone, 8/8 reliable)
3. Timer fires → `igmp_flush_relq` follows stale igi_relinmhead pointer to A's
   address → now contains B → **frees B erroneously**
4. User socket still holds reference to B → **DANGLING POINTER TO B**
5. Spray to reclaim B's slot with controlled data
6. Write gadget fires through controlled inm_igi

The "seconds-wide timer window" = igmp_timeout fires every 1 second.

## Weaponization: kwritebuf via pipe buffer corruption

### Phase 1: Same-zone UAF → dangling pointer (existing code, working)
- [x] Join/leave triggers UAF
- [x] Same-zone reclaim confirmed 8/8

### Phase 2: Cross-zone reclaim for controlled data
- [ ] After B is freed, free ALL remaining in_multi on same pages
- [ ] Wait for zone_gc → pages returned to page allocator
- [ ] Allocate pipe buffers or mach_msg OOL at same page alignment
- [ ] Controlled data now at B's old address
- [ ] User socket's stale reference to B now accesses controlled data

### Phase 3: Redirect write gadget
- [ ] In controlled data, set inm_igi = target_addr - IGI_V2Q_IFQ_HEAD_OFFSET
- [ ] Set inm_ifp = real ifp address (from phase 1 kread)
- [ ] Set inm_timer = 1 (u16), inm_state = IGMP_REPORTING_MEMBER (u16)
- [ ] Set inm_addr = any valid multicast IP
- [ ] Timer fires → reads controlled inm_igi → IF_ENQUEUE writes mbuf to target

### Phase 4: Pipe buffer size corruption via redirected increment
- [ ] Create pipe pair, find pipe struct kaddr via proc walk + kread
- [ ] Point fake inm_igi so igi_v2q.ifq_len overlaps pipe_buffer.size
- [ ] Each timer tick increments pipe size by 1
- [ ] After enough ticks: pipe size > actual allocation → OOB write

### Phase 5: Arbitrary kwrite via corrupted pipe
- [ ] write(pipe_fd, data, len) writes past buffer boundary
- [ ] Spray target object adjacent to pipe buffer
- [ ] OOB write corrupts target's pointer fields
- [ ] Use corrupted pointer for arbitrary kwrite

### Struct offsets needed
```
struct pipe (XNU bsd/sys/pipe.h):
  pipe_buffer (struct pipebuf):
    +0x00: cnt (u_int, 4)
    +0x04: in (u_int, 4)
    +0x08: out (u_int, 4)
    +0x0C: size (u_int, 4) ← CORRUPTION TARGET
    +0x10: buffer (caddr_t, 8, PAC-signed)
  pipe_peer:  offset TBD (after selinfo, varies)
  pipe_state: offset TBD
```

## ⚠️ Hardware Verification Required
1. igi_v2q at +0xB0 vs doc's +0xBC — read both offsets after gadget fires
2. inm_timer field size: u_int (4 bytes) or u_short (2 bytes)?
3. Zone GC timing on A18 Pro — how long after mass free?
4. Cross-zone reclaim reliability with pipe buffers
5. pipe struct offsets on iOS 27.0.1 (PAC overhead on buffer field)

## Current step
- [x] CVE doc verification
- [x] Fixed igmp.h offsets (IGI_V2Q_OFFSET, IGI_RELINMLIST_OFFSET, struct igmp_ifqueue)
- [x] igmp_recover_v2q_mbuf() — reads mbuf from igi_v2q.ifq_head
- [x] igmp_find_pipe_kaddr() — proc walk → filedesc → fileglob → pipe
- [x] igmp_weaponize_kwrite() — zone GC crossover + OOL spray + pipe corruption
- [x] igmp_pipe_kwritebuf() — arbitrary kwrite via corrupted pipe OOB write
- [x] Wire gPrimitives.kwritebuf in igmp_weaponize_kwrite()
- [x] ios27_phystokv() — ptov_table walk for PA→VA translation
- [x] Wire gPrimitives.phystokv in exploit_init()
- [x] exploit_diagnostic() — safe read-only mode for hardware verification
- [x] Removed dead setup_fake_in_multi() (fixes -Wunused-function)
- [x] CI build on 27.0.1 — PASSING (runs 49955236636, 49957498604 both ✓)
- [x] Fixed duplicate UUIDs in pbxproj (framework build files collided with file refs)
- [x] Fixed mach_port_destroy deprecation warning → mach_port_deallocate
- [x] AVE2→IGMP bridge: verify igi_version after OOB, skip explicit downgrade if corrupted
- [x] iosurface_discover_ptov_table() scan fallback for when ksymbol unavailable
- [ ] Add igi_v2q sub-offsets to info.h (not strictly needed, using defines in igmp.h)
- [x] CI build 49962467853 PASSED — all changes compile with zero code warnings
- [x] install_name_tool script added to ios27 target (fixes @loader_path/libjailbreak.dylib)

## Device Hang: "Building Phys R/W Primitive" — Root Cause Analysis

### Problem
On iPad Air M2 (arm64e, SPTM, iOS 27.0.1), jailbreak hangs after exploit_init returns.

### Root Cause (3 issues found)
1. **No SPTM bypass module for iOS 27 on A14+**
   - `isPPLBypassRequired` returns YES (arm64e)
   - `DOExploit.isSupported` always returns YES (no plist range check!)
   - momentarius IS selected but fails: its switch(cpu_family) only handles A12/A13
   - momentarius_init returns -1 → "Failed to bypass PPL" error
   - iPad Air M2 (M2 chip) is not A12/A13, not handled

2. **buildPhysRWPrimitive requires SPTM-bypassed physwrite**
   - `physrw_pte_handoff` writes PTEs via physwrite64
   - On SPTM: kernel can't write page tables (stage-2 protected by SPTM at EL2)
   - Both PTE path and non-PTE path in buildPhysRWPrimitive need PTE writes
   - Without real SPTM bypass (like Titan's GPU DMA), PTE writes fail/panic

3. **libjailbreak_physrw_pte_init destroys working primitives**
   - Always sets kreadbuf=NULL, kwritebuf=NULL after PTE setup
   - Ignores physrw_pte_handoff return code (always returns 0)
   - If PTE setup fails, all primitives are broken from this point

### Fix Plan (3 files, minimal changes)
- [x] DOEnvironmentManager.m: skip PPL requirement on iOS 27+ (ios27 handles internally)
- [x] DOJailbreaker.m buildPhysRWPrimitive: skip when kreadbuf+kwritebuf+phystokv already set
- [x] ios27.m exploit_deinit: no-op (primitives depend on exploit state staying alive)
- [x] Verify full chain makes sense end-to-end

## Full Chain Verification (iPad Air M2 / iOS 27.0.1)

### Flow after fix (commit a8841cd):
1. `isPACBypassRequired` → NO (iOS >= 15.2) ✓
2. `isPPLBypassRequired` → NO (iOS >= 27.0) ✓ [NEW]
3. `selectedKernelExploit` → ios27 (priority 900, iPad14 in supported devices) ✓
4. `doExploitation`:
   - ios27 `exploit_init` runs all 4 phases
   - Phase 1: IOSurface UAF → kread + phystokv ✓
   - Phase 2: AVE2 OOB + IGMP UAF → kwrite ✓
   - Phase 3: Credential overwrite ✓
   - Phase 4: SPTM stub ✓
   - After return: jbinfo_initialize_boot_constants + translation_init + IOSurface_primitives_init ✓
   - PAC bypass: not required, skipped ✓
   - PPL bypass: not required, skipped ✓ [NEW]
5. `buildPhysRWPrimitive` → kreadbuf+kwritebuf+phystokv all set → skip PTE ✓ [NEW]
6. `cleanUpExploits` → ios27 deinit no-op → primitives stay alive ✓ [NEW]
7. `elevatePrivileges` → kwrite to proc/ucred (not SPTM protected) → root ✓
8. Unsandbox → mac_label_set via kwrite ✓
9. Bootstrap → continues

### Safety of the check:
- `gPrimitives.phystokv` is ONLY set by ios27 (grep confirms)
- kfd, multicast_bytecopy, etc. set kreadbuf+kwritebuf but NOT phystokv
- So the skip only triggers for ios27, not for existing exploits ✓

### Known limitations:
1. **kwrite range**: `igmp_pipe_kwritebuf` (igmp.c:527) is an OOB write from a corrupted pipe buffer.
   Can only write to addresses >= `pipe_buf_kva` (line 535). If proc/ucred KVA < pipe_buf_kva,
   `elevatePrivileges` kwrite32 calls return -1 silently. Needs hardware testing.
2. ~~**P_SUGID bug**~~ FIXED (commit 08a243f): `flag &= ~P_SUGID` now correct.
3. **phase3 proc_csflags_clear**: Wrong API for P_SUGID. P_SUGID is in proc.flag, not proc_ro.csflags.
   proc_csflags_update writes to SPTM-protected proc_ro. Phase3 failure is not fatal.
4. **Trust cache**: Needs SPTM-bypassed physwrite for PTE manipulation. Bootstrap may fail.
5. **Phase4 SPTM bypass**: stub/no-op. Full jailbreak on A14+ iOS 27 needs a real bypass module.

## CRITICAL: IOSurfaceKRead kread gadget is non-functional (commit 08a243f analysis)

### Problem
`iosurface_usecount_gadget_read` (IOSurfaceKRead.m:208) does NOT perform arbitrary kernel reads.
It just returns the IOSurface use count (a small integer like 1 or 2) every single time.

### Root cause (3 fundamental bugs)
1. **Selector 16 = `s_get_use_count`**: Returns the surface's retain count. NOT a pointer-following
   gadget. No matter what you spray, it reads from the same fixed offset in the IOSurface object.
   It cannot read from an arbitrary kernel address.

2. **Spray targets wrong zone**: `iosurface_uaf_spray_zone` creates 512 new IOSurface objects.
   These go into the IOSurface zone, but the UAF is on the IOSurfaceRootUserClient object
   (freed by IOServiceClose). Different zone, different allocation size. The spray never fills
   the freed slot.

3. **Connection is reopened after UAF**: After `IOServiceClose(g_iosurface_connect)`, the code
   opens a NEW connection. The new connection has its own user client object — NOT the freed one.
   IOConnectCallMethod on the new connection operates on the new user client, not the dangling one.
   There is no UAF exploitation happening.

4. **16-bit address encoding**: `((uint32_t)fake_ptr & 0xFFFF) | 0xFACE` only captures 16 bits
   of the target address. A 64-bit kernel address needs all 8 bytes.

### Impact
- `iosurface_uaf_kreadbuf` returns the surface use count (small int) for every read
- `iosurface_uaf_is_ready()` returns true (the UAF chain "completes" without error)
- `gPrimitives.kreadbuf` is set to a function that returns garbage
- All downstream reads (kernel slide, jbinfo_initialize_boot_constants, translation_init,
  elevatePrivileges) operate on garbage data
- No crash because kernel reads from valid-ish addresses don't panic
- Jailbreak silently fails: appears to complete but nothing actually changes

### What kfd's IOSurface kread actually does (for comparison)
kfd maps kernel pages to userspace via PUAF, then reads IOSurface objects directly from
userspace mappings. It's NOT an IOSurface vulnerability — IOSurface is just a container.
Our CVE-2026-112477 is a different class of bug (IOSurface-specific UAF).

### What a real IOSurface UAF kread needs
1. Use OOL Mach messages (not new IOSurface objects) to fill the freed UserClient zone slot
2. Keep the DANGLING mach port/connection — don't reopen
3. Encode the full 64-bit target address in the spray data at the right offset
4. Use a selector that follows a controlled pointer (not useCount which reads inline data)
5. Candidate: s_set_indexed_timestamp (sel 33) or s_get_value (sel 10) which may dereference
   pointers from the object's property dictionary

### FIX APPLIED (commit 267c5d8) — IOSurfaceKRead rewrite

All 4 root causes addressed:

1. **Connection kept alive**: Removed `IOServiceClose` from trigger. The race between
   sel17 and Lock/Unlock pressure threads runs on the SAME connection. Surface stays
   accessible for reads after corruption.

2. **OOL Mach message spray**: Replaced IOSurface object spray with OOL messages that
   place a controlled 64-bit pointer at offset 0xC0 (UseCountPtr). Full address encoding.

3. **Multiple race attempts**: 10 race attempts × 50 rapid sel17 calls each, with 4
   Lock/Unlock pressure threads. Logs useCount before and after each attempt.

4. **UseCountPtr gadget IS valid**: Confirmed by DarkSword.m — `iosurface_read32` does
   exactly `*(UseCountPtr + 0x14)` via selector 16. The gadget was always correct; the
   problem was not reaching the corrupted surface.

5. **Kread sanity check**: After wiring kreadbuf, reads MH_MAGIC from kernel base.
   If it's not `0x100000cfeedfacf`, clears gPrimitives.kreadbuf to prevent silent
   chain failure. All downstream phases see NULL kreadbuf and can bail cleanly.

### Additional fixes (commit 14be916, d6c919d)

6. **Pressure threads now race through SAME UserClient**: Previous code used
   `IOSurfaceLock/Unlock` via the framework API, which creates a SEPARATE IOKit
   connection. The sel17 async call and Lock/Unlock were racing on DIFFERENT
   UserClient objects — the race could never trigger the UAF. Fixed to use
   `IOConnectCallMethod` with selectors 2/3 directly on `g_iosurface_connect`.

7. **Added kptr extraction via lookup (selector 4)**: CVE doc says "Extract kptr
   at +0x098 within CopyAllValues" but the code never tried to read back stale
   object data after the race. Now calls selector 4 (lookup_surface) after the
   race and checks offset +0x098 for kernel pointers. Includes hex dump of the
   surrounding 0x80–0xD0 region for diagnostics.

8. **Removed surface mismatch**: The init created a surface via fast path (selector 6)
   then created a SECOND surface via `IOSurfaceCreate` for the pressure thread's
   Mach port. The pressure threads were Lock/Unlocking the wrong surface.
   Simplified to fast-path only.

9. **IOConnectCallAsyncMethod arg count fix**: Was passing 12 args, needs 13
   (missing referenceCnt parameter).

10. **Renamed ios27.m local iosurface_discover_ptov_table → ios27_discover_ptov_table**:
    Avoided static-follows-non-static conflict with the extern declaration in
    IOSurfaceKRead.h.

### Device Run Results (run.txt, build before e0f7e7b)
1. **Surface creation FAILS**: `create_surface failed: 0xe00002c2` (kIOReturnBadArgument)
   - Fast path selector 6 rejects the IOSurfaceFastCreateArgs struct on iOS 27
   - Both 0x4000 and 0x100 alloc sizes rejected
   - Root cause: iOS 27 likely changed the external method table or struct format
2. **All 10 race attempts fail**: useCount=0xdead02c2 — `0xDEAD` prefix means
   get_use_count also returns kIOReturnBadArgument (surface_id=0, no surface exists)
3. **Lookup (selector 4) fails**: same 0xe00002c2 — no valid surface to look up
4. **OOL spray works**: 1024 messages sent (target=0xfffffe0007004000)
5. **g_uaf_ready set to true despite failure** → kreadbuf wired to broken function
6. **Log stops after "gPrimitives.kreadbuf + phystokv wired"** — kread returns garbage,
   discover_kernel_slide stalls or silently fails

### Fixes Applied (commits 9ee6c2f, 4beac58)
11. **IOSurfaceCreate framework API fallback**: When fast path (sel 6) fails,
    use IOSurfaceCreate() with CFDictionary (plist-serialized). Framework API
    is maintained by Apple and survives ABI changes between iOS versions.
12. **Guard iosurface_uaf_trigger**: Now returns -1 when surface_id==0, preventing
    10 useless race attempts and the false `g_uaf_ready = true`.
13. **Phase 3 removed**: Was using proc_csflags_clear (writes to proc_ro.csflags)
    for P_SUGID which is in proc.flag. The real credential overwrite is in
    DOJailbreaker.m elevatePrivileges.
14. **All logging via os_log**: 105 printf calls in ios27.m and 75 in igmp.c
    converted to ios27_log/igmp_log/diag_log macros (printf + os_log_error).

### Fixes Applied (commit TBD — sel 40 + IOCFSerialize + shared events)
15. **Selector 17 → 40**: sel 17 doesn't exist for IOSurface (it's IOGPU). The only
    async IOSurface selector is 40 (add_shared_event_notification_port). Verified from
    weightBufs/IOSurface.c:113.
16. **Selectors 2/3 → 37/39**: Lock/Unlock (sel 2/3) not verified in any codebase exploit.
    Replaced with signal_shared_event (sel 37) + notify_shared_event (sel 39) which
    contend on the same shared event machinery as sel 40.
17. **IOCFSerialize for sel 0**: NSPropertyListSerialization sends XML plist; IOKit kernel
    expects IOCFSerialize binary format (kOSSerializeBinarySignature = 0x000000D3).
    Declared IOCFSerialize in IOSurfaceKRead.h (from kfd/IOSurface_shared.h:87).
18. **Shared event setup**: Create shared event (sel 36) before race. Race threads use
    this shared event ID for signal/notify contention.
19. **Proper async parameters**: sel 40 needs wake_port with receive+send rights and
    8 reference values (from weightBufs/IOSurface.c:113 signature).
20. **Enhanced logging**: All non-zero qwords in lookup output dumped, broader kernel
    pointer detection patterns (0xFFFFFE, 0xFFFFFF, 0xFFFFF0 >> 36).

### What to watch in next device run
- Surface creation: "create_serialized: surface_id=0x..." (sel 0 + IOCFSerialize)
  or "Framework surface created (id=0x...)" (last resort)
- Shared event: "Shared event created: 0x..." (sel 36 succeeded)
- Race: "After race: useCount = 0x..." — 10 attempts logged
- Lookup: "lookup hex dump (non-zero qwords):" — full scan of output
- Kptr: "KPTR LEAK from lookup: 0xFFFFFE..." or "possible kptr at +0x..."
- Sanity: `kread64(kernel_base) = 0x100000cfeedfacf` means kread works
- If sel 36 fails: "create_shared_event (sel 36) failed: 0x..." — may need REA verification
