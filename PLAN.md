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
- Trigger mechanism (sel17/sel18 race) matches XNU source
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
- [ ] DOEnvironmentManager.m: skip PPL requirement on iOS 27+ (ios27 handles internally)
- [ ] DOJailbreaker.m buildPhysRWPrimitive: skip when kreadbuf+kwritebuf+phystokv already set
- [ ] DOJailbreaker.m cleanUpExploits: skip kernel exploit cleanup when no PTE physrw
- [ ] ios27.m exploit_deinit: no-op (primitives depend on exploit state staying alive)
- [ ] Verify full chain makes sense end-to-end
