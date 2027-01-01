/*
 * Experimental Xiaomi 12 (cupid) raw-FD relocation shim.
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 * Entry contract: AArch64 EL1 or EL2, MMU and D-cache disabled, and all
 * source data already clean to the point of coherency. This follows the
 * ARM64 Linux Image handoff used by the Android bootloader. The header
 * describes this entire shim plus its appended 4 MiB FD.
 *
 * The shim writes only [0xA7000000, 0xA7400000). These stock-derived FD
 * addresses and the bootloader's actual load placement remain untested
 * on hardware. No stack or boot-services calls are used.
 */

.section .text, "ax", %progbits
.balign 16
.global _shim_start
.global _payload
.type _shim_start, %function

_shim_start:
.Limage_start:
  b     .Lentry
  nop
  .quad 0                              /* ARM64 Image text_offset */
  .quad (_payload - _shim_start) + 0x400000 /* Entire Image size */
  .quad 0xA                            /* LE, 4 KiB pages, any placement */
  .quad 0
  .quad 0
  .quad 0
  .ascii "ARM\x64"                    /* ARM64 Image magic */
  .long 0

.Lentry:
  msr   daifset, #0xF
  isb

  /* Refuse an unexpected exception level or active MMU/data cache. */
  mrs   x12, CurrentEL
  cmp   x12, #4
  b.eq  .Lel1
  cmp   x12, #8
  b.ne  .Lhalt
  mrs   x13, sctlr_el2
  b     .Lcheck_control
.Lel1:
  mrs   x13, sctlr_el1
.Lcheck_control:
  tbnz  x13, #0, .Lhalt                 /* SCTLR.M */
  tbnz  x13, #2, .Lhalt                 /* SCTLR.C */

  /* MOV immediates avoid literal pools after the _payload label. */
  mov   x0, #0xA7000000                 /* Fixed FD destination */
  mov   x1, #0x400000                   /* Exact FD length, multiple of 16 */
  adr   x2, .Lpayload                   /* Appended FD source */
  adr   x9, .Limage_start
  add   x6, x0, x1                     /* Destination exclusive end */

  /* Never overwrite currently executing shim instructions/header. */
  cmp   x0, x2
  b.hs  .Lcheck_alignment              /* Destination starts after shim */
  cmp   x6, x9
  b.hi  .Lhalt                         /* Ranges overlap */

.Lcheck_alignment:
  tst   x2, #0xF
  b.ne  .Lhalt
  cmp   x0, x2
  b.eq  .Lcopied
  mov   x5, x0

  /* memmove: copy backward only when destination overlaps above source. */
  cmp   x0, x2
  b.lo  .Lforward
  adds  x7, x2, x1
  b.cs  .Lhalt
  cmp   x0, x7
  b.hs  .Lforward
  mov   x2, x7
  add   x5, x5, x1
.Lbackward:
  ldp   x3, x4, [x2, #-16]!
  stp   x3, x4, [x5, #-16]!
  subs  x1, x1, #16
  b.ne  .Lbackward
  b     .Lcopied

.Lforward:
  ldp   x3, x4, [x2], #16
  stp   x3, x4, [x5], #16
  subs  x1, x1, #16
  b.ne  .Lforward

.Lcopied:
  /* D-cache was disabled and its input data must already have been clean. */
  dsb   sy
  ic    iallu
  dsb   sy
  isb
  br    x0                             /* Enter the FD's SEC branch */

.Lhalt:
  wfi
  b     .Lhalt

/* No pools, relocations, or other bytes may follow this label in the shim. */
.balign 16
_payload:
.Lpayload:
.size _shim_start, _payload - _shim_start
