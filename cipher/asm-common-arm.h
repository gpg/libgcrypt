/* asm-common-arm.h  -  Common macros for 32-bit ARM assembly
 *
 * Copyright (C) 2026 Jussi Kivilinna <jussi.kivilinna@iki.fi>
 *
 * This file is part of Libgcrypt.
 *
 * Libgcrypt is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as
 * published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * Libgcrypt is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this program; if not, see <http://www.gnu.org/licenses/>.
 */

#ifndef GCRY_ASM_COMMON_ARM_H
#define GCRY_ASM_COMMON_ARM_H

#include <config.h>

#ifdef HAVE_GCC_ASM_CFI_DIRECTIVES
/* CFI directives to emit DWARF stack unwinding information. ARM EABI does
 * not use .eh_frame, so emit only .debug_frame for debuggers. */
.cfi_sections .debug_frame

# define CFI_STARTPROC()            .cfi_startproc
# define CFI_ENDPROC()              .cfi_endproc
# define CFI_REMEMBER_STATE()       .cfi_remember_state
# define CFI_RESTORE_STATE()        .cfi_restore_state
# define CFI_ADJUST_CFA_OFFSET(off) .cfi_adjust_cfa_offset off
# define CFI_REL_OFFSET(reg,off)    .cfi_rel_offset reg, off
# define CFI_DEF_CFA(reg,off)       .cfi_def_cfa reg, off
# define CFI_DEF_CFA_REGISTER(reg)  .cfi_def_cfa_register reg
# define CFI_RESTORE(reg)           .cfi_restore reg

/* CFA expressions are used for pointing CFA and registers to
 * SP relative offsets. */
# define DW_REGNO_SP 13

/* Fixed length encoding used for integers for now. */
# define DW_SLEB128_7BIT(value) \
	0x00|((value) & 0x7f)
# define DW_SLEB128_28BIT(value) \
	0x80|((value)&0x7f), \
	0x80|(((value)>>7)&0x7f), \
	0x80|(((value)>>14)&0x7f), \
	0x00|(((value)>>21)&0x7f)

# define CFI_CFA_ON_STACK(sp_offs,cfa_depth) \
	.cfi_escape \
	  0x0f, /* DW_CFA_def_cfa_expression */ \
	    DW_SLEB128_7BIT(11), /* length */ \
	  0x7d, /* DW_OP_breg13, sp + constant */ \
	    DW_SLEB128_28BIT(sp_offs), \
	  0x06, /* DW_OP_deref */ \
	  0x23, /* DW_OP_plus_constu */ \
	    DW_SLEB128_28BIT(cfa_depth)

# define CFI_REG_ON_STACK(regno,sp_offs) \
	.cfi_escape \
	  0x10, /* DW_CFA_expression */ \
	    DW_SLEB128_7BIT(regno), \
	    DW_SLEB128_7BIT(5), /* length */ \
	  0x7d, /* DW_OP_breg13, sp + constant */ \
	    DW_SLEB128_28BIT(sp_offs)

#else
# define CFI_STARTPROC()
# define CFI_ENDPROC()
# define CFI_REMEMBER_STATE()
# define CFI_RESTORE_STATE()
# define CFI_ADJUST_CFA_OFFSET(off)
# define CFI_REL_OFFSET(reg,off)
# define CFI_DEF_CFA(reg,off)
# define CFI_DEF_CFA_REGISTER(reg)
# define CFI_RESTORE(reg)

# define CFI_CFA_ON_STACK(sp_offs,cfa_depth)
# define CFI_REG_ON_STACK(regno,sp_offs)
#endif

#define CFI_NARGS_(a1,a2,a3,a4,a5,a6,a7,a8,a9,a10,n,...) n
#define CFI_NARGS(...) CFI_NARGS_(__VA_ARGS__,10,9,8,7,6,5,4,3,2,1,0)
#define CFI_CAT_(a,b) a##b
#define CFI_CAT(a,b) CFI_CAT_(a,b)

#define CFI_REL_OFFSETS_1(o,r) CFI_REL_OFFSET(r, o)
#define CFI_REL_OFFSETS_2(o,r,...) \
	CFI_REL_OFFSET(r, o); CFI_REL_OFFSETS_1(o+4,__VA_ARGS__)
#define CFI_REL_OFFSETS_3(o,r,...) \
	CFI_REL_OFFSET(r, o); CFI_REL_OFFSETS_2(o+4,__VA_ARGS__)
#define CFI_REL_OFFSETS_4(o,r,...) \
	CFI_REL_OFFSET(r, o); CFI_REL_OFFSETS_3(o+4,__VA_ARGS__)
#define CFI_REL_OFFSETS_5(o,r,...) \
	CFI_REL_OFFSET(r, o); CFI_REL_OFFSETS_4(o+4,__VA_ARGS__)
#define CFI_REL_OFFSETS_6(o,r,...) \
	CFI_REL_OFFSET(r, o); CFI_REL_OFFSETS_5(o+4,__VA_ARGS__)
#define CFI_REL_OFFSETS_7(o,r,...) \
	CFI_REL_OFFSET(r, o); CFI_REL_OFFSETS_6(o+4,__VA_ARGS__)
#define CFI_REL_OFFSETS_8(o,r,...) \
	CFI_REL_OFFSET(r, o); CFI_REL_OFFSETS_7(o+4,__VA_ARGS__)
#define CFI_REL_OFFSETS_9(o,r,...) \
	CFI_REL_OFFSET(r, o); CFI_REL_OFFSETS_8(o+4,__VA_ARGS__)
#define CFI_REL_OFFSETS_10(o,r,...) \
	CFI_REL_OFFSET(r, o); CFI_REL_OFFSETS_9(o+4,__VA_ARGS__)

#define CFI_RESTORES_1(r) CFI_RESTORE(r)
#define CFI_RESTORES_2(r,...) CFI_RESTORE(r); CFI_RESTORES_1(__VA_ARGS__)
#define CFI_RESTORES_3(r,...) CFI_RESTORE(r); CFI_RESTORES_2(__VA_ARGS__)
#define CFI_RESTORES_4(r,...) CFI_RESTORE(r); CFI_RESTORES_3(__VA_ARGS__)
#define CFI_RESTORES_5(r,...) CFI_RESTORE(r); CFI_RESTORES_4(__VA_ARGS__)
#define CFI_RESTORES_6(r,...) CFI_RESTORE(r); CFI_RESTORES_5(__VA_ARGS__)
#define CFI_RESTORES_7(r,...) CFI_RESTORE(r); CFI_RESTORES_6(__VA_ARGS__)
#define CFI_RESTORES_8(r,...) CFI_RESTORE(r); CFI_RESTORES_7(__VA_ARGS__)
#define CFI_RESTORES_9(r,...) CFI_RESTORE(r); CFI_RESTORES_8(__VA_ARGS__)
#define CFI_RESTORES_10(r,...) CFI_RESTORE(r); CFI_RESTORES_9(__VA_ARGS__)

/* CFI for 'push {...}' and 'pop {...}' of 1 to 10 core registers. Registers
 * must be listed individually and in ascending order. */
#define CFI_PUSH_REGS(...) \
	CFI_ADJUST_CFA_OFFSET(4 * CFI_NARGS(__VA_ARGS__)); \
	CFI_CAT(CFI_REL_OFFSETS_,CFI_NARGS(__VA_ARGS__))(0,__VA_ARGS__)
#define CFI_POP_REGS(...) \
	CFI_ADJUST_CFA_OFFSET(-4 * CFI_NARGS(__VA_ARGS__)); \
	CFI_CAT(CFI_RESTORES_,CFI_NARGS(__VA_ARGS__))(__VA_ARGS__)

/* CFI for 'vpush {d8-d15}' and 'vpop {d8-d15}'. */
#define CFI_VPUSH_D8_D15() \
	CFI_ADJUST_CFA_OFFSET(64); \
	CFI_REL_OFFSET(d8, 0); CFI_REL_OFFSET(d9, 8); \
	CFI_REL_OFFSET(d10, 16); CFI_REL_OFFSET(d11, 24); \
	CFI_REL_OFFSET(d12, 32); CFI_REL_OFFSET(d13, 40); \
	CFI_REL_OFFSET(d14, 48); CFI_REL_OFFSET(d15, 56)
#define CFI_VPOP_D8_D15() \
	CFI_ADJUST_CFA_OFFSET(-64); \
	CFI_RESTORE(d8); CFI_RESTORE(d9); \
	CFI_RESTORE(d10); CFI_RESTORE(d11); \
	CFI_RESTORE(d12); CFI_RESTORE(d13); \
	CFI_RESTORE(d14); CFI_RESTORE(d15)

#endif /* GCRY_ASM_COMMON_ARM_H */
