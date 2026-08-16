# Synthetic message shapes for the mdr fuzz harnesses.
#
# Loaded alongside the shipped mdr.spec by fuzz_register_specs(), which
# resolves each entry below through mdr_get_spec(). The DCVs must stay in
# sync with the FUZZ_DCV_* macros in fuzz_specs.h.
#
# These live under the mdr test code (0x00000000:0x0004) at variants well
# clear of the mdr.test.N entries in mdr.spec, so redeclaring the domain
# here is an identical redeclaration and not a collision.

domain 0x00000000 mdr

# Domain:Code:Variant Label Spec

# Every scalar width, plus a string and a byte blob.
0x00000000:0x0004:0x0010 mdr.test.scalars u8,u16,u32,u64,i8,i16,i32,i64,f32,f64,s,b

# Every array kind, including the nested-message array (am).
0x00000000:0x0004:0x0011 mdr.test.arrays au8,au16,au32,au64,ai8,ai16,ai32,ai64,af32,af64,as,am

# A single nested message.
0x00000000:0x0004:0x0012 mdr.test.mdr m

# Two repeated sequences, mirroring mdr.test.6.
0x00000000:0x0004:0x0013 mdr.test.rseq [u8,s],[i16,au32]

# A wide repeated sequence exercising every packable element type inside an
# rseq, mirroring mdr.test.7. This is the densest path through the "nochk"
# row walkers.
0x00000000:0x0004:0x0014 mdr.test.rseq.wide [u32,u64,i8,i32,i64,f32,f64,b,au8,ai16,af64,as]
