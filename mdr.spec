# MDR spec definitions
#
# Every spec entry names a 32-bit domain, which must be declared before it
# is used, either earlier in the same file or in a file loaded earlier:
#
# 	domain 0x12345678 mydomain
#
# 	# Domain:Code:Variant (DCV)  Label           Spec
# 	0x12345678:0x0001:0x0000     mydomain.login  s:user,b:token
# 	0x12345678:0x0002:0x0000     mydomain.ping   -
#
# Domains 0x00000000 through 0x0000000F are reserved for mdr itself.
#
# Domains with the high bit set, 0x80000000 and above, are reserved for
# private use. Numbers in that half are never assigned to distributed
# software, so a locally written program can take one without any risk of
# colliding with a domain that arrives later in a package. They carry no
# guarantee of uniqueness beyond the site that chose them, so anything
# meant to be distributed must allocate outside that half. To get a domain
# added to the public registry, contact <plalonde@overnet.ca> to get it
# added to this file and provide an email or URL as a reference.
#
# domain <domain> <label>
domain 0x00000000 mdr
domain 0x00000001 mdrd
domain 0x00000002 fileserve
domain 0x00000003 certes         # Ref.: https://www.overnet.ca/
domain 0x00000004 MDR_RESERVED_4
domain 0x00000005 MDR_RESERVED_5
domain 0x00000006 MDR_RESERVED_6
domain 0x00000007 MDR_RESERVED_7
domain 0x00000008 MDR_RESERVED_8
domain 0x00000009 MDR_RESERVED_9
domain 0x0000000A MDR_RESERVED_A
domain 0x0000000B MDR_RESERVED_B
domain 0x0000000C MDR_RESERVED_C
domain 0x0000000D MDR_RESERVED_D
domain 0x0000000E MDR_RESERVED_E
domain 0x0000000F MDR_RESERVED_F

# <Domain:Code:Variant> <Label> <Spec>
#
# MDR
0x00000000:0x0000:0x0000 mdr.null -
0x00000000:0x0001:0x0000 mdr.ping -
0x00000000:0x0001:0x0001 mdr.ping.pong -
0x00000000:0x0002:0x0000 mdr.ok -
0x00000000:0x0003:0x0000 mdr.error u32:code,s:msg
0x00000000:0x0004:0x0000 mdr.test.0 s:str
0x00000000:0x0004:0x0001 mdr.test.1 m:msg
0x00000000:0x0004:0x0002 mdr.test.2 b:bytes
0x00000000:0x0004:0x0003 mdr.test.3 au32,as
0x00000000:0x0004:0x0004 mdr.test.4 u64:u64,i8:i8,u16:u16,b:b,s:s,f32:f32,f64:f64,s:s2,au8:au8
0x00000000:0x0004:0x0006 mdr.test.6 [u8:u8,s:s],[i16:i16,au32:au32]
0x00000000:0x0004:0x0007 mdr.test.7 [u32,u64,i8,i32,i64,f32,f64,b,au8,ai16,af64,as]

# MDRD
0x00000001:0x0001:0x0000 mdrd.bein u64:id,i32:fd,b:peer_ip,u16:peer_port,b:peer_cert,m:msg
0x00000001:0x0002:0x0000 mdrd.beout u64:id,i32:fd,u32:flags,m:msg
0x00000001:0x0002:0x0001 mdrd.beout.empty u64:id,i32:fd,u32:flags
0x00000001:0x0003:0x0000 mdrd.beclose u64:id
0x00000001:0x0004:0x0000 mdrd.besesserr u64:id
0x00000001:0x0005:0x0000 mdrd.bebackoff u64:id
0x00000001:0x0006:0x0000 mdrd.beresume u64:id

# FILESERVE (for testing)
0x00000002:0x0001:0x0000 fileserve.get s:path
0x00000002:0x0002:0x0000 fileserve.get_ok u64:size
0x00000002:0x0003:0x0000 fileserve.put s:path,u64:size,u8:flags
0x00000002:0x0004:0x0000 fileserve.bytes b:bytes
