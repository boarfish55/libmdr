# domain <domain> <label>
domain 0x00000000 mdr
domain 0x00000001 mdrd
domain 0x00000002 fileserve
# 0x00000003 belongs to certes; see its certes.spec drop-in.
domain 0x00000004 mdr-reserved4
domain 0x00000005 mdr-reserved5
domain 0x00000006 mdr-reserved6
domain 0x00000007 mdr-reserved7
domain 0x00000008 mdr-reserved8
domain 0x00000009 mdr-reserved9
domain 0x0000000A mdr-reservedA
domain 0x0000000B mdr-reservedB
domain 0x0000000C mdr-reservedC
domain 0x0000000D mdr-reservedD
domain 0x0000000E mdr-reservedE
domain 0x0000000F mdr-reservedF

# Domain:Code:Variant Label Spec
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
0x00000001:0x0001:0x0000 mdrd.bein u64:id,i32:fd,b:peer_ip,u16:peer_port,m:msg,b:peer_cert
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
