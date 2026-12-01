cmake_minimum_required(VERSION 3.20)

project (vmtrace CXX ASM_NASM)

set(CMAKE_CXX_STANDARD 14)

# NASM on EOS defaults to 16/32-bit object output. The sample assembly
# program uses x86-64 instructions, so explicitly request 64-bit ELF.
set(CMAKE_ASM_NASM_OBJECT_FORMAT elf64)

set(CMAKE_ASM_NASM_LINK_EXECUTABLE "ld <CMAKE_ASM_NASM_LINK_FLAGS> <LINK_FLAGS> <OBJECTS> -o <TARGET> <LINK_LIBRARIES>")

add_executable(vmtrace main.cpp)
add_executable(short-loop short-loop.asm)
