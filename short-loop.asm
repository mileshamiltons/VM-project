section .data
    message db "Hello, world!", 10
    message_len equ $ - message

section .text
    global _start

_start:
    mov rbx, 5

print_loop:
    mov rax, 1          ; sys_write
    mov rdi, 1          ; stdout
    mov rsi, message
    mov rdx, message_len
    syscall

    dec rbx
    jnz print_loop

    mov rax, 60         ; sys_exit
    xor rdi, rdi
    syscall
