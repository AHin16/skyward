#include <asm/unistd.h>
#include <linux/reboot.h>

.text
.global _start
.type _start, %function
_start:
    // PID 1 enters here directly. No C runtime, mounts, or device drivers.
    mov x0, #-100
    adr x1, kmsg
    mov x2, #1
    mov x8, #__NR_openat
    svc #0
    tbnz x0, #63, console
    mov x19, x0
    adr x1, marker
    mov x2, #marker_end-marker
    mov x8, #__NR_write
    svc #0
    mov x0, x19
    mov x8, #__NR_close
    svc #0

console:
    mov x0, #1
    adr x1, marker
    mov x2, #marker_end-marker
    mov x8, #__NR_write
    svc #0

    ldr w0, =LINUX_REBOOT_MAGIC1
    ldr w1, =LINUX_REBOOT_MAGIC2
    ldr w2, =LINUX_REBOOT_CMD_RESTART2
    adr x3, bootloader
    mov x8, #__NR_reboot
    svc #0

    // Keep PID 1 alive if the reboot syscall returned.
wait:
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #__NR_ppoll
    svc #0
    b wait
.ltorg
.size _start, .-_start

kmsg:
    .asciz "/dev/kmsg"
bootloader:
    .asciz "bootloader"
marker:
    .ascii "<3>skyward erhai entry check: reached /init; requesting bootloader\n"
marker_end:

.section .note.GNU-stack,"",%progbits
