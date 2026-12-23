/*
 * The floating-point exceptions of user mode (M8, docs/compat/ghost-recon.md):
 * a program that unmasks them, as Delphi's runtime does, gets each one as a
 * STATUS_FLOAT_* exception that __except catches, instead of ending with
 * STATUS_ACCESS_VIOLATION.
 *
 * The x87 raises an unmasked exception at the next x87 instruction (here an
 * FWAIT): the exception's address is the instruction that computed. QEMU's
 * TCG does not give that one to FXSAVE, and the kernel then gives the FWAIT's.
 * A masked exception raises nothing. TCG may not raise the x87's stack faults
 * nor the SSE exceptions: the program then says so, and only checks their
 * codes where the processor raises them.
 *
 * Built like s1seh.c (xtask/src/native.rs: clang, seh3.c); ends with 0x5154
 * if every check holds (ntoskrnl::userland::run_boot_programs).
 */

typedef long NTSTATUS;
typedef void *HANDLE;

#define NtCurrentProcess() ((HANDLE)-1)
#define EXCEPTION_EXECUTE_HANDLER 1

#define STATUS_FLOAT_DIVIDE_BY_ZERO 0xC000008EUL
#define STATUS_FLOAT_INEXACT_RESULT 0xC000008FUL
#define STATUS_FLOAT_INVALID_OPERATION 0xC0000090UL
#define STATUS_FLOAT_OVERFLOW 0xC0000091UL
#define STATUS_FLOAT_STACK_CHECK 0xC0000092UL
#define STATUS_FLOAT_UNDERFLOW 0xC0000093UL
#define STATUS_FLOAT_MULTIPLE_TRAPS 0xC00002B5UL

/* What the kernel expects if every check holds, and otherwise. */
#define EXIT_STATUS ((NTSTATUS)0x5154)
#define EXIT_FAILURE ((NTSTATUS)0x0BAD)

/* The x87's control word with every exception masked, then its masks. */
#define MASKED 0x027F
#define INVALID 0x01
#define ZERO_DIVIDE 0x04
#define OVERFLOW 0x08
#define UNDERFLOW 0x10
#define PRECISION 0x20

__declspec(dllimport) unsigned long __cdecl DbgPrint(const char *format, ...);
__declspec(dllimport) NTSTATUS __stdcall NtTerminateProcess(HANDLE process, NTSTATUS status);

/* The start of EXCEPTION_RECORD, and EXCEPTION_POINTERS. */
typedef struct {
    unsigned long code;
    unsigned long flags;
    void *record;
    unsigned long address;
    unsigned long parameters_count;
    unsigned long parameters[15];
} RECORD;

typedef struct {
    RECORD *record;
    void *context;
} POINTERS;

/* The instruction that computes, and the one where the processor may raise
 * its exception. */
static volatile unsigned long computes_at, waits_at;
static volatile unsigned short control_word;

/* The largest and the smallest normal 80-bit numbers; the smallest has a last
 * bit that half of it loses, so that its underflow is inexact too. */
static const unsigned char largest[10] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x7F};
static const unsigned char smallest[10] = {0x01, 0, 0, 0, 0, 0, 0, 0x80, 0x01, 0};
static const float one = 1.0f, half = 0.5f, three = 3.0f;
static const float zero = 0.0f;

/* Loads `operands`, computes with `instruction`, then waits. */
#define X87(name, operands, instruction)                                                           \
    __attribute__((noinline)) static void name(void)                                               \
    {                                                                                              \
        __asm__ volatile("fninit\n\t"                                                              \
                         "fldcw %[cw]\n\t" operands "movl $1f, %[computes]\n\t"                    \
                         "movl $2f, %[waits]\n"                                                    \
                         "1:\t" instruction "\n"                                                   \
                         "2:\tfwait\n\t"                                                           \
                         "fninit"                                                                  \
                         : [computes] "=m"(computes_at), [waits] "=m"(waits_at)                    \
                         : [cw] "m"(control_word), [largest] "m"(largest),                         \
                           [smallest] "m"(smallest), [one] "m"(one), [half] "m"(half),             \
                           [three] "m"(three), [zero] "m"(zero)                                    \
                         : "st", "st(1)", "st(2)", "st(3)", "st(4)", "st(5)", "st(6)", "st(7)",    \
                           "memory");                                                              \
    }

X87(one_by_zero, "flds %[one]\n\t", "fdivs %[zero]")
X87(zero_by_zero, "flds %[zero]\n\t", "fdivs %[zero]")
X87(twice_the_largest, "fldt %[largest]\n\t", "fadd %%st(0), %%st(0)")
X87(half_the_smallest, "fldt %[smallest]\n\t", "fmuls %[half]")
X87(one_by_three, "flds %[one]\n\t", "fdivs %[three]")
X87(pop_an_empty_stack, "", "fstp %%st(0)")

/* 1/0 in SSE, the division by zero unmasked in MXCSR. */
__attribute__((noinline)) static void sse_one_by_zero(void)
{
    static const unsigned int unmasked = 0x1D80;
    __asm__ volatile("ldmxcsr %[mxcsr]\n\t"
                     "movss %[one], %%xmm0\n\t"
                     "movl $1f, %[computes]\n\t"
                     "movl $1f, %[waits]\n"
                     "1:\tdivss %[zero], %%xmm0"
                     : [computes] "=m"(computes_at), [waits] "=m"(waits_at)
                     : [mxcsr] "m"(unmasked), [one] "m"(one), [zero] "m"(zero)
                     : "xmm0", "memory");
}

/* The exception that the last run caught; `code` 0 without one. */
static volatile unsigned long code, address, parameters_count, parameter;

static int keep(const POINTERS *pointers)
{
    code = pointers->record->code;
    address = pointers->record->address;
    parameters_count = pointers->record->parameters_count;
    parameter = pointers->record->parameters[0];
    return EXCEPTION_EXECUTE_HANDLER;
}

/* Runs `compute` with the x87 exceptions `unmasked`; the state is clean
 * afterwards, whatever it raised. */
__attribute__((noinline)) static void run(void (*compute)(void), unsigned short unmasked)
{
    static const unsigned int masked = 0x1F80;
    code = 0;
    control_word = MASKED & ~unmasked;
    __try {
        compute();
    } __except (keep((const POINTERS *)_exception_info())) {
        /* Neither waits: the exception is still pending here. */
        __asm__ volatile("fninit\n\tldmxcsr %0" : : "m"(masked));
        return;
    }
    __asm__ volatile("ldmxcsr %0" : : "m"(masked));
}

/* The run raised `expected` (0: nothing), where it should. */
static int check(const char *what, unsigned long expected, unsigned long count, int may_not_raise)
{
    if (code == 0 && may_not_raise) {
        DbgPrint("[s1] float: %s: not raised by this processor\n", what);
        return 1;
    }
    int ok = code == expected;
    if (expected != 0)
        ok = ok && (address == computes_at || address == waits_at) && parameters_count == count && parameter == 0;
    DbgPrint("[s1] float: %s: code %08lX at %s, %s\n", what, code,
             code == 0                  ? "no address"
             : address == computes_at ? "the instruction that computed"
             : address == waits_at    ? "the FWAIT"
                                      : "another address",
             ok ? "ok" : "FAILED");
    return ok;
}

void __stdcall NtProcessStartup(void *peb)
{
    (void)peb;
    int ok = 1;
    run(one_by_zero, 0);
    ok &= check("1/0 masked", 0, 0, 0);
    run(one_by_zero, ZERO_DIVIDE);
    ok &= check("1/0", STATUS_FLOAT_DIVIDE_BY_ZERO, 1, 0);
    run(zero_by_zero, INVALID);
    ok &= check("0/0", STATUS_FLOAT_INVALID_OPERATION, 1, 0);
    run(twice_the_largest, OVERFLOW);
    ok &= check("overflow", STATUS_FLOAT_OVERFLOW, 1, 0);
    run(half_the_smallest, UNDERFLOW);
    ok &= check("underflow", STATUS_FLOAT_UNDERFLOW, 1, 0);
    run(one_by_three, PRECISION);
    ok &= check("1/3", STATUS_FLOAT_INEXACT_RESULT, 1, 0);
    run(pop_an_empty_stack, INVALID);
    ok &= check("empty stack", STATUS_FLOAT_STACK_CHECK, 2, 1);
    run(sse_one_by_zero, 0);
    ok &= check("SSE 1/0", STATUS_FLOAT_MULTIPLE_TRAPS, 1, 1);
    /* The state is usable again: a masked computation raises nothing. */
    run(one_by_three, 0);
    ok &= check("1/3 masked", 0, 0, 0);
    DbgPrint("[s1] float: %s\n", ok ? "every exception is the right one" : "FAILED");
    NtTerminateProcess(NtCurrentProcess(), ok ? EXIT_STATUS : EXIT_FAILURE);
}
