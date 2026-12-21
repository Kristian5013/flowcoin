# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of what lies under every module, for mutate.py: the
processor features and cpu_wipe() in cpu.c and cpu.h, and bytes.h."""

import re

import mutate

# The emulated processors have other registers to clear than this one, and
# other features to detect.
STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.NEHALEM, mutate.SKYLAKE_X]
SUITES = "cpu"
C = mutate.Region("cpu.c")
H = mutate.Region("cpu.h")


def add(name, change, stages=STAGES, equivalent=None):
    mutate.add(name, "cpu.c", change, stages, SUITES, equivalent)


# The features in use.
add("cpu limit: can add features", C.sub("cpu_detect() & features", "features"))
add("cpu limit: ignored", C.sub("cpu_detect() & features", "cpu_detect()"))
add("cpu limit: inverted", C.sub("cpu_detect() & features", "cpu_detect() & ~features"))
add("cpu limit: stores nothing",
    C.drop("atomic_store_explicit(&cpu_features_in_use, cpu_detect() & features, "
           "memory_order_relaxed);"))
add("cpu features: first query returns the marker", C.drop("features = detected;"))
add("cpu features: first query stores nothing",
    C.sub("&cpu_features_in_use, &features, detected,", "&cpu_features_in_use, &features, 0u,"))
add("cpu features: detects on every query but the first",
    C.sub("if (features == CPU_UNDETECTED) {", "if (features != CPU_UNDETECTED) {"))
add("cpu features: starts as nothing detected",
    C.sub("static atomic_uint cpu_features_in_use = CPU_UNDETECTED;",
          "static atomic_uint cpu_features_in_use = 0;"))
add("cpu features: always none",
    C.sub("    return features;\n}\n\nvoid cpu_limit", "    return 0;\n}\n\nvoid cpu_limit"))

# Their detection.
AVX2 = ('if (__builtin_cpu_supports("avx2") && __builtin_cpu_supports("bmi") &&\n'
        '        __builtin_cpu_supports("bmi2") && __builtin_cpu_supports("popcnt")) {')
AVX512 = ('if (__builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512vl") &&\n'
          '            __builtin_cpu_supports("avx512bw") && __builtin_cpu_supports("avx512dq")) {')
add("cpu detect: AVX2 not found", C.drop("features |= CPU_AVX2;"))
add("cpu detect: AVX2 reported as AVX-512",
    C.sub("features |= CPU_AVX2;", "features |= CPU_AVX2 | CPU_AVX512;"))
add("cpu detect: AVX-512 not found", C.drop("features |= CPU_AVX512;"))
add("cpu detect: AVX-512 without AVX2", C.sub("features |= CPU_AVX512;", "features = CPU_AVX512;"))
add("cpu detect: AVX2 everywhere", C.sub(AVX2, "if (true) {"))
add("cpu detect: AVX-512 wherever AVX2 is", C.sub(AVX512, "if (true) {"))

# cpu_wipe(): each instruction taken out. The first line of a block of
# assembly stays, for what else is on it.
WIPE = mutate.Region("cpu.c", "#if defined(CPU_X86_64)\n\n// The vector and mask registers.",
                     "#else")
WIPE_STAGES = [mutate.RELEASE, mutate.NEHALEM, mutate.SKYLAKE_X]
INSTRUCTION = r'^ *"([a-z0-9]+ [^"\\]*)(\\n\\t|\\n)?"\n'
for n, match in enumerate(re.finditer(INSTRUCTION, WIPE.text, re.M)):
    add("cpu_wipe: %s  [removed]" % match.group(1), WIPE.regex(INSTRUCTION, n, lambda m: ""),
        WIPE_STAGES)

# And the ways in which it could clear something else.
add("cpu_wipe_avx512: vzeroall -> vzeroupper",
    WIPE.sub('__asm__ volatile("vzeroall\\n\\t"', '__asm__ volatile("vzeroupper\\n\\t"'),
    WIPE_STAGES)
add("cpu_wipe_avx: vzeroall -> vzeroupper",
    WIPE.sub('__asm__ volatile("vzeroall"\n', '__asm__ volatile("vzeroupper"\n'), WIPE_STAGES)
add("cpu_wipe_vectors: avx512f taken for avx",
    WIPE.sub('if (__builtin_cpu_supports("avx512f")) {', "if (false) {"), WIPE_STAGES)
add("cpu_wipe_vectors: avx taken for sse",
    WIPE.sub('} else if (__builtin_cpu_supports("avx")) {', "} else if (false) {"), WIPE_STAGES)
add("cpu_wipe_sse: xmm0 left",
    WIPE.sub('"pxor %%xmm0, %%xmm0\\n\\t"', '"pxor %%xmm1, %%xmm1\\n\\t"'), WIPE_STAGES)
for count in (1023, 1025, 512, 2048):
    add("cpu_wipe: 64 bytes cleared %d times" % count,
        WIPE.sub('"movl $1024, %ecx\\n"', '"movl $%d, %%ecx\\n"' % count), WIPE_STAGES)
add("cpu_wipe: 56 bytes down for 64 cleared",
    WIPE.sub('"subq $64, %rsp\\n\\t"', '"subq $56, %rsp\\n\\t"'), WIPE_STAGES)
add("cpu_wipe: 72 bytes down for 64 cleared",
    WIPE.sub('"subq $64, %rsp\\n\\t"', '"subq $72, %rsp\\n\\t"'), WIPE_STAGES)
for offset, other in ((48, 40), (32, 48), (16, 8)):
    add("cpu_wipe: the store at %d moved to %d" % (offset, other),
        WIPE.sub('"movups %%xmm0, %d(%%rsp)\\n\\t"' % offset,
                 '"movups %%xmm0, %d(%%rsp)\\n\\t"' % other), WIPE_STAGES)
add("cpu_wipe: the last store 8 bytes up",
    WIPE.sub('"movups %xmm0, (%rsp)\\n\\t"', '"movups %xmm0, 8(%rsp)\\n\\t"'), WIPE_STAGES)
add("cpu_wipe: stores of 8 bytes",
    WIPE.all(lambda text: text.replace('"movups %xmm0, ', '"movlps %xmm0, ')), WIPE_STAGES)
add("cpu_wipe: frame pointer not saved first",
    WIPE.sub('    __asm__("pushq %rbp\\n\\t"\n', '    __asm__("subq $256, %rsp\\n\\t"\n'
             '            "pushq %rbp\\n\\t"\n'), WIPE_STAGES)

# The cpu_wipe() of a generic build.
REST = mutate.Region("cpu.c", "[[gnu::noinline]] void cpu_wipe(void)", "\n}\n")
add("generic cpu_wipe: clears nothing",
    REST.sub("    memset_explicit(stack, 0, sizeof stack);\n", "    (void)stack;\n"),
    [mutate.GENERIC])
add("generic cpu_wipe: ones",
    REST.sub("memset_explicit(stack, 0, sizeof stack);",
             "memset_explicit(stack, 1, sizeof stack);"), [mutate.GENERIC])
add("generic cpu_wipe: half as deep",
    REST.sub("uint8_t stack[CPU_WIPE_STACK];", "uint8_t stack[CPU_WIPE_STACK / 2];"),
    [mutate.GENERIC])
add("generic cpu_wipe: twice as deep",
    REST.sub("uint8_t stack[CPU_WIPE_STACK];", "uint8_t stack[CPU_WIPE_STACK * 2];"),
    [mutate.GENERIC])

# cpu.h. The depth that cpu_wipe() clears is asserted where its loop is
# written, so the compiler rejects another.
ARCHITECTURE = "#if defined(__x86_64__) && !defined(CPU_GENERIC)"
mutate.add("cpu.h: a generic build keeps the x86-64 code", "cpu.h",
           H.sub(ARCHITECTURE, "#if defined(__x86_64__)"), [mutate.GENERIC], SUITES)
mutate.add("cpu.h: x86-64 code never built", "cpu.h",
           H.sub(ARCHITECTURE, "#if defined(__x86_64__) && defined(CPU_GENERIC)"),
           [mutate.RELEASE], SUITES)
for depth in (32768, 131072):
    mutate.add("cpu.h: CPU_WIPE_STACK = %d" % depth, "cpu.h",
               H.sub("CPU_WIPE_STACK = 65536", "CPU_WIPE_STACK = %d" % depth), [mutate.RELEASE],
               SUITES)

# bytes.h, mechanically.
APART = "each byte is shifted to a place of its own, so either operation puts them together"
mutate.mechanical("bytes.h", [mutate.RELEASE], "bytes", {}, [
    ("return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)bytes[2] << 16 |",
     "| -> ^", APART),
    ("return (uint64_t)bytes[0] | (uint64_t)bytes[1] << 8 | (uint64_t)bytes[2] << 16 |",
     "| -> ^", APART),
    ("(uint64_t)bytes[3] << 24 | (uint64_t)bytes[4] << 32 | (uint64_t)bytes[5] << 40 |",
     "| -> ^", APART),
    ("(uint64_t)bytes[6] << 48 | (uint64_t)bytes[7] << 56;", "| -> ^", APART),
])
