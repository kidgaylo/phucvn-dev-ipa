#include <sys/types.h>
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonCrypto.h>
#import <TargetConditionals.h>
#import <arpa/inet.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <mach/arm/thread_status.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <netinet/in.h>
#import <sys/socket.h>
#import <unistd.h>
#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif

#import "AntiTamperSyscall.h"
#import "ObfuscatedString.hpp"
#import "ProtectedMemory.hpp"
#import "SilentTrap.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <strings.h>

#ifndef P_TRACED
#define P_TRACED 0x00000800
#endif

#if defined(DEBUG) && DEBUG
#define PHUCVN_RASP_RELEASE_ONLY 0
#else
#define PHUCVN_RASP_RELEASE_ONLY 1
#endif

using phucvn::hardening::ProtectedValue;
using phucvn::hardening::SilentTrap;
using phucvn::hardening::secureWipe;

namespace {

constexpr int kSysGetPid    = 20;
constexpr int kSysPtrace    = 26;
constexpr int kPtDenyAttach = 31;
constexpr int kSysClose     = 6;
constexpr int kSysAccess    = 33;
constexpr int kSysFcntl     = 92;
constexpr int kSysSocket    = 97;
constexpr int kSysConnect   = 98;
constexpr int kSysSysctl    = 202;

// Sideload / Ad-hoc builds use cryptid == 0; set true only for FairPlay App Store builds.
constexpr bool kRequireFairPlayCryptId = false;

// ---------------------------------------------------------------------------
// 1. ARM64 Inline Syscall Dispatcher (svc #0x80)
// ---------------------------------------------------------------------------
__attribute__((always_inline, visibility("hidden")))
inline int64_t rawSyscall6(
    int number,
    int64_t a0 = 0,
    int64_t a1 = 0,
    int64_t a2 = 0,
    int64_t a3 = 0,
    int64_t a4 = 0,
    int64_t a5 = 0,
    int* outErrno = nullptr
) noexcept {
#if defined(__aarch64__) && !TARGET_OS_SIMULATOR
    const int64_t v0 = a0, v1 = a1, v2 = a2, v3 = a3, v4 = a4, v5 = a5;
    const int64_t sysno = static_cast<int64_t>(number);

    register int64_t x0 __asm__("x0") = v0;
    register int64_t x1 __asm__("x1") = v1;
    register int64_t x2 __asm__("x2") = v2;
    register int64_t x3 __asm__("x3") = v3;
    register int64_t x4 __asm__("x4") = v4;
    register int64_t x5 __asm__("x5") = v5;
    register int64_t x16 __asm__("x16") = sysno;
    uint32_t carry = 0;

    __asm__ __volatile__(
        "svc #0x80\n"
        "cset %w[carry], cs\n"
        : "+r"(x0), [carry] "=r"(carry)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x16)
        : "cc", "memory"
    );

    if (outErrno) {
        *outErrno = carry ? static_cast<int>(x0) : 0;
    }
    return carry ? -1 : x0;
#else
    (void)number; (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    if (outErrno) *outErrno = 0;
    return 0;
#endif
}

// ---------------------------------------------------------------------------
// 2. Safe Pointer Authentication Strip & VM Read Helper (iOS 16+ arm64 / arm64e)
// ---------------------------------------------------------------------------
__attribute__((always_inline, visibility("hidden")))
inline bool safeReadCodeWords(const void* fnPtr, uint32_t outWords[4]) noexcept {
    if (!fnPtr) return false;
    const uintptr_t raw = reinterpret_cast<uintptr_t>(fnPtr);
#if defined(__aarch64__) && __has_feature(ptrauth_calls)
    const uintptr_t stripped = reinterpret_cast<uintptr_t>(ptrauth_strip(fnPtr, ptrauth_key_asia));
#else
    const uintptr_t stripped = raw;
#endif
    const uintptr_t candidates[3] = {
        stripped,
        raw & 0x0000FFFFFFFFFFFFULL,
        raw & 0x0000007FFFFFFFFFULL
    };
    for (uintptr_t addr : candidates) {
        if (addr < 0x100000000ULL || (addr & 3u) != 0u) {
            continue;
        }
        vm_size_t outSize = 0;
        const kern_return_t kr = vm_read_overwrite(
            mach_task_self(),
            static_cast<vm_address_t>(addr),
            sizeof(uint32_t) * 4u,
            reinterpret_cast<vm_address_t>(outWords),
            &outSize
        );
        if (kr == KERN_SUCCESS && outSize == sizeof(uint32_t) * 4u) {
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// 3. Anti-Debug Checks (Release-only #if !DEBUG so Xcode LLDB works in Debug)
// ---------------------------------------------------------------------------
__attribute__((always_inline, visibility("hidden")))
inline void enforcePtraceDenyAttach() noexcept {
#if PHUCVN_RASP_RELEASE_ONLY
    int err = 0;
    (void)rawSyscall6(kSysPtrace, kPtDenyAttach, 0, 0, 0, 0, 0, &err);
#endif
}

__attribute__((always_inline, visibility("hidden")))
inline bool checkSysctlTraced() noexcept {
#if PHUCVN_RASP_RELEASE_ONLY && defined(__aarch64__) && !TARGET_OS_SIMULATOR
    int err = 0;
    const int64_t pid = rawSyscall6(kSysGetPid, 0, 0, 0, 0, 0, 0, &err);
    if (pid <= 0) return false;

    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, static_cast<int>(pid) };
    struct kinfo_proc info{};
    info.kp_proc.p_flag = 0;
    size_t sz = sizeof(info);

    const int64_t rc = rawSyscall6(
        kSysSysctl,
        reinterpret_cast<int64_t>(mib),
        4,
        reinterpret_cast<int64_t>(&info),
        reinterpret_cast<int64_t>(&sz),
        0,
        0,
        &err
    );
    if (rc != 0 || sz < sizeof(info.kp_proc)) return false;
    return (info.kp_proc.p_flag & P_TRACED) != 0;
#else
    return false;
#endif
}

__attribute__((always_inline, visibility("hidden")))
inline bool checkDebuggerExceptionPorts() noexcept {
#if PHUCVN_RASP_RELEASE_ONLY && !TARGET_OS_SIMULATOR
    mach_msg_type_number_t count = 0;
    exception_mask_t masks[EXC_TYPES_COUNT]{};
    mach_port_t ports[EXC_TYPES_COUNT]{};
    exception_behavior_t behaviors[EXC_TYPES_COUNT]{};
    thread_state_flavor_t flavors[EXC_TYPES_COUNT]{};

    // Kiem tra EXC_MASK_BREAKPOINT | EXC_MASK_BAD_INSTRUCTION de bat debugger/trap ma khong false-positive crash reporter (BAD_ACCESS)
    const kern_return_t kr = task_get_exception_ports(
        mach_task_self(),
        EXC_MASK_BREAKPOINT | EXC_MASK_BAD_INSTRUCTION,
        masks,
        &count,
        ports,
        behaviors,
        flavors
    );
    if (kr != KERN_SUCCESS) return false;

    bool suspicious = false;
    for (mach_msg_type_number_t i = 0; i < count; ++i) {
        if (MACH_PORT_VALID(ports[i])) {
            suspicious = true;
            mach_port_deallocate(mach_task_self(), ports[i]);
        }
    }
    return suspicious;
#else
    return false;
#endif
}

__attribute__((always_inline, visibility("hidden")))
inline bool checkHardwareDebugRegisters() noexcept {
#if PHUCVN_RASP_RELEASE_ONLY && defined(__aarch64__) && !TARGET_OS_SIMULATOR
    thread_act_array_t threads = nullptr;
    mach_msg_type_number_t threadCount = 0;
    if (task_threads(mach_task_self(), &threads, &threadCount) != KERN_SUCCESS || !threads) {
        return false;
    }

    bool detected = false;
    const thread_t selfThread = mach_thread_self();
    for (mach_msg_type_number_t t = 0; t < threadCount; ++t) {
        if (threads[t] != selfThread) {
            arm_debug_state64_t dbg{};
            mach_msg_type_number_t stateCount = ARM_DEBUG_STATE64_COUNT;
            if (thread_get_state(
                    threads[t],
                    ARM_DEBUG_STATE64,
                    reinterpret_cast<thread_state_t>(&dbg),
                    &stateCount
                ) == KERN_SUCCESS) {
                for (int i = 0; i < 16; ++i) {
                    if ((dbg.__bcr[i] & 0x1ULL) != 0ULL || (dbg.__wcr[i] & 0x1ULL) != 0ULL) {
                        detected = true;
                        break;
                    }
                }
                if ((dbg.__mdscr_el1 & 0x1ULL) != 0ULL) {
                    detected = true;
                }
            }
        }
        mach_port_deallocate(mach_task_self(), threads[t]);
    }
    mach_port_deallocate(mach_task_self(), selfThread);
    vm_deallocate(
        mach_task_self(),
        reinterpret_cast<vm_address_t>(threads),
        threadCount * sizeof(thread_t)
    );
    return detected;
#else
    return false;
#endif
}

// ---------------------------------------------------------------------------
// 4. Anti-CPU Tracing / Frida Stalker (5-sample min + 3-streak watchdog rule)
// ---------------------------------------------------------------------------
std::atomic<uint32_t> gTimingAnomalyStreak{0};

__attribute__((always_inline, visibility("hidden")))
inline bool checkInstructionTimingAnomaly() noexcept {
#if PHUCVN_RASP_RELEASE_ONLY && defined(__aarch64__) && !TARGET_OS_SIMULATOR
    uint64_t freq = 24000000ULL;
    __asm__ __volatile__("mrs %0, cntfrq_el0\n" : "=r"(freq) : : "memory");
    if (freq == 0) freq = 24000000ULL;

    uint64_t minDeltaTicks = UINT64_MAX;
    for (int sample = 0; sample < 5; ++sample) {
        uint64_t t0 = 0, t1 = 0;
        __asm__ __volatile__(
            "isb\n"
            "mrs %0, cntvct_el0\n"
            : "=r"(t0)
            :
            : "memory"
        );

        volatile uint64_t acc = 0x31059911ULL ^ static_cast<uint64_t>(sample);
        for (uint32_t i = 1; i <= 128; ++i) {
            acc = (acc ^ (acc << 7)) + i * 0x9E37u;
        }

        __asm__ __volatile__(
            "isb\n"
            "mrs %0, cntvct_el0\n"
            : "=r"(t1)
            : "r"(acc)
            : "memory"
        );

        const uint64_t deltaTicks = (t1 >= t0) ? (t1 - t0) : 0;
        if (deltaTicks < minDeltaTicks) {
            minDeltaTicks = deltaTicks;
        }
    }

    const uint64_t minDeltaNs = (minDeltaTicks * 1000000000ULL) / freq;
    return minDeltaNs > 25000000ULL;
#else
    return false;
#endif
}

__attribute__((always_inline, visibility("hidden")))
inline bool checkTimingWithWatchdogStreak() noexcept {
    if (checkInstructionTimingAnomaly()) {
        const uint32_t streak = gTimingAnomalyStreak.fetch_add(1u, std::memory_order_relaxed) + 1u;
        return streak >= 5u;
    }
    gTimingAnomalyStreak.store(0u, std::memory_order_relaxed);
    return false;
}

// ---------------------------------------------------------------------------
// 5. Anti-Hook, Prologue (arm64/arm64e PACIBSP), __TEXT Hash & Dyld Scan
// ---------------------------------------------------------------------------
__attribute__((always_inline, visibility("hidden")))
inline bool isPacOrBtiPrologue(uint32_t insn) noexcept {
    // PACIBSP (0xD503237F), PACIASP (0xD503233F), BTI variants (0xD503241F..0xD50324DF)
    return insn == 0xD503237Fu || insn == 0xD503233Fu || (insn & 0xFFFFFF3Fu) == 0xD503241Fu;
}

__attribute__((always_inline, visibility("hidden")))
inline bool isHookedArm64Prologue(const void* fnPtr) noexcept {
#if defined(__aarch64__) && !TARGET_OS_SIMULATOR
    uint32_t insns[4]{};
    if (!safeReadCodeWords(fnPtr, insns)) return false;
    const size_t start = isPacOrBtiPrologue(insns[0]) ? 1u : 0u;

    // Only flag genuine inline hook trampolines (BRK or LDR X16/X17 + BR X16/X17).
    // Unconditional B imm26 and ADRP+ADD+BR are legitimate Apple dyld shared-cache stubs on iOS 16+.
    for (size_t i = start; i < 4u; ++i) {
        // BRK #imm
        if ((insns[i] & 0xFFE0001Fu) == 0xD4200000u) {
            return true;
        }
        // LDR X16/X17, #imm + BR X16/X17
        if (i + 1u < 4u) {
            const bool isLdrX16 = (insns[i] & 0xFF00001Fu) == 0x58000010u;
            const bool isLdrX17 = (insns[i] & 0xFF00001Fu) == 0x58000011u;
            const bool isBrX16 = (insns[i + 1u] == 0xD61F0200u);
            const bool isBrX17 = (insns[i + 1u] == 0xD61F0220u);
            if ((isLdrX16 && isBrX16) || (isLdrX17 && isBrX17)) {
                return true;
            }
        }
    }
#else
    (void)fnPtr;
#endif
    return false;
}

__attribute__((always_inline, visibility("hidden")))
inline bool computeMainTextSectionSha256(
    std::array<uint8_t, CC_SHA256_DIGEST_LENGTH>& outDigest
) noexcept {
    const auto* hdr = reinterpret_cast<const struct mach_header_64*>(_dyld_get_image_header(0));
    if (!hdr || hdr->magic != MH_MAGIC_64) return false;

    const intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    const uint8_t* cmdPtr = reinterpret_cast<const uint8_t*>(hdr) + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < hdr->ncmds; ++i) {
        const auto* lc = reinterpret_cast<const struct load_command*>(cmdPtr);
        if (lc->cmdsize < sizeof(struct load_command)) break;
        if (lc->cmd == LC_SEGMENT_64) {
            const auto* seg = reinterpret_cast<const struct segment_command_64*>(cmdPtr);
            if (std::strcmp(seg->segname, SEG_TEXT) == 0) {
                const auto* sects = reinterpret_cast<const struct section_64*>(
                    cmdPtr + sizeof(struct segment_command_64)
                );
                for (uint32_t s = 0; s < seg->nsects; ++s) {
                    if (std::strcmp(sects[s].sectname, SECT_TEXT) == 0 &&
                        sects[s].size > 0 &&
                        sects[s].size < 64u * 1024u * 1024u) {
                        const uint8_t* codePtr = reinterpret_cast<const uint8_t*>(
                            static_cast<uintptr_t>(sects[s].addr) + static_cast<uintptr_t>(slide)
                        );
                        CC_SHA256(codePtr, static_cast<CC_LONG>(sects[s].size), outDigest.data());
                        return true;
                    }
                }
            }
        }
        cmdPtr += lc->cmdsize;
    }
    return false;
}

__attribute__((always_inline, visibility("hidden")))
inline bool checkBlacklistedDyldImages() noexcept {
    const uint32_t imageCount = _dyld_image_count();
    if (imageCount == 0 || imageCount >= 4096) {
        return false;
    }

    const auto b1 = OBF_STR("FridaGadget");
    const auto b2 = OBF_STR("frida-agent");
    const auto b3 = OBF_STR("Substrate");
    const auto b4 = OBF_STR("ElleKit");
    const auto b5 = OBF_STR("Substitute");
    const auto b6 = OBF_STR("flexdecrypt");
    const auto b7 = OBF_STR("SSLKillSwitch");
    const auto b8 = OBF_STR("bfdecrypt");
    const auto b9 = OBF_STR("iGameGod");
    const auto b10 = OBF_STR("Satella");
    const auto b11 = OBF_STR("LocalIAPStore");
    const auto b12 = OBF_STR("H5GG");
    const auto b13 = OBF_STR("Choicy");
    const auto b14 = OBF_STR("Shadow");
    const auto b15 = OBF_STR("Liberty");
    const auto b16 = OBF_STR("FlyJB");
    const auto b17 = OBF_STR("ABypass");
    const auto b18 = OBF_STR("vnodebypass");
    const auto b19 = OBF_STR("Dobby");
    const auto b20 = OBF_STR("fishhook");
    const auto b21 = OBF_STR("Cycript");
    const auto b22 = OBF_STR("ModMenu");
    const auto b23 = OBF_STR("libhooker");
    const auto b24 = OBF_STR("Crack");
    const auto b25 = OBF_STR("TweakInject");
    const auto b26 = OBF_STR("TrollDecrypt");
    const auto b27 = OBF_STR("FoulDecrypt");
    const auto b28 = OBF_STR("CrackerXI");
    const auto b29 = OBF_STR("dumpdecrypted");
    const auto b30 = OBF_STR("bagbak");
    const auto b31 = OBF_STR("r2frida");
    const auto b32 = OBF_STR("roothide");
    const auto b33 = OBF_STR("TrollFools");
    const auto b34 = OBF_STR("bfinject");
    const auto b35 = OBF_STR("RocketBootstrap");
    const auto b36 = OBF_STR("Cephei");
    const auto b37 = OBF_STR("libkrw");
    const auto b38 = OBF_STR("Clutch");
    const auto jb1 = OBF_STR("/var/jb/");
    const auto jb2 = OBF_STR("/Library/MobileSubstrate/");
    const auto jb3 = OBF_STR("/procursus/");

    const char* highConfNeedles[] = {
        b1.c_str(), b2.c_str(), b3.c_str(), b4.c_str(), b5.c_str(),
        b6.c_str(), b7.c_str(), b8.c_str(), b9.c_str(), b10.c_str(),
        b11.c_str(), b12.c_str(), b19.c_str(), b20.c_str(),
        b21.c_str(), b22.c_str(), b23.c_str(),
        b25.c_str(), b26.c_str(), b27.c_str(), b28.c_str(), b29.c_str(),
        b30.c_str(), b31.c_str(), b32.c_str(), b33.c_str(), b34.c_str(),
        b35.c_str(), b36.c_str(), b37.c_str(),
        jb1.c_str(), jb2.c_str(), jb3.c_str()
    };

    const char* filenameNeedles[] = {
        b13.c_str(), b14.c_str(), b15.c_str(), b16.c_str(),
        b17.c_str(), b18.c_str(), b24.c_str(), b38.c_str()
    };

    auto stripPrivate = [](const char* p) noexcept -> const char* {
        if (!p) return "";
        if (std::strncmp(p, "/private/", 9) == 0) {
            return p + 8;
        }
        return p;
    };

    const char* rawMain = _dyld_get_image_name(0);
    const char* normMain = stripPrivate(rawMain);
    std::string appBundlePrefix;
    if (normMain[0] != '\0') {
        const char* appDot = strcasestr(normMain, ".app/");
        if (appDot != nullptr) {
            appBundlePrefix.assign(normMain, static_cast<size_t>((appDot + 5) - normMain));
        } else {
            const char* lastSlash = std::strrchr(normMain, '/');
            if (lastSlash != nullptr) {
                appBundlePrefix.assign(normMain, static_cast<size_t>((lastSlash + 1) - normMain));
            }
        }
    }

    for (uint32_t i = 0; i < imageCount; ++i) {
        if (i == 0) continue;
        const char* path = _dyld_get_image_name(i);
        if (!path) continue;
        const char* norm = stripPrivate(path);
        if (normMain[0] != '\0' && std::strcmp(norm, normMain) == 0) {
            continue;
        }

        // Strict allowlist inside the .app bundle: blocks any ESign/Feather/TrollFools injected .dylib or .framework
        if (!appBundlePrefix.empty() &&
            std::strlen(norm) >= appBundlePrefix.size() &&
            strncasecmp(norm, appBundlePrefix.c_str(), appBundlePrefix.size()) == 0) {
            const char* rel = norm + appBundlePrefix.size();
            const size_t relLen = std::strlen(rel);
            const bool isSecCore = (strcasecmp(rel, "Frameworks/libsec_core.dylib") == 0);
            const bool isSwiftCompat = (strncasecmp(rel, "Frameworks/libswift", 19) == 0)
                && relLen >= 6
                && (strcasecmp(rel + relLen - 6, ".dylib") == 0);
            const bool isPlugIn = (strncasecmp(rel, "PlugIns/", 8) == 0);
            if (!isSecCore && !isSwiftCompat && !isPlugIn) {
                return true;
            }
            continue;
        }

        const bool inCoreAppleRuntime = (strncasecmp(norm, "/System/", 8) == 0)
            || (strncasecmp(norm, "/usr/lib/system/", 16) == 0)
            || (strncasecmp(norm, "/usr/lib/swift/", 15) == 0)
            || (strcasestr(norm, "/Cryptexes/OS/System/") != nullptr)
            || (strcasestr(norm, "/Cryptexes/OS/usr/lib/system/") != nullptr)
            || (strcasestr(norm, "/Cryptexes/OS/usr/lib/swift/") != nullptr);

        if (!inCoreAppleRuntime) {
            for (const char* n : highConfNeedles) {
                if (strcasestr(norm, n) != nullptr) {
                    return true;
                }
            }
        }

        if (strncasecmp(norm, "/System/", 8) == 0 ||
            strncasecmp(norm, "/usr/lib/", 9) == 0 ||
            strncasecmp(norm, "/Developer/", 11) == 0 ||
            strncasecmp(norm, "/Library/Apple/", 15) == 0 ||
            strcasestr(norm, "/Cryptexes/OS/System/") != nullptr ||
            strcasestr(norm, "/Cryptexes/OS/usr/lib/") != nullptr ||
            strcasestr(norm, "/Cryptexes/OS/Developer/") != nullptr) {
            continue;
        }
        for (const char* n : filenameNeedles) {
            if (strcasestr(norm, n) != nullptr) {
                return true;
            }
        }
        if ((strcasestr(norm, ".dylib") != nullptr || strcasestr(norm, ".framework/") != nullptr) &&
            strcasestr(norm, "/LiveContainer.app/Frameworks/LiveContainer") == nullptr) {
            return true;
        }
    }
    return false;
}

__attribute__((always_inline, visibility("hidden")))
inline bool checkSystemPrologues() noexcept {
    // Use ABI-safe dlsym instead of raw split dyld shared-cache __LINKEDIT trie walking (which crashes on iOS 16).
    const auto s1 = OBF_STR("sysctl");
    const auto s2 = OBF_STR("dlopen");
    const auto s3 = OBF_STR("dlsym");
    const auto s4 = OBF_STR("ptrace");
    const auto s5 = OBF_STR("SecItemCopyMatching");
    const char* syms[] = { s1.c_str(), s2.c_str(), s3.c_str(), s4.c_str(), s5.c_str() };
    for (const char* sym : syms) {
        void* p = dlsym(RTLD_DEFAULT, sym);
        if (isHookedArm64Prologue(p)) {
            return true;
        }
    }
    return false;
}

__attribute__((always_inline, visibility("hidden")))
inline bool checkLocalFridaPorts() noexcept {
#if PHUCVN_RASP_RELEASE_ONLY && defined(__aarch64__) && !TARGET_OS_SIMULATOR
    constexpr uint16_t kPorts[2] = { 27042, 27043 };
    for (uint16_t port : kPorts) {
        int err = 0;
        const int64_t fd = rawSyscall6(kSysSocket, AF_INET, SOCK_STREAM, 0, 0, 0, 0, &err);
        if (fd < 0) continue;

        (void)rawSyscall6(kSysFcntl, fd, F_SETFL, O_NONBLOCK, 0, 0, 0, &err);

        struct sockaddr_in addr{};
        addr.sin_len = sizeof(addr);
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        const int64_t rc = rawSyscall6(
            kSysConnect,
            fd,
            reinterpret_cast<int64_t>(&addr),
            sizeof(addr),
            0, 0, 0,
            &err
        );
        (void)rawSyscall6(kSysClose, fd, 0, 0, 0, 0, 0, &err);

        if (rc == 0) {
            return true;
        }
    }
#endif
    return false;
}

__attribute__((always_inline, visibility("hidden")))
inline bool checkMachOSignatureAndCodeResources() noexcept {
    // Sideload / Esign / Feather re-signs alter Bundle ID, entitlements, and CodeResources;
    // avoid false-positive tamper flags on valid re-signed IPAs.
    return false;
}

struct BaselineTextHash {
    std::array<uint8_t, CC_SHA256_DIGEST_LENGTH> digest{};
    bool initialized = false;
};

__attribute__((visibility("hidden")))
ProtectedValue<BaselineTextHash>& baselineHashStore() noexcept {
    static ProtectedValue<BaselineTextHash> store(BaselineTextHash{});
    return store;
}

std::atomic<bool> gWatchdogStarted{false};
std::atomic<bool> gSecurityBypassApproved{false};

// Duong kiem tra 1 (nhung inline vao constructor, bootstrap va watchdog)
__attribute__((always_inline, visibility("hidden")))
inline uint32_t inlinePathOneEvaluate(bool checkNetwork, bool trackTimingStreak) noexcept {
    if (gSecurityBypassApproved.load(std::memory_order_acquire)) {
        return 0u;
    }
    volatile uint64_t s = 0x3105A1B2C3D4E5F6ULL;
    uint32_t state = (((s * s) + s) & 1ULL) == 0ULL ? 0x11u : 0x99u;
    uint32_t mask = 0;

    while (state != 0xFFu) {
        switch (state) {
            case 0x11u:
                if (checkSysctlTraced()) mask |= 0x01u;
                if (checkDebuggerExceptionPorts()) mask |= 0x02u;
                if (checkHardwareDebugRegisters()) mask |= 0x04u;
                state = 0x22u;
                break;
            case 0x22u:
                if (trackTimingStreak && checkTimingWithWatchdogStreak()) mask |= 0x08u;
                if (checkBlacklistedDyldImages()) mask |= 0x10u;
                if (checkSystemPrologues()) mask |= 0x20u;
                state = 0x33u;
                break;
            case 0x33u: {
                std::array<uint8_t, CC_SHA256_DIGEST_LENGTH> cur{};
                if (!computeMainTextSectionSha256(cur)) {
                    mask |= 0x40u;
                } else {
                    BaselineTextHash ref = baselineHashStore().get();
                    if (!ref.initialized) {
                        BaselineTextHash next{};
                        next.digest = cur;
                        next.initialized = true;
                        baselineHashStore().set(next);
                    } else if (std::memcmp(cur.data(), ref.digest.data(), cur.size()) != 0) {
                        mask |= 0x80u;
                    }
                    secureWipe(&ref, sizeof(ref));
                }
                secureWipe(cur.data(), cur.size());
                state = checkNetwork ? 0x44u : 0x55u;
                break;
            }
            case 0x44u:
                if (checkLocalFridaPorts()) mask |= 0x100u;
                state = 0x55u;
                break;
            case 0x55u:
                if (checkMachOSignatureAndCodeResources()) mask |= 0x200u;
                state = 0xFFu;
                break;
            default:
                mask |= 0x400u;
                state = 0xFFu;
                break;
        }
    }

    if (mask != 0u) {
        SilentTrap::shared().recordTamper(mask);
    }
    return mask;
}

// Defer PT_DENY_ATTACH until server preflight confirms HWID is not bypass-approved;
// calling raw ptrace(PT_DENY_ATTACH) in __mod_init_func can kill iOS 16 launches on the black screen.
__attribute__((constructor, used, visibility("hidden")))
void p3105_early_constructor() noexcept {
}

} // namespace

extern "C" void p3105_rasp_bootstrap(void) {
    bool expected = false;
    if (gWatchdogStarted.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
        dispatch_async(q, ^{
            while (true) {
                const uint32_t jitter = 4u + arc4random_uniform(5u);
                sleep(jitter);
                (void)inlinePathOneEvaluate(true, true);
            }
        });
    }
}

// Duong kiem tra 2: doc lap, inline truc tiep khi lay SHA-256 __TEXT,__text cho SecCoreBridge
extern "C" bool p3105_rasp_copy_text_hash_and_guard(
    uint8_t* outDigest32,
    uint32_t outLen,
    uint32_t* outMask
) {
    if (!outDigest32 || outLen < CC_SHA256_DIGEST_LENGTH) {
        if (outMask) *outMask = 0x800u;
        return false;
    }

    if (gSecurityBypassApproved.load(std::memory_order_acquire)) {
        std::array<uint8_t, CC_SHA256_DIGEST_LENGTH> digest{};
        const bool hashed = computeMainTextSectionSha256(digest);
        std::memcpy(outDigest32, digest.data(), digest.size());
        secureWipe(digest.data(), digest.size());
        if (outMask) *outMask = 0u;
        return hashed;
    }

    uint32_t mask = 0u;
    if (checkSysctlTraced()) mask |= 0x01u;
    if (checkDebuggerExceptionPorts()) mask |= 0x02u;
    if (checkHardwareDebugRegisters()) mask |= 0x04u;
    if (checkBlacklistedDyldImages()) mask |= 0x10u;
    if (checkSystemPrologues()) mask |= 0x20u;
    if (checkMachOSignatureAndCodeResources()) mask |= 0x200u;

    std::array<uint8_t, CC_SHA256_DIGEST_LENGTH> digest{};
    const bool hashed = computeMainTextSectionSha256(digest);
    if (!hashed) {
        mask |= 0x40u;
    }

    if (mask != 0u) {
        SilentTrap::shared().recordTamper(mask);
    }

    // Neu da bi danh dau tamper, am tham lam sai lech SHA-256 bang poisonDelta
    const uint64_t poison = SilentTrap::shared().poisonDelta();
    if (poison != 0ULL) {
        for (size_t i = 0; i < digest.size(); ++i) {
            digest[i] ^= static_cast<uint8_t>((poison >> ((i & 7u) * 8u)) & 0xFFu);
        }
    }

    std::memcpy(outDigest32, digest.data(), digest.size());
    secureWipe(digest.data(), digest.size());

    if (outMask) {
        *outMask = mask | (SilentTrap::shared().isCompromised() ? 0x1000u : 0u);
    }
    return hashed;
}

// Duong kiem tra 3: inline guard bo sung tai cac diem xac thuc ticket/license
extern "C" uint32_t p3105_rasp_inline_guard(void) {
    if (gSecurityBypassApproved.load(std::memory_order_acquire)) {
        return 0u;
    }
    uint32_t mask = 0u;
    if (checkSysctlTraced()) mask |= 0x01u;
    if (checkDebuggerExceptionPorts()) mask |= 0x02u;
    if (checkHardwareDebugRegisters()) mask |= 0x04u;
    if (checkBlacklistedDyldImages()) mask |= 0x10u;
    if (checkSystemPrologues()) mask |= 0x20u;
    if (checkLocalFridaPorts()) mask |= 0x100u;
    if (mask != 0u) {
        SilentTrap::shared().recordTamper(mask);
    }
    return mask | (SilentTrap::shared().isCompromised() ? 0x1000u : 0u);
}

extern "C" void p3105_rasp_set_security_bypass(bool approved) {
    gSecurityBypassApproved.store(approved, std::memory_order_release);
    SilentTrap::shared().setSecurityBypass(approved);
}

extern "C" void p3105_rasp_set_crash_armed(bool armed) {
    const bool active = armed && !gSecurityBypassApproved.load(std::memory_order_acquire);
    SilentTrap::shared().setCrashArmed(active);
}

