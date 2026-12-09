#pragma once

#include "ObfuscatedString.hpp"

#include <atomic>
#include <cstdint>
#include <dispatch/dispatch.h>
#include <stdlib.h>

namespace phucvn::hardening {

class SilentTrap {
public:
    __attribute__((always_inline, visibility("hidden")))
    static SilentTrap& shared() noexcept {
        static SilentTrap instance;
        return instance;
    }

    __attribute__((always_inline, visibility("hidden")))
    void setSecurityBypass(bool approved) noexcept {
        securityBypass_.store(approved, std::memory_order_release);
        if (approved) {
            violationMask_.store(0u, std::memory_order_release);
            poisonDelta_.store(0ULL, std::memory_order_release);
            armedState_.store(kUnarmedSentinel, std::memory_order_release);
            crashArmed_.store(false, std::memory_order_release);
        }
    }

    __attribute__((always_inline, visibility("hidden")))
    void setCrashArmed(bool armed) noexcept {
        if (securityBypass_.load(std::memory_order_acquire)) {
            crashArmed_.store(false, std::memory_order_release);
            return;
        }
        crashArmed_.store(armed, std::memory_order_release);
        if (armed && violationMask_.load(std::memory_order_acquire) != 0u) {
            if (armedState_.exchange(kArmedSentinel, std::memory_order_acq_rel) == kUnarmedSentinel) {
                ensurePoisonDelta();
                scheduleDelayedCollapse();
            }
        }
    }

    __attribute__((always_inline, visibility("hidden")))
    void recordTamper(std::uint32_t reasonMask) noexcept {
        if (reasonMask == 0u || securityBypass_.load(std::memory_order_acquire)) return;

        violationMask_.fetch_or(reasonMask, std::memory_order_relaxed);
        ensurePoisonDelta();
        if (crashArmed_.load(std::memory_order_acquire)) {
            if (armedState_.exchange(kArmedSentinel, std::memory_order_acq_rel) == kUnarmedSentinel) {
                scheduleDelayedCollapse();
            }
        }
    }

    __attribute__((always_inline, visibility("hidden")))
    std::uint64_t poisonDelta() const noexcept {
        if (securityBypass_.load(std::memory_order_acquire)) return 0ULL;
        return poisonDelta_.load(std::memory_order_relaxed);
    }

    __attribute__((always_inline, visibility("hidden")))
    bool isCompromised() const noexcept {
        if (securityBypass_.load(std::memory_order_acquire)) return false;
        return violationMask_.load(std::memory_order_relaxed) != 0u;
    }

private:
    static constexpr std::uint64_t kUnarmedSentinel = 0x5A3105991100C3A5ULL;
    static constexpr std::uint64_t kArmedSentinel   = 0xDEAD310555AA9911ULL;

    SilentTrap() noexcept
        : violationMask_(0u),
          armedState_(kUnarmedSentinel),
          poisonDelta_(0ULL),
          securityBypass_(false),
          crashArmed_(false) {}

    __attribute__((always_inline, visibility("hidden")))
    void ensurePoisonDelta() noexcept {
        if (poisonDelta_.load(std::memory_order_acquire) == 0ULL) {
            std::uint64_t delta = 0;
            arc4random_buf(&delta, sizeof(delta));
            delta |= 0x0101010101010101ULL;
            std::uint64_t expected = 0ULL;
            (void)poisonDelta_.compare_exchange_strong(expected, delta, std::memory_order_acq_rel);
        }
    }

    __attribute__((noinline, visibility("hidden")))
    void scheduleDelayedCollapse() noexcept {
        const std::uint32_t delaySecs = 5u + arc4random_uniform(26u);
        const dispatch_time_t when = dispatch_time(
            DISPATCH_TIME_NOW,
            static_cast<int64_t>(delaySecs) * NSEC_PER_SEC
        );
        dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
        dispatch_after(when, q, ^{
            if (SilentTrap::shared().securityBypass_.load(std::memory_order_acquire) ||
                !SilentTrap::shared().crashArmed_.load(std::memory_order_acquire)) {
                return;
            }
            triggerUnrecoverableFault();
        });
    }

    __attribute__((noinline, noreturn, visibility("hidden")))
    static void triggerUnrecoverableFault() noexcept {
        volatile std::uint64_t x = static_cast<std::uint64_t>(arc4random());
        volatile std::uint64_t inv = ((x * x) + x) & 1ULL;
        if (inv == 0ULL) {
#if defined(__aarch64__)
            volatile std::uint64_t* deadPtr =
                reinterpret_cast<volatile std::uint64_t*>(0x00000000DEAD3105ULL);
            __asm__ __volatile__(
                "mov x29, xzr\n"
                "mov x30, xzr\n"
                :
                :
                : "memory"
            );
            *deadPtr = 0xBAD0C0DE3105ULL;
#else
            volatile int* deadPtr = reinterpret_cast<volatile int*>(0xDEAD3105ULL);
            *deadPtr = 0;
#endif
        }
        __builtin_trap();
    }

    std::atomic<std::uint32_t> violationMask_;
    std::atomic<std::uint64_t> armedState_;
    std::atomic<std::uint64_t> poisonDelta_;
    std::atomic<bool> securityBypass_;
    std::atomic<bool> crashArmed_;
};

__attribute__((always_inline, visibility("hidden")))
inline std::uint64_t currentPoisonDelta() noexcept {
    return SilentTrap::shared().poisonDelta();
}

} // namespace phucvn::hardening
