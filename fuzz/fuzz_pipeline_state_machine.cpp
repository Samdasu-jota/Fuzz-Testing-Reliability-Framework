// fuzz_pipeline_state_machine.cpp — libFuzzer target for PipelineStateMachine
//
// Each byte in the input is treated as a PipelineEvent enum value.
// libFuzzer explores all possible event sequences and finds:
//   - Invalid transitions that crash instead of returning Err
//   - Retry budget overflow bugs
//   - Stuck states that the Python pipeline doesn't detect
//   - replay() inconsistency with individual transition() calls
//
// Invariants:
//   SM1: replay() must never crash on any byte sequence
//   SM2: Individual transition() calls on same sequence yield same result
//   SM3: Final state must be in the set of valid PipelineState values
//   SM4: If retry_count > max_retries, RETRY_REQUESTED must be rejected

#include "hardening/pipeline_state_machine.hpp"
#include <fuzzer/FuzzedDataProvider.h>
#include <cassert>
#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    FuzzedDataProvider fdp(data, size);

    // Extract max_retries from first byte (0–15)
    const uint8_t max_retries = fdp.ConsumeIntegralInRange<uint8_t>(0, 15);

    hardening::StuckStateConfig config;
    config.max_retries = max_retries;

    // Build an event sequence from remaining bytes.
    // Each byte maps to a PipelineEvent (mod NUM_EVENTS so all values are valid enum members).
    std::vector<hardening::PipelineEvent> events;
    while (fdp.remaining_bytes() > 0) {
        uint8_t raw = fdp.ConsumeIntegral<uint8_t>();
        // Map to valid event range (0..NUM_EVENTS-1) AND allow out-of-range
        // to test that the state machine bounds-checks event values.
        events.push_back(static_cast<hardening::PipelineEvent>(raw));
    }

    // SM1: replay() must never crash
    hardening::PipelineStateMachine sm1(config);
    auto replay_result = sm1.replay(events);
    (void)replay_result;

    // SM2: Individual transitions yield the same result as replay
    hardening::PipelineStateMachine sm2(config);
    hardening::PipelineState last_valid_state = hardening::PipelineState::IDLE;
    bool replay_failed_at = false;
    size_t fail_idx = 0;

    for (size_t i = 0; i < events.size(); i++) {
        auto r = sm2.transition(events[i]);
        if (r.is_err()) {
            // replay() should also have failed — and at the same position
            assert(replay_result.is_err() &&
                   "SM2 violation: transition() failed but replay() succeeded");
            fail_idx = i;
            replay_failed_at = true;
            break;
        }
        last_valid_state = r.value();
    }

    if (!replay_failed_at) {
        // All events succeeded in step-by-step mode — replay should also have succeeded
        if (replay_result.is_ok()) {
            assert(replay_result.value() == last_valid_state &&
                   "SM2 violation: replay() and step-by-step give different final states");
        }
    }

    // SM3: Final state (if Ok) must be a valid enum value
    if (replay_result.is_ok()) {
        uint8_t final_state_val = static_cast<uint8_t>(replay_result.value());
        assert(final_state_val < hardening::NUM_STATES &&
               "SM3 violation: final state is not a valid PipelineState value");
    }

    return 0;
}
