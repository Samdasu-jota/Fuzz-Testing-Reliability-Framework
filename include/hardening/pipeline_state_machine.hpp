#pragma once

// pipeline_state_machine.hpp — validates state transitions of the speech pipeline.
//
// The Python pipeline's job state machine is:
//   pending → running → {completed | failed}
// with stage tracking: preprocessing → transcription → feedback
//
// This C++ state machine is a more granular model of the same pipeline.
// It detects:
//   - Invalid transitions (e.g., going from TRANSCRIBED back to AUDIO_RECEIVED)
//   - Stuck states (e.g., stuck in AUDIO_PROCESSING for > 30 seconds)
//   - Retry budget exceeded (Celery retries 3 times — should not retry indefinitely)
//
// The fuzz target (fuzz_pipeline_state_machine.cpp) feeds arbitrary event
// sequences and verifies that no sequence causes undefined behavior or a
// crash — only valid Ok/Err returns.

#include "result.hpp"
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace hardening {

// ---------------------------------------------------------------------------
// Pipeline states — granular model of the Python Celery task stages
// ---------------------------------------------------------------------------
enum class PipelineState : uint8_t {
    IDLE              = 0,   // No job in progress
    AUDIO_RECEIVED    = 1,   // File uploaded, not yet validated
    AUDIO_PROCESSING  = 2,   // Audio preprocessing running (pydub/ffmpeg)
    AUDIO_VALIDATED   = 3,   // Audio preprocessing complete
    TRANSCRIBING      = 4,   // Whisper API call in progress
    TRANSCRIBED       = 5,   // Whisper returned successfully
    GENERATING        = 6,   // GPT-4o call in progress
    FEEDBACK_READY    = 7,   // All stages complete — terminal success
    ERROR_RECOVERABLE = 8,   // Celery retry scheduled
    ERROR_FATAL       = 9,   // Terminal failure — no more retries
    TIMED_OUT         = 10,  // A stage exceeded its timeout budget
    CANCELLED         = 11,  // Job cancelled by user
};

// ---------------------------------------------------------------------------
// Pipeline events — triggers that drive state transitions
// ---------------------------------------------------------------------------
enum class PipelineEvent : uint8_t {
    AUDIO_UPLOAD         = 0,  // User uploads audio file
    VALIDATION_PASS      = 1,  // Audio passes format/size validation
    VALIDATION_FAIL      = 2,  // Audio fails validation (bad format, too large)
    PROCESSING_START     = 3,  // Celery worker picks up preprocessing task
    PROCESSING_DONE      = 4,  // pydub/ffmpeg conversion complete
    PROCESSING_FAIL      = 5,  // Audio preprocessing failed
    TRANSCRIBE_START     = 6,  // Whisper API call initiated
    TRANSCRIBE_DONE      = 7,  // Whisper returned results
    TRANSCRIBE_FAIL      = 8,  // Whisper API error
    GENERATE_START       = 9,  // GPT-4o call initiated
    GENERATE_DONE        = 10, // GPT-4o returned feedback
    GENERATE_FAIL        = 11, // GPT-4o API error
    TIMEOUT_FIRED        = 12, // Stage exceeded time budget
    RETRY_REQUESTED      = 13, // Celery schedules a retry
    CANCEL               = 14, // Job cancelled
    RESET                = 15, // Reset to IDLE (for reuse)
};

// Number of valid states and events — used for bounds checking in fuzzer
static constexpr size_t NUM_STATES = 12;
static constexpr size_t NUM_EVENTS = 16;

// ---------------------------------------------------------------------------
// Transition record (for audit trail and triage)
// ---------------------------------------------------------------------------
struct StateTransition {
    PipelineState                         from_state;
    PipelineEvent                         event;
    PipelineState                         to_state;
    std::chrono::steady_clock::time_point timestamp;
};

// ---------------------------------------------------------------------------
// Stuck-state timeout configuration
// ---------------------------------------------------------------------------
struct StuckStateConfig {
    std::chrono::seconds max_processing_time{30};    // audio_processing.py timeout
    std::chrono::seconds max_transcription_time{60}; // Whisper API timeout
    std::chrono::seconds max_generation_time{45};    // GPT-4o API timeout
    std::chrono::seconds max_idle_time{300};         // Max time between upload and start
    size_t               max_retries{3};             // Matches Celery max_retries
};

// ---------------------------------------------------------------------------
// PipelineStateMachine
// ---------------------------------------------------------------------------
class PipelineStateMachine {
public:
    // The transition table: key = (from_state << 8) | event, value = to_state.
    // Any key not in this map is an INVALID_TRANSITION.
    // This encoding lets us use a single unordered_map for O(1) lookup.
    static const std::unordered_map<uint16_t, PipelineState> VALID_TRANSITIONS;

    explicit PipelineStateMachine(StuckStateConfig config = {});

    // Attempt a state transition driven by event.
    // Returns Ok(new_state) or Err(INVALID_TRANSITION).
    [[nodiscard]] Result<PipelineState> transition(PipelineEvent event);

    // Replay a sequence of events from IDLE.
    // Used by the fuzz target to test arbitrary event sequences.
    // Returns Ok(final_state) or Err at the first invalid transition.
    [[nodiscard]] Result<PipelineState>
    replay(const std::vector<PipelineEvent>& events);

    // Query
    [[nodiscard]] PipelineState current_state() const noexcept { return state_; }
    [[nodiscard]] const std::vector<StateTransition>& history() const noexcept { return history_; }
    [[nodiscard]] size_t retry_count() const noexcept { return retry_count_; }

    // Stuck state detection — based on wall clock time in current state
    [[nodiscard]] bool is_stuck() const;
    [[nodiscard]] std::optional<std::string> stuck_reason() const;

    // Human-readable state/event names (for triage reports)
    [[nodiscard]] static std::string_view state_name(PipelineState s) noexcept;
    [[nodiscard]] static std::string_view event_name(PipelineEvent e) noexcept;

    // Serialize/deserialize the transition history (for CorpusManager storage)
    [[nodiscard]] std::string serialize_history() const;
    [[nodiscard]] static Result<std::vector<PipelineEvent>>
    deserialize_events(std::string_view serialized);

    // Reset to IDLE state
    void reset();

private:
    PipelineState                         state_{PipelineState::IDLE};
    std::vector<StateTransition>          history_;
    StuckStateConfig                      config_;
    std::chrono::steady_clock::time_point state_entered_at_;
    size_t                                retry_count_{0};

    [[nodiscard]] std::chrono::seconds max_time_in_state(PipelineState s) const noexcept;
    [[nodiscard]] static uint16_t encode(PipelineState s, PipelineEvent e) noexcept;
};

} // namespace hardening
