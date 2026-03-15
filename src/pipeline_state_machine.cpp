#include "hardening/pipeline_state_machine.hpp"
#include <sstream>

namespace hardening {

using S = PipelineState;
using E = PipelineEvent;

// ---------------------------------------------------------------------------
// Transition table — encode(from, event) → to_state
// Any pair not listed here is INVALID_TRANSITION.
// ---------------------------------------------------------------------------
const std::unordered_map<uint16_t, PipelineState>
PipelineStateMachine::VALID_TRANSITIONS = {
    // From IDLE
    {PipelineStateMachine::encode(S::IDLE, E::AUDIO_UPLOAD), S::AUDIO_RECEIVED},

    // From AUDIO_RECEIVED
    {PipelineStateMachine::encode(S::AUDIO_RECEIVED, E::PROCESSING_START), S::AUDIO_PROCESSING},
    {PipelineStateMachine::encode(S::AUDIO_RECEIVED, E::VALIDATION_FAIL),  S::ERROR_FATAL},
    {PipelineStateMachine::encode(S::AUDIO_RECEIVED, E::CANCEL),           S::CANCELLED},
    {PipelineStateMachine::encode(S::AUDIO_RECEIVED, E::TIMEOUT_FIRED),    S::TIMED_OUT},

    // From AUDIO_PROCESSING
    {PipelineStateMachine::encode(S::AUDIO_PROCESSING, E::PROCESSING_DONE),  S::AUDIO_VALIDATED},
    {PipelineStateMachine::encode(S::AUDIO_PROCESSING, E::PROCESSING_FAIL),  S::ERROR_RECOVERABLE},
    {PipelineStateMachine::encode(S::AUDIO_PROCESSING, E::TIMEOUT_FIRED),    S::TIMED_OUT},
    {PipelineStateMachine::encode(S::AUDIO_PROCESSING, E::CANCEL),           S::CANCELLED},

    // From AUDIO_VALIDATED
    {PipelineStateMachine::encode(S::AUDIO_VALIDATED, E::TRANSCRIBE_START),  S::TRANSCRIBING},
    {PipelineStateMachine::encode(S::AUDIO_VALIDATED, E::CANCEL),            S::CANCELLED},

    // From TRANSCRIBING
    {PipelineStateMachine::encode(S::TRANSCRIBING, E::TRANSCRIBE_DONE),      S::TRANSCRIBED},
    {PipelineStateMachine::encode(S::TRANSCRIBING, E::TRANSCRIBE_FAIL),      S::ERROR_RECOVERABLE},
    {PipelineStateMachine::encode(S::TRANSCRIBING, E::TIMEOUT_FIRED),        S::TIMED_OUT},
    {PipelineStateMachine::encode(S::TRANSCRIBING, E::CANCEL),               S::CANCELLED},

    // From TRANSCRIBED
    {PipelineStateMachine::encode(S::TRANSCRIBED, E::GENERATE_START),        S::GENERATING},
    {PipelineStateMachine::encode(S::TRANSCRIBED, E::CANCEL),                S::CANCELLED},

    // From GENERATING
    {PipelineStateMachine::encode(S::GENERATING, E::GENERATE_DONE),          S::FEEDBACK_READY},
    {PipelineStateMachine::encode(S::GENERATING, E::GENERATE_FAIL),          S::ERROR_RECOVERABLE},
    {PipelineStateMachine::encode(S::GENERATING, E::TIMEOUT_FIRED),          S::TIMED_OUT},
    {PipelineStateMachine::encode(S::GENERATING, E::CANCEL),                 S::CANCELLED},

    // From ERROR_RECOVERABLE (Celery retry)
    {PipelineStateMachine::encode(S::ERROR_RECOVERABLE, E::RETRY_REQUESTED), S::AUDIO_PROCESSING},
    {PipelineStateMachine::encode(S::ERROR_RECOVERABLE, E::CANCEL),          S::CANCELLED},

    // From terminal states: only RESET is allowed
    {PipelineStateMachine::encode(S::FEEDBACK_READY,    E::RESET), S::IDLE},
    {PipelineStateMachine::encode(S::ERROR_FATAL,       E::RESET), S::IDLE},
    {PipelineStateMachine::encode(S::TIMED_OUT,         E::RESET), S::IDLE},
    {PipelineStateMachine::encode(S::CANCELLED,         E::RESET), S::IDLE},
};

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------
PipelineStateMachine::PipelineStateMachine(StuckStateConfig config)
    : config_(std::move(config))
    , state_entered_at_(std::chrono::steady_clock::now()) {}

uint16_t PipelineStateMachine::encode(PipelineState s, PipelineEvent e) noexcept {
    return (static_cast<uint16_t>(s) << 8) | static_cast<uint16_t>(e);
}

// ---------------------------------------------------------------------------
// transition()
// ---------------------------------------------------------------------------
Result<PipelineState>
PipelineStateMachine::transition(PipelineEvent event) {
    // Bounds check on event value (important for fuzzer-driven inputs)
    if (static_cast<uint8_t>(event) >= NUM_EVENTS) {
        return Result<PipelineState>::Err(
            Error{ErrorCode::INVALID_TRANSITION,
                  "Event value out of range",
                  "event=" + std::to_string(static_cast<uint8_t>(event))});
    }

    // Retry budget enforcement
    if (event == PipelineEvent::RETRY_REQUESTED) {
        if (retry_count_ >= config_.max_retries) {
            return Result<PipelineState>::Err(
                Error{ErrorCode::RETRY_BUDGET_EXCEEDED,
                      "Retry budget exhausted — should transition to ERROR_FATAL",
                      "max_retries=" + std::to_string(config_.max_retries)});
        }
        retry_count_++;
    }

    auto key = encode(state_, event);
    auto it  = VALID_TRANSITIONS.find(key);

    if (it == VALID_TRANSITIONS.end()) {
        return Result<PipelineState>::Err(
            Error{ErrorCode::INVALID_TRANSITION,
                  std::string("No valid transition from ") +
                      std::string(state_name(state_)) + " on event " +
                      std::string(event_name(event)),
                  "encode=" + std::to_string(key)});
    }

    PipelineState next = it->second;

    // Record the transition
    history_.push_back(StateTransition{
        .from_state = state_,
        .event      = event,
        .to_state   = next,
        .timestamp  = std::chrono::steady_clock::now(),
    });

    state_           = next;
    state_entered_at_ = std::chrono::steady_clock::now();

    return Result<PipelineState>::Ok(next);
}

// ---------------------------------------------------------------------------
// replay()
// ---------------------------------------------------------------------------
Result<PipelineState>
PipelineStateMachine::replay(const std::vector<PipelineEvent>& events) {
    reset();
    for (auto event : events) {
        auto result = transition(event);
        if (result.is_err()) return result;
    }
    return Result<PipelineState>::Ok(state_);
}

// ---------------------------------------------------------------------------
// Stuck state detection
// ---------------------------------------------------------------------------
bool PipelineStateMachine::is_stuck() const {
    return stuck_reason().has_value();
}

std::optional<std::string> PipelineStateMachine::stuck_reason() const {
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - state_entered_at_);
    auto max_time = max_time_in_state(state_);

    if (max_time.count() > 0 && elapsed > max_time) {
        return std::string(state_name(state_)) + " for " +
               std::to_string(elapsed.count()) + "s (max " +
               std::to_string(max_time.count()) + "s)";
    }
    return std::nullopt;
}

std::chrono::seconds
PipelineStateMachine::max_time_in_state(PipelineState s) const noexcept {
    switch (s) {
        case S::AUDIO_PROCESSING: return config_.max_processing_time;
        case S::TRANSCRIBING:     return config_.max_transcription_time;
        case S::GENERATING:       return config_.max_generation_time;
        case S::AUDIO_RECEIVED:
        case S::AUDIO_VALIDATED:
        case S::TRANSCRIBED:      return config_.max_idle_time;
        default:                   return std::chrono::seconds{0}; // No timeout
    }
}

// ---------------------------------------------------------------------------
// reset()
// ---------------------------------------------------------------------------
void PipelineStateMachine::reset() {
    state_            = PipelineState::IDLE;
    history_.clear();
    retry_count_      = 0;
    state_entered_at_ = std::chrono::steady_clock::now();
}

// ---------------------------------------------------------------------------
// Human-readable names
// ---------------------------------------------------------------------------
std::string_view PipelineStateMachine::state_name(PipelineState s) noexcept {
    switch (s) {
        case S::IDLE:               return "IDLE";
        case S::AUDIO_RECEIVED:     return "AUDIO_RECEIVED";
        case S::AUDIO_PROCESSING:   return "AUDIO_PROCESSING";
        case S::AUDIO_VALIDATED:    return "AUDIO_VALIDATED";
        case S::TRANSCRIBING:       return "TRANSCRIBING";
        case S::TRANSCRIBED:        return "TRANSCRIBED";
        case S::GENERATING:         return "GENERATING";
        case S::FEEDBACK_READY:     return "FEEDBACK_READY";
        case S::ERROR_RECOVERABLE:  return "ERROR_RECOVERABLE";
        case S::ERROR_FATAL:        return "ERROR_FATAL";
        case S::TIMED_OUT:          return "TIMED_OUT";
        case S::CANCELLED:          return "CANCELLED";
        default:                    return "UNKNOWN";
    }
}

std::string_view PipelineStateMachine::event_name(PipelineEvent e) noexcept {
    switch (e) {
        case E::AUDIO_UPLOAD:       return "AUDIO_UPLOAD";
        case E::VALIDATION_PASS:    return "VALIDATION_PASS";
        case E::VALIDATION_FAIL:    return "VALIDATION_FAIL";
        case E::PROCESSING_START:   return "PROCESSING_START";
        case E::PROCESSING_DONE:    return "PROCESSING_DONE";
        case E::PROCESSING_FAIL:    return "PROCESSING_FAIL";
        case E::TRANSCRIBE_START:   return "TRANSCRIBE_START";
        case E::TRANSCRIBE_DONE:    return "TRANSCRIBE_DONE";
        case E::TRANSCRIBE_FAIL:    return "TRANSCRIBE_FAIL";
        case E::GENERATE_START:     return "GENERATE_START";
        case E::GENERATE_DONE:      return "GENERATE_DONE";
        case E::GENERATE_FAIL:      return "GENERATE_FAIL";
        case E::TIMEOUT_FIRED:      return "TIMEOUT_FIRED";
        case E::RETRY_REQUESTED:    return "RETRY_REQUESTED";
        case E::CANCEL:             return "CANCEL";
        case E::RESET:              return "RESET";
        default:                    return "UNKNOWN";
    }
}

// ---------------------------------------------------------------------------
// Serialization (compact binary format for CorpusManager)
// Format: one byte per event, terminated by 0xFF
// ---------------------------------------------------------------------------
std::string PipelineStateMachine::serialize_history() const {
    std::string s;
    s.reserve(history_.size() + 1);
    for (const auto& t : history_) {
        s.push_back(static_cast<char>(static_cast<uint8_t>(t.event)));
    }
    s.push_back(static_cast<char>(0xFF)); // sentinel
    return s;
}

Result<std::vector<PipelineEvent>>
PipelineStateMachine::deserialize_events(std::string_view serialized) {
    std::vector<PipelineEvent> events;
    for (size_t i = 0; i < serialized.size(); i++) {
        uint8_t b = static_cast<uint8_t>(serialized[i]);
        if (b == 0xFF) break; // sentinel
        if (b >= NUM_EVENTS) {
            return Result<std::vector<PipelineEvent>>::Err(
                Error{ErrorCode::INVALID_TRANSITION,
                      "Deserialized event value out of range",
                      "byte=" + std::to_string(b) + " pos=" + std::to_string(i)});
        }
        events.push_back(static_cast<PipelineEvent>(b));
    }
    return Result<std::vector<PipelineEvent>>::Ok(std::move(events));
}

} // namespace hardening
