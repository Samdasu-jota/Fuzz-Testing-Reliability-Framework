#include "hardening/pipeline_state_machine.hpp"
#include <gtest/gtest.h>

using namespace hardening;
using S = PipelineState;
using E = PipelineEvent;

// ---------------------------------------------------------------------------
// Valid transitions (happy path)
// ---------------------------------------------------------------------------
TEST(PipelineStateMachine, HappyPath) {
    PipelineStateMachine sm;
    EXPECT_EQ(sm.current_state(), S::IDLE);

    ASSERT_TRUE(sm.transition(E::AUDIO_UPLOAD).is_ok());
    EXPECT_EQ(sm.current_state(), S::AUDIO_RECEIVED);

    ASSERT_TRUE(sm.transition(E::PROCESSING_START).is_ok());
    EXPECT_EQ(sm.current_state(), S::AUDIO_PROCESSING);

    ASSERT_TRUE(sm.transition(E::PROCESSING_DONE).is_ok());
    EXPECT_EQ(sm.current_state(), S::AUDIO_VALIDATED);

    ASSERT_TRUE(sm.transition(E::TRANSCRIBE_START).is_ok());
    EXPECT_EQ(sm.current_state(), S::TRANSCRIBING);

    ASSERT_TRUE(sm.transition(E::TRANSCRIBE_DONE).is_ok());
    EXPECT_EQ(sm.current_state(), S::TRANSCRIBED);

    ASSERT_TRUE(sm.transition(E::GENERATE_START).is_ok());
    EXPECT_EQ(sm.current_state(), S::GENERATING);

    ASSERT_TRUE(sm.transition(E::GENERATE_DONE).is_ok());
    EXPECT_EQ(sm.current_state(), S::FEEDBACK_READY);
}

// ---------------------------------------------------------------------------
// Invalid transitions
// ---------------------------------------------------------------------------
TEST(PipelineStateMachine, RejectsDirectTranscribeFromIdle) {
    PipelineStateMachine sm;
    auto r = sm.transition(E::TRANSCRIBE_START);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::INVALID_TRANSITION);
    // State must not change on failed transition
    EXPECT_EQ(sm.current_state(), S::IDLE);
}

TEST(PipelineStateMachine, RejectsBackwardTransition) {
    PipelineStateMachine sm;
    sm.transition(E::AUDIO_UPLOAD);
    sm.transition(E::PROCESSING_START);
    sm.transition(E::PROCESSING_DONE);
    // Try to go back to AUDIO_RECEIVED from AUDIO_VALIDATED
    auto r = sm.transition(E::AUDIO_UPLOAD);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::INVALID_TRANSITION);
    EXPECT_EQ(sm.current_state(), S::AUDIO_VALIDATED);
}

TEST(PipelineStateMachine, RejectsOutOfRangeEvent) {
    PipelineStateMachine sm;
    // 0xFF is way out of range for PipelineEvent
    auto r = sm.transition(static_cast<PipelineEvent>(0xFF));
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::INVALID_TRANSITION);
}

// ---------------------------------------------------------------------------
// Error handling and retry
// ---------------------------------------------------------------------------
TEST(PipelineStateMachine, FailsAndRetries) {
    PipelineStateMachine sm;
    sm.transition(E::AUDIO_UPLOAD);
    sm.transition(E::PROCESSING_START);
    sm.transition(E::PROCESSING_FAIL);
    EXPECT_EQ(sm.current_state(), S::ERROR_RECOVERABLE);

    sm.transition(E::RETRY_REQUESTED);
    EXPECT_EQ(sm.current_state(), S::AUDIO_PROCESSING);
    EXPECT_EQ(sm.retry_count(), 1u);
}

TEST(PipelineStateMachine, RejectsRetryAfterBudgetExhausted) {
    StuckStateConfig config;
    config.max_retries = 2;
    PipelineStateMachine sm(config);

    for (int i = 0; i < 2; i++) {
        sm.transition(E::AUDIO_UPLOAD);
        sm.transition(E::PROCESSING_START);
        sm.transition(E::PROCESSING_FAIL);
        sm.transition(E::RETRY_REQUESTED);
    }

    sm.transition(E::PROCESSING_FAIL);
    // Third retry should fail
    auto r = sm.transition(E::RETRY_REQUESTED);
    ASSERT_TRUE(r.is_err());
    EXPECT_EQ(r.error().code, ErrorCode::RETRY_BUDGET_EXCEEDED);
}

TEST(PipelineStateMachine, CancellationFromAnyState) {
    PipelineStateMachine sm;
    sm.transition(E::AUDIO_UPLOAD);
    sm.transition(E::PROCESSING_START);
    auto r = sm.transition(E::CANCEL);
    ASSERT_TRUE(r.is_ok());
    EXPECT_EQ(sm.current_state(), S::CANCELLED);
}

// ---------------------------------------------------------------------------
// Timeout
// ---------------------------------------------------------------------------
TEST(PipelineStateMachine, TimeoutFromProcessing) {
    PipelineStateMachine sm;
    sm.transition(E::AUDIO_UPLOAD);
    sm.transition(E::PROCESSING_START);
    auto r = sm.transition(E::TIMEOUT_FIRED);
    ASSERT_TRUE(r.is_ok());
    EXPECT_EQ(sm.current_state(), S::TIMED_OUT);
}

// ---------------------------------------------------------------------------
// replay()
// ---------------------------------------------------------------------------
TEST(PipelineStateMachine, ReplayHappyPath) {
    PipelineStateMachine sm;
    std::vector<E> events = {
        E::AUDIO_UPLOAD, E::PROCESSING_START, E::PROCESSING_DONE,
        E::TRANSCRIBE_START, E::TRANSCRIBE_DONE,
        E::GENERATE_START, E::GENERATE_DONE
    };
    auto r = sm.replay(events);
    ASSERT_TRUE(r.is_ok());
    EXPECT_EQ(r.value(), S::FEEDBACK_READY);
}

TEST(PipelineStateMachine, ReplayFailsOnInvalidTransition) {
    PipelineStateMachine sm;
    // Jump straight to TRANSCRIBE_START from IDLE — invalid
    std::vector<E> events = {E::TRANSCRIBE_START};
    auto r = sm.replay(events);
    ASSERT_TRUE(r.is_err());
}

TEST(PipelineStateMachine, ReplayResetsBeforeRunning) {
    PipelineStateMachine sm;
    sm.transition(E::AUDIO_UPLOAD); // Put it in non-IDLE state
    ASSERT_EQ(sm.current_state(), S::AUDIO_RECEIVED);

    // replay() should reset first
    std::vector<E> events = {E::AUDIO_UPLOAD, E::PROCESSING_START};
    auto r = sm.replay(events);
    ASSERT_TRUE(r.is_ok());
    EXPECT_EQ(r.value(), S::AUDIO_PROCESSING);
}

// ---------------------------------------------------------------------------
// Serialization roundtrip
// ---------------------------------------------------------------------------
TEST(PipelineStateMachine, SerializeDeserializeRoundtrip) {
    PipelineStateMachine sm;
    sm.transition(E::AUDIO_UPLOAD);
    sm.transition(E::PROCESSING_START);
    sm.transition(E::PROCESSING_DONE);

    std::string serialized = sm.serialize_history();
    auto events_result = PipelineStateMachine::deserialize_events(serialized);
    ASSERT_TRUE(events_result.is_ok());

    const auto& events = events_result.value();
    ASSERT_EQ(events.size(), 3u);
    EXPECT_EQ(events[0], E::AUDIO_UPLOAD);
    EXPECT_EQ(events[1], E::PROCESSING_START);
    EXPECT_EQ(events[2], E::PROCESSING_DONE);
}

// ---------------------------------------------------------------------------
// History tracking
// ---------------------------------------------------------------------------
TEST(PipelineStateMachine, TracksMTransitionHistory) {
    PipelineStateMachine sm;
    sm.transition(E::AUDIO_UPLOAD);
    sm.transition(E::PROCESSING_START);

    const auto& hist = sm.history();
    ASSERT_EQ(hist.size(), 2u);
    EXPECT_EQ(hist[0].from_state, S::IDLE);
    EXPECT_EQ(hist[0].event,      E::AUDIO_UPLOAD);
    EXPECT_EQ(hist[0].to_state,   S::AUDIO_RECEIVED);
}
