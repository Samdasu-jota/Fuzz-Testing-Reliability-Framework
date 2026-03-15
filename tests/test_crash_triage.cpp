#include "hardening/crash_triage.hpp"
#include <gtest/gtest.h>

using namespace hardening;

// ---------------------------------------------------------------------------
// CrashCategory classification from ASan output
// ---------------------------------------------------------------------------
TEST(CrashTriager, ClassifiesHeapBufferOverflow) {
    CrashTriager t;
    auto cat = t.classify_asan_output(
        "==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address...");
    EXPECT_EQ(cat, CrashCategory::CRASH_HEAP_OVERFLOW);
}

TEST(CrashTriager, ClassifiesUseAfterFree) {
    CrashTriager t;
    auto cat = t.classify_asan_output(
        "==12345==ERROR: AddressSanitizer: use-after-free on address...");
    EXPECT_EQ(cat, CrashCategory::CRASH_USE_AFTER_FREE);
}

TEST(CrashTriager, ClassifiesStackOverflow) {
    CrashTriager t;
    auto cat = t.classify_asan_output(
        "==12345==ERROR: AddressSanitizer: stack-buffer-overflow");
    EXPECT_EQ(cat, CrashCategory::CRASH_STACK_OVERFLOW);
}

// ---------------------------------------------------------------------------
// Severity assignment
// ---------------------------------------------------------------------------
TEST(CrashTriager, HeapOverflowIsCritical) {
    EXPECT_EQ(CrashTriager::default_severity(CrashCategory::CRASH_HEAP_OVERFLOW),
              SeverityLevel::CRITICAL);
}

TEST(CrashTriager, MalformedOutputIsHigh) {
    EXPECT_EQ(CrashTriager::default_severity(CrashCategory::MALFORMED_OUTPUT),
              SeverityLevel::HIGH);
}

TEST(CrashTriager, StuckStateIsMedium) {
    EXPECT_EQ(CrashTriager::default_severity(CrashCategory::STUCK_STATE),
              SeverityLevel::MEDIUM);
}

// ---------------------------------------------------------------------------
// DTC code mapping (bridges to Speech AI Pipeline Diagnostic project)
// ---------------------------------------------------------------------------
TEST(CrashTriager, AudioTargetHeapOverflowMapsToAUD001) {
    auto dtc = CrashTriager::map_to_dtc_code(
        CrashCategory::CRASH_HEAP_OVERFLOW, "fuzz_audio_validator");
    EXPECT_EQ(dtc, "AUD-001");
}

TEST(CrashTriager, JsonTargetSchemaViolationMapsToFBK003) {
    auto dtc = CrashTriager::map_to_dtc_code(
        CrashCategory::SCHEMA_VIOLATION, "fuzz_json_parser");
    EXPECT_EQ(dtc, "FBK-003");
}

TEST(CrashTriager, StateTargetMapsToSTT004) {
    auto dtc = CrashTriager::map_to_dtc_code(
        CrashCategory::INVALID_STATE_TRANSITION, "fuzz_pipeline_state_machine");
    EXPECT_EQ(dtc, "STT-004");
}

// ---------------------------------------------------------------------------
// Python component mapping
// ---------------------------------------------------------------------------
TEST(CrashTriager, AudioTargetMapsToPythonAudioProcessing) {
    auto component = CrashTriager::map_to_python_component("fuzz_audio_validator");
    EXPECT_NE(component.find("audio_processing"), std::string::npos);
}

TEST(CrashTriager, JsonTargetMapsToPythonFeedbackService) {
    auto component = CrashTriager::map_to_python_component("fuzz_json_parser");
    EXPECT_NE(component.find("feedback_service"), std::string::npos);
}

// ---------------------------------------------------------------------------
// Full triage report
// ---------------------------------------------------------------------------
TEST(CrashTriager, TriageProducesValidReport) {
    CrashTriager t;
    auto report = t.triage(
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow",
        "fuzz_audio_validator",
        "corpus/audio_validator/crashes/crash-abc123",
        "abc123def456"
    );

    EXPECT_EQ(report.category, CrashCategory::CRASH_HEAP_OVERFLOW);
    EXPECT_EQ(report.severity, SeverityLevel::CRITICAL);
    EXPECT_EQ(report.target_name, "fuzz_audio_validator");
    EXPECT_EQ(report.dtc_code, "AUD-001");
    EXPECT_FALSE(report.report_id.empty());
    EXPECT_FALSE(report.reproduce_command.empty());
}

TEST(CrashTriager, TriageReportSerializesToJSON) {
    CrashTriager t;
    auto report = t.triage(
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow",
        "fuzz_audio_validator",
        "corpus/audio_validator/crashes/crash-abc123",
        "abc123"
    );

    std::string json = report.to_json();
    EXPECT_NE(json.find("report_id"), std::string::npos);
    EXPECT_NE(json.find("CRASH_HEAP_OVERFLOW"), std::string::npos);
    EXPECT_NE(json.find("CRITICAL"), std::string::npos);
    EXPECT_NE(json.find("AUD-001"), std::string::npos);
    EXPECT_NE(json.find("audio_processing"), std::string::npos);
}

TEST(CrashTriager, CategoryAndSeverityNames) {
    EXPECT_EQ(CrashTriageReport::category_name(CrashCategory::CRASH_HEAP_OVERFLOW),
              "CRASH_HEAP_OVERFLOW");
    EXPECT_EQ(CrashTriageReport::severity_name(SeverityLevel::CRITICAL),
              "CRITICAL");
    EXPECT_EQ(CrashTriageReport::category_name(CrashCategory::UNKNOWN),
              "UNKNOWN");
}
