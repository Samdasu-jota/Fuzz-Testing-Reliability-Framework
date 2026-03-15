#pragma once

// result.hpp — Error-handling foundation for the SpeechGuard hardening framework.
//
// Every parse function in this framework returns Result<T> instead of throwing.
// This design is critical for three reasons:
//
//   1. Fuzzing safety: libFuzzer targets must never throw. If a parser throws on
//      a malformed input, the fuzzer cannot distinguish a caught exception from a
//      crash, reducing coverage-guided exploration effectiveness.
//
//   2. clang-tidy enforcement: All Result<T> return values are [[nodiscard]].
//      The clang-tidy modernize-use-nodiscard check flags any call site that
//      silently ignores an error — the same class of bug that lets malformed
//      Whisper JSON silently propagate to the database.
//
//   3. Monadic chaining: and_then() / map() let parse pipelines compose without
//      manual error-check boilerplate at every step.

#include <string>
#include <variant>
#include <functional>
#include <stdexcept>
#include <cassert>

namespace hardening {

// ---------------------------------------------------------------------------
// ErrorCode — canonical error classification matching the DTC taxonomy
// ---------------------------------------------------------------------------
enum class ErrorCode : uint32_t {
    // Audio validation
    INVALID_MAGIC_BYTES         = 1000,
    TRUNCATED_HEADER            = 1001,
    UNSUPPORTED_FORMAT          = 1002,
    HEADER_FIELD_OVERFLOW       = 1003,
    SAMPLE_RATE_OUT_OF_RANGE    = 1004,
    BIT_DEPTH_INVALID           = 1005,
    CHANNEL_COUNT_INVALID       = 1006,
    FILE_TOO_LARGE              = 1007,
    CHUNK_CHAIN_MALFORMED       = 1008,

    // Transcript normalization
    INVALID_UTF8_SEQUENCE       = 2000,
    CONTROL_CHAR_DETECTED       = 2001,
    EXCESSIVE_LENGTH            = 2002,
    NULL_BYTE_INJECTION         = 2003,
    PROMPT_INJECTION_DETECTED   = 2004,

    // JSON / API response parsing
    MALFORMED_JSON              = 3000,
    SCHEMA_VIOLATION            = 3001,
    MISSING_REQUIRED_FIELD      = 3002,
    TYPE_MISMATCH               = 3003,
    ARRAY_BOUNDS_EXCEEDED       = 3004,
    VALUE_OUT_OF_RANGE          = 3005,
    PARTIAL_RESPONSE            = 3006,

    // State machine
    INVALID_TRANSITION          = 4000,
    STUCK_STATE_DETECTED        = 4001,
    ILLEGAL_INITIAL_STATE       = 4002,
    RETRY_BUDGET_EXCEEDED       = 4003,

    // Fault injection
    INJECTION_TARGET_UNKNOWN    = 5000,
    INJECTION_BUDGET_EXCEEDED   = 5001,

    // Corpus / triage
    CORPUS_IO_ERROR             = 6000,
    SHA256_MISMATCH             = 6001,

    UNKNOWN                     = 9999,
};

// ---------------------------------------------------------------------------
// Error — carries a code, human-readable message, and optional context
// ---------------------------------------------------------------------------
struct Error {
    ErrorCode   code;
    std::string message;    // Human-readable explanation
    std::string context;    // Field name, byte offset, state name, etc.

    Error(ErrorCode c, std::string msg, std::string ctx = "")
        : code(c), message(std::move(msg)), context(std::move(ctx)) {}

    // DTC code for integration with the Speech AI Pipeline Diagnostic system.
    // Maps this error to the Python monitoring project's DTC namespace.
    [[nodiscard]] std::string dtc_code() const noexcept {
        switch (code) {
            case ErrorCode::INVALID_MAGIC_BYTES:
            case ErrorCode::TRUNCATED_HEADER:
            case ErrorCode::HEADER_FIELD_OVERFLOW:
            case ErrorCode::CHUNK_CHAIN_MALFORMED:
                return "AUD-001";
            case ErrorCode::SAMPLE_RATE_OUT_OF_RANGE:
            case ErrorCode::BIT_DEPTH_INVALID:
            case ErrorCode::CHANNEL_COUNT_INVALID:
                return "AUD-002";
            case ErrorCode::INVALID_UTF8_SEQUENCE:
            case ErrorCode::NULL_BYTE_INJECTION:
            case ErrorCode::PROMPT_INJECTION_DETECTED:
                return "STT-003";
            case ErrorCode::MALFORMED_JSON:
            case ErrorCode::PARTIAL_RESPONSE:
                return "STT-001";
            case ErrorCode::SCHEMA_VIOLATION:
            case ErrorCode::MISSING_REQUIRED_FIELD:
            case ErrorCode::TYPE_MISMATCH:
            case ErrorCode::VALUE_OUT_OF_RANGE:
                return "FBK-003";
            case ErrorCode::INVALID_TRANSITION:
            case ErrorCode::STUCK_STATE_DETECTED:
                return "STT-004";
            case ErrorCode::ARRAY_BOUNDS_EXCEEDED:
                return "SYS-001";
            default:
                return "UNKNOWN";
        }
    }
};

// ---------------------------------------------------------------------------
// Result<T> — value-or-error type (inspired by std::expected / Rust Result)
// ---------------------------------------------------------------------------
template<typename T>
class [[nodiscard]] Result {
public:
    // Factory methods — use these instead of constructors
    static Result<T> Ok(T value) {
        Result<T> r;
        r.data_ = std::move(value);
        return r;
    }

    static Result<T> Err(Error error) {
        Result<T> r;
        r.data_ = std::move(error);
        return r;
    }

    // State queries
    [[nodiscard]] bool is_ok()  const noexcept { return std::holds_alternative<T>(data_); }
    [[nodiscard]] bool is_err() const noexcept { return std::holds_alternative<Error>(data_); }

    // Value access — throws if wrong state (intended for post-check access)
    [[nodiscard]] const T& value() const & {
        if (is_err()) {
            throw std::logic_error(
                "Result::value() called on Err: " + std::get<Error>(data_).message);
        }
        return std::get<T>(data_);
    }

    [[nodiscard]] T& value() & {
        if (is_err()) {
            throw std::logic_error(
                "Result::value() called on Err: " + std::get<Error>(data_).message);
        }
        return std::get<T>(data_);
    }

    [[nodiscard]] T value() && {
        if (is_err()) {
            throw std::logic_error(
                "Result::value() called on Err: " + std::get<Error>(data_).message);
        }
        return std::move(std::get<T>(data_));
    }

    [[nodiscard]] const Error& error() const {
        if (is_ok()) {
            throw std::logic_error("Result::error() called on Ok value");
        }
        return std::get<Error>(data_);
    }

    // Safe value access with fallback — never throws
    [[nodiscard]] T value_or(T default_value) const noexcept {
        if (is_ok()) return std::get<T>(data_);
        return default_value;
    }

    // ---------------------------------------------------------------------------
    // Monadic combinators
    // ---------------------------------------------------------------------------

    // and_then: if Ok, apply f(value) which must return Result<U>;
    //           if Err, propagate the error unchanged.
    // Used to chain parse steps: parse_header().and_then(parse_fmt_chunk).and_then(...)
    template<typename F>
    [[nodiscard]] auto and_then(F&& func) const -> decltype(func(std::declval<const T&>())) {
        using ReturnType = decltype(func(std::declval<const T&>()));
        if (is_err()) {
            return ReturnType::Err(std::get<Error>(data_));
        }
        return func(std::get<T>(data_));
    }

    // map: if Ok, transform the value with f; if Err, propagate unchanged.
    // Used when the transformation cannot fail: .map([](auto x){ return x.field; })
    template<typename F>
    [[nodiscard]] auto map(F&& func) const -> Result<decltype(func(std::declval<const T&>()))> {
        using U = decltype(func(std::declval<const T&>()));
        if (is_err()) {
            return Result<U>::Err(std::get<Error>(data_));
        }
        return Result<U>::Ok(func(std::get<T>(data_)));
    }

    // map_err: transform the Error if Err; pass through Ok unchanged.
    template<typename F>
    [[nodiscard]] Result<T> map_err(F&& func) const {
        if (is_ok()) return *this;
        return Result<T>::Err(func(std::get<Error>(data_)));
    }

    // or_else: if Err, try an alternative; if Ok, pass through.
    template<typename F>
    [[nodiscard]] Result<T> or_else(F&& func) const {
        if (is_ok()) return *this;
        return func(std::get<Error>(data_));
    }

private:
    Result() = default;
    std::variant<T, Error> data_;
};

// ---------------------------------------------------------------------------
// Convenience: Result<void> specialization for operations that succeed/fail
// without producing a value (e.g., CorpusManager::promote_to_regression).
// ---------------------------------------------------------------------------
template<>
class [[nodiscard]] Result<void> {
public:
    static Result<void> Ok() {
        Result<void> r;
        r.ok_ = true;
        return r;
    }

    static Result<void> Err(Error error) {
        Result<void> r;
        r.ok_    = false;
        r.error_ = std::move(error);
        return r;
    }

    [[nodiscard]] bool is_ok()  const noexcept { return ok_; }
    [[nodiscard]] bool is_err() const noexcept { return !ok_; }

    [[nodiscard]] const Error& error() const {
        if (ok_) throw std::logic_error("Result<void>::error() called on Ok");
        return *error_;
    }

    template<typename F>
    [[nodiscard]] Result<void> and_then(F&& func) const {
        if (is_err()) return *this;
        return func();
    }

private:
    Result() = default;
    bool ok_{false};
    std::optional<Error> error_;
};

} // namespace hardening
