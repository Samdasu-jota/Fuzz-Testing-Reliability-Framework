// include/hardening/corpus_manager.hpp — Corpus organization and lifecycle management.
//
// CorpusManager organizes libFuzzer-discovered inputs across the following lifecycle:
//
//   SEED_VALID     → initial hand-crafted inputs covering known valid formats
//   SEED_BOUNDARY  → hand-crafted edge cases (min/max field values, empty inputs)
//   INTERESTING    → libFuzzer found coverage-expanding inputs (not crashes)
//   CRASH          → libFuzzer found a crash input
//   MINIMIZED      → crash reduced to minimal reproducer via -minimize_crash=1
//   REGRESSION     → minimized crash promoted after the bug is fixed; run in CI
//
// Storage layout on disk:
//   corpus/<target>/seeds/      — SEED_VALID, SEED_BOUNDARY
//   corpus/<target>/crashes/    — CRASH, MINIMIZED
//   corpus/<target>/regression/ — REGRESSION
//   corpus/<target>/manifest.json — CorpusManifest: all entries with metadata
//
// The CorpusManager does NOT run libFuzzer or the build system.
// It wraps the file I/O and manifest bookkeeping, and delegates to shell
// commands via std::system() only for the -merge=1 and -minimize_crash=1
// operations (which require the compiled fuzzer binary).

#pragma once

#include "hardening/result.hpp"
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace hardening {

// ---------------------------------------------------------------------------
// CorpusCategory — Lifecycle stage of a corpus entry
// ---------------------------------------------------------------------------

enum class CorpusCategory : uint8_t {
    SEED_VALID     = 0,  // Known-good minimal valid input (hand-crafted)
    SEED_BOUNDARY  = 1,  // Edge case seed (hand-crafted)
    INTERESTING    = 2,  // Coverage-expanding but not crashing
    CRASH          = 3,  // Causes crash or sanitizer violation
    MINIMIZED      = 4,  // Minimized reproducer (post -minimize_crash=1)
    REGRESSION     = 5   // Bug fixed; promoted to regression suite
};

// ---------------------------------------------------------------------------
// CorpusEntry — Metadata record for a single corpus input
// ---------------------------------------------------------------------------

struct CorpusEntry {
    std::string entry_id;           // Unique ID: "<target>/<sha256[:12]>"
    std::string target_name;        // e.g. "fuzz_audio_validator"
    std::string file_path;          // Absolute path to the input file on disk
    std::string sha256;             // SHA-256 hex digest of file contents
    size_t file_size_bytes{0};
    CorpusCategory category{CorpusCategory::SEED_VALID};
    std::string added_at;           // ISO-8601 timestamp when added
    std::string crash_category;     // If CRASH/MINIMIZED: CrashCategory name
    std::string dtc_code;           // Mapped DTC code (e.g. "AUD-001")
    std::string notes;              // Free-form notes
};

// ---------------------------------------------------------------------------
// CorpusManifest — All entries for one target, serializable to JSON
// ---------------------------------------------------------------------------

struct CorpusManifest {
    std::string target_name;
    std::string corpus_root;  // Absolute path to corpus/<target>/
    std::vector<CorpusEntry> entries;
    size_t total_seeds{0};
    size_t total_crashes{0};
    size_t total_regression{0};
};

// ---------------------------------------------------------------------------
// CorpusManager
// ---------------------------------------------------------------------------

class CorpusManager {
public:
    // corpus_root: path to the top-level corpus/ directory.
    // e.g. "/path/to/project/corpus"
    explicit CorpusManager(std::filesystem::path corpus_root);

    // -----------------------------------------------------------------------
    // Add an input to the corpus for a given target.
    //
    // Computes SHA-256, writes file to the appropriate subdirectory,
    // records metadata in the manifest. Deduplicates by SHA-256: if an entry
    // with the same hash already exists, returns it without writing again.
    //
    // data       : raw bytes of the input
    // target_name: e.g. "fuzz_audio_validator"
    // category   : lifecycle stage
    // notes      : optional free-form annotation
    // -----------------------------------------------------------------------
    [[nodiscard]] Result<CorpusEntry>
    add_input(std::span<const uint8_t> data,
              std::string_view target_name,
              CorpusCategory category,
              std::string_view notes = "");

    // Convenience: add from a string (for JSON/text inputs)
    [[nodiscard]] Result<CorpusEntry>
    add_text_input(std::string_view text,
                   std::string_view target_name,
                   CorpusCategory category,
                   std::string_view notes = "");

    // -----------------------------------------------------------------------
    // Promote a CRASH or MINIMIZED entry to REGRESSION.
    // Call this after verifying the Python-side fix.
    // Moves the file to corpus/<target>/regression/.
    // -----------------------------------------------------------------------
    [[nodiscard]] Result<CorpusEntry>
    promote_to_regression(const CorpusEntry& crash_entry,
                          std::string_view fix_notes = "");

    // -----------------------------------------------------------------------
    // Load all entries from disk manifest for a given target.
    // If no manifest exists, returns an empty CorpusManifest.
    // -----------------------------------------------------------------------
    [[nodiscard]] Result<CorpusManifest>
    load_manifest(std::string_view target_name) const;

    // -----------------------------------------------------------------------
    // Persist the manifest to corpus/<target>/manifest.json.
    // Called automatically after add_input() and promote_to_regression().
    // Can also be called manually after batch operations.
    // -----------------------------------------------------------------------
    [[nodiscard]] Result<void>
    save_manifest(const CorpusManifest& manifest) const;

    // -----------------------------------------------------------------------
    // Export a combined manifest for all targets as JSON string.
    // Used to produce the CI artifact (summary of all corpus entries).
    // -----------------------------------------------------------------------
    [[nodiscard]] Result<std::string>
    export_combined_manifest_json(
        const std::vector<std::string>& target_names) const;

    // -----------------------------------------------------------------------
    // Merge corpus using libFuzzer -merge=1.
    //
    // Runs: <binary_path> -merge=1 <seeds_dir> <crashes_dir>
    // Returns the number of new unique inputs added to seeds_dir.
    //
    // Requires the fuzzer binary to be built with the 'fuzzer' preset.
    // -----------------------------------------------------------------------
    [[nodiscard]] Result<size_t>
    merge_corpus(const std::filesystem::path& binary_path,
                 std::string_view target_name) const;

    // -----------------------------------------------------------------------
    // Minimize a crash input using libFuzzer -minimize_crash=1.
    //
    // Runs: <binary_path> -minimize_crash=1 -runs=1000000 <crash_file>
    // The minimized result is stored as a new MINIMIZED entry.
    //
    // Returns the minimized CorpusEntry.
    // -----------------------------------------------------------------------
    [[nodiscard]] Result<CorpusEntry>
    minimize_crash(const std::filesystem::path& binary_path,
                   const CorpusEntry& crash_entry);

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    // List all entries of a given category across all targets.
    [[nodiscard]] std::vector<CorpusEntry>
    list_entries(const std::vector<std::string>& target_names,
                 CorpusCategory category) const;

    // Check whether an input (by SHA-256) already exists in any manifest.
    [[nodiscard]] bool
    has_entry(std::string_view sha256, std::string_view target_name) const;

    // Compute SHA-256 of raw bytes. Returns 64-char lowercase hex string.
    static std::string compute_sha256(std::span<const uint8_t> data);

    // Human-readable name for a CorpusCategory.
    static std::string_view category_name(CorpusCategory cat) noexcept;

    // Return the subdirectory name for a given category.
    static std::string_view category_subdir(CorpusCategory cat) noexcept;

    const std::filesystem::path& corpus_root() const noexcept { return corpus_root_; }

private:
    std::filesystem::path corpus_root_;

    // Ensure all subdirectories for a target exist.
    [[nodiscard]] Result<void>
    ensure_target_dirs(std::string_view target_name) const;

    // Construct the file path for a new entry.
    std::filesystem::path
    make_entry_path(std::string_view target_name,
                    CorpusCategory category,
                    std::string_view sha256_prefix) const;

    // Parse a CorpusManifest from JSON string.
    static Result<CorpusManifest> parse_manifest_json(std::string_view json_text);

    // Serialize a CorpusManifest to JSON string.
    static std::string serialize_manifest_json(const CorpusManifest& manifest);

    // Get current UTC timestamp as ISO-8601 string.
    static std::string current_timestamp();
};

} // namespace hardening
