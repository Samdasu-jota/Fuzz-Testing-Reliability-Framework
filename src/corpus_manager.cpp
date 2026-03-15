// src/corpus_manager.cpp — CorpusManager implementation.

#include "hardening/corpus_manager.hpp"

#include <array>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <sstream>

// SHA-256 implementation (public domain, derived from RFC 6234 reference code)
// Included inline to avoid adding a dependency for a 64-line algorithm.
namespace {

// SHA-256 constants
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
inline uint32_t ch(uint32_t x, uint32_t y, uint32_t z)  { return (x & y) ^ (~x & z); }
inline uint32_t maj(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); }
inline uint32_t S0(uint32_t x) { return rotr32(x,2)  ^ rotr32(x,13) ^ rotr32(x,22); }
inline uint32_t S1(uint32_t x) { return rotr32(x,6)  ^ rotr32(x,11) ^ rotr32(x,25); }
inline uint32_t s0(uint32_t x) { return rotr32(x,7)  ^ rotr32(x,18) ^ (x >> 3); }
inline uint32_t s1(uint32_t x) { return rotr32(x,17) ^ rotr32(x,19) ^ (x >> 10); }

std::string sha256_hex(const uint8_t* data, size_t len) {
    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    };

    // Pre-process: append bit '1', zeros, and 64-bit length
    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80);
    while (msg.size() % 64 != 56) msg.push_back(0);
    uint64_t bit_len = static_cast<uint64_t>(len) * 8;
    for (int i = 7; i >= 0; --i)
        msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFF));

    // Process each 512-bit block
    for (size_t i = 0; i < msg.size(); i += 64) {
        uint32_t w[64];
        for (int j = 0; j < 16; ++j)
            w[j] = (static_cast<uint32_t>(msg[i + j*4])     << 24)
                 | (static_cast<uint32_t>(msg[i + j*4 + 1]) << 16)
                 | (static_cast<uint32_t>(msg[i + j*4 + 2]) <<  8)
                 |  static_cast<uint32_t>(msg[i + j*4 + 3]);
        for (int j = 16; j < 64; ++j)
            w[j] = s1(w[j-2]) + w[j-7] + s0(w[j-15]) + w[j-16];

        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int j = 0; j < 64; ++j) {
            uint32_t t1 = hh + S1(e) + ch(e,f,g) + K256[j] + w[j];
            uint32_t t2 = S0(a) + maj(a,b,c);
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d;
        h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }

    std::ostringstream oss;
    for (uint32_t x : h)
        oss << std::hex << std::setw(8) << std::setfill('0') << x;
    return oss.str();
}

std::string escape_json_string(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if (c == '"')  { out += "\\\""; }
        else if (c == '\\') { out += "\\\\"; }
        else if (c == '\n') { out += "\\n"; }
        else if (c == '\r') { out += "\\r"; }
        else if (c == '\t') { out += "\\t"; }
        else if (c < 0x20)  { out += "\\u00"; out += "0123456789abcdef"[c >> 4];
                               out += "0123456789abcdef"[c & 0xF]; }
        else out += static_cast<char>(c);
    }
    return out;
}

} // anonymous namespace

namespace hardening {

// ---------------------------------------------------------------------------
// Static helpers
// ---------------------------------------------------------------------------

std::string_view CorpusManager::category_name(CorpusCategory cat) noexcept {
    switch (cat) {
        case CorpusCategory::SEED_VALID:    return "SEED_VALID";
        case CorpusCategory::SEED_BOUNDARY: return "SEED_BOUNDARY";
        case CorpusCategory::INTERESTING:   return "INTERESTING";
        case CorpusCategory::CRASH:         return "CRASH";
        case CorpusCategory::MINIMIZED:     return "MINIMIZED";
        case CorpusCategory::REGRESSION:    return "REGRESSION";
        default:                            return "UNKNOWN";
    }
}

std::string_view CorpusManager::category_subdir(CorpusCategory cat) noexcept {
    switch (cat) {
        case CorpusCategory::SEED_VALID:
        case CorpusCategory::SEED_BOUNDARY:
        case CorpusCategory::INTERESTING:   return "seeds";
        case CorpusCategory::CRASH:
        case CorpusCategory::MINIMIZED:     return "crashes";
        case CorpusCategory::REGRESSION:    return "regression";
        default:                            return "seeds";
    }
}

std::string CorpusManager::compute_sha256(std::span<const uint8_t> data) {
    return sha256_hex(data.data(), data.size());
}

std::string CorpusManager::current_timestamp() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm utc{};
#if defined(_WIN32)
    gmtime_s(&utc, &t);
#else
    gmtime_r(&t, &utc);
#endif
    std::ostringstream oss;
    oss << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------

CorpusManager::CorpusManager(std::filesystem::path corpus_root)
    : corpus_root_(std::move(corpus_root)) {}

// ---------------------------------------------------------------------------
// ensure_target_dirs
// ---------------------------------------------------------------------------

Result<void> CorpusManager::ensure_target_dirs(std::string_view target_name) const {
    namespace fs = std::filesystem;
    const fs::path base = corpus_root_ / std::string(target_name);
    std::error_code ec;
    for (const char* sub : {"seeds", "crashes", "regression"}) {
        fs::create_directories(base / sub, ec);
        if (ec) {
            return Result<void>::Err(Error{ErrorCode::UNKNOWN,
                "Failed to create directory: " + (base / sub).string()
                + " — " + ec.message()});
        }
    }
    return Result<void>::Ok();
}

// ---------------------------------------------------------------------------
// make_entry_path
// ---------------------------------------------------------------------------

std::filesystem::path
CorpusManager::make_entry_path(std::string_view target_name,
                                CorpusCategory category,
                                std::string_view sha256_prefix) const {
    const std::string subdir(category_subdir(category));
    // Use first 12 chars of SHA-256 as filename (collision-resistant enough for a corpus)
    const std::string filename(sha256_prefix.substr(0, 12));
    return corpus_root_ / std::string(target_name) / subdir / filename;
}

// ---------------------------------------------------------------------------
// add_input
// ---------------------------------------------------------------------------

Result<CorpusEntry>
CorpusManager::add_input(std::span<const uint8_t> data,
                          std::string_view target_name,
                          CorpusCategory category,
                          std::string_view notes) {
    // Ensure directories exist
    auto dir_result = ensure_target_dirs(target_name);
    if (dir_result.is_err()) {
        return Result<CorpusEntry>::Err(dir_result.error());
    }

    // Compute SHA-256
    const std::string sha256 = compute_sha256(data);

    // Deduplicate: if already in the manifest, return existing entry
    if (has_entry(sha256, target_name)) {
        auto manifest_result = load_manifest(target_name);
        if (manifest_result.is_ok()) {
            for (const auto& e : manifest_result.value().entries) {
                if (e.sha256 == sha256) return Result<CorpusEntry>::Ok(e);
            }
        }
    }

    // Write file
    const std::filesystem::path file_path = make_entry_path(target_name, category, sha256);
    {
        std::ofstream out(file_path, std::ios::binary);
        if (!out) {
            return Result<CorpusEntry>::Err(Error{ErrorCode::UNKNOWN,
                "Failed to write corpus entry: " + file_path.string()});
        }
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }

    // Build entry
    CorpusEntry entry;
    entry.target_name     = std::string(target_name);
    entry.file_path       = file_path.string();
    entry.sha256          = sha256;
    entry.file_size_bytes = data.size();
    entry.category        = category;
    entry.added_at        = current_timestamp();
    entry.notes           = std::string(notes);
    entry.entry_id        = std::string(target_name) + "/" + sha256.substr(0, 12);

    // Update manifest
    auto manifest_result = load_manifest(target_name);
    CorpusManifest manifest = manifest_result.is_ok()
        ? manifest_result.value()
        : CorpusManifest{std::string(target_name), (corpus_root_ / std::string(target_name)).string(), {}};

    manifest.entries.push_back(entry);

    // Update counters
    manifest.total_seeds = 0;
    manifest.total_crashes = 0;
    manifest.total_regression = 0;
    for (const auto& e : manifest.entries) {
        switch (e.category) {
            case CorpusCategory::SEED_VALID:
            case CorpusCategory::SEED_BOUNDARY:
            case CorpusCategory::INTERESTING:
                ++manifest.total_seeds; break;
            case CorpusCategory::CRASH:
            case CorpusCategory::MINIMIZED:
                ++manifest.total_crashes; break;
            case CorpusCategory::REGRESSION:
                ++manifest.total_regression; break;
        }
    }

    auto save_result = save_manifest(manifest);
    if (save_result.is_err()) {
        return Result<CorpusEntry>::Err(save_result.error());
    }

    return Result<CorpusEntry>::Ok(std::move(entry));
}

Result<CorpusEntry>
CorpusManager::add_text_input(std::string_view text,
                               std::string_view target_name,
                               CorpusCategory category,
                               std::string_view notes) {
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
    const auto* ptr = reinterpret_cast<const uint8_t*>(text.data());
    return add_input(std::span<const uint8_t>(ptr, text.size()),
                     target_name, category, notes);
}

// ---------------------------------------------------------------------------
// promote_to_regression
// ---------------------------------------------------------------------------

Result<CorpusEntry>
CorpusManager::promote_to_regression(const CorpusEntry& crash_entry,
                                      std::string_view fix_notes) {
    namespace fs = std::filesystem;

    auto dir_result = ensure_target_dirs(crash_entry.target_name);
    if (dir_result.is_err()) {
        return Result<CorpusEntry>::Err(dir_result.error());
    }

    // Source file must exist
    const fs::path src = crash_entry.file_path;
    if (!fs::exists(src)) {
        return Result<CorpusEntry>::Err(Error{ErrorCode::UNKNOWN,
            "Crash file not found: " + src.string()});
    }

    // Destination: corpus/<target>/regression/<sha256_prefix>
    const fs::path dst = corpus_root_
        / crash_entry.target_name
        / "regression"
        / crash_entry.sha256.substr(0, 12);

    std::error_code ec;
    fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec);
    if (ec) {
        return Result<CorpusEntry>::Err(Error{ErrorCode::UNKNOWN,
            "Failed to copy crash file to regression/: " + ec.message()});
    }

    // Build promoted entry
    CorpusEntry promoted = crash_entry;
    promoted.category  = CorpusCategory::REGRESSION;
    promoted.file_path = dst.string();
    promoted.notes     = "Promoted from crash. Fix: " + std::string(fix_notes);
    promoted.added_at  = current_timestamp();

    // Update manifest
    auto manifest_result = load_manifest(crash_entry.target_name);
    if (manifest_result.is_err()) {
        return Result<CorpusEntry>::Err(manifest_result.error());
    }
    auto& manifest = manifest_result.value();

    // Replace or append
    bool found = false;
    for (auto& e : manifest.entries) {
        if (e.sha256 == crash_entry.sha256) {
            e = promoted;
            found = true;
            break;
        }
    }
    if (!found) manifest.entries.push_back(promoted);
    ++manifest.total_regression;

    auto save_result = save_manifest(manifest);
    if (save_result.is_err()) {
        return Result<CorpusEntry>::Err(save_result.error());
    }

    return Result<CorpusEntry>::Ok(std::move(promoted));
}

// ---------------------------------------------------------------------------
// load_manifest / save_manifest
// ---------------------------------------------------------------------------

Result<CorpusManifest>
CorpusManager::load_manifest(std::string_view target_name) const {
    const auto manifest_path = corpus_root_ / std::string(target_name) / "manifest.json";
    if (!std::filesystem::exists(manifest_path)) {
        // Return empty manifest
        CorpusManifest m;
        m.target_name  = std::string(target_name);
        m.corpus_root  = (corpus_root_ / std::string(target_name)).string();
        return Result<CorpusManifest>::Ok(std::move(m));
    }

    std::ifstream in(manifest_path);
    if (!in) {
        return Result<CorpusManifest>::Err(Error{ErrorCode::UNKNOWN,
            "Failed to open manifest: " + manifest_path.string()});
    }
    std::string json_text((std::istreambuf_iterator<char>(in)),
                            std::istreambuf_iterator<char>());
    return parse_manifest_json(json_text);
}

Result<void>
CorpusManager::save_manifest(const CorpusManifest& manifest) const {
    const auto manifest_path = corpus_root_
        / manifest.target_name / "manifest.json";
    std::ofstream out(manifest_path);
    if (!out) {
        return Result<void>::Err(Error{ErrorCode::UNKNOWN,
            "Failed to write manifest: " + manifest_path.string()});
    }
    out << serialize_manifest_json(manifest);
    return Result<void>::Ok();
}

// ---------------------------------------------------------------------------
// Manifest serialization (hand-rolled JSON, no external dependency)
// ---------------------------------------------------------------------------

std::string CorpusManager::serialize_manifest_json(const CorpusManifest& manifest) {
    std::ostringstream j;
    j << "{\n";
    j << "  \"target_name\": \"" << escape_json_string(manifest.target_name) << "\",\n";
    j << "  \"corpus_root\": \"" << escape_json_string(manifest.corpus_root) << "\",\n";
    j << "  \"total_seeds\": " << manifest.total_seeds << ",\n";
    j << "  \"total_crashes\": " << manifest.total_crashes << ",\n";
    j << "  \"total_regression\": " << manifest.total_regression << ",\n";
    j << "  \"entries\": [\n";

    for (size_t i = 0; i < manifest.entries.size(); ++i) {
        const auto& e = manifest.entries[i];
        j << "    {\n";
        j << "      \"entry_id\": \""        << escape_json_string(e.entry_id)     << "\",\n";
        j << "      \"target_name\": \""     << escape_json_string(e.target_name)  << "\",\n";
        j << "      \"file_path\": \""       << escape_json_string(e.file_path)    << "\",\n";
        j << "      \"sha256\": \""          << escape_json_string(e.sha256)       << "\",\n";
        j << "      \"file_size_bytes\": "   << e.file_size_bytes                  << ",\n";
        j << "      \"category\": \""        << category_name(e.category)          << "\",\n";
        j << "      \"added_at\": \""        << escape_json_string(e.added_at)     << "\",\n";
        j << "      \"crash_category\": \""  << escape_json_string(e.crash_category) << "\",\n";
        j << "      \"dtc_code\": \""        << escape_json_string(e.dtc_code)     << "\",\n";
        j << "      \"notes\": \""           << escape_json_string(e.notes)        << "\"\n";
        j << "    }";
        if (i + 1 < manifest.entries.size()) j << ",";
        j << "\n";
    }
    j << "  ]\n}\n";
    return j.str();
}

// ---------------------------------------------------------------------------
// Manifest parsing (minimal hand-rolled JSON reader)
// This only needs to parse what we wrote in serialize_manifest_json.
// ---------------------------------------------------------------------------

static std::string extract_string_field(std::string_view json, std::string_view key) {
    const std::string search = "\"" + std::string(key) + "\": \"";
    const size_t pos = json.find(search);
    if (pos == std::string_view::npos) return "";
    const size_t val_start = pos + search.size();
    size_t val_end = val_start;
    while (val_end < json.size()) {
        if (json[val_end] == '\\') { val_end += 2; continue; }
        if (json[val_end] == '"') break;
        ++val_end;
    }
    return std::string(json.substr(val_start, val_end - val_start));
}

static size_t extract_size_field(std::string_view json, std::string_view key) {
    const std::string search = "\"" + std::string(key) + "\": ";
    const size_t pos = json.find(search);
    if (pos == std::string_view::npos) return 0;
    size_t val_start = pos + search.size();
    size_t val_end = val_start;
    while (val_end < json.size()
           && std::isdigit(static_cast<unsigned char>(json[val_end]))) {
        ++val_end;
    }
    if (val_end == val_start) return 0;
    return std::stoull(std::string(json.substr(val_start, val_end - val_start)));
}

static CorpusCategory parse_category(std::string_view name) {
    if (name == "SEED_VALID")    return CorpusCategory::SEED_VALID;
    if (name == "SEED_BOUNDARY") return CorpusCategory::SEED_BOUNDARY;
    if (name == "INTERESTING")   return CorpusCategory::INTERESTING;
    if (name == "CRASH")         return CorpusCategory::CRASH;
    if (name == "MINIMIZED")     return CorpusCategory::MINIMIZED;
    if (name == "REGRESSION")    return CorpusCategory::REGRESSION;
    return CorpusCategory::SEED_VALID;
}

Result<CorpusManifest>
CorpusManager::parse_manifest_json(std::string_view json_text) {
    CorpusManifest manifest;
    manifest.target_name     = extract_string_field(json_text, "target_name");
    manifest.corpus_root     = extract_string_field(json_text, "corpus_root");
    manifest.total_seeds     = extract_size_field(json_text, "total_seeds");
    manifest.total_crashes   = extract_size_field(json_text, "total_crashes");
    manifest.total_regression = extract_size_field(json_text, "total_regression");

    // Parse entries array: find each object delimited by "entry_id"
    size_t search_start = 0;
    const std::string entry_marker = "\"entry_id\":";
    while (true) {
        const size_t entry_pos = json_text.find(entry_marker, search_start);
        if (entry_pos == std::string_view::npos) break;

        // Find the enclosing { by searching backward
        size_t obj_start = json_text.rfind('{', entry_pos);
        if (obj_start == std::string_view::npos) break;

        // Find the closing }
        int depth = 0;
        size_t obj_end = obj_start;
        while (obj_end < json_text.size()) {
            if (json_text[obj_end] == '{') ++depth;
            else if (json_text[obj_end] == '}') { if (--depth == 0) { ++obj_end; break; } }
            ++obj_end;
        }

        const std::string_view entry_json = json_text.substr(obj_start, obj_end - obj_start);

        CorpusEntry e;
        e.entry_id        = extract_string_field(entry_json, "entry_id");
        e.target_name     = extract_string_field(entry_json, "target_name");
        e.file_path       = extract_string_field(entry_json, "file_path");
        e.sha256          = extract_string_field(entry_json, "sha256");
        e.file_size_bytes = extract_size_field(entry_json, "file_size_bytes");
        e.category        = parse_category(extract_string_field(entry_json, "category"));
        e.added_at        = extract_string_field(entry_json, "added_at");
        e.crash_category  = extract_string_field(entry_json, "crash_category");
        e.dtc_code        = extract_string_field(entry_json, "dtc_code");
        e.notes           = extract_string_field(entry_json, "notes");

        manifest.entries.push_back(std::move(e));
        search_start = obj_end;
    }

    return Result<CorpusManifest>::Ok(std::move(manifest));
}

// ---------------------------------------------------------------------------
// export_combined_manifest_json
// ---------------------------------------------------------------------------

Result<std::string>
CorpusManager::export_combined_manifest_json(
    const std::vector<std::string>& target_names) const {
    std::ostringstream j;
    j << "{\n  \"manifests\": [\n";

    for (size_t i = 0; i < target_names.size(); ++i) {
        auto result = load_manifest(target_names[i]);
        if (result.is_err()) continue;
        const std::string sub = serialize_manifest_json(result.value());
        // Indent the sub-manifest by 4 spaces
        std::istringstream lines(sub);
        std::string line;
        bool first_line = true;
        while (std::getline(lines, line)) {
            if (first_line) { j << "    "; first_line = false; }
            else              j << "    ";
            j << line << "\n";
        }
        if (i + 1 < target_names.size()) j << "  ,\n";
    }
    j << "  ]\n}\n";
    return Result<std::string>::Ok(j.str());
}

// ---------------------------------------------------------------------------
// has_entry
// ---------------------------------------------------------------------------

bool CorpusManager::has_entry(std::string_view sha256,
                               std::string_view target_name) const {
    auto manifest_result = load_manifest(target_name);
    if (manifest_result.is_err()) return false;
    for (const auto& e : manifest_result.value().entries) {
        if (e.sha256 == sha256) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// list_entries
// ---------------------------------------------------------------------------

std::vector<CorpusEntry>
CorpusManager::list_entries(const std::vector<std::string>& target_names,
                             CorpusCategory category) const {
    std::vector<CorpusEntry> result;
    for (const auto& target : target_names) {
        auto manifest_result = load_manifest(target);
        if (manifest_result.is_err()) continue;
        for (const auto& e : manifest_result.value().entries) {
            if (e.category == category) result.push_back(e);
        }
    }
    return result;
}

// ---------------------------------------------------------------------------
// merge_corpus (wraps libFuzzer -merge=1)
// ---------------------------------------------------------------------------

Result<size_t>
CorpusManager::merge_corpus(const std::filesystem::path& binary_path,
                             std::string_view target_name) const {
    if (!std::filesystem::exists(binary_path)) {
        return Result<size_t>::Err(Error{ErrorCode::UNKNOWN,
            "Fuzzer binary not found: " + binary_path.string()
            + " — run: cmake --preset fuzzer && cmake --build build/fuzzer"});
    }

    const auto seeds_dir  = corpus_root_ / std::string(target_name) / "seeds";
    const auto crash_dir  = corpus_root_ / std::string(target_name) / "crashes";

    const std::string cmd = binary_path.string()
        + " -merge=1 "
        + "\"" + seeds_dir.string() + "\" "
        + "\"" + crash_dir.string() + "\" "
        + "2>&1";

    // Count seeds before merge
    size_t before = 0;
    for (const auto& _ : std::filesystem::directory_iterator(seeds_dir)) {
        (void)_; ++before;
    }

    int ret = std::system(cmd.c_str()); // NOLINT(cert-env33-c)
    if (ret != 0) {
        return Result<size_t>::Err(Error{ErrorCode::UNKNOWN,
            "libFuzzer -merge=1 exited with code " + std::to_string(ret)});
    }

    size_t after = 0;
    for (const auto& _ : std::filesystem::directory_iterator(seeds_dir)) {
        (void)_; ++after;
    }

    return Result<size_t>::Ok(after > before ? after - before : 0);
}

// ---------------------------------------------------------------------------
// minimize_crash (wraps libFuzzer -minimize_crash=1)
// ---------------------------------------------------------------------------

Result<CorpusEntry>
CorpusManager::minimize_crash(const std::filesystem::path& binary_path,
                               const CorpusEntry& crash_entry) {
    if (!std::filesystem::exists(binary_path)) {
        return Result<CorpusEntry>::Err(Error{ErrorCode::UNKNOWN,
            "Fuzzer binary not found: " + binary_path.string()});
    }

    const auto crash_dir = corpus_root_
        / crash_entry.target_name / "crashes";

    // libFuzzer writes minimized artifact as minimized-from-<sha256>
    const std::string cmd = binary_path.string()
        + " -minimize_crash=1"
        + " -runs=1000000"
        + " -artifact_prefix=\"" + crash_dir.string() + "/\""
        + " \"" + crash_entry.file_path + "\""
        + " 2>&1";

    int ret = std::system(cmd.c_str()); // NOLINT(cert-env33-c)
    if (ret != 0 && ret != 1) {
        // libFuzzer exits 1 when it finds a minimized crash (success)
        return Result<CorpusEntry>::Err(Error{ErrorCode::UNKNOWN,
            "libFuzzer -minimize_crash=1 exited with code " + std::to_string(ret)});
    }

    // Find the newly written minimized file
    std::filesystem::path minimized_path;
    const std::string prefix = "minimized-from-";
    for (const auto& entry : std::filesystem::directory_iterator(crash_dir)) {
        const std::string fname = entry.path().filename().string();
        if (fname.starts_with(prefix)) {
            minimized_path = entry.path();
            break;
        }
    }

    if (minimized_path.empty()) {
        return Result<CorpusEntry>::Err(Error{ErrorCode::UNKNOWN,
            "minimized crash file not found after -minimize_crash=1"});
    }

    // Read minimized file and add to corpus
    std::ifstream in(minimized_path, std::ios::binary);
    const std::vector<uint8_t> data((std::istreambuf_iterator<char>(in)),
                                     std::istreambuf_iterator<char>());
    const std::string notes = "Minimized from " + crash_entry.sha256.substr(0, 12);
    return add_input(std::span<const uint8_t>(data.data(), data.size()),
                     crash_entry.target_name, CorpusCategory::MINIMIZED, notes);
}

} // namespace hardening
