#include "analysis/StringScanner.hpp"
#include <algorithm>
#include <cctype>
#include <string>

namespace sre {
namespace {

bool printable(unsigned char c) {
    return (c >= 0x20 && c <= 0x7e) || c == '\t';
}

std::uint64_t offset_to_va(const PeImage& pe, std::uint32_t offset) {
    for (const auto& sec : pe.sections()) {
        if (offset >= sec.raw_offset && offset < sec.raw_offset + sec.raw_size) {
            return pe.imageBase() + sec.virtual_address + (offset - sec.raw_offset);
        }
    }
    return pe.imageBase() + offset;
}

} // namespace

std::vector<StringRecord> StringScanner::scan(const BinaryFile& file, const PeImage& pe, std::size_t min_length) const {
    std::vector<StringRecord> out;
    const auto data = file.span();

    // ASCII strings.
    for (std::size_t i = 0; i < data.size();) {
        if (!printable(data[i])) { ++i; continue; }
        const std::size_t start = i;
        std::string text;
        while (i < data.size() && printable(data[i])) {
            text.push_back(static_cast<char>(data[i++]));
            if (text.size() >= 4096) break;
        }
        if (text.size() >= min_length) {
            StringRecord rec{};
            rec.file_offset = static_cast<std::uint32_t>(start);
            rec.va = offset_to_va(pe, rec.file_offset);
            rec.text = std::move(text);
            out.push_back(std::move(rec));
        }
    }

    // Common UTF-16LE subset. We deliberately render ASCII-range code points in v0.1.
    for (std::size_t i = 0; i + 1 < data.size();) {
        if (!printable(data[i]) || data[i + 1] != 0) { ++i; continue; }
        const std::size_t start = i;
        std::string text;
        while (i + 1 < data.size() && printable(data[i]) && data[i + 1] == 0) {
            text.push_back(static_cast<char>(data[i]));
            i += 2;
            if (text.size() >= 4096) break;
        }
        if (text.size() >= min_length) {
            StringRecord rec{};
            rec.file_offset = static_cast<std::uint32_t>(start);
            rec.va = offset_to_va(pe, rec.file_offset);
            rec.text = std::move(text);
            rec.wide = true;
            out.push_back(std::move(rec));
        }
    }

    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.va < b.va; });
    return out;
}

} // namespace sre
