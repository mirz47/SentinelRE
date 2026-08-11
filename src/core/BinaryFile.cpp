#include "core/BinaryFile.hpp"
#include <fstream>
#include <limits>

namespace sre {

bool BinaryFile::load(const std::filesystem::path& path, std::string& error) {
    clear();

    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input) {
        error = "Could not open file.";
        return false;
    }

    const auto end = input.tellg();
    if (end <= 0) {
        error = "File is empty or size could not be determined.";
        return false;
    }
    if (static_cast<unsigned long long>(end) > static_cast<unsigned long long>(std::numeric_limits<std::size_t>::max())) {
        error = "File is too large for this build.";
        return false;
    }

    bytes_.resize(static_cast<std::size_t>(end));
    input.seekg(0, std::ios::beg);
    if (!input.read(reinterpret_cast<char*>(bytes_.data()), static_cast<std::streamsize>(bytes_.size()))) {
        clear();
        error = "Failed while reading file.";
        return false;
    }

    path_ = path;
    return true;
}

void BinaryFile::clear() {
    path_.clear();
    bytes_.clear();
}

} // namespace sre
