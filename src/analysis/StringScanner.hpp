#pragma once
#include "core/BinaryFile.hpp"
#include "formats/pe/PeImage.hpp"
#include "model/Models.hpp"
#include <cstddef>
#include <vector>

namespace sre {

class StringScanner {
public:
    std::vector<StringRecord> scan(const BinaryFile& file, const PeImage& pe, std::size_t min_length = 4) const;
};

} // namespace sre
