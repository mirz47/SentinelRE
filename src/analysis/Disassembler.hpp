#pragma once
#include "core/BinaryFile.hpp"
#include "formats/pe/PeImage.hpp"
#include "model/Models.hpp"
#include <string>
#include <vector>

namespace sre {

class Disassembler {
public:
    bool run(const BinaryFile& file, const PeImage& pe, std::vector<InstructionRecord>& out, std::string& error) const;
};

} // namespace sre
