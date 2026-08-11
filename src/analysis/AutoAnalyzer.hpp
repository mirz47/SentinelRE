#pragma once
#include "formats/pe/PeImage.hpp"
#include "model/Models.hpp"
#include <cstdint>
#include <vector>

namespace sre {

struct AutoAnalysisResult {
    std::vector<XrefRecord> xrefs;
    std::vector<FunctionRecord> functions;
    std::vector<BasicBlockRecord> basic_blocks;
    std::vector<NameRecord> names;
    AnalysisStats stats;
};

class AutoAnalyzer {
public:
    AutoAnalysisResult analyze(
        const PeImage& pe,
        const std::vector<InstructionRecord>& instructions,
        const std::vector<StringRecord>& strings,
        const std::vector<std::uint64_t>& manual_function_seeds = {}) const;
};

} // namespace sre
