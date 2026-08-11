#pragma once
#include "formats/pe/PeImage.hpp"
#include "model/Models.hpp"
#include <vector>

namespace sre {

struct XrefAnalysisResult {
    std::vector<XrefRecord> xrefs;
    std::vector<FunctionRecord> functions;
};

class XrefAnalyzer {
public:
    XrefAnalysisResult analyze(const PeImage& pe, const std::vector<InstructionRecord>& instructions) const;
};

} // namespace sre
