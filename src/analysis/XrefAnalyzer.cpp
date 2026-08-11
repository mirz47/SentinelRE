#include "analysis/XrefAnalyzer.hpp"
#include <algorithm>
#include <iomanip>
#include <map>
#include <sstream>

namespace sre {
namespace {

std::string auto_name(std::uint64_t va) {
    std::ostringstream ss;
    ss << "sub_" << std::uppercase << std::hex << va;
    return ss.str();
}

bool executable_va(const PeImage& pe, std::uint64_t va) {
    const auto rva = pe.vaToRva(va);
    if (!rva) return false;
    const auto* sec = pe.sectionForRva(*rva);
    return sec && sec->executable;
}

FunctionRecord& ensure_function(std::map<std::uint64_t, FunctionRecord>& functions, std::uint64_t va, std::string origin) {
    auto [it, inserted] = functions.try_emplace(va);
    auto& fn = it->second;
    if (inserted || fn.address == 0) fn.address = va;
    if (fn.name.empty()) fn.name = auto_name(va);
    if (fn.origin.empty()) fn.origin = std::move(origin);
    return fn;
}

} // namespace

XrefAnalysisResult XrefAnalyzer::analyze(const PeImage& pe, const std::vector<InstructionRecord>& instructions) const {
    XrefAnalysisResult result;
    std::map<std::uint64_t, FunctionRecord> functions;

    // On 64-bit Windows the exception directory is one of the strongest sources of real function ranges.
    for (const auto& rf : pe.runtimeFunctions()) {
        if (!executable_va(pe, rf.begin_va)) continue;
        auto& fn = ensure_function(functions, rf.begin_va, ".pdata");
        fn.end_address = rf.end_va;
    }

    {
        auto& entry = ensure_function(functions, pe.entryVa(), "entrypoint");
        entry.name = "entry";
    }

    for (const auto& exp : pe.exports()) {
        if (!executable_va(pe, exp.va)) continue;
        auto& fn = ensure_function(functions, exp.va, "export");
        fn.name = exp.name.empty() ? auto_name(exp.va) : exp.name;
        fn.origin = "export";
    }

    for (const auto& ins : instructions) {
        if (ins.has_direct_target) {
            XrefRecord xr{};
            xr.from = ins.address;
            xr.to = ins.direct_target;
            xr.kind = ins.is_call ? "CALL" : (ins.is_conditional ? "JCC" : "JMP");
            result.xrefs.push_back(std::move(xr));

            if (ins.is_call && executable_va(pe, ins.direct_target)) {
                auto& fn = ensure_function(functions, ins.direct_target, "call-target");
                fn.callers.push_back(ins.address);
            }
        }

        for (const auto target : ins.data_targets) {
            XrefRecord xr{};
            xr.from = ins.address;
            xr.to = target;
            xr.kind = "DATA";
            result.xrefs.push_back(std::move(xr));
        }
    }

    for (auto& [_, fn] : functions) {
        std::sort(fn.callers.begin(), fn.callers.end());
        fn.callers.erase(std::unique(fn.callers.begin(), fn.callers.end()), fn.callers.end());
        result.functions.push_back(std::move(fn));
    }

    std::sort(result.xrefs.begin(), result.xrefs.end(), [](const auto& a, const auto& b) {
        if (a.to != b.to) return a.to < b.to;
        if (a.from != b.from) return a.from < b.from;
        return a.kind < b.kind;
    });
    result.xrefs.erase(std::unique(result.xrefs.begin(), result.xrefs.end(), [](const auto& a, const auto& b) {
        return a.from == b.from && a.to == b.to && a.kind == b.kind;
    }), result.xrefs.end());

    return result;
}

} // namespace sre
