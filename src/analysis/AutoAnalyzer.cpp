#include "analysis/AutoAnalyzer.hpp"
#include <algorithm>
#include <cctype>
#include <deque>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace sre {
namespace {

struct SeedInfo {
    std::string origin;
    std::string name;
    std::uint64_t end_hint{};
    int confidence{};
    int priority{};
};

std::string hex_name(std::string_view prefix, std::uint64_t va) {
    std::ostringstream ss;
    ss << prefix << std::uppercase << std::hex << va;
    return ss.str();
}

bool executable_va(const PeImage& pe, std::uint64_t va) {
    const auto rva = pe.vaToRva(va);
    if (!rva) return false;
    const auto* sec = pe.sectionForRva(*rva);
    return sec && sec->executable;
}

void add_seed(std::map<std::uint64_t, SeedInfo>& seeds,
              std::uint64_t va,
              std::string origin,
              std::string name,
              std::uint64_t end_hint,
              int confidence,
              int priority) {
    auto [it, inserted] = seeds.try_emplace(va);
    auto& seed = it->second;
    if (inserted || priority > seed.priority) {
        seed.origin = std::move(origin);
        seed.name = std::move(name);
        seed.confidence = confidence;
        seed.priority = priority;
    } else if (seed.name.empty() && !name.empty()) {
        seed.name = std::move(name);
    }
    if (end_hint != 0 && (seed.end_hint == 0 || priority >= seed.priority)) {
        seed.end_hint = end_hint;
    }
}

bool starts_with_prologue(const std::vector<InstructionRecord>& ins, std::size_t i, bool is64) {
    if (i + 1 >= ins.size()) return false;
    const auto& a = ins[i];
    const auto& b = ins[i + 1];
    if (a.mnemonic != "push" || b.mnemonic != "mov") return false;
    const auto reg = is64 ? "rbp" : "ebp";
    const auto sp  = is64 ? "rsp" : "esp";
    return a.text.find(reg) != std::string::npos &&
           b.text.find(reg) != std::string::npos &&
           b.text.find(sp) != std::string::npos &&
           b.address == a.address + a.length;
}

std::string string_auto_name(const StringRecord& s) {
    std::string out = "a";
    bool upper_next = true;
    for (unsigned char ch : s.text) {
        if (std::isalnum(ch)) {
            char c = static_cast<char>(ch);
            if (upper_next) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            out.push_back(c);
            upper_next = false;
            if (out.size() >= 31) break;
        } else {
            upper_next = true;
        }
    }
    if (out.size() == 1) return hex_name("aString_", s.va);
    return out;
}

void unique_sort(std::vector<std::uint64_t>& values) {
    std::sort(values.begin(), values.end());
    values.erase(std::unique(values.begin(), values.end()), values.end());
}

} // namespace

AutoAnalysisResult AutoAnalyzer::analyze(
    const PeImage& pe,
    const std::vector<InstructionRecord>& instructions,
    const std::vector<StringRecord>& strings,
    const std::vector<std::uint64_t>& manual_function_seeds) const {

    AutoAnalysisResult result;
    if (!pe.valid() || instructions.empty()) return result;

    std::unordered_map<std::uint64_t, std::size_t> instruction_index;
    instruction_index.reserve(instructions.size() * 2);
    for (std::size_t i = 0; i < instructions.size(); ++i) {
        instruction_index.emplace(instructions[i].address, i);
    }

    std::unordered_map<std::uint64_t, const ImportSymbol*> imports_by_va;
    imports_by_va.reserve(pe.imports().size() * 2 + 1);
    for (const auto& imp : pe.imports()) imports_by_va.emplace(imp.iat_va, &imp);

    std::unordered_map<std::uint64_t, const StringRecord*> strings_by_va;
    strings_by_va.reserve(strings.size() * 2 + 1);
    for (const auto& str : strings) strings_by_va.emplace(str.va, &str);

    std::map<std::uint64_t, SeedInfo> seeds;

    // Strongest source on x64 Windows: exception directory / .pdata ranges.
    for (const auto& rf : pe.runtimeFunctions()) {
        if (!executable_va(pe, rf.begin_va) || !instruction_index.contains(rf.begin_va)) continue;
        add_seed(seeds, rf.begin_va, ".pdata", hex_name("sub_", rf.begin_va), rf.end_va, 98, 80);
    }

    if (executable_va(pe, pe.entryVa()) && instruction_index.contains(pe.entryVa())) {
        add_seed(seeds, pe.entryVa(), "entrypoint", "entry", 0, 100, 100);
    }

    for (const auto& exp : pe.exports()) {
        if (!executable_va(pe, exp.va) || !instruction_index.contains(exp.va)) continue;
        add_seed(seeds, exp.va, "export", exp.name.empty() ? hex_name("sub_", exp.va) : exp.name, 0, 100, 110);
    }

    for (const auto va : manual_function_seeds) {
        if (!executable_va(pe, va) || !instruction_index.contains(va)) continue;
        add_seed(seeds, va, "manual", hex_name("sub_", va), 0, 100, 120);
    }

    // Build all xrefs first. Direct CALL targets are strong secondary function seeds.
    for (const auto& ins : instructions) {
        if (ins.has_direct_target) {
            XrefRecord xr{};
            xr.from = ins.address;
            xr.to = ins.direct_target;
            xr.kind = ins.is_call ? "CALL" : (ins.is_conditional ? "JCC" : "JMP");
            result.xrefs.push_back(std::move(xr));
            ++result.stats.code_xrefs;

            if (ins.is_call && executable_va(pe, ins.direct_target) && instruction_index.contains(ins.direct_target)) {
                add_seed(seeds, ins.direct_target, "call-target", hex_name("sub_", ins.direct_target), 0, 85, 60);
            }
        }

        for (const auto target : ins.data_targets) {
            XrefRecord xr{};
            xr.from = ins.address;
            xr.to = target;
            if (imports_by_va.contains(target)) {
                xr.kind = ins.is_call ? "IMPORT_CALL" : "IMPORT";
                ++result.stats.import_xrefs;
            } else if (strings_by_va.contains(target)) {
                xr.kind = "STRING";
                ++result.stats.string_xrefs;
            } else {
                xr.kind = "DATA";
                ++result.stats.data_xrefs;
            }
            result.xrefs.push_back(std::move(xr));
        }
    }

    // Prologue discovery helps 32-bit images where .pdata is not available. On x64 it is
    // deliberately conservative and only supplements stronger sources.
    for (std::size_t i = 0; i + 1 < instructions.size(); ++i) {
        if (!starts_with_prologue(instructions, i, pe.is64())) continue;
        const auto va = instructions[i].address;
        if (!executable_va(pe, va)) continue;
        add_seed(seeds, va, "prologue", hex_name("sub_", va), 0, pe.is64() ? 55 : 65, 20);
    }

    // A call/prologue target inside an existing .pdata function is usually a local label,
    // not a separate function. Keep explicit/manual/export/entry seeds, drop weak overlaps.
    std::vector<std::pair<std::uint64_t, std::uint64_t>> pdata_ranges;
    pdata_ranges.reserve(pe.runtimeFunctions().size());
    for (const auto& rf : pe.runtimeFunctions()) pdata_ranges.emplace_back(rf.begin_va, rf.end_va);
    for (auto it = seeds.begin(); it != seeds.end();) {
        const auto va = it->first;
        const auto& seed = it->second;
        bool weak_inside_pdata = false;
        if (seed.origin == "call-target" || seed.origin == "prologue") {
            for (const auto& [begin, end] : pdata_ranges) {
                if (va > begin && va < end) { weak_inside_pdata = true; break; }
            }
        }
        if (weak_inside_pdata) it = seeds.erase(it);
        else ++it;
    }

    result.stats.seed_count = seeds.size();

    // Recursive control-flow traversal per function seed.
    for (const auto& [fn_start, seed] : seeds) {
        const auto start_it = instruction_index.find(fn_start);
        if (start_it == instruction_index.end()) continue;

        std::deque<std::uint64_t> work;
        std::unordered_set<std::uint64_t> queued;
        std::unordered_set<std::uint64_t> visited;
        std::set<std::uint64_t> leaders;
        std::vector<std::uint64_t> callees;

        work.push_back(fn_start);
        queued.insert(fn_start);
        leaders.insert(fn_start);

        auto in_hint_range = [&](std::uint64_t va) {
            return seed.end_hint == 0 || (va >= fn_start && va < seed.end_hint);
        };
        auto queue_target = [&](std::uint64_t va) {
            if (!in_hint_range(va) || !instruction_index.contains(va) || !executable_va(pe, va)) return;
            // Do not recursively absorb another known function.
            if (va != fn_start && seeds.contains(va)) return;
            leaders.insert(va);
            if (queued.insert(va).second) work.push_back(va);
        };

        while (!work.empty()) {
            const auto block_entry = work.front();
            work.pop_front();
            auto idx_it = instruction_index.find(block_entry);
            if (idx_it == instruction_index.end()) continue;
            std::size_t idx = idx_it->second;

            for (;;) {
                if (idx >= instructions.size()) break;
                const auto& ins = instructions[idx];
                if (!in_hint_range(ins.address)) break;
                if (idx != idx_it->second) {
                    const auto& prev = instructions[idx - 1];
                    if (ins.address != prev.address + prev.length) break;
                }
                if (visited.contains(ins.address)) break;
                if (ins.address != fn_start && seeds.contains(ins.address)) break;

                visited.insert(ins.address);

                if (ins.is_call && ins.has_direct_target && seeds.contains(ins.direct_target)) {
                    callees.push_back(ins.direct_target);
                }

                if (ins.is_return) break;

                if (ins.is_jump) {
                    if (ins.has_direct_target) {
                        if (ins.direct_target != fn_start && seeds.contains(ins.direct_target)) {
                            // An unconditional terminal jump to a known function is a tail-call candidate.
                            if (!ins.is_conditional) callees.push_back(ins.direct_target);
                        } else {
                            queue_target(ins.direct_target);
                        }
                    }
                    if (ins.is_conditional) {
                        queue_target(ins.address + ins.length);
                    }
                    break;
                }

                const auto next_va = ins.address + ins.length;
                if (idx + 1 >= instructions.size() || instructions[idx + 1].address != next_va) break;
                if (!in_hint_range(next_va)) break;
                if (next_va != fn_start && seeds.contains(next_va)) break;
                ++idx;
            }
        }

        if (visited.empty()) continue;

        std::vector<std::uint64_t> ordered(visited.begin(), visited.end());
        std::sort(ordered.begin(), ordered.end());

        // Every discontinuity is also a block leader.
        for (std::size_t i = 1; i < ordered.size(); ++i) {
            const auto prev_it = instruction_index.find(ordered[i - 1]);
            if (prev_it == instruction_index.end()) continue;
            const auto& prev = instructions[prev_it->second];
            if (ordered[i] != prev.address + prev.length) leaders.insert(ordered[i]);
        }

        std::vector<BasicBlockRecord> fn_blocks;
        for (std::size_t pos = 0; pos < ordered.size();) {
            const auto start = ordered[pos];
            if (!leaders.contains(start)) leaders.insert(start);

            BasicBlockRecord block{};
            block.function_address = fn_start;
            block.start_address = start;

            std::size_t j = pos;
            for (; j < ordered.size(); ++j) {
                const auto va = ordered[j];
                if (j != pos && leaders.contains(va)) break;
                const auto ins_it = instruction_index.find(va);
                if (ins_it == instruction_index.end()) break;
                const auto& ins = instructions[ins_it->second];
                block.instructions.push_back(va);
                block.end_address = ins.address + ins.length;
                if (ins.is_return || ins.is_jump) { ++j; break; }
                if (j + 1 < ordered.size() && ordered[j + 1] != ins.address + ins.length) { ++j; break; }
            }

            if (!block.instructions.empty()) fn_blocks.push_back(std::move(block));
            pos = (j > pos) ? j : pos + 1;
        }

        std::unordered_map<std::uint64_t, std::size_t> block_index;
        block_index.reserve(fn_blocks.size() * 2 + 1);
        for (std::size_t i = 0; i < fn_blocks.size(); ++i) block_index.emplace(fn_blocks[i].start_address, i);

        for (std::size_t bi = 0; bi < fn_blocks.size(); ++bi) {
            auto& block = fn_blocks[bi];
            if (block.instructions.empty()) continue;
            const auto last_va = block.instructions.back();
            const auto last_it = instruction_index.find(last_va);
            if (last_it == instruction_index.end()) continue;
            const auto& last = instructions[last_it->second];

            auto add_successor = [&](std::uint64_t target) {
                if (block_index.contains(target)) block.successors.push_back(target);
            };

            if (last.is_return) {
                block.terminal_kind = "RET";
            } else if (last.is_jump) {
                if (last.is_conditional) {
                    block.terminal_kind = "JCC";
                    if (last.has_direct_target) add_successor(last.direct_target);
                    add_successor(last.address + last.length);
                } else {
                    block.terminal_kind = last.has_direct_target ? "JMP" : "INDIRECT_JMP";
                    if (last.has_direct_target) add_successor(last.direct_target);
                }
            } else {
                block.terminal_kind = "FALLTHROUGH";
                add_successor(last.address + last.length);
            }
            unique_sort(block.successors);
        }

        for (auto& block : fn_blocks) {
            for (const auto succ : block.successors) {
                const auto succ_it = block_index.find(succ);
                if (succ_it != block_index.end()) fn_blocks[succ_it->second].predecessors.push_back(block.start_address);
            }
        }
        for (auto& block : fn_blocks) unique_sort(block.predecessors);

        FunctionRecord fn{};
        fn.address = fn_start;
        fn.name = seed.name.empty() ? hex_name("sub_", fn_start) : seed.name;
        fn.origin = seed.origin;
        fn.confidence = seed.confidence;
        fn.instruction_count = ordered.size();
        fn.basic_block_count = fn_blocks.size();
        fn.callees = std::move(callees);
        unique_sort(fn.callees);

        if (seed.end_hint != 0) {
            fn.end_address = seed.end_hint;
        } else {
            const auto last_it = instruction_index.find(ordered.back());
            fn.end_address = last_it == instruction_index.end()
                ? ordered.back()
                : instructions[last_it->second].address + instructions[last_it->second].length;
        }

        // Tiny terminal-jump functions are very commonly import or forwarding thunks.
        if (ordered.size() <= 3) {
            const auto last_it = instruction_index.find(ordered.back());
            if (last_it != instruction_index.end()) {
                const auto& last = instructions[last_it->second];
                fn.thunk = last.is_jump && !last.is_conditional;
            }
        }

        result.basic_blocks.insert(result.basic_blocks.end(), fn_blocks.begin(), fn_blocks.end());
        result.functions.push_back(std::move(fn));
    }

    std::sort(result.functions.begin(), result.functions.end(), [](const auto& a, const auto& b) { return a.address < b.address; });
    std::sort(result.basic_blocks.begin(), result.basic_blocks.end(), [](const auto& a, const auto& b) {
        if (a.function_address != b.function_address) return a.function_address < b.function_address;
        return a.start_address < b.start_address;
    });

    std::unordered_map<std::uint64_t, std::size_t> function_index;
    function_index.reserve(result.functions.size() * 2 + 1);
    for (std::size_t i = 0; i < result.functions.size(); ++i) function_index.emplace(result.functions[i].address, i);

    for (const auto& xr : result.xrefs) {
        if (xr.kind != "CALL") continue;
        const auto it = function_index.find(xr.to);
        if (it != function_index.end()) result.functions[it->second].callers.push_back(xr.from);
    }
    for (auto& fn : result.functions) unique_sort(fn.callers);

    // IDA-like automatic names database.
    std::map<std::uint64_t, NameRecord> names;
    auto put_name = [&](std::uint64_t va, std::string name, std::string kind, int priority) {
        // Priority encoded locally by kind order: existing strong names win unless this is a function/export.
        auto it = names.find(va);
        if (it == names.end()) {
            names.emplace(va, NameRecord{va, std::move(name), std::move(kind), true});
            return;
        }
        const bool strong = kind == "function" || kind == "export" || kind == "import";
        const bool existing_strong = it->second.kind == "function" || it->second.kind == "export" || it->second.kind == "import";
        (void)priority;
        if (strong && !existing_strong) it->second = NameRecord{va, std::move(name), std::move(kind), true};
    };

    for (const auto& fn : result.functions) put_name(fn.address, fn.name, "function", 100);
    for (const auto& exp : pe.exports()) {
        if (!exp.name.empty()) put_name(exp.va, exp.name, "export", 110);
    }
    for (const auto& imp : pe.imports()) {
        const std::string symbol = imp.name.empty() ? ("ord_" + std::to_string(imp.ordinal)) : imp.name;
        put_name(imp.iat_va, imp.module + "!" + symbol, "import", 120);
    }
    for (const auto& str : strings) put_name(str.va, string_auto_name(str), "string", 80);

    for (const auto& ins : instructions) {
        if (ins.has_direct_target && ins.is_jump && instruction_index.contains(ins.direct_target) && !function_index.contains(ins.direct_target)) {
            put_name(ins.direct_target, hex_name("loc_", ins.direct_target), "label", 60);
        }
        for (const auto target : ins.data_targets) {
            if (!names.contains(target)) put_name(target, hex_name("off_", target), "data", 30);
        }
    }

    result.names.reserve(names.size());
    for (auto& [_, name] : names) result.names.push_back(std::move(name));

    std::sort(result.xrefs.begin(), result.xrefs.end(), [](const auto& a, const auto& b) {
        if (a.to != b.to) return a.to < b.to;
        if (a.from != b.from) return a.from < b.from;
        return a.kind < b.kind;
    });
    result.xrefs.erase(std::unique(result.xrefs.begin(), result.xrefs.end(), [](const auto& a, const auto& b) {
        return a.from == b.from && a.to == b.to && a.kind == b.kind;
    }), result.xrefs.end());

    result.stats.recursive_functions = result.functions.size();
    result.stats.basic_blocks = result.basic_blocks.size();
    return result;
}

} // namespace sre
