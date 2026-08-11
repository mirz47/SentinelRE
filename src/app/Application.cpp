#include "app/Application.hpp"
#include "analysis/AutoAnalyzer.hpp"
#include "analysis/Disassembler.hpp"
#include "analysis/StringScanner.hpp"
#include <algorithm>
#include <sstream>
#include <utility>

namespace sre {

void Application::addLog(std::string message) {
    log_.push_back(std::move(message));
}

bool Application::openFile(const std::filesystem::path& path) {
    closeFile();
    addLog("Loading: " + path.string());

    std::string error;
    if (!file_.load(path, error)) {
        addLog("ERROR: " + error);
        return false;
    }
    if (!pe_.parse(file_, error)) {
        addLog("ERROR: " + error);
        file_.clear();
        return false;
    }

    Disassembler disassembler;
    if (!disassembler.run(file_, pe_, instructions_, error)) {
        addLog("WARNING: " + error);
    }

    StringScanner scanner;
    strings_ = scanner.scan(file_, pe_, 4);

    if (!reanalyze()) {
        addLog("WARNING: Auto analysis produced no functions.");
    }

    selected_address_ = pe_.entryVa();
    ++navigation_serial_;

    std::ostringstream ss;
    ss << "Loaded " << (pe_.is64() ? "PE32+" : "PE32")
       << " | sections=" << pe_.sections().size()
       << " | instructions=" << instructions_.size()
       << " | functions=" << functions_.size()
       << " | blocks=" << basic_blocks_.size()
       << " | xrefs=" << xrefs_.size()
       << " | strings=" << strings_.size();
    addLog(ss.str());
    return true;
}

bool Application::reanalyze() {
    if (!pe_.valid() || instructions_.empty()) return false;

    AutoAnalyzer analyzer;
    auto analysis = analyzer.analyze(pe_, instructions_, strings_, manual_function_seeds_);
    xrefs_ = std::move(analysis.xrefs);
    functions_ = std::move(analysis.functions);
    basic_blocks_ = std::move(analysis.basic_blocks);
    names_ = std::move(analysis.names);
    analysis_stats_ = analysis.stats;

    // Re-apply user names after every analysis pass.
    for (const auto& [va, name] : user_symbols_) {
        bool found_name = false;
        for (auto& rec : names_) {
            if (rec.address == va) {
                rec.name = name;
                rec.kind = "user";
                rec.automatic = false;
                found_name = true;
                break;
            }
        }
        if (!found_name) names_.push_back(NameRecord{va, name, "user", false});
        for (auto& fn : functions_) {
            if (fn.address == va) fn.name = name;
        }
    }
    std::sort(names_.begin(), names_.end(), [](const auto& a, const auto& b) { return a.address < b.address; });
    rebuildSymbolMap();

    std::ostringstream ss;
    ss << "Auto analysis: seeds=" << analysis_stats_.seed_count
       << " functions=" << analysis_stats_.recursive_functions
       << " basic-blocks=" << analysis_stats_.basic_blocks
       << " code-xrefs=" << analysis_stats_.code_xrefs
       << " data-xrefs=" << analysis_stats_.data_xrefs
       << " import-xrefs=" << analysis_stats_.import_xrefs
       << " string-xrefs=" << analysis_stats_.string_xrefs;
    addLog(ss.str());
    return !functions_.empty();
}

bool Application::createFunction(std::uint64_t va) {
    const auto it = std::lower_bound(instructions_.begin(), instructions_.end(), va,
        [](const InstructionRecord& ins, std::uint64_t address) { return ins.address < address; });
    if (it == instructions_.end() || it->address != va) {
        addLog("Create function failed: selected address is not an instruction boundary.");
        return false;
    }
    if (std::find(manual_function_seeds_.begin(), manual_function_seeds_.end(), va) == manual_function_seeds_.end()) {
        manual_function_seeds_.push_back(va);
        std::sort(manual_function_seeds_.begin(), manual_function_seeds_.end());
    }
    const bool ok = reanalyze();
    if (ok) addLog("Manual function created at 0x" + [&] { std::ostringstream s; s << std::hex << std::uppercase << va; return s.str(); }());
    return ok;
}

bool Application::renameAddress(std::uint64_t va, const std::string& name) {
    if (name.empty()) return false;
    user_symbols_[va] = name;

    bool found = false;
    for (auto& rec : names_) {
        if (rec.address == va) {
            rec.name = name;
            rec.kind = "user";
            rec.automatic = false;
            found = true;
            break;
        }
    }
    if (!found) names_.push_back(NameRecord{va, name, "user", false});
    std::sort(names_.begin(), names_.end(), [](const auto& a, const auto& b) { return a.address < b.address; });

    for (auto& fn : functions_) {
        if (fn.address == va) fn.name = name;
    }
    rebuildSymbolMap();
    addLog("Renamed address to '" + name + "'.");
    return true;
}

void Application::rebuildSymbolMap() {
    symbols_.clear();
    symbols_.reserve(names_.size() * 2 + 1);
    for (const auto& name : names_) symbols_[name.address] = name.name;
    for (const auto& [va, name] : user_symbols_) symbols_[va] = name;
}

void Application::closeFile() {
    file_.clear();
    pe_.clear();
    instructions_.clear();
    strings_.clear();
    xrefs_.clear();
    functions_.clear();
    basic_blocks_.clear();
    names_.clear();
    analysis_stats_ = {};
    symbols_.clear();
    user_symbols_.clear();
    manual_function_seeds_.clear();
    log_.clear();
    selected_address_ = 0;
    ++navigation_serial_;
}

void Application::navigateTo(std::uint64_t va) {
    selected_address_ = va;
    ++navigation_serial_;
}

const std::string* Application::symbolForAddress(std::uint64_t va) const {
    const auto it = symbols_.find(va);
    return it == symbols_.end() ? nullptr : &it->second;
}

const FunctionRecord* Application::functionAt(std::uint64_t va) const {
    const auto it = std::lower_bound(functions_.begin(), functions_.end(), va,
        [](const FunctionRecord& fn, std::uint64_t address) { return fn.address < address; });
    return (it != functions_.end() && it->address == va) ? &*it : nullptr;
}

const FunctionRecord* Application::functionContaining(std::uint64_t va) const {
    if (functions_.empty()) return nullptr;
    auto it = std::upper_bound(functions_.begin(), functions_.end(), va,
        [](std::uint64_t address, const FunctionRecord& fn) { return address < fn.address; });
    while (it != functions_.begin()) {
        --it;
        if (va >= it->address && (it->end_address == 0 || va < it->end_address)) return &*it;
        if (it->address < va && it->end_address != 0 && va >= it->end_address) break;
    }
    return nullptr;
}

} // namespace sre
