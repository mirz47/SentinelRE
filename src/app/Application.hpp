#pragma once
#include "core/BinaryFile.hpp"
#include "formats/pe/PeImage.hpp"
#include "model/Models.hpp"
#include <cstdint>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

namespace sre {

class Application {
public:
    bool openFile(const std::filesystem::path& path);
    bool reanalyze();
    bool createFunction(std::uint64_t va);
    bool renameAddress(std::uint64_t va, const std::string& name);
    void closeFile();
    void navigateTo(std::uint64_t va);

    [[nodiscard]] bool loaded() const noexcept { return pe_.valid(); }
    [[nodiscard]] const BinaryFile& file() const noexcept { return file_; }
    [[nodiscard]] const PeImage& pe() const noexcept { return pe_; }
    [[nodiscard]] const std::vector<InstructionRecord>& instructions() const noexcept { return instructions_; }
    [[nodiscard]] const std::vector<StringRecord>& strings() const noexcept { return strings_; }
    [[nodiscard]] const std::vector<XrefRecord>& xrefs() const noexcept { return xrefs_; }
    [[nodiscard]] const std::vector<FunctionRecord>& functions() const noexcept { return functions_; }
    [[nodiscard]] const std::vector<BasicBlockRecord>& basicBlocks() const noexcept { return basic_blocks_; }
    [[nodiscard]] const std::vector<NameRecord>& names() const noexcept { return names_; }
    [[nodiscard]] const AnalysisStats& analysisStats() const noexcept { return analysis_stats_; }
    [[nodiscard]] const std::vector<std::string>& log() const noexcept { return log_; }
    [[nodiscard]] std::uint64_t selectedAddress() const noexcept { return selected_address_; }
    [[nodiscard]] std::uint64_t navigationSerial() const noexcept { return navigation_serial_; }
    [[nodiscard]] const std::string* symbolForAddress(std::uint64_t va) const;
    [[nodiscard]] const FunctionRecord* functionAt(std::uint64_t va) const;
    [[nodiscard]] const FunctionRecord* functionContaining(std::uint64_t va) const;

private:
    void addLog(std::string message);
    void rebuildSymbolMap();

    BinaryFile file_;
    PeImage pe_;
    std::vector<InstructionRecord> instructions_;
    std::vector<StringRecord> strings_;
    std::vector<XrefRecord> xrefs_;
    std::vector<FunctionRecord> functions_;
    std::vector<BasicBlockRecord> basic_blocks_;
    std::vector<NameRecord> names_;
    AnalysisStats analysis_stats_{};
    std::vector<std::string> log_;
    std::unordered_map<std::uint64_t, std::string> symbols_;
    std::unordered_map<std::uint64_t, std::string> user_symbols_;
    std::vector<std::uint64_t> manual_function_seeds_;
    std::uint64_t selected_address_{};
    std::uint64_t navigation_serial_{};
};

} // namespace sre
