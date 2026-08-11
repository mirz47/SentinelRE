#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sre {

struct SectionInfo {
    std::string name;
    std::uint32_t virtual_address{};
    std::uint32_t virtual_size{};
    std::uint32_t raw_offset{};
    std::uint32_t raw_size{};
    std::uint32_t characteristics{};
    bool executable{};
    bool readable{};
    bool writable{};
};

struct ImportSymbol {
    std::string module;
    std::string name;
    std::uint16_t ordinal{};
    std::uint64_t iat_va{};
    bool by_ordinal{};
};

struct ExportSymbol {
    std::string name;
    std::uint16_t ordinal{};
    std::uint32_t rva{};
    std::uint64_t va{};
};

struct RuntimeFunctionInfo {
    std::uint64_t begin_va{};
    std::uint64_t end_va{};
    std::uint64_t unwind_info_va{};
};

struct StringRecord {
    std::uint64_t va{};
    std::uint32_t file_offset{};
    std::string text;
    bool wide{};
};

struct InstructionRecord {
    std::uint64_t address{};
    std::uint32_t rva{};
    std::uint32_t file_offset{};
    std::uint8_t length{};
    std::vector<std::uint8_t> bytes;
    std::string text;
    std::string mnemonic;
    bool is_call{};
    bool is_jump{};
    bool is_conditional{};
    bool is_return{};
    bool has_direct_target{};
    std::uint64_t direct_target{};
    std::vector<std::uint64_t> data_targets;
};

struct XrefRecord {
    std::uint64_t from{};
    std::uint64_t to{};
    std::string kind;
};

struct BasicBlockRecord {
    std::uint64_t function_address{};
    std::uint64_t start_address{};
    std::uint64_t end_address{}; // exclusive
    std::vector<std::uint64_t> instructions;
    std::vector<std::uint64_t> successors;
    std::vector<std::uint64_t> predecessors;
    std::string terminal_kind;
};

struct FunctionRecord {
    std::uint64_t address{};
    std::uint64_t end_address{}; // exclusive / best known range end
    std::string name;
    std::string origin;
    std::vector<std::uint64_t> callers;
    std::vector<std::uint64_t> callees;
    std::size_t instruction_count{};
    std::size_t basic_block_count{};
    bool thunk{};
    int confidence{}; // 0..100, source/analysis confidence
};

struct NameRecord {
    std::uint64_t address{};
    std::string name;
    std::string kind;
    bool automatic{true};
};

struct AnalysisStats {
    std::size_t seed_count{};
    std::size_t recursive_functions{};
    std::size_t basic_blocks{};
    std::size_t code_xrefs{};
    std::size_t data_xrefs{};
    std::size_t import_xrefs{};
    std::size_t string_xrefs{};
};

} // namespace sre
