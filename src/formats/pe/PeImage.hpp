#pragma once
#include "core/BinaryFile.hpp"
#include "model/Models.hpp"
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace sre {

class PeImage {
public:
    bool parse(const BinaryFile& file, std::string& error);
    void clear();

    [[nodiscard]] bool valid() const noexcept { return valid_; }
    [[nodiscard]] bool is64() const noexcept { return is64_; }
    [[nodiscard]] std::uint64_t imageBase() const noexcept { return image_base_; }
    [[nodiscard]] std::uint32_t entryRva() const noexcept { return entry_rva_; }
    [[nodiscard]] std::uint64_t entryVa() const noexcept { return image_base_ + entry_rva_; }
    [[nodiscard]] std::uint16_t machine() const noexcept { return machine_; }
    [[nodiscard]] std::uint32_t sizeOfImage() const noexcept { return size_of_image_; }
    [[nodiscard]] const std::vector<SectionInfo>& sections() const noexcept { return sections_; }
    [[nodiscard]] const std::vector<ImportSymbol>& imports() const noexcept { return imports_; }
    [[nodiscard]] const std::vector<ExportSymbol>& exports() const noexcept { return exports_; }
    [[nodiscard]] const std::vector<RuntimeFunctionInfo>& runtimeFunctions() const noexcept { return runtime_functions_; }

    [[nodiscard]] std::optional<std::uint32_t> rvaToFileOffset(std::uint32_t rva) const;
    [[nodiscard]] std::optional<std::uint32_t> vaToFileOffset(std::uint64_t va) const;
    [[nodiscard]] std::optional<std::uint32_t> vaToRva(std::uint64_t va) const;
    [[nodiscard]] const SectionInfo* sectionForRva(std::uint32_t rva) const;

private:
    bool parseImports(const BinaryFile& file, std::uint32_t rva, std::uint32_t size);
    bool parseExports(const BinaryFile& file, std::uint32_t rva, std::uint32_t size);
    bool parseExceptionDirectory(const BinaryFile& file, std::uint32_t rva, std::uint32_t size);
    std::string readAsciiZ(const BinaryFile& file, std::uint32_t file_offset, std::size_t max_len = 4096) const;

    bool valid_{};
    bool is64_{};
    std::uint64_t image_base_{};
    std::uint32_t entry_rva_{};
    std::uint16_t machine_{};
    std::uint32_t size_of_image_{};
    std::uint32_t size_of_headers_{};
    std::vector<SectionInfo> sections_;
    std::vector<ImportSymbol> imports_;
    std::vector<ExportSymbol> exports_;
    std::vector<RuntimeFunctionInfo> runtime_functions_;
};

} // namespace sre
