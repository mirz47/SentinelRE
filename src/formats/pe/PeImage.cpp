#include "formats/pe/PeImage.hpp"
#include <Windows.h>
#include <algorithm>
#include <cstring>
#include <limits>
#include <unordered_map>

namespace sre {
namespace {

template <typename T>
const T* ptr_at(std::span<const std::uint8_t> data, std::size_t offset) {
    if (offset > data.size() || sizeof(T) > data.size() - offset) return nullptr;
    return reinterpret_cast<const T*>(data.data() + offset);
}

std::string section_name(const IMAGE_SECTION_HEADER& sec) {
    char name[9]{};
    std::memcpy(name, sec.Name, 8);
    return name;
}

} // namespace

void PeImage::clear() {
    valid_ = false;
    is64_ = false;
    image_base_ = 0;
    entry_rva_ = 0;
    machine_ = 0;
    size_of_image_ = 0;
    size_of_headers_ = 0;
    sections_.clear();
    imports_.clear();
    exports_.clear();
    runtime_functions_.clear();
}

bool PeImage::parse(const BinaryFile& file, std::string& error) {
    clear();
    const auto data = file.span();

    const auto* dos = ptr_at<IMAGE_DOS_HEADER>(data, 0);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        error = "Not a valid DOS/PE image.";
        return false;
    }

    const std::size_t nt_offset = static_cast<std::size_t>(dos->e_lfanew);
    const auto* signature = ptr_at<DWORD>(data, nt_offset);
    if (!signature || *signature != IMAGE_NT_SIGNATURE) {
        error = "PE signature was not found.";
        return false;
    }

    const auto* file_header = ptr_at<IMAGE_FILE_HEADER>(data, nt_offset + sizeof(DWORD));
    if (!file_header) {
        error = "Truncated PE file header.";
        return false;
    }
    machine_ = file_header->Machine;

    const std::size_t opt_offset = nt_offset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    const auto* magic = ptr_at<WORD>(data, opt_offset);
    if (!magic) {
        error = "Missing PE optional header.";
        return false;
    }

    std::uint32_t import_rva = 0, import_size = 0, export_rva = 0, export_size = 0;
    std::uint32_t exception_rva = 0, exception_size = 0;
    if (*magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        const auto* opt = ptr_at<IMAGE_OPTIONAL_HEADER64>(data, opt_offset);
        if (!opt || file_header->SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64)) {
            error = "Invalid PE32+ optional header.";
            return false;
        }
        is64_ = true;
        image_base_ = opt->ImageBase;
        entry_rva_ = opt->AddressOfEntryPoint;
        size_of_image_ = opt->SizeOfImage;
        size_of_headers_ = opt->SizeOfHeaders;
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
            import_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
            import_size = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            export_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
            export_size = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            exception_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
            exception_size = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        }
    } else if (*magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        const auto* opt = ptr_at<IMAGE_OPTIONAL_HEADER32>(data, opt_offset);
        if (!opt || file_header->SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER32)) {
            error = "Invalid PE32 optional header.";
            return false;
        }
        is64_ = false;
        image_base_ = opt->ImageBase;
        entry_rva_ = opt->AddressOfEntryPoint;
        size_of_image_ = opt->SizeOfImage;
        size_of_headers_ = opt->SizeOfHeaders;
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
            import_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
            import_size = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            export_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
            export_size = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        }
    } else {
        error = "Unsupported PE optional header magic.";
        return false;
    }

    const std::size_t section_offset = opt_offset + file_header->SizeOfOptionalHeader;
    sections_.reserve(file_header->NumberOfSections);
    for (std::uint16_t i = 0; i < file_header->NumberOfSections; ++i) {
        const auto* sec = ptr_at<IMAGE_SECTION_HEADER>(data, section_offset + static_cast<std::size_t>(i) * sizeof(IMAGE_SECTION_HEADER));
        if (!sec) {
            error = "Truncated PE section table.";
            clear();
            return false;
        }

        SectionInfo info{};
        info.name = section_name(*sec);
        info.virtual_address = sec->VirtualAddress;
        info.virtual_size = sec->Misc.VirtualSize;
        info.raw_offset = sec->PointerToRawData;
        info.raw_size = sec->SizeOfRawData;
        info.characteristics = sec->Characteristics;
        info.executable = (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        info.readable = (sec->Characteristics & IMAGE_SCN_MEM_READ) != 0;
        info.writable = (sec->Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        sections_.push_back(std::move(info));
    }

    valid_ = true;
    if (import_rva) parseImports(file, import_rva, import_size);
    if (export_rva) parseExports(file, export_rva, export_size);
    if (is64_ && exception_rva && exception_size) parseExceptionDirectory(file, exception_rva, exception_size);
    return true;
}

std::optional<std::uint32_t> PeImage::rvaToFileOffset(std::uint32_t rva) const {
    if (rva < size_of_headers_) return rva;
    for (const auto& sec : sections_) {
        const std::uint32_t span = (std::max)(sec.virtual_size, sec.raw_size);
        if (rva >= sec.virtual_address && rva < sec.virtual_address + span) {
            const std::uint64_t delta = static_cast<std::uint64_t>(rva) - sec.virtual_address;
            if (delta >= sec.raw_size) return std::nullopt;
            return sec.raw_offset + static_cast<std::uint32_t>(delta);
        }
    }
    return std::nullopt;
}

std::optional<std::uint32_t> PeImage::vaToFileOffset(std::uint64_t va) const {
    const auto rva = vaToRva(va);
    return rva ? rvaToFileOffset(*rva) : std::nullopt;
}

std::optional<std::uint32_t> PeImage::vaToRva(std::uint64_t va) const {
    if (va < image_base_) return std::nullopt;
    const auto delta = va - image_base_;
    if (delta > std::numeric_limits<std::uint32_t>::max()) return std::nullopt;
    return static_cast<std::uint32_t>(delta);
}

const SectionInfo* PeImage::sectionForRva(std::uint32_t rva) const {
    for (const auto& sec : sections_) {
        const std::uint32_t span = (std::max)(sec.virtual_size, sec.raw_size);
        if (rva >= sec.virtual_address && rva < sec.virtual_address + span) return &sec;
    }
    return nullptr;
}

std::string PeImage::readAsciiZ(const BinaryFile& file, std::uint32_t file_offset, std::size_t max_len) const {
    const auto data = file.span();
    if (file_offset >= data.size()) return {};
    std::string out;
    for (std::size_t i = file_offset; i < data.size() && out.size() < max_len; ++i) {
        const char c = static_cast<char>(data[i]);
        if (c == '\0') break;
        if (static_cast<unsigned char>(c) < 0x20 && c != '\t') break;
        out.push_back(c);
    }
    return out;
}

bool PeImage::parseImports(const BinaryFile& file, std::uint32_t rva, std::uint32_t) {
    const auto desc_off = rvaToFileOffset(rva);
    if (!desc_off) return false;
    const auto data = file.span();

    for (std::size_t index = 0; index < 4096; ++index) {
        const auto* desc = ptr_at<IMAGE_IMPORT_DESCRIPTOR>(data, *desc_off + index * sizeof(IMAGE_IMPORT_DESCRIPTOR));
        if (!desc) break;
        if (desc->Name == 0 && desc->FirstThunk == 0 && desc->OriginalFirstThunk == 0) break;

        const auto name_off = rvaToFileOffset(desc->Name);
        const std::string module = name_off ? readAsciiZ(file, *name_off, 512) : std::string{"<invalid>"};
        const std::uint32_t thunk_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        const auto thunk_off = rvaToFileOffset(thunk_rva);
        if (!thunk_off) continue;

        if (is64_) {
            for (std::size_t i = 0; i < 65536; ++i) {
                const auto* thunk = ptr_at<IMAGE_THUNK_DATA64>(data, *thunk_off + i * sizeof(IMAGE_THUNK_DATA64));
                if (!thunk || thunk->u1.AddressOfData == 0) break;
                ImportSymbol sym{};
                sym.module = module;
                sym.iat_va = image_base_ + desc->FirstThunk + i * sizeof(std::uint64_t);
                sym.by_ordinal = IMAGE_SNAP_BY_ORDINAL64(thunk->u1.Ordinal) != 0;
                if (sym.by_ordinal) {
                    sym.ordinal = static_cast<std::uint16_t>(IMAGE_ORDINAL64(thunk->u1.Ordinal));
                    sym.name = "Ordinal_" + std::to_string(sym.ordinal);
                } else {
                    const auto ibn_off = rvaToFileOffset(static_cast<std::uint32_t>(thunk->u1.AddressOfData));
                    if (ibn_off) {
                        const auto* ibn = ptr_at<IMAGE_IMPORT_BY_NAME>(data, *ibn_off);
                        if (ibn) sym.name = readAsciiZ(file, *ibn_off + offsetof(IMAGE_IMPORT_BY_NAME, Name), 2048);
                    }
                }
                imports_.push_back(std::move(sym));
            }
        } else {
            for (std::size_t i = 0; i < 65536; ++i) {
                const auto* thunk = ptr_at<IMAGE_THUNK_DATA32>(data, *thunk_off + i * sizeof(IMAGE_THUNK_DATA32));
                if (!thunk || thunk->u1.AddressOfData == 0) break;
                ImportSymbol sym{};
                sym.module = module;
                sym.iat_va = image_base_ + desc->FirstThunk + i * sizeof(std::uint32_t);
                sym.by_ordinal = IMAGE_SNAP_BY_ORDINAL32(thunk->u1.Ordinal) != 0;
                if (sym.by_ordinal) {
                    sym.ordinal = static_cast<std::uint16_t>(IMAGE_ORDINAL32(thunk->u1.Ordinal));
                    sym.name = "Ordinal_" + std::to_string(sym.ordinal);
                } else {
                    const auto ibn_off = rvaToFileOffset(thunk->u1.AddressOfData);
                    if (ibn_off) {
                        const auto* ibn = ptr_at<IMAGE_IMPORT_BY_NAME>(data, *ibn_off);
                        if (ibn) sym.name = readAsciiZ(file, *ibn_off + offsetof(IMAGE_IMPORT_BY_NAME, Name), 2048);
                    }
                }
                imports_.push_back(std::move(sym));
            }
        }
    }
    return true;
}

bool PeImage::parseExports(const BinaryFile& file, std::uint32_t rva, std::uint32_t) {
    const auto dir_off = rvaToFileOffset(rva);
    if (!dir_off) return false;
    const auto data = file.span();
    const auto* dir = ptr_at<IMAGE_EXPORT_DIRECTORY>(data, *dir_off);
    if (!dir) return false;

    const auto funcs_off = rvaToFileOffset(dir->AddressOfFunctions);
    if (!funcs_off) return false;
    const auto names_off = rvaToFileOffset(dir->AddressOfNames);
    const auto ords_off = rvaToFileOffset(dir->AddressOfNameOrdinals);

    std::unordered_map<std::uint32_t, std::string> names_by_index;
    if (names_off && ords_off) {
        const std::uint32_t name_count = (std::min<std::uint32_t>)(static_cast<std::uint32_t>(dir->NumberOfNames), std::uint32_t{1u << 20});
        for (std::uint32_t i = 0; i < name_count; ++i) {
            const auto* name_rva = ptr_at<DWORD>(data, *names_off + static_cast<std::size_t>(i) * sizeof(DWORD));
            const auto* ordinal_index = ptr_at<WORD>(data, *ords_off + static_cast<std::size_t>(i) * sizeof(WORD));
            if (!name_rva || !ordinal_index) break;
            const auto string_off = rvaToFileOffset(*name_rva);
            if (string_off) names_by_index[*ordinal_index] = readAsciiZ(file, *string_off, 2048);
        }
    }

    const std::uint32_t fn_count = (std::min<std::uint32_t>)(static_cast<std::uint32_t>(dir->NumberOfFunctions), std::uint32_t{1u << 20});
    for (std::uint32_t i = 0; i < fn_count; ++i) {
        const auto* fn_rva = ptr_at<DWORD>(data, *funcs_off + static_cast<std::size_t>(i) * sizeof(DWORD));
        if (!fn_rva || *fn_rva == 0) continue;
        ExportSymbol sym{};
        sym.rva = *fn_rva;
        sym.va = image_base_ + *fn_rva;
        sym.ordinal = static_cast<std::uint16_t>(dir->Base + i);
        if (auto it = names_by_index.find(i); it != names_by_index.end()) sym.name = it->second;
        if (sym.name.empty()) sym.name = "Ordinal_" + std::to_string(sym.ordinal);
        exports_.push_back(std::move(sym));
    }
    return true;
}


bool PeImage::parseExceptionDirectory(const BinaryFile& file, std::uint32_t rva, std::uint32_t size) {
    const auto off = rvaToFileOffset(rva);
    if (!off || size < sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) return false;
    const auto data = file.span();
    const std::size_t max_count = (std::min<std::size_t>)(size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY), 1u << 20);
    runtime_functions_.reserve(max_count);

    for (std::size_t i = 0; i < max_count; ++i) {
        const auto* rf = ptr_at<IMAGE_RUNTIME_FUNCTION_ENTRY>(data, *off + i * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY));
        if (!rf) break;
        if (rf->BeginAddress == 0 || rf->EndAddress <= rf->BeginAddress) continue;
        RuntimeFunctionInfo info{};
        info.begin_va = image_base_ + rf->BeginAddress;
        info.end_va = image_base_ + rf->EndAddress;
        info.unwind_info_va = image_base_ + rf->UnwindInfoAddress;
        runtime_functions_.push_back(info);
    }

    std::sort(runtime_functions_.begin(), runtime_functions_.end(), [](const auto& a, const auto& b) {
        return a.begin_va < b.begin_va;
    });
    return !runtime_functions_.empty();
}

} // namespace sre
