#include "analysis/Disassembler.hpp"
#include <Zydis/Zydis.h>
#include <algorithm>
#include <array>
#include <cstdio>

namespace sre {

bool Disassembler::run(const BinaryFile& file, const PeImage& pe, std::vector<InstructionRecord>& out, std::string& error) const {
    out.clear();
    if (!pe.valid()) {
        error = "PE image is not parsed.";
        return false;
    }

    ZydisDecoder decoder{};
    if (pe.is64()) {
        if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
            error = "Zydis decoder initialization failed.";
            return false;
        }
    } else {
        if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32))) {
            error = "Zydis decoder initialization failed.";
            return false;
        }
    }

    ZydisFormatter formatter{};
    ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL);
    ZydisFormatterSetProperty(&formatter, ZYDIS_FORMATTER_PROP_FORCE_SEGMENT, ZYAN_FALSE);
    ZydisFormatterSetProperty(&formatter, ZYDIS_FORMATTER_PROP_FORCE_SIZE, ZYAN_FALSE);

    const auto data = file.span();
    for (const auto& sec : pe.sections()) {
        if (!sec.executable || sec.raw_size == 0 || sec.raw_offset >= data.size()) continue;
        const std::size_t available = data.size() - sec.raw_offset;
        const std::size_t section_size = (std::min<std::size_t>)(sec.raw_size, available);
        std::size_t cursor = 0;

        while (cursor < section_size) {
            ZydisDecodedInstruction instruction{};
            ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
            const auto status = ZydisDecoderDecodeFull(
                &decoder,
                data.data() + sec.raw_offset + cursor,
                section_size - cursor,
                &instruction,
                operands);

            if (!ZYAN_SUCCESS(status) || instruction.length == 0) {
                ++cursor;
                continue;
            }

            InstructionRecord rec{};
            rec.rva = sec.virtual_address + static_cast<std::uint32_t>(cursor);
            rec.address = pe.imageBase() + rec.rva;
            rec.file_offset = sec.raw_offset + static_cast<std::uint32_t>(cursor);
            rec.length = instruction.length;
            rec.bytes.assign(
                data.begin() + rec.file_offset,
                data.begin() + rec.file_offset + instruction.length);

            char text[512]{};
            if (ZYAN_SUCCESS(ZydisFormatterFormatInstruction(
                    &formatter,
                    &instruction,
                    operands,
                    instruction.operand_count_visible,
                    text,
                    sizeof(text),
                    rec.address,
                    ZYAN_NULL))) {
                rec.text = text;
            }

            if (const char* mnemonic = ZydisMnemonicGetString(instruction.mnemonic)) {
                rec.mnemonic = mnemonic;
            }

            rec.is_call = instruction.meta.category == ZYDIS_CATEGORY_CALL;
            rec.is_return = instruction.meta.category == ZYDIS_CATEGORY_RET;
            rec.is_jump = instruction.meta.category == ZYDIS_CATEGORY_COND_BR ||
                          instruction.meta.category == ZYDIS_CATEGORY_UNCOND_BR;
            rec.is_conditional = instruction.meta.category == ZYDIS_CATEGORY_COND_BR;

            for (std::uint8_t i = 0; i < instruction.operand_count_visible; ++i) {
                const auto& op = operands[i];

                if ((rec.is_call || rec.is_jump) && op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative) {
                    ZyanU64 target = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, &op, rec.address, &target))) {
                        rec.has_direct_target = true;
                        rec.direct_target = target;
                    }
                }

                if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    ZyanU64 target = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, &op, rec.address, &target))) {
                        const auto rva = pe.vaToRva(target);
                        if (rva && *rva < pe.sizeOfImage()) {
                            rec.data_targets.push_back(target);
                        }
                    }
                }
            }
            std::sort(rec.data_targets.begin(), rec.data_targets.end());
            rec.data_targets.erase(std::unique(rec.data_targets.begin(), rec.data_targets.end()), rec.data_targets.end());

            out.push_back(std::move(rec));
            cursor += instruction.length;
        }
    }

    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.address < b.address; });
    if (out.empty()) {
        error = "No executable instructions were decoded.";
        return false;
    }
    return true;
}

} // namespace sre
