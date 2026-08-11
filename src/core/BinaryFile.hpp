#pragma once
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace sre {

class BinaryFile {
public:
    bool load(const std::filesystem::path& path, std::string& error);
    void clear();

    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }
    [[nodiscard]] const std::vector<std::uint8_t>& bytes() const noexcept { return bytes_; }
    [[nodiscard]] std::span<const std::uint8_t> span() const noexcept { return bytes_; }
    [[nodiscard]] bool empty() const noexcept { return bytes_.empty(); }

    template <typename T>
    [[nodiscard]] std::optional<T> read(std::size_t offset) const {
        if (offset > bytes_.size() || sizeof(T) > bytes_.size() - offset) {
            return std::nullopt;
        }
        T out{};
        std::memcpy(&out, bytes_.data() + offset, sizeof(T));
        return out;
    }

private:
    std::filesystem::path path_;
    std::vector<std::uint8_t> bytes_;
};

} // namespace sre
