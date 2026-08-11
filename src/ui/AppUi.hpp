#pragma once
#include "app/Application.hpp"
#include <cstdint>
#include <string>

namespace sre {

class AppUi {
public:
    explicit AppUi(Application& app) : app_(app) {}
    void render();
    void applyStyle();

private:
    void renderMenuBar();
    void renderLanding();
    void renderOverview();
    void renderSegments();
    void renderImports();
    void renderExports();
    void renderStrings();
    void renderFunctions();
    void renderNames();
    void renderBasicBlocks();
    void renderXrefs();
    void renderDisassembly();
    void renderHex();
    void renderLog();
    void renderRenamePopup();
    void openDialog();
    void navigate(std::uint64_t va);
    void beginRename(std::uint64_t va, const std::string& current_name);

    Application& app_;
    bool show_overview_{true};
    bool show_segments_{true};
    bool show_imports_{true};
    bool show_exports_{false};
    bool show_strings_{true};
    bool show_functions_{true};
    bool show_names_{true};
    bool show_basic_blocks_{true};
    bool show_xrefs_{true};
    bool show_disassembly_{true};
    bool show_hex_{true};
    bool show_log_{true};
    char string_filter_[128]{};
    char function_filter_[128]{};
    char name_filter_[128]{};
    char rename_buffer_[192]{};
    std::uint64_t rename_address_{};
    bool rename_popup_requested_{};
    std::uint64_t last_nav_serial_{};
};

} // namespace sre
