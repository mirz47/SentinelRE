#include "ui/AppUi.hpp"
#include <Windows.h>
#include <commdlg.h>
#include <imgui.h>
#include <imgui_internal.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <string_view>

namespace sre {
namespace {

std::string hex64(std::uint64_t value, int width = 16) {
    std::ostringstream ss;
    ss << std::uppercase << std::hex << std::setfill('0') << std::setw(width) << value;
    return ss.str();
}

std::string hex32(std::uint32_t value, int width = 8) {
    return hex64(value, width);
}

std::string bytes_string(const std::vector<std::uint8_t>& bytes) {
    std::ostringstream ss;
    ss << std::uppercase << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (i) ss << ' ';
        ss << std::setw(2) << static_cast<unsigned>(bytes[i]);
    }
    return ss.str();
}

bool icontains(std::string_view value, std::string_view needle) {
    if (needle.empty()) return true;
    auto lower = [](unsigned char c) { return static_cast<char>(std::tolower(c)); };
    std::string a(value), b(needle);
    std::transform(a.begin(), a.end(), a.begin(), lower);
    std::transform(b.begin(), b.end(), b.begin(), lower);
    return a.find(b) != std::string::npos;
}

void address_text(std::uint64_t address) {
    ImGui::TextUnformatted(hex64(address).c_str());
}

} // namespace

void AppUi::applyStyle() {
    ImGuiStyle& s = ImGui::GetStyle();
    s.WindowRounding = 3.0f;
    s.ChildRounding = 2.0f;
    s.FrameRounding = 2.0f;
    s.PopupRounding = 3.0f;
    s.ScrollbarRounding = 3.0f;
    s.TabRounding = 2.0f;
    s.WindowBorderSize = 1.0f;
    s.FrameBorderSize = 0.0f;
    s.ItemSpacing = ImVec2(7.0f, 5.0f);
    s.FramePadding = ImVec2(7.0f, 4.0f);

    auto* c = s.Colors;
    c[ImGuiCol_WindowBg]         = ImVec4(0.055f, 0.060f, 0.070f, 1.0f);
    c[ImGuiCol_ChildBg]          = ImVec4(0.045f, 0.050f, 0.060f, 1.0f);
    c[ImGuiCol_PopupBg]          = ImVec4(0.070f, 0.075f, 0.090f, 0.98f);
    c[ImGuiCol_Border]           = ImVec4(0.18f, 0.20f, 0.24f, 1.0f);
    c[ImGuiCol_FrameBg]          = ImVec4(0.10f, 0.11f, 0.13f, 1.0f);
    c[ImGuiCol_FrameBgHovered]   = ImVec4(0.14f, 0.16f, 0.20f, 1.0f);
    c[ImGuiCol_FrameBgActive]    = ImVec4(0.17f, 0.20f, 0.25f, 1.0f);
    c[ImGuiCol_TitleBg]          = ImVec4(0.045f, 0.050f, 0.060f, 1.0f);
    c[ImGuiCol_TitleBgActive]    = ImVec4(0.065f, 0.075f, 0.095f, 1.0f);
    c[ImGuiCol_MenuBarBg]        = ImVec4(0.050f, 0.055f, 0.065f, 1.0f);
    c[ImGuiCol_Header]           = ImVec4(0.10f, 0.23f, 0.34f, 0.75f);
    c[ImGuiCol_HeaderHovered]    = ImVec4(0.13f, 0.31f, 0.46f, 0.85f);
    c[ImGuiCol_HeaderActive]     = ImVec4(0.16f, 0.38f, 0.55f, 1.0f);
    c[ImGuiCol_Tab]              = ImVec4(0.07f, 0.08f, 0.10f, 1.0f);
    c[ImGuiCol_TabHovered]       = ImVec4(0.12f, 0.29f, 0.43f, 1.0f);
    c[ImGuiCol_TabSelected]      = ImVec4(0.10f, 0.24f, 0.36f, 1.0f);
    c[ImGuiCol_Button]           = ImVec4(0.10f, 0.22f, 0.32f, 1.0f);
    c[ImGuiCol_ButtonHovered]    = ImVec4(0.13f, 0.31f, 0.46f, 1.0f);
    c[ImGuiCol_ButtonActive]     = ImVec4(0.16f, 0.38f, 0.55f, 1.0f);
    c[ImGuiCol_TableHeaderBg]    = ImVec4(0.075f, 0.085f, 0.105f, 1.0f);
    c[ImGuiCol_TableBorderStrong]= ImVec4(0.20f, 0.22f, 0.26f, 1.0f);
    c[ImGuiCol_TableBorderLight] = ImVec4(0.12f, 0.13f, 0.16f, 1.0f);
}

void AppUi::render() {
    ImGuiIO& io = ImGui::GetIO();
    if (!io.WantTextInput) {
        if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_O, false)) openDialog();
        if (app_.loaded() && io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_R, false)) app_.reanalyze();
        if (app_.loaded() && ImGui::IsKeyPressed(ImGuiKey_P, false)) app_.createFunction(app_.selectedAddress());
        if (app_.loaded() && ImGui::IsKeyPressed(ImGuiKey_N, false)) {
            const auto* symbol = app_.symbolForAddress(app_.selectedAddress());
            beginRename(app_.selectedAddress(), symbol ? *symbol : std::string{});
        }
    }

    const ImGuiViewport* viewport = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(viewport->WorkPos);
    ImGui::SetNextWindowSize(viewport->WorkSize);
    ImGui::SetNextWindowViewport(viewport->ID);

    ImGuiWindowFlags flags = ImGuiWindowFlags_NoDocking | ImGuiWindowFlags_NoTitleBar |
        ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
        ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoNavFocus |
        ImGuiWindowFlags_MenuBar;

    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0.0f, 0.0f));
    ImGui::Begin("SentinelRE_DockHost", nullptr, flags);
    ImGui::PopStyleVar(3);

    renderMenuBar();
    const ImGuiID dockspace_id = ImGui::GetID("SentinelRE_DockSpace");

    // First-run IDA-like workspace. The layout is persisted to sentinelre_layout.ini afterwards.
    if (ImGui::DockBuilderGetNode(dockspace_id) == nullptr) {
        ImGui::DockBuilderRemoveNode(dockspace_id);
        ImGui::DockBuilderAddNode(dockspace_id, ImGuiDockNodeFlags_DockSpace);
        ImGui::DockBuilderSetNodeSize(dockspace_id, viewport->WorkSize);

        ImGuiID center = dockspace_id;
        ImGuiID left = ImGui::DockBuilderSplitNode(center, ImGuiDir_Left, 0.20f, nullptr, &center);
        ImGuiID right = ImGui::DockBuilderSplitNode(center, ImGuiDir_Right, 0.24f, nullptr, &center);
        ImGuiID bottom = ImGui::DockBuilderSplitNode(center, ImGuiDir_Down, 0.28f, nullptr, &center);

        ImGui::DockBuilderDockWindow("Functions", left);
        ImGui::DockBuilderDockWindow("Names", left);
        ImGui::DockBuilderDockWindow("Segments", left);
        ImGui::DockBuilderDockWindow("Overview", right);
        ImGui::DockBuilderDockWindow("Imports", right);
        ImGui::DockBuilderDockWindow("Exports", right);
        ImGui::DockBuilderDockWindow("Strings", bottom);
        ImGui::DockBuilderDockWindow("Xrefs", bottom);
        ImGui::DockBuilderDockWindow("Basic Blocks", bottom);
        ImGui::DockBuilderDockWindow("Hex View", bottom);
        ImGui::DockBuilderDockWindow("Output", bottom);
        ImGui::DockBuilderDockWindow("Disassembly", center);
        ImGui::DockBuilderFinish(dockspace_id);
    }

    ImGui::DockSpace(dockspace_id, ImVec2(0, 0), ImGuiDockNodeFlags_PassthruCentralNode);
    ImGui::End();

    if (!app_.loaded()) renderLanding();
    if (show_overview_) renderOverview();
    if (show_segments_) renderSegments();
    if (show_imports_) renderImports();
    if (show_exports_) renderExports();
    if (show_strings_) renderStrings();
    if (show_functions_) renderFunctions();
    if (show_names_) renderNames();
    if (show_basic_blocks_) renderBasicBlocks();
    if (show_xrefs_) renderXrefs();
    if (show_disassembly_) renderDisassembly();
    if (show_hex_) renderHex();
    if (show_log_) renderLog();
    renderRenamePopup();
}

void AppUi::renderMenuBar() {
    if (!ImGui::BeginMenuBar()) return;
    if (ImGui::BeginMenu("File")) {
        if (ImGui::MenuItem("Open PE...", "Ctrl+O")) openDialog();
        if (ImGui::MenuItem("Close", nullptr, false, app_.loaded())) app_.closeFile();
        ImGui::Separator();
        if (ImGui::MenuItem("Exit", "Alt+F4")) PostQuitMessage(0);
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("View")) {
        ImGui::MenuItem("Overview", nullptr, &show_overview_);
        ImGui::MenuItem("Segments", nullptr, &show_segments_);
        ImGui::MenuItem("Imports", nullptr, &show_imports_);
        ImGui::MenuItem("Exports", nullptr, &show_exports_);
        ImGui::MenuItem("Strings", nullptr, &show_strings_);
        ImGui::MenuItem("Functions", nullptr, &show_functions_);
        ImGui::MenuItem("Names", nullptr, &show_names_);
        ImGui::MenuItem("Basic Blocks", nullptr, &show_basic_blocks_);
        ImGui::MenuItem("Xrefs", nullptr, &show_xrefs_);
        ImGui::MenuItem("Disassembly", nullptr, &show_disassembly_);
        ImGui::MenuItem("Hex", nullptr, &show_hex_);
        ImGui::MenuItem("Log", nullptr, &show_log_);
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Analysis")) {
        if (ImGui::MenuItem("Reanalyze program", "Ctrl+R", false, app_.loaded())) app_.reanalyze();
        if (ImGui::MenuItem("Create function", "P", false, app_.loaded())) app_.createFunction(app_.selectedAddress());
        if (ImGui::MenuItem("Rename selected", "N", false, app_.loaded())) {
            const auto* symbol = app_.symbolForAddress(app_.selectedAddress());
            beginRename(app_.selectedAddress(), symbol ? *symbol : std::string{});
        }
        ImGui::Separator();
        ImGui::TextDisabled("Recursive CFG analysis active");
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Debugger")) {
        ImGui::MenuItem("Start process", "F9", false, false);
        ImGui::MenuItem("Attach to process...", nullptr, false, false);
        ImGui::TextDisabled("Debugger planned for v0.4");
        ImGui::EndMenu();
    }
    ImGui::Separator();
    ImGui::TextDisabled("SentinelRE 0.2  |  recursive auto-analysis + CFG core");
    ImGui::EndMenuBar();
}

void AppUi::renderLanding() {
    ImGui::SetNextWindowSize(ImVec2(650, 360), ImGuiCond_FirstUseEver);
    ImGui::Begin("Welcome", nullptr, ImGuiWindowFlags_NoCollapse);
    ImGui::Dummy(ImVec2(0, 24));
    ImGui::SetCursorPosX((ImGui::GetWindowWidth() - 260.0f) * 0.5f);
    ImGui::Text("SentinelRE");
    ImGui::Spacing();
    ImGui::TextWrapped("IDA-style native reverse-engineering workspace. v0.2 adds recursive function discovery, basic blocks, CFG edges, automatic names and manual function/name operations on top of the PE/disassembly core.");
    ImGui::Dummy(ImVec2(0, 18));
    const float w = 210.0f;
    ImGui::SetCursorPosX((ImGui::GetWindowWidth() - w) * 0.5f);
    if (ImGui::Button("Open EXE / DLL", ImVec2(w, 42))) openDialog();
    ImGui::Spacing();
    ImGui::TextDisabled("Supported now: Windows PE32 / PE32+, x86 / x64");
    ImGui::End();
}

void AppUi::renderOverview() {
    if (!ImGui::Begin("Overview", &show_overview_)) { ImGui::End(); return; }
    if (!app_.loaded()) { ImGui::TextDisabled("No image loaded."); ImGui::End(); return; }
    const auto& pe = app_.pe();
    ImGui::Text("File"); ImGui::SameLine(110); ImGui::TextUnformatted(app_.file().path().filename().string().c_str());
    ImGui::Text("Format"); ImGui::SameLine(110); ImGui::TextUnformatted(pe.is64() ? "PE32+ / 64-bit" : "PE32 / 32-bit");
    ImGui::Text("ImageBase"); ImGui::SameLine(110); ImGui::Text("0x%s", hex64(pe.imageBase()).c_str());
    ImGui::Text("EntryPoint"); ImGui::SameLine(110);
    if (ImGui::Selectable(("0x" + hex64(pe.entryVa())).c_str(), false, ImGuiSelectableFlags_AllowDoubleClick) && ImGui::IsMouseDoubleClicked(0)) navigate(pe.entryVa());
    ImGui::Text("Image size"); ImGui::SameLine(110); ImGui::Text("0x%s", hex32(pe.sizeOfImage()).c_str());
    ImGui::Separator();
    ImGui::Text("Sections: %zu", pe.sections().size());
    ImGui::Text("Imports: %zu", pe.imports().size());
    ImGui::Text("Exports: %zu", pe.exports().size());
    ImGui::Text("Runtime funcs (.pdata): %zu", pe.runtimeFunctions().size());
    ImGui::Text("Instructions: %zu", app_.instructions().size());
    ImGui::Text("Functions: %zu", app_.functions().size());
    ImGui::Text("Basic blocks: %zu", app_.basicBlocks().size());
    ImGui::Text("Names: %zu", app_.names().size());
    ImGui::Text("Xrefs: %zu", app_.xrefs().size());
    ImGui::Text("Strings: %zu", app_.strings().size());
    ImGui::Separator();
    const auto& st = app_.analysisStats();
    ImGui::TextDisabled("Auto-analysis");
    ImGui::Text("Seeds: %zu", st.seed_count);
    ImGui::Text("Code / data refs: %zu / %zu", st.code_xrefs, st.data_xrefs);
    ImGui::Text("Import / string refs: %zu / %zu", st.import_xrefs, st.string_xrefs);
    ImGui::End();
}

void AppUi::renderSegments() {
    if (!ImGui::Begin("Segments", &show_segments_)) { ImGui::End(); return; }
    if (!app_.loaded()) { ImGui::TextDisabled("No image loaded."); ImGui::End(); return; }
    if (ImGui::BeginTable("segments_table", 7, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
        const char* headers[] = {"Name", "VA", "VSize", "Raw", "RawSize", "Perm", "Flags"};
        for (auto* h : headers) ImGui::TableSetupColumn(h);
        ImGui::TableHeadersRow();
        for (const auto& s : app_.pe().sections()) {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(s.name.c_str());
            ImGui::TableSetColumnIndex(1); ImGui::Text("%s", hex64(app_.pe().imageBase() + s.virtual_address).c_str());
            ImGui::TableSetColumnIndex(2); ImGui::Text("%08X", s.virtual_size);
            ImGui::TableSetColumnIndex(3); ImGui::Text("%08X", s.raw_offset);
            ImGui::TableSetColumnIndex(4); ImGui::Text("%08X", s.raw_size);
            ImGui::TableSetColumnIndex(5); ImGui::Text("%c%c%c", s.readable?'R':'-', s.writable?'W':'-', s.executable?'X':'-');
            ImGui::TableSetColumnIndex(6); ImGui::Text("%08X", s.characteristics);
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void AppUi::renderImports() {
    if (!ImGui::Begin("Imports", &show_imports_)) { ImGui::End(); return; }
    if (!app_.loaded()) { ImGui::TextDisabled("No image loaded."); ImGui::End(); return; }
    if (ImGui::BeginTable("imports_table", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("Module"); ImGui::TableSetupColumn("Symbol"); ImGui::TableSetupColumn("IAT VA"); ImGui::TableHeadersRow();
        for (const auto& imp : app_.pe().imports()) {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(imp.module.c_str());
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(imp.name.c_str());
            ImGui::TableSetColumnIndex(2); ImGui::Text("%s", hex64(imp.iat_va).c_str());
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void AppUi::renderExports() {
    if (!ImGui::Begin("Exports", &show_exports_)) { ImGui::End(); return; }
    if (!app_.loaded()) { ImGui::TextDisabled("No image loaded."); ImGui::End(); return; }
    if (ImGui::BeginTable("exports_table", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_Borders | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("Name"); ImGui::TableSetupColumn("Ordinal"); ImGui::TableSetupColumn("RVA"); ImGui::TableSetupColumn("VA"); ImGui::TableHeadersRow();
        for (const auto& exp : app_.pe().exports()) {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            if (ImGui::Selectable(exp.name.c_str(), false, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick) && ImGui::IsMouseDoubleClicked(0)) navigate(exp.va);
            ImGui::TableSetColumnIndex(1); ImGui::Text("%u", exp.ordinal);
            ImGui::TableSetColumnIndex(2); ImGui::Text("%08X", exp.rva);
            ImGui::TableSetColumnIndex(3); ImGui::Text("%s", hex64(exp.va).c_str());
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void AppUi::renderStrings() {
    if (!ImGui::Begin("Strings", &show_strings_)) { ImGui::End(); return; }
    if (!app_.loaded()) { ImGui::TextDisabled("No image loaded."); ImGui::End(); return; }
    ImGui::SetNextItemWidth(-1);
    ImGui::InputTextWithHint("##string_filter", "Filter strings...", string_filter_, sizeof(string_filter_));
    if (ImGui::BeginTable("strings_table", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 145);
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, 55);
        ImGui::TableSetupColumn("String");
        ImGui::TableHeadersRow();
        for (const auto& s : app_.strings()) {
            if (!icontains(s.text, string_filter_)) continue;
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            std::string label = hex64(s.va) + "##str" + std::to_string(s.file_offset);
            if (ImGui::Selectable(label.c_str(), false, ImGuiSelectableFlags_AllowDoubleClick) && ImGui::IsMouseDoubleClicked(0)) navigate(s.va);
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(s.wide ? "UTF16" : "ASCII");
            ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(s.text.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void AppUi::renderFunctions() {
    if (!ImGui::Begin("Functions", &show_functions_)) { ImGui::End(); return; }
    if (!app_.loaded()) { ImGui::TextDisabled("No image loaded."); ImGui::End(); return; }
    ImGui::SetNextItemWidth(-1);
    ImGui::InputTextWithHint("##function_filter", "Filter functions...", function_filter_, sizeof(function_filter_));
    if (ImGui::BeginTable("functions_table", 8, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 145);
        ImGui::TableSetupColumn("End", ImGuiTableColumnFlags_WidthFixed, 145);
        ImGui::TableSetupColumn("Source", ImGuiTableColumnFlags_WidthFixed, 78);
        ImGui::TableSetupColumn("Conf", ImGuiTableColumnFlags_WidthFixed, 46);
        ImGui::TableSetupColumn("Ins", ImGuiTableColumnFlags_WidthFixed, 42);
        ImGui::TableSetupColumn("BB", ImGuiTableColumnFlags_WidthFixed, 36);
        ImGui::TableSetupColumn("Callers", ImGuiTableColumnFlags_WidthFixed, 52);
        ImGui::TableHeadersRow();
        for (const auto& fn : app_.functions()) {
            if (!icontains(fn.name, function_filter_)) continue;
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            std::string label = fn.name + (fn.thunk ? "  [thunk]" : "") + "##fn" + std::to_string(fn.address);
            ImGui::Selectable(label.c_str(), app_.selectedAddress() == fn.address, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick);
            if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(0)) navigate(fn.address);
            if (ImGui::BeginPopupContextItem()) {
                if (ImGui::MenuItem("Go to")) navigate(fn.address);
                if (ImGui::MenuItem("Rename")) beginRename(fn.address, fn.name);
                ImGui::EndPopup();
            }
            ImGui::TableSetColumnIndex(1); ImGui::Text("%s", hex64(fn.address).c_str());
            ImGui::TableSetColumnIndex(2); if (fn.end_address) ImGui::Text("%s", hex64(fn.end_address).c_str()); else ImGui::TextDisabled("-");
            ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(fn.origin.c_str());
            ImGui::TableSetColumnIndex(4); ImGui::Text("%d", fn.confidence);
            ImGui::TableSetColumnIndex(5); ImGui::Text("%zu", fn.instruction_count);
            ImGui::TableSetColumnIndex(6); ImGui::Text("%zu", fn.basic_block_count);
            ImGui::TableSetColumnIndex(7); ImGui::Text("%zu", fn.callers.size());
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void AppUi::renderNames() {
    if (!ImGui::Begin("Names", &show_names_)) { ImGui::End(); return; }
    if (!app_.loaded()) { ImGui::TextDisabled("No image loaded."); ImGui::End(); return; }
    ImGui::SetNextItemWidth(-1);
    ImGui::InputTextWithHint("##name_filter", "Filter names...", name_filter_, sizeof(name_filter_));
    if (ImGui::BeginTable("names_table", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 145);
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, 70);
        ImGui::TableSetupColumn("Name");
        ImGui::TableHeadersRow();
        for (const auto& n : app_.names()) {
            if (!icontains(n.name, name_filter_) && !icontains(n.kind, name_filter_)) continue;
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            std::string address = hex64(n.address) + "##name" + std::to_string(n.address);
            ImGui::Selectable(address.c_str(), app_.selectedAddress() == n.address, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick);
            if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(0)) navigate(n.address);
            if (ImGui::BeginPopupContextItem()) {
                if (ImGui::MenuItem("Go to")) navigate(n.address);
                if (ImGui::MenuItem("Rename")) beginRename(n.address, n.name);
                ImGui::EndPopup();
            }
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(n.kind.c_str());
            ImGui::TableSetColumnIndex(2);
            if (!n.automatic) ImGui::Text("%s  [user]", n.name.c_str());
            else ImGui::TextUnformatted(n.name.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void AppUi::renderBasicBlocks() {
    if (!ImGui::Begin("Basic Blocks", &show_basic_blocks_)) { ImGui::End(); return; }
    if (!app_.loaded()) { ImGui::TextDisabled("No image loaded."); ImGui::End(); return; }
    const auto* fn = app_.functionContaining(app_.selectedAddress());
    if (!fn) {
        ImGui::TextDisabled("Select an address inside an analyzed function.");
        ImGui::End();
        return;
    }
    ImGui::Text("Function: %s", fn->name.c_str());
    ImGui::SameLine();
    ImGui::TextDisabled("0x%s", hex64(fn->address).c_str());
    ImGui::Separator();
    if (ImGui::BeginTable("bb_table", 7, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("Start", ImGuiTableColumnFlags_WidthFixed, 145);
        ImGui::TableSetupColumn("End", ImGuiTableColumnFlags_WidthFixed, 145);
        ImGui::TableSetupColumn("Ins", ImGuiTableColumnFlags_WidthFixed, 38);
        ImGui::TableSetupColumn("Term", ImGuiTableColumnFlags_WidthFixed, 85);
        ImGui::TableSetupColumn("Pred", ImGuiTableColumnFlags_WidthFixed, 42);
        ImGui::TableSetupColumn("Succ", ImGuiTableColumnFlags_WidthFixed, 42);
        ImGui::TableSetupColumn("Edges");
        ImGui::TableHeadersRow();
        for (const auto& bb : app_.basicBlocks()) {
            if (bb.function_address != fn->address) continue;
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            std::string start_label = hex64(bb.start_address) + "##bb" + std::to_string(bb.start_address);
            if (ImGui::Selectable(start_label.c_str(), app_.selectedAddress() == bb.start_address, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick) && ImGui::IsMouseDoubleClicked(0)) navigate(bb.start_address);
            ImGui::TableSetColumnIndex(1); ImGui::Text("%s", hex64(bb.end_address).c_str());
            ImGui::TableSetColumnIndex(2); ImGui::Text("%zu", bb.instructions.size());
            ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(bb.terminal_kind.c_str());
            ImGui::TableSetColumnIndex(4); ImGui::Text("%zu", bb.predecessors.size());
            ImGui::TableSetColumnIndex(5); ImGui::Text("%zu", bb.successors.size());
            ImGui::TableSetColumnIndex(6);
            if (bb.successors.empty()) ImGui::TextDisabled("-");
            else {
                std::string edges;
                for (std::size_t i = 0; i < bb.successors.size(); ++i) {
                    if (i) edges += ", ";
                    if (const auto* sym = app_.symbolForAddress(bb.successors[i])) edges += *sym;
                    else edges += hex64(bb.successors[i]);
                }
                ImGui::TextUnformatted(edges.c_str());
            }
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void AppUi::renderXrefs() {
    if (!ImGui::Begin("Xrefs", &show_xrefs_)) { ImGui::End(); return; }
    if (!app_.loaded()) { ImGui::TextDisabled("No image loaded."); ImGui::End(); return; }
    const std::uint64_t selected = app_.selectedAddress();
    ImGui::Text("References involving 0x%s", hex64(selected).c_str());
    ImGui::Separator();
    if (ImGui::BeginTable("xrefs_table", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, 55); ImGui::TableSetupColumn("From"); ImGui::TableSetupColumn("To"); ImGui::TableHeadersRow();
        for (const auto& x : app_.xrefs()) {
            if (selected != 0 && x.from != selected && x.to != selected) continue;
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(x.kind.c_str());
            ImGui::TableSetColumnIndex(1);
            std::string from = hex64(x.from) + "##xf" + std::to_string(x.from) + std::to_string(x.to);
            if (ImGui::Selectable(from.c_str(), false, ImGuiSelectableFlags_AllowDoubleClick) && ImGui::IsMouseDoubleClicked(0)) navigate(x.from);
            ImGui::TableSetColumnIndex(2);
            std::string to = hex64(x.to) + "##xt" + std::to_string(x.from) + std::to_string(x.to);
            if (ImGui::Selectable(to.c_str(), false, ImGuiSelectableFlags_AllowDoubleClick) && ImGui::IsMouseDoubleClicked(0)) navigate(x.to);
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void AppUi::renderDisassembly() {
    if (!ImGui::Begin("Disassembly", &show_disassembly_)) { ImGui::End(); return; }
    if (!app_.loaded()) { ImGui::TextDisabled("Open a PE image to begin analysis."); ImGui::End(); return; }

    const auto& list = app_.instructions();
    if (list.empty()) { ImGui::TextDisabled("No instructions decoded."); ImGui::End(); return; }

    ImGui::TextDisabled("Double-click direct CALL/JMP targets to navigate. Selected VA: %s", hex64(app_.selectedAddress()).c_str());
    ImGui::Separator();

    int target_index = -1;
    if (last_nav_serial_ != app_.navigationSerial()) {
        const auto it = std::lower_bound(list.begin(), list.end(), app_.selectedAddress(), [](const InstructionRecord& ins, std::uint64_t va) { return ins.address < va; });
        if (it != list.end()) target_index = static_cast<int>(std::distance(list.begin(), it));
        last_nav_serial_ = app_.navigationSerial();
    }

    if (ImGui::BeginTable("disasm_table", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 145);
        ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthFixed, 235);
        ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Branch target", ImGuiTableColumnFlags_WidthFixed, 230);
        ImGui::TableSetupColumn("Data reference", ImGuiTableColumnFlags_WidthFixed, 260);
        ImGui::TableHeadersRow();

        if (target_index >= 0) {
            const int row = target_index > 3 ? target_index - 3 : 0;
            ImGui::SetScrollY(static_cast<float>(row) * ImGui::GetTextLineHeightWithSpacing());
        }

        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(list.size()));
        while (clipper.Step()) {
            for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                const auto& ins = list[static_cast<std::size_t>(i)];
                ImGui::TableNextRow();
                const bool selected = app_.selectedAddress() == ins.address;
                if (selected) ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg0, IM_COL32(34, 76, 105, 180));

                ImGui::TableSetColumnIndex(0);
                std::string addr = hex64(ins.address) + "##a" + std::to_string(i);
                if (ImGui::Selectable(addr.c_str(), selected, ImGuiSelectableFlags_SpanAllColumns)) app_.navigateTo(ins.address);
                if (ImGui::BeginPopupContextItem()) {
                    if (ImGui::MenuItem("Rename")) {
                        const auto* symbol = app_.symbolForAddress(ins.address);
                        beginRename(ins.address, symbol ? *symbol : std::string{});
                    }
                    if (ImGui::MenuItem("Create function")) app_.createFunction(ins.address);
                    ImGui::EndPopup();
                }

                ImGui::TableSetColumnIndex(1);
                ImGui::TextDisabled("%s", bytes_string(ins.bytes).c_str());

                ImGui::TableSetColumnIndex(2);
                if (ins.is_call) ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.42f, 0.86f, 0.54f, 1.0f));
                else if (ins.is_jump) ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.77f, 0.58f, 0.96f, 1.0f));
                else if (ins.is_return) ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.95f, 0.68f, 0.38f, 1.0f));
                ImGui::TextUnformatted(ins.text.c_str());
                if (ins.is_call || ins.is_jump || ins.is_return) ImGui::PopStyleColor();

                ImGui::TableSetColumnIndex(3);
                if (ins.has_direct_target) {
                    std::string visible;
                    if (const auto* symbol = app_.symbolForAddress(ins.direct_target)) visible = *symbol + "  ";
                    visible += hex64(ins.direct_target);
                    std::string target = visible + "##t" + std::to_string(i);
                    if (ImGui::Selectable(target.c_str(), false, ImGuiSelectableFlags_AllowDoubleClick) && ImGui::IsMouseDoubleClicked(0)) navigate(ins.direct_target);
                }

                ImGui::TableSetColumnIndex(4);
                if (!ins.data_targets.empty()) {
                    const auto data_va = ins.data_targets.front();
                    std::string visible;
                    if (const auto* symbol = app_.symbolForAddress(data_va)) visible = *symbol + "  ";
                    visible += hex64(data_va);
                    if (ins.data_targets.size() > 1) visible += "  +" + std::to_string(ins.data_targets.size() - 1);
                    std::string ref = visible + "##d" + std::to_string(i);
                    if (ImGui::Selectable(ref.c_str(), false, ImGuiSelectableFlags_AllowDoubleClick) && ImGui::IsMouseDoubleClicked(0)) navigate(data_va);
                }
            }
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void AppUi::renderHex() {
    if (!ImGui::Begin("Hex View", &show_hex_)) { ImGui::End(); return; }
    if (!app_.loaded()) { ImGui::TextDisabled("No image loaded."); ImGui::End(); return; }
    const auto data = app_.file().span();
    constexpr std::size_t bytes_per_row = 16;
    const std::size_t rows = (data.size() + bytes_per_row - 1) / bytes_per_row;

    if (ImGui::BeginTable("hex_table", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV)) {
        ImGui::TableSetupColumn("Offset", ImGuiTableColumnFlags_WidthFixed, 95);
        ImGui::TableSetupColumn("Hex", ImGuiTableColumnFlags_WidthFixed, 385);
        ImGui::TableSetupColumn("ASCII");
        ImGui::TableHeadersRow();
        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(rows));
        while (clipper.Step()) {
            for (int r = clipper.DisplayStart; r < clipper.DisplayEnd; ++r) {
                const std::size_t offset = static_cast<std::size_t>(r) * bytes_per_row;
                std::ostringstream hs, as;
                hs << std::uppercase << std::hex << std::setfill('0');
                for (std::size_t j = 0; j < bytes_per_row; ++j) {
                    if (offset + j < data.size()) {
                        const auto b = data[offset + j];
                        hs << std::setw(2) << static_cast<unsigned>(b) << ' ';
                        as << ((b >= 0x20 && b <= 0x7E) ? static_cast<char>(b) : '.');
                    } else {
                        hs << "   ";
                        as << ' ';
                    }
                }
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0); ImGui::Text("%08llX", static_cast<unsigned long long>(offset));
                ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(hs.str().c_str());
                ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(as.str().c_str());
            }
        }
        ImGui::EndTable();
    }
    ImGui::End();
}

void AppUi::renderLog() {
    if (!ImGui::Begin("Output", &show_log_)) { ImGui::End(); return; }
    for (const auto& line : app_.log()) ImGui::TextUnformatted(line.c_str());
    if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 4.0f) ImGui::SetScrollHereY(1.0f);
    ImGui::End();
}

void AppUi::beginRename(std::uint64_t va, const std::string& current_name) {
    rename_address_ = va;
    std::snprintf(rename_buffer_, sizeof(rename_buffer_), "%s", current_name.c_str());
    rename_popup_requested_ = true;
}

void AppUi::renderRenamePopup() {
    if (rename_popup_requested_) {
        ImGui::OpenPopup("Rename address");
        rename_popup_requested_ = false;
    }
    if (ImGui::BeginPopupModal("Rename address", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::Text("Address: 0x%s", hex64(rename_address_).c_str());
        ImGui::SetNextItemWidth(360.0f);
        const bool enter = ImGui::InputText("Name", rename_buffer_, sizeof(rename_buffer_), ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll);
        if (enter || ImGui::Button("Rename", ImVec2(110, 0))) {
            if (rename_buffer_[0] != '\0' && app_.renameAddress(rename_address_, rename_buffer_)) ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ImGui::Button("Cancel", ImVec2(110, 0))) ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}

void AppUi::openDialog() {
    wchar_t path[MAX_PATH]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetActiveWindow();
    ofn.lpstrFile = path;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter = L"PE files (*.exe;*.dll;*.sys)\0*.exe;*.dll;*.sys\0All files (*.*)\0*.*\0";
    ofn.nFilterIndex = 1;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (GetOpenFileNameW(&ofn)) app_.openFile(std::filesystem::path(path));
}

void AppUi::navigate(std::uint64_t va) {
    app_.navigateTo(va);
    show_disassembly_ = true;
    show_xrefs_ = true;
}

} // namespace sre
