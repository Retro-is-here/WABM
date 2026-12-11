                                                                             
                                                                   

                                                                            
                                                        
#include <algorithm>
#include <chrono>
#include <climits>
#include <ctime>
#include <exception>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "wabm_core.h"
#include "wabm_tables.h"

#ifdef _MSC_VER
#pragma warning(disable : 4996 4244 4267)
#endif

#include <ida.hpp>
#include <auto.hpp>
#include <idp.hpp>
#include <loader.hpp>
#include <kernwin.hpp>
#include <nalt.hpp>
#include <name.hpp>
#include <funcs.hpp>
#include <xref.hpp>
#include <bytes.hpp>
#include <demangle.hpp>
#include <fpro.h>

#ifdef __NT__
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#endif

#if IDA_SDK_VERSION >= 840
struct wabm_plugmod_t : public plugmod_t
{
    bool idaapi run(size_t arg) override;
};
#else
static bool wabm_run(size_t arg);
#endif

namespace {

struct ImpEntry
{
    qstring module;
    qstring name;
    ea_t ea = BADADDR;
    uval_t ordinal = 0;
    bool ordinal_only = false;
};

struct ImportCollector
{
    std::vector<ImpEntry> *entries = nullptr;
    qstring module;
    bool failed = false;
};

                                                            
                                                                            
                                              
static int idaapi imp_cb(ea_t ea, const char *name, uval_t ordinal, void *ud)
{
    ImportCollector *ctx = static_cast<ImportCollector *>(ud);
    if (ctx == nullptr || ctx->entries == nullptr)
        return 0;

    try
    {
        ImpEntry entry;
        entry.module = ctx->module;
        entry.ea = ea;
        entry.ordinal = ordinal;
        if (name != nullptr && name[0] != '\0')
        {
            entry.name = name;
            entry.ordinal_only = false;
        }
        else
        {
            char ordinal_name[64] = {};
            qsnprintf(ordinal_name, sizeof(ordinal_name), "Ordinal_%llu",
                      static_cast<unsigned long long>(ordinal));
            entry.name = ordinal_name;
            entry.ordinal_only = true;
        }
        ctx->entries->push_back(std::move(entry));
        return 1;
    }
    catch (...)
    {
        ctx->failed = true;
        return 0;
    }
}

struct CallerRec
{
    ea_t ea = BADADDR;
    std::set<ea_t> apis;                                                     
};

class WaitBoxGuard
{
public:
    void activate() { active_ = true; }
    void hide()
    {
        if (active_)
        {
            hide_wait_box();
            active_ = false;
        }
    }
    ~WaitBoxGuard() { hide(); }

private:
    bool active_ = false;
};

static void append_unique(std::vector<std::string> &values, const std::string &value)
{
    if (std::find(values.begin(), values.end(), value) == values.end())
        values.push_back(value);
}

static void append_module_unique(std::string &modules, const std::string &module)
{
    if (module.empty())
        return;
    if (modules.empty())
    {
        modules = module;
        return;
    }

    size_t start = 0;
    while (start <= modules.size())
    {
        const size_t end = modules.find("; ", start);
        const std::string current = modules.substr(
            start, end == std::string::npos ? std::string::npos : end - start);
        if (current == module)
            return;
        if (end == std::string::npos)
            break;
        start = end + 2;
    }
    modules += "; " + module;
}

static std::string format_ea(ea_t ea)
{
    char buffer[32] = {};
    qsnprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(ea));
    return buffer;
}

static std::string pretty_name(ea_t fea)
{
    qstring name;
    get_func_name(&name, fea);
    if (name.empty())
        name.sprnt("sub_%llX", static_cast<unsigned long long>(fea));

    qstring demangled;
    if (demangle_name(&demangled, name.c_str(), 0) && !demangled.empty())
        return demangled.c_str();
    return name.c_str();
}

static bool string_at(ea_t ea, std::string &out)
{
    const flags64_t flags = get_flags(ea);
    if (!is_strlit(flags))
        return false;

    qstring value;
    if (get_strlit_contents(&value, ea, -1, STRTYPE_C) <= 0)
        return false;

    out = value.c_str();
    return true;
}

static bool looks_like_api_name(const std::string &name)
{
    if (name.size() < 5 || name.size() > 96)
        return false;
    if (name[0] < 'A' || name[0] > 'Z')
        return false;

    int upper = 0;
    int lower = 0;
    for (unsigned char ch : name)
    {
        if (ch >= 'A' && ch <= 'Z')
            ++upper;
        else if (ch >= 'a' && ch <= 'z')
            ++lower;
        else if (ch == '_' || (ch >= '0' && ch <= '9'))
            continue;
        else
            return false;
    }
    return upper >= 2 && lower >= 3;
}

                                                   
template <typename Fn>
static void for_each_head(func_t *func, Fn fn)
{
    if (func == nullptr)
        return;

    func_tail_iterator_t it(func);
    if (!it.main())
        return;

    do
    {
        const range_t &chunk = it.chunk();
        ea_t ea = chunk.start_ea;
        while (ea != BADADDR && ea < chunk.end_ea)
        {
            fn(ea);
            const ea_t next = next_head(ea, chunk.end_ea);
            if (next == ea)
                break;
            ea = next;
        }
    } while (it.next());
}

                                                                   
                                                                           
                                                                            
                                                                       
                                                                           
                                                                           
                                                                              
static void collect_callers_impl(ea_t xref_target,
                                 ea_t canonical_import,
                                 std::map<ea_t, CallerRec> &out,
                                 std::set<ea_t> &visited_thunks,
                                 unsigned depth)
{
    static const unsigned MAX_THUNK_DEPTH = 16;
    if (xref_target == BADADDR || depth > MAX_THUNK_DEPTH)
        return;

    xrefblk_t xb;
    for (bool ok = xb.first_to(xref_target, XREF_NOFLOW);
         ok;
         ok = xb.next_to())
    {
                                                                            
                                                                               
        if (!is_code(get_flags(xb.from)))
            continue;

        func_t *func = get_func(xb.from);
        if (func == nullptr)
            continue;

        if ((func->flags & FUNC_THUNK) != 0)
        {
            if (depth >= MAX_THUNK_DEPTH ||
                !visited_thunks.insert(func->start_ea).second)
                continue;

            for_each_head(func, [&](ea_t thunk_head)
            {
                collect_callers_impl(thunk_head, canonical_import, out,
                                     visited_thunks, depth + 1);
            });
            continue;
        }

        CallerRec &rec = out[func->start_ea];
        rec.ea = func->start_ea;
        rec.apis.insert(canonical_import);
    }
}

static void collect_callers(ea_t xref_target,
                            ea_t canonical_import,
                            std::map<ea_t, CallerRec> &out)
{
    std::set<ea_t> visited_thunks;
    collect_callers_impl(xref_target, canonical_import, out, visited_thunks, 0);
}

static std::string now_stamp()
{
    const time_t now = time(nullptr);
    char buffer[64] = {};
    struct tm tm_value = {};
#ifdef __NT__
    localtime_s(&tm_value, &now);
#else
    localtime_r(&now, &tm_value);
#endif
    strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M", &tm_value);
    return buffer;
}

static bool write_file(const std::string &path, const std::string &data)
{
                                                                             
                                                                         
    FILE *file = qfopen(path.c_str(), "wb");
    if (file == nullptr)
        return false;

    bool ok = true;
    size_t offset = 0;
    while (offset < data.size())
    {
        const size_t remaining = data.size() - offset;
        const ssize_t written = qfwrite(file, data.data() + offset, remaining);
        if (written <= 0)
        {
            ok = false;
            break;
        }
        offset += static_cast<size_t>(written);
    }

    if (qfclose(file) != 0)
        ok = false;
    return ok;
}

static std::string strip_ext(const std::string &path)
{
    const size_t slash = path.find_last_of("/\\");
    const size_t dot = path.find_last_of('.');
    if (dot != std::string::npos && (slash == std::string::npos || dot > slash))
        return path.substr(0, dot);
    return path;
}

#ifdef __NT__
static bool open_report_in_browser(const std::string &path)
{
    if (path.empty() || path.size() > static_cast<size_t>(INT_MAX))
        return false;

    const int input_len = static_cast<int>(path.size());
    const int wide_len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                              path.data(), input_len, nullptr, 0);
    if (wide_len <= 0)
        return false;

    std::wstring wide_path(static_cast<size_t>(wide_len), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.data(), input_len,
                            &wide_path[0], wide_len) != wide_len)
        return false;

    const HINSTANCE result = ShellExecuteW(nullptr, L"open", wide_path.c_str(),
                                            nullptr, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<INT_PTR>(result) > 32;
}
#endif

static bool do_analysis(size_t arg)
{
    const auto start_time = std::chrono::steady_clock::now();
    wabm::ReportData report;
    std::string base;

    const qstring idb_path = get_path(PATH_TYPE_IDB);
    report.in.idb_path = idb_path.c_str();

    char *picked_raw = ask_file(
        true,
        "wabm_report.html",
        "WinAPI Behavior Mapper - choose the HTML report path (other reports are written next to it)");
    if (picked_raw == nullptr)
        return false;

                                                                           
    std::unique_ptr<char, decltype(&qfree)> picked(picked_raw, &qfree);
    base = strip_ext(picked.get());
    char root_filename[QMAXPATH] = {};
    if (get_root_filename(root_filename, sizeof(root_filename)) > 0)
        report.in.input_file = root_filename;
    else
        report.in.input_file = "unknown input";

    WaitBoxGuard wait_box;
    show_wait_box("WinAPI Behavior Mapper v%s\n\nwaiting for IDA auto-analysis...", wabm::TOOL_VERSION);
    wait_box.activate();
    if (!auto_wait() || user_cancelled())
    {
        msg("wabm: cancelled while waiting for IDA analysis\n");
        return false;
    }

    replace_wait_box("WinAPI Behavior Mapper v%s\n\ncollecting complete import table...", wabm::TOOL_VERSION);

                                                                           
                                                                     
    std::vector<ImpEntry> imports;
    const int module_count = static_cast<int>(get_import_module_qty());
    for (int module_index = 0; module_index < module_count; ++module_index)
    {
        ImportCollector collector;
        collector.entries = &imports;
        if (!get_import_module_name(&collector.module, module_index))
            continue;

        enum_import_names(module_index, imp_cb, &collector);
        if (collector.failed)
        {
            warning("WinAPI Behavior Mapper: memory allocation failed while collecting imports.");
            return false;
        }
    }

    replace_wait_box("WinAPI Behavior Mapper v%s\n\nresolving callers...", wabm::TOOL_VERSION);
    if (user_cancelled())
    {
        msg("wabm: cancelled\n");
        return false;
    }

                                 
    std::map<ea_t, size_t> import_index;
    for (size_t i = 0; i < imports.size(); ++i)
        import_index[imports[i].ea] = i;

                                                                               
    std::map<ea_t, CallerRec> callers;
    size_t done = 0;
    for (const auto &entry : import_index)
    {
        const ea_t import_ea = entry.first;
        collect_callers(import_ea, import_ea, callers);

        ++done;
        if ((done & 63U) == 0)
        {
            replace_wait_box("WinAPI Behavior Mapper v%s\n\nresolving callers... %d / %d imports",
                             wabm::TOOL_VERSION, static_cast<int>(done),
                             static_cast<int>(imports.size()));
            if (user_cancelled())
            {
                msg("wabm: cancelled\n");
                return false;
            }
        }
    }

                                                                          
                                                       
    report.in.imports.reserve(imports.size());
    for (const ImpEntry &entry : imports)
    {
        wabm::ImportUse raw;
        raw.ea = format_ea(entry.ea);
        raw.module = entry.module.c_str();
        raw.name = entry.name.c_str();
        raw.ordinal = static_cast<uint64_t>(entry.ordinal);
        raw.ordinal_only = entry.ordinal_only;
        report.in.imports.push_back(std::move(raw));
    }

                                                                             
                                                                          
                                                     
    replace_wait_box("WinAPI Behavior Mapper v%s\n\nindexing all %d IDA functions...",
                     wabm::TOOL_VERSION, static_cast<int>(get_func_qty()));
    const size_t ida_function_count = get_func_qty();
    report.in.funcs_expected = ida_function_count;
    std::map<ea_t, size_t> function_row;
    std::vector<ea_t> function_eas;
    report.in.funcs.reserve(ida_function_count);
    function_eas.reserve(ida_function_count);

    for (size_t ordinal = 0; ordinal < ida_function_count; ++ordinal)
    {
        const ea_t function_ea = get_func_ea_by_num(ordinal);
        if (function_ea == BADADDR)
        {
            ++report.in.funcs_skipped;
            continue;
        }

        wabm::FuncUse function_use;
        function_use.ea = format_ea(function_ea);
        function_use.name = pretty_name(function_ea);
        const uint64_t flags = get_func_flags(function_ea);
        const bool is_thunk = (flags & FUNC_THUNK) != 0;
        const bool is_library = (flags & FUNC_LIB) != 0;
        function_use.kind = is_thunk
            ? (is_library ? "thunk+library" : "thunk")
            : (is_library ? "library" : "normal");

        const auto caller_it = callers.find(function_ea);
        if (caller_it != callers.end())
        {
            for (ea_t import_ea : caller_it->second.apis)
            {
                const auto import_it = import_index.find(import_ea);
                if (import_it == import_index.end())
                    continue;
                append_unique(function_use.apis, imports[import_it->second].name.c_str());
            }
        }

        function_row[function_ea] = report.in.funcs.size();
        function_eas.push_back(function_ea);
        report.in.funcs.push_back(std::move(function_use));

        if ((ordinal & 255U) == 0)
        {
            replace_wait_box("WinAPI Behavior Mapper v%s\n\nindexing all functions... %d / %d",
                             wabm::TOOL_VERSION, static_cast<int>(ordinal + 1),
                             static_cast<int>(ida_function_count));
            if (user_cancelled())
            {
                msg("wabm: cancelled\n");
                return false;
            }
        }
    }
    report.in.funcs_analyzed = static_cast<int>(report.in.funcs.size());

                                                                           
                                                                                
                                                                              
    replace_wait_box("WinAPI Behavior Mapper v%s\n\nwalking all function instructions...",
                     wabm::TOOL_VERSION);
    std::set<ea_t> visited_heads;
    size_t functions_done = 0;
    for (size_t row = 0; row < function_eas.size(); ++row)
    {
        const ea_t source_ea = function_eas[row];
        func_t *func = get_func(source_ea);
        if (func != nullptr)
        {
            std::set<std::string> callees;
            for_each_head(func, [&](ea_t head)
            {
                if (!is_code(get_flags(head)))
                    return;
                if (visited_heads.insert(head).second)
                    ++report.in.instructions_analyzed;

                xrefblk_t xb;
                for (bool ok = xb.first_from(head, XREF_NOFLOW); ok; ok = xb.next_from())
                {
                    if (!xb.iscode)
                        continue;
                    const uchar xref_kind = static_cast<uchar>(xb.type & XREF_MASK);
                    if (xref_kind != fl_CN && xref_kind != fl_CF)
                        continue;

                    ++report.in.funcs[row].call_sites;
                    const ea_t target_function = get_func_start(xb.to);
                    if (target_function == BADADDR)
                        continue;
                    if (function_row.find(target_function) == function_row.end())
                        continue;
                    callees.insert(format_ea(target_function));
                }
            });
            report.in.funcs[row].callees.assign(callees.begin(), callees.end());
        }

        ++functions_done;
        if ((functions_done & 127U) == 0)
        {
            replace_wait_box("WinAPI Behavior Mapper v%s\n\nwalking all functions... %d / %d",
                             wabm::TOOL_VERSION, static_cast<int>(functions_done),
                             static_cast<int>(function_eas.size()));
            if (user_cancelled())
            {
                msg("wabm: cancelled\n");
                return false;
            }
        }
    }

                                                                              
                                                                 
    std::map<std::string, size_t> api_row;
    std::set<std::string> static_api_names;
    for (const ImpEntry &entry : imports)
    {
        const std::string api_name = entry.name.c_str();
        static_api_names.insert(api_name);

        auto found = api_row.find(api_name);
        size_t row = 0;
        if (found == api_row.end())
        {
            wabm::ApiUse api;
            api.name = api_name;
            api.display = api_name;
            api.module = entry.module.c_str();
            if (const wabm::ApiClass *classification = wabm::lookup_api(api_name))
            {
                api.cat = classification->cat;
                api.sub = classification->sub;
                api.risk = classification->risk;
            }
            else
            {
                api.cat = "Other";
                api.sub = "Runtime support";
                api.risk = "LOW";
            }
            report.in.apis.push_back(std::move(api));
            row = report.in.apis.size() - 1;
            api_row[api_name] = row;
        }
        else
        {
            row = found->second;
            append_module_unique(report.in.apis[row].module, entry.module.c_str());
        }
        ++report.total_imports;
    }

                                                                             
                                                                               
    replace_wait_box("WinAPI Behavior Mapper v%s\n\nchecking runtime resolution...", wabm::TOOL_VERSION);
    if (user_cancelled())
    {
        msg("wabm: cancelled\n");
        return false;
    }

    for (const auto &entry : callers)
    {
        const CallerRec &caller = entry.second;
        bool uses_resolver = false;
        for (ea_t import_ea : caller.apis)
        {
            const auto idx = import_index.find(import_ea);
            if (idx != import_index.end() &&
                wabm::is_resolver(imports[idx->second].name.c_str()))
            {
                uses_resolver = true;
                break;
            }
        }
        if (!uses_resolver)
            continue;

        func_t *func = get_func(caller.ea);
        if (func == nullptr)
            continue;

        std::set<std::string> discovered;
        for_each_head(func, [&](ea_t head)
        {
            xrefblk_t xb;
            for (bool ok = xb.first_from(head, XREF_DATA); ok; ok = xb.next_from())
            {
                std::string value;
                if (string_at(xb.to, value) && looks_like_api_name(value) &&
                    static_api_names.count(value) == 0)
                    discovered.insert(value);
            }
        });

        const std::string caller_name = pretty_name(caller.ea);
        for (const std::string &api_name : discovered)
        {
            auto found = api_row.find(api_name);
            size_t row = 0;
            if (found == api_row.end())
            {
                wabm::ApiUse api;
                api.name = api_name;
                api.display = api_name;
                api.module = "(dynamic)";
                api.dynamic = true;
                if (const wabm::ApiClass *classification = wabm::lookup_api(api_name))
                {
                    api.cat = classification->cat;
                    api.sub = classification->sub;
                    api.risk = classification->risk;
                }
                else
                {
                    api.cat = "Other";
                    api.sub = "Runtime-resolved";
                    api.risk = "MEDIUM";
                }
                report.in.apis.push_back(std::move(api));
                row = report.in.apis.size() - 1;
                api_row[api_name] = row;
            }
            else
            {
                row = found->second;
            }

            wabm::ApiUse &api = report.in.apis[row];
            api.dynamic = true;
            append_unique(api.callers, caller_name);

            const auto function_it = function_row.find(caller.ea);
            if (function_it != function_row.end())
                append_unique(report.in.funcs[function_it->second].apis, api_name);
        }
    }

                                                                              
                                                                    
    for (const auto &entry : callers)
    {
        const CallerRec &caller = entry.second;
        const std::string caller_name = pretty_name(caller.ea);
        for (ea_t import_ea : caller.apis)
        {
            const auto import_it = import_index.find(import_ea);
            if (import_it == import_index.end())
                continue;
            const size_t raw_index = import_it->second;
            append_unique(report.in.imports[raw_index].callers, caller_name);

            const std::string api_name = imports[raw_index].name.c_str();
            const auto api_it = api_row.find(api_name);
            if (api_it != api_row.end())
                append_unique(report.in.apis[api_it->second].callers, caller_name);
        }
    }

                                                                                    
                                                                           
    replace_wait_box("WinAPI Behavior Mapper v%s\n\nmatching behavior chains...", wabm::TOOL_VERSION);
    if (user_cancelled())
    {
        msg("wabm: cancelled\n");
        return false;
    }

    wabm::detect_chains(report);
    wabm::compute_score(report);
    wabm::build_graph(report);

    report.in.generated_at = now_stamp();
    char version_buffer[48] = {};
    qsnprintf(version_buffer, sizeof(version_buffer), "IDA SDK %d.%d",
              IDA_SDK_VERSION / 100, (IDA_SDK_VERSION % 100) / 10);
    report.in.ida_version = version_buffer;
    wait_box.hide();

                                                                              
                                                                        
    std::vector<std::pair<std::string, std::string>> outputs;
    outputs.emplace_back(base + ".html", wabm::write_html(report));
    outputs.emplace_back(base + ".json", wabm::write_json(report));
    outputs.emplace_back(base + ".csv", wabm::write_csv(report));
    outputs.emplace_back(base + ".imports.csv", wabm::write_imports_csv(report));
    outputs.emplace_back(base + ".functions.csv", wabm::write_functions_csv(report));
    outputs.emplace_back(base + ".md", wabm::write_md(report));
    outputs.emplace_back(base + ".dot", wabm::write_dot(report));

    std::string failed;
    bool html_written = false;
    for (const auto &output : outputs)
    {
        const bool ok = write_file(output.first, output.second);
        if (!ok)
            failed += "\n  " + output.first;
        if (output.first == base + ".html")
            html_written = ok;
    }

    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start_time).count();

    msg("\n==============================================================\n");
    msg(" WinAPI Behavior Mapper v%s (native C++, IDA SDK 9.x)\n", wabm::TOOL_VERSION);
    msg(" author : %s (Telegram)\n", wabm::AUTHOR_TELEGRAM);
    msg(" github : %s\n", wabm::AUTHOR_GITHUB);
    msg("--------------------------------------------------------------\n");
    size_t functions_with_api = 0, functions_with_calls = 0, total_call_edges = 0;
    for (const auto &function : report.in.funcs)
    {
        if (!function.apis.empty()) ++functions_with_api;
        if (!function.callees.empty()) ++functions_with_calls;
        total_call_edges += function.callees.size();
    }
    msg(" imports: %d raw entries | apis tracked: %d | dynamic APIs: %d\n",
        report.total_imports, static_cast<int>(report.in.apis.size()), report.dynamic_count);
    msg(" functions: %d indexed / %d listed by IDA (%d skipped; %d with API use)\n",
        static_cast<int>(report.in.funcs.size()), static_cast<int>(report.in.funcs_expected),
        static_cast<int>(report.in.funcs_skipped), static_cast<int>(functions_with_api));
    msg(" instructions visited: %d\n", report.in.instructions_analyzed);
    msg(" call graph: %d functions with calls | %d resolved edges | chains: %d\n",
        static_cast<int>(functions_with_calls), static_cast<int>(total_call_edges),
        static_cast<int>(report.patterns.size()));
    msg(" score: %d/100 - %s\n", report.score, report.verdict.c_str());
    msg(" done in %lld ms\n", static_cast<long long>(elapsed_ms));
    if (failed.empty())
        msg(" complete reports written next to: %s.html (+ .json, .csv, .imports.csv, .functions.csv, .md, .dot)\n", base.c_str());
    else
        warning("WinAPI Behavior Mapper: could not write:%s", failed.c_str());
    msg("==============================================================\n");

#ifdef __NT__
    if (arg == 0 && html_written && !open_report_in_browser(base + ".html"))
        warning("WinAPI Behavior Mapper: report was written, but could not open it automatically.");
#endif
    return failed.empty();
}

static bool safe_do_analysis(size_t arg) noexcept
{
    try
    {
        return do_analysis(arg);
    }
    catch (const std::exception &error)
    {
        warning("WinAPI Behavior Mapper: unexpected C++ exception: %s", error.what());
    }
    catch (...)
    {
        warning("WinAPI Behavior Mapper: unexpected non-standard exception.");
    }
    return false;
}

}             

#if IDA_SDK_VERSION >= 840

bool idaapi wabm_plugmod_t::run(size_t arg)
{
    safe_do_analysis(arg);
    return true;                                                      
}

plugmod_t *idaapi init(void)
{
    msg("WinAPI Behavior Mapper v%s loaded - %s (Telegram) | %s\n",
        wabm::TOOL_VERSION, wabm::AUTHOR_TELEGRAM, wabm::AUTHOR_GITHUB);
    return new wabm_plugmod_t;
}

plugin_t PLUGIN =
{
    IDP_INTERFACE_VERSION,
    PLUGIN_MULTI,
    init,
    nullptr,
    nullptr,
    "WinAPI Behavior Mapper - classify Windows API usage by behavior",
    "https://github.com/Retro-is-here",
    "WinAPI Behavior Mapper",
    "Ctrl-Shift-W"
};

#else

static bool wabm_run(size_t arg)
{
    return safe_do_analysis(arg);
}

int idaapi init(void) { return PLUGIN_KEEP; }
void idaapi term(void) {}
bool idaapi run(size_t arg) { return wabm_run(arg); }

plugin_t PLUGIN =
{
    IDP_INTERFACE_VERSION,
    0,
    init,
    term,
    run,
    "WinAPI Behavior Mapper - classify Windows API usage by behavior",
    "https://github.com/Retro-is-here",
    "WinAPI Behavior Mapper",
    "Ctrl-Shift-W"
};

#endif
