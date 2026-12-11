#include "wabm_core.h"
#include "wabm_tables.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <set>

namespace wabm {

const char *TOOL_NAME       = "WinAPI Behavior Mapper";
const char *TOOL_VERSION    = "1.8.3";
const char *AUTHOR_GITHUB   = "https://github.com/Retro-is-here";
const char *AUTHOR_TELEGRAM = "@AreYou_Lost";

static int sev_rank(const std::string &s)
{
    if (s == "CRITICAL") return 0;
    if (s == "HIGH") return 1;
    if (s == "MEDIUM") return 2;
    return 3;
}

std::string json_escape(const std::string &s)
{
    std::string o;
    o.reserve(s.size() + 8);
    for (size_t i = 0; i < s.size(); i++)
    {
        unsigned char c = (unsigned char)s[i];
        switch (c)
        {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n";  break;
            case '\r': o += "\\r";  break;
            case '\t': o += "\\t";  break;
            default:
                if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
                else o += (char)c;
        }
    }
    return o;
}

static std::string csv_escape(const std::string &s)
{
    if (s.find_first_of(",\"\n\r") == std::string::npos) return s;
    std::string o = "\"";
    for (char c : s) { if (c == '"') o += "\"\""; else o += c; }
    o += "\"";
    return o;
}

static std::string dot_escape(const std::string &s)
{
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char ch : s)
    {
        switch (ch)
        {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (ch >= 0x20)
                    out += static_cast<char>(ch);
                else
                    out += ' ';
                break;
        }
    }
    return out;
}

                                                                           

void compute_score(ReportData &r)
{
    int api_raw = 0, dyn_used = 0;
    std::map<std::string, int> catA, catU, riskC;
                                                                        
                                                                    
    std::map<std::string, const ApiUse *> api_index;
    for (const auto &api : r.in.apis)
        api_index[api.name] = &api;

    for (auto &a : r.in.apis)
    {
        a.uses = (int)a.callers.size();
        if (a.uses <= 0) continue;
        if (a.dynamic) dyn_used++;
        catA[a.cat]++;
        catU[a.cat] += a.uses;
        riskC[a.risk]++;
        int w = a.risk == "CRITICAL" ? 6 : a.risk == "HIGH" ? 3 : a.risk == "MEDIUM" ? 1 : 0;
        api_raw += w;
    }

    for (auto &fu : r.in.funcs)
    {
        int s = 0;
        for (const auto &an : fu.apis)
        {
            const auto api_it = api_index.find(an);
            if (api_it == api_index.end()) continue;
            const ApiUse *api = api_it->second;
            s += api->risk == "CRITICAL" ? 8 : api->risk == "HIGH" ? 5 : api->risk == "MEDIUM" ? 2 : 0;
            if (api->dynamic) s += 2;
        }
        fu.score = s;
    }

    int praw = 0;
    for (const auto &p : r.patterns)
        praw += p.severity == "CRITICAL" ? 18 : p.severity == "HIGH" ? 9 : p.severity == "MEDIUM" ? 3 : 1;

    r.score = std::min(100, std::min(70, (int)(praw * 0.5))
                            + std::min(24, (int)(api_raw * 0.8))
                            + std::min(10, (int)(dyn_used * 1.2)));

    r.cat_apis = catA;
    r.cat_uses = catU;
    r.risk_counts = riskC;
    r.dynamic_count = 0;
    for (const auto &a : r.in.apis) if (a.dynamic) r.dynamic_count++;

    int order_n = 0;
    const char **ord = category_order(order_n);
    r.cat_order.clear();
                                                                     
    for (int i = 0; ord[i]; i += 2)
        if (catA.count(ord[i])) r.cat_order.push_back(ord[i]);
                                                                              
    for (const auto &kv : catA)
        if (std::find(r.cat_order.begin(), r.cat_order.end(), kv.first) == r.cat_order.end())
            r.cat_order.push_back(kv.first);

    if (r.score >= 80)      { r.verdict = "Malicious behavior profile"; r.verdict_color = "#e0554f"; r.verdict_desc = "This reads like malware: heavy injection, persistence or C2 style activity. Treat the file accordingly."; }
    else if (r.score >= 55) { r.verdict = "Highly suspicious";          r.verdict_color = "#e0863c"; r.verdict_desc = "Strong indicators across several behavior families. Read the detected chains carefully."; }
    else if (r.score >= 30) { r.verdict = "Suspicious";                 r.verdict_color = "#d9a83c"; r.verdict_desc = "Multiple overlapping behavior families. Worth a manual pass through the chains."; }
    else if (r.score >= 13) { r.verdict = "Mild indicators";            r.verdict_color = "#c9b454"; r.verdict_desc = "A few signals worth a second look, nothing damning on its own."; }
    else                    { r.verdict = "Unremarkable";               r.verdict_color = "#58b98c"; r.verdict_desc = "Nothing beyond ordinary runtime behavior showed up."; }
}

                                                                          

void detect_chains(ReportData &r)
{
                                                                      
    r.patterns.clear();
    r.chain_apis.clear();
    std::set<std::string> chainApis;

    for (const auto &pd : patterns())
    {
        PatternHit hit;
        hit.id = pd.id; hit.title = pd.title; hit.severity = pd.severity;
        hit.desc = pd.desc; hit.mitigation = pd.mit;
        std::set<std::string> apisHit;

        for (const auto &fu : r.in.funcs)
        {
            std::set<std::string> have(fu.apis.begin(), fu.apis.end());
            bool ok = true;
            for (const auto &grp : pd.groups)
            {
                int m = 0;
                for (const auto &a : grp.apis) if (have.count(a)) m++;
                if (m < grp.min_match) { ok = false; break; }
            }
            if (!ok) continue;

            hit.functions.push_back(fu.name);
            hit.function_eas.push_back(fu.ea);
            for (const auto &grp : pd.groups)
                for (const auto &a : grp.apis)
                    if (have.count(a))
                    {
                        apisHit.insert(a);
                        chainApis.insert(a);
                    }
        }

        if (!hit.functions.empty())
        {
            hit.apis.assign(apisHit.begin(), apisHit.end());
            r.patterns.push_back(hit);
        }
    }

    for (const auto &a : chainApis) r.chain_apis.push_back(a);

    std::sort(r.patterns.begin(), r.patterns.end(),
        [](const PatternHit &x, const PatternHit &y)
        {
            int rx = sev_rank(x.severity), ry = sev_rank(y.severity);
            if (rx != ry) return rx < ry;
            return x.title < y.title;
        });
}

                                                                         

void build_graph(ReportData &r)
{
    r.gnodes.clear();
    r.glinks.clear();

    std::map<std::string, const ApiUse *> api_index;
    std::map<std::string, const FuncUse *> function_index;
    for (const auto &api : r.in.apis)
        api_index[api.name] = &api;
    for (const auto &func : r.in.funcs)
        function_index[func.ea] = &func;

                                                                             
                                                                           
    for (const auto &func : r.in.funcs)
    {
        GraphNode node;
        node.id = "f_" + func.ea;
        node.label = func.name;
        node.type = "caller";                                            
        node.kind = func.kind;
        node.w = func.score;
        r.gnodes.push_back(std::move(node));
    }

                                                                              
                                                                
    for (const auto &api : r.in.apis)
    {
        GraphNode node;
        node.id = "a_" + api.name;
        node.label = api.display.empty() ? api.name : api.display;
        node.name = api.name;
        node.type = "api";
        node.cat = api.cat;
        node.color = category_color(api.cat);
        node.risk = api.risk;
        node.w = api.uses;
        r.gnodes.push_back(std::move(node));
    }

    std::set<std::pair<std::string, std::string>> seen_edges;
    for (const auto &func : r.in.funcs)
    {
        const std::string source = "f_" + func.ea;
        for (const auto &api_name : func.apis)
        {
            const auto api_it = api_index.find(api_name);
            if (api_it == api_index.end())
                continue;
            const std::string target = "a_" + api_name;
            if (seen_edges.insert({source, target}).second)
                r.glinks.push_back({source, target, api_it->second->cat, "uses_api"});
        }

        for (const auto &callee_ea : func.callees)
        {
            if (function_index.find(callee_ea) == function_index.end())
                continue;                                                      
            const std::string target = "f_" + callee_ea;
            if (seen_edges.insert({source, target}).second)
                r.glinks.push_back({source, target, "Call", "calls"});
        }
    }
}

                                                                        

static void append_json_api(std::string &o, const ApiUse &a)
{
    o += "{\"name\":\"" + json_escape(a.name) + "\"";
    o += ",\"display\":\"" + json_escape(a.display.empty() ? a.name : a.display) + "\"";
    o += ",\"module\":\"" + json_escape(a.module) + "\"";
    o += ",\"cat\":\"" + json_escape(a.cat) + "\",\"sub\":\"" + json_escape(a.sub) + "\"";
    o += ",\"risk\":\"" + json_escape(a.risk) + "\"";
    o += ",\"uses\":" + std::to_string(a.uses);
    o += ",\"dynamic\":" + std::string(a.dynamic ? "true" : "false");
    o += ",\"callers\":[";
    for (size_t i = 0; i < a.callers.size(); ++i)
    {
        if (i) o += ",";
        o += "\"" + json_escape(a.callers[i]) + "\"";
    }
    o += "]}";
}

std::string write_json(const ReportData &r, bool for_embed)
{
    std::string o;
    o.reserve(64 * 1024 + r.in.funcs.size() * 180 + r.in.apis.size() * 150 + r.glinks.size() * 90);

    o += "{";
    o += "\"tool\":\"" + json_escape(TOOL_NAME) + "\"";
    o += ",\"version\":\"" + json_escape(TOOL_VERSION) + "\",\"edition\":\"cpp\",\"flavor\":\"complete\"";
    o += ",\"author\":{\"github\":\"" + json_escape(AUTHOR_GITHUB) + "\",\"telegram\":\"" + json_escape(AUTHOR_TELEGRAM) + "\"}";
    o += ",\"meta\":{\"input\":\"" + json_escape(r.in.input_file) + "\"";
    o += ",\"idb\":\"" + json_escape(r.in.idb_path) + "\"";
    o += ",\"ida\":\"" + json_escape(r.in.ida_version) + "\"";
    o += ",\"generated\":\"" + json_escape(r.in.generated_at) + "\"";
    o += ",\"funcs_analyzed\":" + std::to_string(r.in.funcs_analyzed);
    o += ",\"funcs_expected\":" + std::to_string(r.in.funcs_expected);
    o += ",\"funcs_skipped\":" + std::to_string(r.in.funcs_skipped);
    o += ",\"instructions_analyzed\":" + std::to_string(r.in.instructions_analyzed);
    o += ",\"truncated\":{\"functions\":false,\"imports\":false,\"apis\":false,\"callers\":false,\"chains\":false,\"graph\":false}}";

    size_t functions_with_api = 0, functions_without_api = 0, functions_with_calls = 0;
    size_t call_edges = 0;
    for (const auto &f : r.in.funcs)
    {
        if (f.apis.empty()) ++functions_without_api; else ++functions_with_api;
        if (!f.callees.empty()) ++functions_with_calls;
        call_edges += f.callees.size();
    }

    o += ",\"verdict\":{\"score\":" + std::to_string(r.score)
       + ",\"label\":\"" + json_escape(r.verdict) + "\""
       + ",\"color\":\"" + json_escape(r.verdict_color) + "\""
       + ",\"desc\":\"" + json_escape(r.verdict_desc) + "\"}";

    o += ",\"stats\":{\"total_imports\":" + std::to_string(r.total_imports)
       + ",\"apis_tracked\":" + std::to_string(r.in.apis.size())
       + ",\"dynamic_apis\":" + std::to_string(r.dynamic_count)
       + ",\"total_functions\":" + std::to_string(r.in.funcs.size())
       + ",\"functions_expected_by_ida\":" + std::to_string(r.in.funcs_expected)
       + ",\"functions_skipped\":" + std::to_string(r.in.funcs_skipped)
       + ",\"funcs_with_api\":" + std::to_string(functions_with_api)
       + ",\"funcs_without_api\":" + std::to_string(functions_without_api)
       + ",\"functions_with_calls\":" + std::to_string(functions_with_calls)
       + ",\"call_edges\":" + std::to_string(call_edges)
       + ",\"instructions_analyzed\":" + std::to_string(r.in.instructions_analyzed)
       + ",\"chains\":" + std::to_string(r.patterns.size()) + "}";

    o += ",\"cats\":[";
    for (size_t i = 0; i < r.cat_order.size(); ++i)
    {
        const std::string &category = r.cat_order[i];
        if (i) o += ",";
        o += "{\"name\":\"" + json_escape(category) + "\",\"color\":\"" + json_escape(category_color(category)) + "\"";
        const auto ai = r.cat_apis.find(category);
        const auto ui = r.cat_uses.find(category);
        o += ",\"apis\":" + std::to_string(ai == r.cat_apis.end() ? 0 : ai->second);
        o += ",\"uses\":" + std::to_string(ui == r.cat_uses.end() ? 0 : ui->second) + "}";
    }
    o += "]";

    o += ",\"risks\":{";
    const char *risk_names[] = { "CRITICAL", "HIGH", "MEDIUM", "LOW" };
    for (int i = 0; i < 4; ++i)
    {
        if (i) o += ",";
        const auto it = r.risk_counts.find(risk_names[i]);
        o += std::string("\"") + risk_names[i] + "\":" + std::to_string(it == r.risk_counts.end() ? 0 : it->second);
    }
    o += "}";

    std::vector<const ApiUse *> top;
    for (const auto &api : r.in.apis)
        if (api.uses > 0) top.push_back(&api);
    std::sort(top.begin(), top.end(), [](const ApiUse *a, const ApiUse *b)
    { return a->uses != b->uses ? a->uses > b->uses : a->name < b->name; });
    o += ",\"top_apis\":[";
    for (size_t i = 0; i < top.size() && i < 30; ++i)
    {
        if (i) o += ",";
        append_json_api(o, *top[i]);
    }
    o += "]";

                                                                    
    o += ",\"imports\":[";
    for (size_t i = 0; i < r.in.imports.size(); ++i)
    {
        const auto &imp = r.in.imports[i];
        if (i) o += ",";
        o += "{\"ea\":\"" + json_escape(imp.ea) + "\"";
        o += ",\"module\":\"" + json_escape(imp.module) + "\"";
        o += ",\"name\":\"" + json_escape(imp.name) + "\"";
        o += ",\"ordinal\":" + std::to_string(imp.ordinal);
        o += ",\"ordinal_only\":" + std::string(imp.ordinal_only ? "true" : "false");
        o += ",\"callers\":[";
        for (size_t j = 0; j < imp.callers.size(); ++j)
        {
            if (j) o += ",";
            o += "\"" + json_escape(imp.callers[j]) + "\"";
        }
        o += "]}";
    }
    o += "]";

                                                                    
    o += ",\"apis\":[";
    for (size_t i = 0; i < r.in.apis.size(); ++i)
    {
        if (i) o += ",";
        append_json_api(o, r.in.apis[i]);
    }
    o += "]";

                                                                            
    o += ",\"functions\":[";
    for (size_t i = 0; i < r.in.funcs.size(); ++i)
    {
        const auto &func = r.in.funcs[i];
        if (i) o += ",";
        o += "{\"ea\":\"" + json_escape(func.ea) + "\",\"name\":\"" + json_escape(func.name) + "\"";
        o += ",\"kind\":\"" + json_escape(func.kind) + "\",\"score\":" + std::to_string(func.score);
        o += ",\"call_sites\":" + std::to_string(func.call_sites);
        o += ",\"apis\":[";
        for (size_t j = 0; j < func.apis.size(); ++j)
        {
            if (j) o += ",";
            o += "\"" + json_escape(func.apis[j]) + "\"";
        }
        o += "],\"callees\":[";
        for (size_t j = 0; j < func.callees.size(); ++j)
        {
            if (j) o += ",";
            o += "\"" + json_escape(func.callees[j]) + "\"";
        }
        o += "]}";
    }
    o += "]";

                                                                              
    o += ",\"patterns\":[";
    for (size_t i = 0; i < r.patterns.size(); ++i)
    {
        const auto &pattern = r.patterns[i];
        if (i) o += ",";
        o += "{\"id\":\"" + json_escape(pattern.id) + "\",\"title\":\"" + json_escape(pattern.title) + "\"";
        o += ",\"severity\":\"" + json_escape(pattern.severity) + "\"";
        o += ",\"desc\":\"" + json_escape(pattern.desc) + "\",\"mitigation\":\"" + json_escape(pattern.mitigation) + "\"";
        o += ",\"functions\":[";
        for (size_t j = 0; j < pattern.functions.size(); ++j)
        {
            if (j) o += ",";
            o += "\"" + json_escape(pattern.functions[j]) + "\"";
        }
        o += "],\"function_eas\":[";
        for (size_t j = 0; j < pattern.function_eas.size(); ++j)
        {
            if (j) o += ",";
            o += "\"" + json_escape(pattern.function_eas[j]) + "\"";
        }
        o += "],\"apis\":[";
        for (size_t j = 0; j < pattern.apis.size(); ++j)
        {
            if (j) o += ",";
            o += "\"" + json_escape(pattern.apis[j]) + "\"";
        }
        o += "]}";
    }
    o += "]";

                                                                              
                                                                               
                                            
    o += ",\"graph\":{\"nodes\":[";
    for (size_t i = 0; i < r.gnodes.size(); ++i)
    {
        const auto &node = r.gnodes[i];
        if (i) o += ",";
        o += "{\"id\":\"" + json_escape(node.id) + "\",\"label\":\"" + json_escape(node.label) + "\"";
        o += ",\"type\":\"" + json_escape(node.type) + "\",\"kind\":\"" + json_escape(node.kind) + "\",\"w\":" + std::to_string(node.w);
        if (node.type == "api")
            o += ",\"name\":\"" + json_escape(node.name) + "\",\"cat\":\"" + json_escape(node.cat)
               + "\",\"color\":\"" + json_escape(node.color) + "\",\"risk\":\"" + json_escape(node.risk) + "\"";
        o += "}";
    }
    o += "],\"links\":[";
    for (size_t i = 0; i < r.glinks.size(); ++i)
    {
        const auto &link = r.glinks[i];
        if (i) o += ",";
        o += "{\"s\":\"" + json_escape(link.s) + "\",\"t\":\"" + json_escape(link.t)
           + "\",\"cat\":\"" + json_escape(link.cat) + "\",\"kind\":\"" + json_escape(link.kind) + "\"}";
    }
    o += "],\"cats\":[";
    for (size_t i = 0; i < r.cat_order.size(); ++i)
    {
        if (i) o += ",";
        o += "{\"name\":\"" + json_escape(r.cat_order[i]) + "\",\"color\":\"" + json_escape(category_color(r.cat_order[i])) + "\"}";
    }
    o += "],\"chainApis\":[";
    for (size_t i = 0; i < r.chain_apis.size(); ++i)
    {
        if (i) o += ",";
        o += "\"" + json_escape(r.chain_apis[i]) + "\"";
    }
    o += "]}}";

    if (for_embed)
    {
        std::string safe;
        safe.reserve(o.size() + 64);
        for (char c : o)
        {
            if (c == '<') safe += "\\u003c";
            else if (c == '>') safe += "\\u003e";
            else if (c == '&') safe += "\\u0026";
            else safe += c;
        }
        return safe;
    }
    return o;
}

                                                                       

std::string write_csv(const ReportData &r)
{
    std::string out = "\xEF\xBB\xBF";
    out += "Name,Display,Module,Category,Subcategory,Risk,Uses,Dynamic,Callers\n";
    for (const auto &api : r.in.apis)
    {
        out += csv_escape(api.name) + ",";
        out += csv_escape(api.display.empty() ? api.name : api.display) + ",";
        out += csv_escape(api.module) + ",";
        out += csv_escape(api.cat) + ",";
        out += csv_escape(api.sub) + ",";
        out += csv_escape(api.risk) + ",";
        out += std::to_string(api.uses) + ",";
        out += api.dynamic ? "yes," : "no,";
        std::string callers;
        for (size_t i = 0; i < api.callers.size(); ++i)
        {
            if (i) callers += " ; ";
            callers += api.callers[i];
        }
        out += csv_escape(callers) + "\n";
    }
    return out;
}

std::string write_imports_csv(const ReportData &r)
{
    std::string out = "\xEF\xBB\xBF";
    out += "Name,Module,ImportEA,Ordinal,OrdinalOnly,CallerCount,Callers\n";
    for (const auto &imp : r.in.imports)
    {
        std::string callers;
        for (size_t i = 0; i < imp.callers.size(); ++i)
        {
            if (i) callers += " ; ";
            callers += imp.callers[i];
        }
        out += csv_escape(imp.name) + "," + csv_escape(imp.module) + "," +
               csv_escape(imp.ea) + "," + std::to_string(imp.ordinal) + "," +
               (imp.ordinal_only ? "yes" : "no") + "," +
               std::to_string(imp.callers.size()) + "," + csv_escape(callers) + "\n";
    }
    return out;
}

std::string write_functions_csv(const ReportData &r)
{
    std::string out = "\xEF\xBB\xBF";
    out += "Function,Address,Kind,Score,CallSites,APICount,APIs,CalleeCount,Callees\n";
    for (const auto &func : r.in.funcs)
    {
        std::string apis, callees;
        for (size_t i = 0; i < func.apis.size(); ++i)
        {
            if (i) apis += " ; ";
            apis += func.apis[i];
        }
        for (size_t i = 0; i < func.callees.size(); ++i)
        {
            if (i) callees += " ; ";
            callees += func.callees[i];
        }
        out += csv_escape(func.name) + "," + csv_escape(func.ea) + "," +
               csv_escape(func.kind) + "," + std::to_string(func.score) + "," +
               std::to_string(func.call_sites) + "," +
               std::to_string(func.apis.size()) + "," + csv_escape(apis) + "," +
               std::to_string(func.callees.size()) + "," + csv_escape(callees) + "\n";
    }
    return out;
}

                                                                            

std::string write_md(const ReportData &r)
{
    std::string out;
    out += "# " + std::string(TOOL_NAME) + " v" + TOOL_VERSION + "\n\n";
    out += "**Author:** " + std::string(AUTHOR_TELEGRAM) + " (Telegram) | GitHub: " + AUTHOR_GITHUB + "\n\n";
    out += "| | |\n|---|---|\n";
    out += "| Input | `" + r.in.input_file + "` |\n";
    out += "| Database | `" + r.in.idb_path + "` |\n";
    out += "| Generated | " + r.in.generated_at + " |\n";
    out += "| Functions analyzed | " + std::to_string(r.in.funcs_analyzed) + " |\n";
    out += "| Functions listed by IDA | " + std::to_string(r.in.funcs_expected) + " |\n";
    out += "| Function entries skipped | " + std::to_string(r.in.funcs_skipped) + " |\n";
    out += "| Instructions visited | " + std::to_string(r.in.instructions_analyzed) + " |\n\n";

    size_t functions_with_api = 0, call_edges = 0;
    for (const auto &func : r.in.funcs)
    {
        if (!func.apis.empty()) ++functions_with_api;
        call_edges += func.callees.size();
    }

    out += "## Verdict\n\n**" + r.verdict + "** (score " + std::to_string(r.score) + "/100)\n\n";
    out += r.verdict_desc + "\n\n";
    out += "## Complete summary\n\n| Metric | Value |\n|---|---:|\n";
    out += "| Raw static import entries | " + std::to_string(r.in.imports.size()) + " |\n";
    out += "| Unique/static+dynamic API names | " + std::to_string(r.in.apis.size()) + " |\n";
    out += "| Runtime-resolved API names | " + std::to_string(r.dynamic_count) + " |\n";
    out += "| All IDA functions | " + std::to_string(r.in.funcs.size()) + " |\n";
    out += "| Functions using tracked APIs | " + std::to_string(functions_with_api) + " |\n";
    out += "| Functions without tracked API xrefs | " + std::to_string(r.in.funcs.size() - functions_with_api) + " |\n";
    out += "| Direct function-call edges | " + std::to_string(call_edges) + " |\n";
    out += "| Behavior chains | " + std::to_string(r.patterns.size()) + " |\n\n";

    out += "## Category breakdown\n\n| Category | APIs in use | Caller references |\n|---|---:|---:|\n";
    for (const auto &category : r.cat_order)
    {
        const auto ai = r.cat_apis.find(category), ui = r.cat_uses.find(category);
        out += "| " + category + " | " + std::to_string(ai == r.cat_apis.end() ? 0 : ai->second)
            + " | " + std::to_string(ui == r.cat_uses.end() ? 0 : ui->second) + " |\n";
    }
    out += "\n";

    out += "## Behavior chains (complete membership)\n\n";
    for (const auto &pattern : r.patterns)
    {
        out += "### [" + pattern.severity + "] " + pattern.title + "\n\n";
        out += pattern.desc + "\n\n**Functions:**\n\n";
        for (size_t i = 0; i < pattern.functions.size(); ++i)
        {
            const std::string ea = i < pattern.function_eas.size() ? pattern.function_eas[i] : "";
            out += "- `" + pattern.functions[i] + "`";
            if (!ea.empty()) out += " (`" + ea + "`)";
            out += "\n";
        }
        out += "\n**APIs:** ";
        for (size_t i = 0; i < pattern.apis.size(); ++i)
        {
            if (i) out += ", ";
            out += "`" + pattern.apis[i] + "`";
        }
        out += "\n\n**Mitigation:** " + pattern.mitigation + "\n\n";
    }
    if (r.patterns.empty()) out += "No known pattern matched the tracked API sets. This does not prove the file is benign.\n\n";

    out += "## Full function inventory\n\n";
    out += "Every function entry enumerated from the IDA database is included below, including functions with no tracked API imports.\n\n";
    out += "| Function | Address | Kind | Score | Call sites | APIs | Callees |\n|---|---|---|---:|---:|---:|---:|\n";
    for (const auto &func : r.in.funcs)
    {
        std::string apis, callees;
        for (size_t i = 0; i < func.apis.size(); ++i) { if (i) apis += ", "; apis += func.apis[i]; }
        for (size_t i = 0; i < func.callees.size(); ++i) { if (i) callees += ", "; callees += func.callees[i]; }
        out += "| `" + func.name + "` | `" + func.ea + "` | " + func.kind + " | " +
               std::to_string(func.score) + " | " + std::to_string(func.call_sites) + " | " +
               apis + " | " + callees + " |\n";
    }

    out += "\n## Complete raw import table\n\n";
    out += "One row per IDA import entry; duplicate API names imported from different DLLs remain separate.\n\n";
    out += "| API | Module | Import EA | Ordinal | Ordinal-only | Caller functions |\n|---|---|---|---:|---|---|\n";
    for (const auto &imp : r.in.imports)
    {
        std::string callers;
        for (size_t i = 0; i < imp.callers.size(); ++i) { if (i) callers += ", "; callers += imp.callers[i]; }
        out += "| `" + imp.name + "` | " + imp.module + " | `" + imp.ea + "` | " +
               std::to_string(imp.ordinal) + " | " + (imp.ordinal_only ? "yes" : "no") + " | " + callers + " |\n";
    }

    out += "\n## Complete graph exports\n\n";
    out += "The JSON and DOT files contain all function nodes, all API nodes, API-use edges and resolved direct function-call edges.\n\n";
    out += "---\n\n*Generated by " + std::string(TOOL_NAME) + " v" + TOOL_VERSION
        + " - " + AUTHOR_TELEGRAM + " (Telegram) - " + AUTHOR_GITHUB + "*\n";
    return out;
}

                                                                       

std::string write_dot(const ReportData &r)
{
    std::string out;
    out += "// " + std::string(TOOL_NAME) + " v" + TOOL_VERSION + " - complete graph\n";
    out += "// Includes all IDA function entries, API nodes, API-use links and resolved direct call links.\n";
    out += "digraph wabm {\n  rankdir=LR;\n  bgcolor=\"#0e1116\";\n  pad=\"0.4\";\n";
    out += "  graph [overlap=false, splines=true, concentrate=false];\n";
    out += "  node [shape=box style=\"rounded,filled\" fontname=\"Consolas\" fontsize=9 color=\"#232c36\" fontcolor=\"#d8e0ea\"];\n";
    out += "  edge [color=\"#39434f\" arrowsize=0.55];\n\n";

    out += "  subgraph cluster_functions {\n    label=\"All IDA functions\"; fontcolor=\"#9aa4ad\"; color=\"#2a3442\"; style=\"rounded\";\n";
    for (const auto &node : r.gnodes)
    {
        if (node.type != "caller") continue;
        out += "    \"" + dot_escape(node.id) + "\" [label=\"" + dot_escape(node.label) + "\\n" +
               dot_escape(node.id.substr(2)) + "\\n" + dot_escape(node.kind) + "\" fillcolor=\"#161d26\"];\n";
    }
    out += "  }\n\n";

    size_t cluster_index = 0;
    for (const auto &category : r.cat_order)
    {
        bool any = false;
        for (const auto &node : r.gnodes)
            if (node.type == "api" && node.cat == category) { any = true; break; }
        if (!any) continue;
        out += "  subgraph cluster_api_" + std::to_string(cluster_index++) + " {\n";
        out += "    label=\"" + dot_escape(category) + "\"; fontcolor=\"" + category_color(category) +
               "\"; color=\"" + category_color(category) + "\"; style=\"rounded\";\n";
        for (const auto &node : r.gnodes)
        {
            if (node.type != "api" || node.cat != category) continue;
            out += "    \"" + dot_escape(node.id) + "\" [label=\"" + dot_escape(node.label) +
                   "\\nuses=" + std::to_string(node.w) + "\" fillcolor=\"#" + node.color.substr(1) + "29\"];\n";
        }
        out += "  }\n";
    }

    out += "\n";
    for (const auto &link : r.glinks)
    {
        if (link.kind == "calls")
            out += "  \"" + dot_escape(link.s) + "\" -> \"" + dot_escape(link.t) +
                   "\" [color=\"#718096\" style=dashed label=\"call\"];\n";
        else
            out += "  \"" + dot_escape(link.s) + "\" -> \"" + dot_escape(link.t) +
                   "\" [color=\"" + category_color(link.cat) + "88\" label=\"uses\"];\n";
    }
    out += "}\n";
    return out;
}

std::string write_html(const ReportData &r)
{
                                                                                   
                                                                                 
                                                                                
    static const char *P1 = R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WinAPI Behavior Mapper</title>
<style>
:root{
  --bg:#04060a; --panel:#0a1018; --panel2:#0d1520; --line:#18232e; --line2:#243244;
  --tx:#d9e4ee; --dim:#8ba0b0; --faint:#5c7080;
  --acc:#c9f24b; --acc2:#ff3d81; --gold:#e8bd5a;
  --mono:ui-monospace,"Cascadia Mono",Consolas,Menlo,monospace;
  --sans:"Segoe UI",system-ui,-apple-system,sans-serif;
}
body[data-theme="crt"]{
  --bg:#000600; --panel:#011000; --panel2:#001900; --line:#003300; --line2:#005100;
  --tx:#b9ffc4; --dim:#5fae6f; --faint:#3f7d4d;
  --acc:#54ff5e; --acc2:#aeff54; --gold:#aeff54;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:var(--bg);color:var(--tx);font:13px/1.6 var(--sans)}
body.loading{overflow:hidden}
::selection{background:var(--acc);color:#041004}
a{color:var(--acc);text-decoration:none}
a:hover{text-decoration:underline}
button{font-family:var(--mono)}

#aurora{position:fixed;inset:0;z-index:0;pointer-events:none;overflow:hidden}
#aurora i{position:absolute;width:46vw;height:46vw;border-radius:50%;filter:blur(80px);opacity:.12}
#aurora .a1{background:#1e6b52;top:-16vw;left:-12vw;animation:dr1 44s ease-in-out infinite alternate}
#aurora .a2{background:#5c2154;bottom:-20vw;right:-10vw;animation:dr2 57s ease-in-out infinite alternate}
@keyframes dr1{to{transform:translate(9vw,8vh) scale(1.18)}}
@keyframes dr2{to{transform:translate(-8vw,-10vh) scale(1.08)}}
body[data-theme="crt"] #aurora{display:none}
body[data-theme="crt"]{text-shadow:0 0 6px rgba(84,255,94,.22)}
body[data-theme="crt"]::after{content:"";position:fixed;inset:0;z-index:98;pointer-events:none;
  background:repeating-linear-gradient(0deg,rgba(0,0,0,.28) 0 2px,transparent 2px 4px)}

.wrap{position:relative;z-index:1;max-width:1340px;margin:0 auto;padding:0 22px;min-height:100vh;display:flex;flex-direction:column}
main{flex:1}

header{display:flex;flex-wrap:wrap;align-items:center;gap:16px;padding:20px 0 14px;border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:12px}
.glyph{width:40px;height:40px;flex:none}
.glyph .oring{fill:none;stroke:var(--acc);stroke-width:1.4;opacity:.9}
.glyph .oring.o2{stroke:var(--acc2);opacity:.55}
.glyph .odot{fill:var(--acc)}
.glyph .ocore{fill:none;stroke:var(--acc);stroke-width:1.6}
.brand h1{margin:0;font:700 16px/1.2 var(--mono);letter-spacing:2.5px;text-transform:uppercase}
.brand .sub{font:10px var(--mono);letter-spacing:2px;color:var(--faint);margin-top:3px}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{font:10px var(--mono);letter-spacing:1px;color:var(--acc);border:1px solid rgba(201,242,75,.4);background:rgba(201,242,75,.06);border-radius:14px;padding:3px 10px}
.chip.dim2{color:var(--dim);border-color:var(--line2);background:var(--panel2)}
.hmeta{margin-left:auto;text-align:right;font:11px var(--mono);color:var(--dim);line-height:1.7}
.hmeta b{color:var(--tx);font-weight:500}
.vpill{font:700 11px var(--mono);letter-spacing:1px;border:1px solid;border-radius:10px;padding:8px 14px;white-space:nowrap}
@media(max-width:900px){.hmeta{margin-left:0;text-align:left}}

.tabs{display:flex;gap:2px;padding:12px 0 0;flex-wrap:wrap}
.tabbtn{background:none;border:none;border-bottom:2px solid transparent;color:var(--dim);font:12px var(--mono);letter-spacing:1.5px;text-transform:uppercase;padding:9px 13px;cursor:pointer;display:inline-flex;gap:8px;align-items:center}
.tabbtn .k{color:var(--faint);font-size:9px;border:1px solid var(--line);border-radius:4px;padding:0 4px;line-height:1.5}
.tabbtn:hover{color:var(--tx)}
.tabbtn.active{color:var(--acc);border-bottom-color:var(--acc)}
.tabbtn.active .k{color:var(--acc);border-color:rgba(201,242,75,.4)}

.tab{display:none;padding:18px 0 26px}
.tab.on{display:block;animation:fadein .3s ease}
@keyframes fadein{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}

.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin-bottom:16px}
.card h3{margin:0 0 14px;font:600 11px var(--mono);letter-spacing:2px;color:var(--dim);text-transform:uppercase}
.card h3 .r{float:right;color:var(--faint);letter-spacing:0;text-transform:none;font-weight:400}
.grid{display:grid;gap:14px}
.g2{grid-template-columns:repeat(auto-fit,minmax(330px,1fr))}
.note{color:var(--dim);font-size:12px;margin-top:10px}
.mono{font-family:var(--mono);font-size:11.5px}

/* overview */
.hero{display:flex;gap:26px;flex-wrap:wrap;align-items:center}
.gauge{position:relative;width:170px;height:170px;flex:none}
.gauge svg{transform:rotate(-90deg)}
.gauge circle{fill:none;stroke-width:12}
.gauge .trk{stroke:var(--panel2)}
.gauge .arc{stroke-linecap:round;transition:stroke-dashoffset 1.2s cubic-bezier(.2,.7,.2,1)}
.gmid{position:absolute;inset:0;display:grid;place-items:center;text-align:center}
.gmid .gv{font:700 40px/1 var(--mono)}
.gmid .gl{font:9px var(--mono);letter-spacing:2px;color:var(--faint);margin-top:5px}
.vword{font:700 26px/1.2 var(--mono);letter-spacing:.5px}
.vdesc{color:var(--dim);max-width:600px;margin-top:8px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-top:18px}
.kpi{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.kpi .n{font:700 24px/1 var(--mono);color:var(--tx)}
.kpi .l{font:9px var(--mono);letter-spacing:1.6px;color:var(--faint);text-transform:uppercase;margin-top:5px}
.bar{height:9px;border-radius:6px;background:var(--panel2);overflow:hidden}
.bar i{display:block;height:100%;border-radius:6px;transition:width .9s cubic-bezier(.2,.7,.2,1)}
.brow{display:flex;align-items:center;gap:10px;margin:8px 0}
.brow .bn{width:96px;font:11px var(--mono);flex:none}
.brow .bv{font:10px var(--mono);color:var(--dim);width:84px;text-align:right;white-space:nowrap;flex:none}
.brow .bar{flex:1}
.legend{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}
.legend .li{display:inline-flex;align-items:center;gap:6px;font:10px var(--mono);color:var(--dim)}
.legend .li i{width:9px;height:9px;border-radius:50%;display:inline-block}
.donutwrap{display:flex;gap:20px;align-items:center;flex-wrap:wrap}
.chiprow{display:flex;flex-wrap:wrap;gap:7px}
.ac{font:11px var(--mono);padding:5px 11px;border-radius:9px;border:1px solid var(--line2);background:var(--panel2);color:var(--tx);cursor:pointer;transition:border-color .15s,transform .15s}
.ac:hover{transform:translateY(-1px)}
.ac b{color:var(--gold);font-weight:600;font-size:10px}
.ac .dyn{color:var(--acc2);font-size:9px}
.trow{display:flex;align-items:center;gap:10px;padding:9px 2px;border-bottom:1px dashed var(--line);cursor:pointer}
.trow:last-child{border-bottom:none}
.trow:hover{background:var(--panel2)}
.sevdot{width:9px;height:9px;border-radius:50%;flex:none}
.trow .tn{flex:1;font-size:12.5px}
.trow .tf{font:10px var(--mono);color:var(--faint);white-space:nowrap}

/* badges + tags */
.badge{font:9.5px var(--mono);letter-spacing:1px;padding:2px 8px;border-radius:11px;border:1px solid;display:inline-block}
.tag{display:inline-block;font:10.5px var(--mono);padding:2px 9px;border-radius:8px;border:1px solid var(--line2);margin:2px 3px 2px 0;color:var(--dim)}

/* halo toolbar */
.gbar{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px}
.gbtn{background:var(--panel2);border:1px solid var(--line2);color:var(--dim);border-radius:9px;font:11px var(--mono);padding:7px 13px;cursor:pointer;transition:all .15s}
.gbtn:hover{color:var(--tx);border-color:var(--dim)}
.gbtn.gold{color:var(--gold);border-color:rgba(232,189,90,.45)}
.gbtn.on{color:var(--gold);border-color:rgba(232,189,90,.6);background:rgba(232,189,90,.1)}
.searchbox{width:240px;max-width:100%;background:var(--panel2);border:1px solid var(--line2);border-radius:9px;color:var(--tx);font:12px var(--mono);padding:7px 11px;outline:none}
.searchbox:focus{border-color:var(--acc)}
.spacer{flex:1}
.hint{font:9.5px var(--mono);color:var(--faint);letter-spacing:.5px}
)HTML";

static const char *P2 = R"HTML(
/* halo panel graph stage */
.gwrap{position:relative;border:1px solid var(--line);border-radius:14px;overflow:hidden;background:#06080b}
#gc{display:block}
#gc.pick{cursor:pointer}
#gc.dragging{cursor:grabbing}
.gcap{position:absolute;top:10px;font:10px var(--mono);letter-spacing:1.6px;color:var(--faint);text-transform:uppercase;pointer-events:none;z-index:2}
@media(max-width:700px){#gcap-r{display:none}}
.tip{position:absolute;pointer-events:none;background:#0d1218;border:1px solid var(--line2);color:var(--tx);font:11.5px var(--mono);padding:8px 11px;border-radius:9px;display:none;z-index:5;max-width:300px;line-height:1.55;box-shadow:0 6px 20px rgba(0,0,0,.55)}
.glegend{display:flex;flex-wrap:wrap;gap:7px;padding:10px 12px;border-top:1px solid var(--line);background:#0a0e13}
.lg{display:inline-flex;align-items:center;gap:6px;font:10.5px var(--mono);color:var(--dim);cursor:pointer;user-select:none;padding:3px 9px;border:1px solid var(--line);border-radius:999px;transition:opacity .15s}
.lg .sw{width:10px;height:10px;border-radius:3px}
.lg.off{opacity:.3}
.gfoot{display:flex;gap:8px;align-items:center;justify-content:space-between;padding:8px 12px;border-top:1px solid var(--line);flex-wrap:wrap;background:#0a0e13}
.gempty{padding:46px;text-align:center;color:var(--faint);font-size:13px}

/* attack map card */
.acard{position:absolute;left:14px;top:14px;width:318px;max-width:calc(100% - 28px);max-height:calc(100% - 120px);background:rgba(9,13,19,.97);border:1px solid var(--line2);border-radius:12px;z-index:6;display:none;flex-direction:column;box-shadow:0 12px 36px rgba(0,0,0,.6);overflow:hidden}
.acard.open{display:flex;animation:acardin .22s ease}
@keyframes acardin{from{opacity:0;transform:translateY(-6px)}to{opacity:1;transform:none}}
.acard .ahead{display:flex;align-items:center;gap:8px;padding:10px 13px;border-bottom:1px solid var(--line);background:rgba(232,189,90,.06)}
.acard .atitle{font:700 10.5px var(--mono);letter-spacing:2px;color:var(--gold)}
.acard .ax{margin-left:auto;background:none;border:1px solid var(--line2);color:var(--dim);border-radius:7px;font:10px var(--mono);padding:3px 9px;cursor:pointer}
.acard .ax:hover{color:var(--tx);border-color:var(--dim)}
.acard .abody{padding:12px 13px;overflow-y:auto;font-size:12px}
.acard .at1{font:700 14px var(--mono);color:var(--tx);word-break:break-all}
.acard .at2{color:var(--dim);font-size:11.5px;margin-top:5px}
.acard .at2 b{color:var(--tx)}
.acard .asec{font:9.5px var(--mono);letter-spacing:1.6px;color:var(--faint);text-transform:uppercase;margin:12px 0 4px}
.acard .arow{display:flex;align-items:center;gap:8px;padding:7px 9px;border:1px solid var(--line);border-radius:8px;margin:5px 0;background:var(--panel2);cursor:pointer;transition:border-color .15s}
.acard .arow:hover{border-color:var(--dim)}
.acard .apage{display:block;width:100%;margin:8px 0 12px;padding:8px 10px;border:1px solid var(--line2);border-radius:8px;background:var(--panel2);color:var(--gold);font:10px var(--mono);letter-spacing:1px;cursor:pointer;text-align:center}
.acard .apage:hover{border-color:var(--gold);background:rgba(232,189,90,.08)}
.acard .adot{width:8px;height:8px;border-radius:2px;flex:none}
.acard .aname{flex:1;font:11.5px var(--mono);word-break:break-all;color:var(--tx)}
.acard .ameta{font:9.5px var(--mono);color:var(--faint);white-space:nowrap;display:flex;gap:6px;align-items:center}
.acard .awarn{margin-top:10px;font:10.5px var(--mono);color:var(--gold);border:1px dashed rgba(232,189,90,.4);border-radius:8px;padding:7px 10px}
.acard .aflow{display:flex;flex-wrap:wrap;gap:5px;align-items:center;margin-top:6px}
.acard .aflow .stp{font:10.5px var(--mono);border:1px solid var(--line2);background:var(--panel2);color:var(--tx);border-radius:7px;padding:4px 9px;cursor:pointer}
.acard .aflow .arr{color:var(--faint);font-size:11px}
.acard .rchip{border:1px solid;padding:1px 7px;border-radius:999px;font-size:9px;text-transform:uppercase;letter-spacing:.5px}

/* chains */
.sevfilters{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
.sfb{background:var(--panel2);border:1px solid var(--line2);color:var(--dim);border-radius:16px;font:10.5px var(--mono);letter-spacing:1px;padding:5px 13px;cursor:pointer}
.sfb.on{color:var(--tx);border-color:var(--acc);background:rgba(201,242,75,.08)}
.chain{background:var(--panel);border:1px solid var(--line);border-left:4px solid;border-radius:12px;padding:16px 18px;margin-bottom:13px}
.chain h4{margin:0 0 8px;font:700 14.5px var(--sans);display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.chain .desc{color:var(--dim);font-size:12.5px}
.flowline{display:flex;align-items:center;flex-wrap:wrap;gap:6px;margin:12px 0 4px}
.step{font:11px var(--mono);padding:5px 11px;border-radius:9px;border:1px solid;background:var(--panel2);cursor:pointer;animation:stepin .5s both}
@keyframes stepin{from{opacity:0;transform:translateX(-8px)}to{opacity:1;transform:none}}
.arr{color:var(--faint);font:12px var(--mono);animation:arrp 1.4s ease-in-out infinite}
@keyframes arrp{0%,100%{opacity:.3}50%{opacity:1}}
.chain .fn{font-size:11.5px;color:var(--dim);margin-top:9px}
.chain .mit{color:var(--faint);font-size:11.5px;margin-top:10px;border-top:1px dashed var(--line);padding-top:9px}
.cbtn{margin-top:10px;background:none;border:1px solid rgba(232,189,90,.45);color:var(--gold);border-radius:8px;font:10.5px var(--mono);letter-spacing:1px;padding:5px 12px;cursor:pointer}
.cbtn:hover{background:rgba(232,189,90,.1)}

/* tables */
.twrap{max-height:600px;overflow:auto;border:1px solid var(--line);border-radius:12px}
table{width:100%;border-collapse:collapse;font-size:12px}
th{position:sticky;top:0;background:var(--panel2);color:var(--dim);text-align:left;font:600 10px var(--mono);letter-spacing:1px;text-transform:uppercase;padding:9px 12px;border-bottom:1px solid var(--line2);white-space:nowrap;cursor:pointer;z-index:2}
th .arw{color:var(--acc);font-size:9px}
td{padding:7px 12px;border-bottom:1px solid var(--line);vertical-align:top}
tr:hover td{background:var(--panel2)}
.num{font-family:var(--mono);text-align:right}
.meter{width:74px;height:6px;border-radius:4px;background:var(--panel2);display:inline-block;vertical-align:middle;margin-right:7px;overflow:hidden}
.meter i{display:block;height:100%;border-radius:4px}
.modrow{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
.apilink{color:var(--tx);cursor:pointer}
.apilink:hover{color:var(--acc);text-decoration:underline}

/* about */
.auth{display:flex;gap:12px;flex-wrap:wrap;margin:6px 0 4px}
.auth a{display:flex;align-items:center;gap:9px;background:var(--panel2);border:1px solid var(--line2);border-radius:11px;padding:11px 16px;color:var(--tx);font:12px var(--mono);transition:border-color .15s}
.auth a:hover{border-color:var(--acc);text-decoration:none}
.auth a svg{width:16px;height:16px;fill:currentColor}
.vnote{font-size:12.5px;color:var(--dim);line-height:1.85}
.vnote b{color:var(--acc);font-family:var(--mono);font-size:11px}
.keys{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:6px 18px;font-size:12px;color:var(--dim)}
.keys kbd{font:10px var(--mono);border:1px solid var(--line2);border-bottom-width:2px;border-radius:5px;padding:1px 6px;color:var(--tx);background:var(--panel2)}

/* footer */
footer{margin-top:auto;border-top:1px solid var(--line);padding:15px 0 18px;font:10.5px var(--mono);color:var(--dim);display:flex;flex-wrap:wrap;gap:6px 20px;letter-spacing:.4px}
footer b{color:var(--acc);font-weight:500}

/* toasts */
#toasts{position:fixed;right:16px;bottom:16px;z-index:99;display:flex;flex-direction:column;gap:8px}
.toast{background:var(--panel);border:1px solid var(--acc);color:var(--tx);border-radius:10px;padding:9px 15px;font:11.5px var(--mono);box-shadow:0 8px 26px rgba(0,0,0,.5);animation:tin .25s ease}
@keyframes tin{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.toast.out{opacity:0;transition:opacity .4s}

/* boot */
#boot{position:fixed;inset:0;z-index:100;background:var(--bg);display:grid;place-items:center;transition:opacity .45s;cursor:pointer}
#boot.out{opacity:0;pointer-events:none}
.bwrap{width:min(420px,86vw);text-align:center}
.bwrap svg{width:74px;height:74px}
.bwrap .oring{fill:none;stroke:var(--acc);stroke-width:1.3}
.bwrap .oring.o2{stroke:var(--acc2);opacity:.5}
.bwrap .odot{fill:var(--acc)}
.bwrap .ocore{fill:none;stroke:var(--acc);stroke-width:1.5}
.bspin{transform-origin:center;animation:spin 7s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.btitle{font:700 17px var(--mono);letter-spacing:4px;margin-top:14px}
.bsub{font:10px var(--mono);letter-spacing:3px;color:var(--faint);margin-top:5px}
.blines{font:10.5px var(--mono);color:var(--dim);margin:18px 0 10px;min-height:60px;text-align:left}
.blines div{opacity:0;animation:bin .3s forwards}
@keyframes bin{to{opacity:1}}
.blines .ok{color:var(--acc)}
.bbar{height:3px;border-radius:3px;background:var(--panel2);overflow:hidden}
.bbar i{display:block;height:100%;width:0;background:var(--acc);transition:width .25s}
.bskip{font:9px var(--mono);letter-spacing:2px;color:var(--faint);margin-top:14px}

::-webkit-scrollbar{width:9px;height:9px}
::-webkit-scrollbar-thumb{background:var(--line2);border-radius:6px}
::-webkit-scrollbar-track{background:transparent}
</style>
</head>
<body data-theme="void" class="loading">
<div id="aurora"><i class="a1"></i><i class="a2"></i></div>

<div id="boot">
  <div class="bwrap">
    <svg viewBox="0 0 80 80">
      <circle class="oring" cx="40" cy="40" r="16"></circle>
      <circle class="oring o2 bspin" cx="40" cy="40" r="27"></circle>
      <circle class="oring" cx="40" cy="40" r="37" opacity=".3"></circle>
      <circle class="ocore" cx="40" cy="40" r="7"></circle>
      <circle class="odot" cx="67" cy="40" r="3"></circle>
      <circle class="odot" cx="21" cy="19" r="2.2"></circle>
    </svg>
    <div class="btitle">WINAPI BEHAVIOR MAPPER</div>
    <div class="bsub">NATIVE EDITION</div>
    <div class="blines" id="blines"></div>
    <div class="bbar"><i id="bbar-i"></i></div>
    <div class="bskip">CLICK TO SKIP</div>
  </div>
</div>
)HTML";

static const char *P3 = R"HTML(
<div class="wrap">
<header>
  <div class="brand">
    <svg class="glyph" viewBox="0 0 80 80">
      <circle class="oring" cx="40" cy="40" r="16"></circle>
      <circle class="oring o2" cx="40" cy="40" r="27"></circle>
      <circle class="oring" cx="40" cy="40" r="37" opacity=".3"></circle>
      <circle class="ocore" cx="40" cy="40" r="7"></circle>
      <circle class="odot" cx="67" cy="40" r="3"></circle>
      <circle class="odot" cx="21" cy="19" r="2.2"></circle>
    </svg>
    <div>
      <h1>WinAPI Behavior Mapper</h1>
      <div class="sub">TACTICAL API BEHAVIOR ANALYSIS</div>
    </div>
  </div>
  <div class="chips">
    <span class="chip" id="h-ver"></span>
    <span class="chip dim2">C++ NATIVE</span>
  </div>
  <span class="vpill" id="vpill"></span>
  <div class="hmeta">
    <div>input: <b id="h-input"></b></div>
    <div><b id="h-time"></b> &middot; <b id="h-ida"></b></div>
  </div>
</header>

<nav class="tabs" id="tabs">
  <button class="tabbtn active" data-t="overview"><span class="k">1</span>Overview</button>
  <button class="tabbtn" data-t="orbit"><span class="k">2</span>Orbit Map</button>
  <button class="tabbtn" data-t="chains"><span class="k">3</span>Chains</button>
  <button class="tabbtn" data-t="funcs"><span class="k">4</span>Functions</button>
  <button class="tabbtn" data-t="imports"><span class="k">5</span>Imports</button>
  <button class="tabbtn" data-t="about"><span class="k">6</span>About</button>
</nav>
<main>

<section class="tab on" id="tab-overview">
  <div class="card hero">
    <div class="gauge">
      <svg width="170" height="170" viewBox="0 0 170 170">
        <circle class="trk" cx="85" cy="85" r="72"></circle>
        <circle class="arc" id="garc" cx="85" cy="85" r="72"></circle>
      </svg>
      <div class="gmid"><div><div class="gv" id="gv">0</div><div class="gl">THREAT INDEX</div></div></div>
    </div>
    <div style="flex:1;min-width:240px">
      <div class="vword" id="v-label"></div>
      <div class="vdesc" id="v-desc"></div>
      <div class="kpis" id="kpis"></div>
      <div class="note" id="coverage-status" style="margin-top:10px"></div>
    </div>
  </div>
  <div class="grid g2">
    <div class="card"><h3>Risk distribution <span class="r">distinct apis</span></h3>
      <div class="donutwrap">
        <svg id="donut" width="150" height="150" viewBox="0 0 150 150" style="transform:rotate(-90deg)"></svg>
        <div class="legend" id="dlegend" style="flex-direction:column;gap:8px"></div>
      </div>
    </div>
    <div class="card"><h3>Category surface <span class="r">api refs by category</span></h3><div id="catbars"></div></div>
  </div>
  <div class="card"><h3>Loaded subsystems <span class="r">imports per dll</span></h3><div class="chiprow" id="subsys"></div></div>
  <div class="card"><h3>Hottest APIs <span class="r">by reference count - click to open attack map</span></h3><div class="chiprow" id="topapis"></div></div>
  <div class="card"><h3>Priority chains <span class="r">highest severity first</span></h3><div id="topchains"></div></div>
</section>

<section class="tab" id="tab-orbit">
  <div class="gbar">
    <input class="searchbox" id="gsearch" placeholder="search api / function  ( / )" spellcheck="false">
    <span class="spacer"></span>
    <button class="gbtn gold" id="btn-chains">CHAINS</button>
    <button class="gbtn on" id="btn-calls">CALLS ON</button>
    <button class="gbtn" id="btn-fit">FIT</button>
    <button class="gbtn" id="btn-png">PNG</button>
  </div>
  <div class="gwrap" id="gwrap">
    <canvas id="gc"></canvas>
    <div class="gcap" id="gcap-l" style="left:14px">All IDA Functions</div>
    <div class="gcap" id="gcap-r" style="left:250px">API Panels &middot; grouped by behavior category</div>
    <div class="acard" id="acard">
      <div class="ahead"><span class="atitle" id="ac-title">ATTACK MAP</span><button class="ax" id="ac-close">ESC</button></div>
      <div class="abody" id="ac-body"></div>
    </div>
    <div class="tip" id="tip"></div>
    <div class="glegend" id="legend"></div>
    <div class="gfoot"><span class="hint">wheel: zoom &nbsp;&middot;&nbsp; drag: pan &nbsp;&middot;&nbsp; click node: attack map &nbsp;&middot;&nbsp; click empty: release &nbsp;&middot;&nbsp; dbl-click: fit view</span><span class="hint" id="graph-count"></span></div>
  </div>
  <div class="note">Quick Orbit shows only priority APIs and functions so it opens fast and stays readable. Nothing is removed: use Functions / Imports for the complete inventories, or search here to reveal any item and its local context.</div>
</section>

<section class="tab" id="tab-chains">
  <div class="sevfilters" id="sevfilters"></div>
  <div id="chainlist"></div>
</section>
)HTML";

static const char *P4 = R"HTML(
<section class="tab" id="tab-funcs">
  <div class="card">
    <h3>Complete IDA function inventory <span class="r" id="fnote"></span></h3>
    <div class="gbar"><input class="searchbox" id="fsearch" placeholder="filter every function / address / API / callee..." spellcheck="false"></div>
    <div class="twrap"><table>
      <thead><tr>
        <th data-s="name">Function <span class="arw" id="ar-name"></span></th>
        <th data-s="ea">Address <span class="arw" id="ar-ea"></span></th>
        <th data-s="kind">Kind <span class="arw" id="ar-kind"></span></th>
        <th data-s="score">Score <span class="arw" id="ar-score"></span></th>
        <th data-s="napis">APIs <span class="arw" id="ar-napis"></span></th>
        <th data-s="calls">Direct calls <span class="arw" id="ar-calls"></span></th>
        <th>All APIs used</th>
      </tr></thead>
      <tbody id="ftb"></tbody>
    </table></div>
    <div class="gbar"><button class="gbtn" id="fprev">PREVIOUS</button><span class="spacer"></span><span class="note" id="fpage"></span><span class="spacer"></span><button class="gbtn" id="fnext">NEXT</button></div>
    <div class="note">Every function IDA defined is in this inventory, including functions without API xrefs. Pages only divide the display; the JSON and CSV exports are unpaged.</div>
  </div>
</section>

<section class="tab" id="tab-imports">
  <div class="card">
    <h3>Complete raw import inventory <span class="r" id="inote"></span></h3>
    <div class="modrow" id="modrow"></div>
    <div class="gbar"><input class="searchbox" id="isearch" placeholder="filter every import / DLL / address / ordinal..." spellcheck="false"></div>
    <div class="twrap"><table>
      <thead><tr><th>API</th><th>Module</th><th>IAT EA</th><th>Ordinal</th><th>Category</th><th>Risk</th><th>Uses</th><th>All callers</th></tr></thead>
      <tbody id="itb"></tbody>
    </table></div>
    <div class="gbar"><button class="gbtn" id="iprev">PREVIOUS</button><span class="spacer"></span><span class="note" id="ipage"></span><span class="spacer"></span><button class="gbtn" id="inext">NEXT</button></div>
    <div class="note">One row per raw IDA import entry, including duplicate names from different DLLs and ordinal imports. Dynamic API discoveries are shown as additional heuristic rows.</div>
  </div>
</section>

<section class="tab" id="tab-about">
  <div class="card"><h3>What this tool does</h3><div class="vnote" id="about-txt"></div></div>
  <div class="card"><h3>Author</h3>
    <div class="auth">
      <a id="a-gh" target="_blank" rel="noopener">
        <svg viewBox="0 0 16 16"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg>
        <span id="a-gh-t"></span>
      </a>
      <a id="a-tg" target="_blank" rel="noopener">
        <svg viewBox="0 0 24 24"><path d="M9.04 15.51l-.38 5.36c.54 0 .78-.23 1.06-.51l2.55-2.44 5.29 3.87c.97.53 1.66.26 1.92-.9L23.9 3.02c.31-1.42-.51-1.98-1.45-1.63L1.7 9.65c-1.39.54-1.37 1.32-.24 1.67l5.02 1.57L18.6 5.35c.55-.36 1.05-.16.64.2z"/></svg>
        <span id="a-tg-t"></span>
      </a>
    </div>
    <div class="vnote">Reports, source and every generated file carry these handles. If the tool saved you time, a star or a message is always appreciated.</div>
  </div>
  <div class="card"><h3>Version notes</h3><div class="vnote" id="vnotes"></div></div>
  <div class="card"><h3>Keyboard</h3>
    <div class="keys">
      <span><kbd>1</kbd>-<kbd>6</kbd> switch tabs</span>
      <span><kbd>/</kbd> graph search</span>
      <span><kbd>f</kbd> fit graph view</span>
      <span><kbd>c</kbd> toggle chains</span>
      <span><kbd>p</kbd> export PNG</span>
      <span><kbd>t</kbd> switch theme</span>
      <span><kbd>esc</kbd> release attack map</span>
    </div>
  </div>
  <div class="card"><h3>Run inside IDA</h3>
    <div class="vnote">
      1. Copy the compiled Windows plugin (<b>.dll</b>) into your IDA plugins folder &middot; <kbd>%APPDATA%\Hex-Rays\IDA Pro\plugins</kbd><br>
      2. Open the target database and press <b style="color:var(--gold)">Ctrl-Shift-W</b> (or Edit &gt; Plugins &gt; WinAPI Behavior Mapper)<br>
      3. Pick where the HTML report should land; JSON / CSV / MD / DOT are written next to it<br>
      4. The report opens in your browser automatically &mdash; pass argument 1 to skip that (<kbd>load_and_run_plugin("winapi_behavior_mapper", 1)</kbd>)
    </div>
  </div>
  <div class="card"><h3>Disclaimer</h3>
    <div class="vnote">Static heuristics only. A high score means the import surface resembles known abuse patterns &mdash; it is not proof of malicious intent. Always pair with dynamic analysis before drawing conclusions.</div>
  </div>
</section>

</main>
<footer>
  <span><b>WABM __VER__</b> &middot; native C++</span>
  <span>author <b>@AreYou_Lost</b> (Telegram)</span>
  <span><a href="https:                                                                                              
  <span style="margin-left:auto;opacity:.7">offline self-contained report</span>
</footer>
</div>

<div id="toasts"></div>

<script>
const R = __REPORT_JSON__;
</script>
<script>
)HTML";

static const char *P5 = R"HTML('use strict';
const $  = s => document.querySelector(s);
const $$ = s => Array.from(document.querySelectorAll(s));
const SEVC    = { CRITICAL:'#ff4d6d', HIGH:'#ff8a3d', MEDIUM:'#ecc94b', LOW:'#4fd1a5' };
const SEVRANK = { CRITICAL:0, HIGH:1, MEDIUM:2, LOW:3 };

function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function hexA(hex, a){
  const n = parseInt(hex.slice(1), 16);
  return 'rgba(' + (n >> 16) + ',' + ((n >> 8) & 255) + ',' + (n & 255) + ',' + a + ')';
}
function toast(msg, ms){
  const t = document.createElement('div');
  t.className = 'toast'; t.textContent = msg;
  $('#toasts').appendChild(t);
  setTimeout(() => { t.classList.add('out'); setTimeout(() => t.remove(), 450); }, ms || 2400);
}
function animNum(el, target, dur){
  const t0 = performance.now(); dur = dur || 850;
  const step = now => {
    const k = Math.min(1, (now - t0) / dur);
    el.textContent = Math.round(target * (1 - Math.pow(1 - k, 3)));
    if (k < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}
function riskTag(rk){
  return '<span class="badge" style="color:' + SEVC[rk] + ';border-color:' + hexA(SEVC[rk], .45) + '">' + rk + '</span>';
}
function catColor(cat){
  const c = R.cats.find(x => x.name === cat);
  return c ? c.color : '#8a8a8a';
}
function catTag(cat){
  const c = catColor(cat);
  return '<span class="badge" style="color:' + c + ';border-color:' + hexA(c, .45) + '">' + esc(cat) + '</span>';
}

/* theme */
function setTheme(t){
  document.body.dataset.theme = t;
  try { localStorage.setItem('wabm-theme', t); } catch (e) {}
}
(function(){
  let t = 'void';
  try { t = localStorage.getItem('wabm-theme') || 'void'; } catch (e) {}
  document.body.dataset.theme = t;
})();

/* boot */
(function(){
  const lines = [
    'mounting payload',
    R.stats.apis_tracked + ' apis / ' + R.stats.funcs_with_api + ' functions',
    R.stats.chains + ' behavior chains armed',
    'rendering panels'
  ];
  const box = $('#blines'), bar = $('#bbar-i');
  let i = 0, done = false;
  function finish(){
    if (done) return;
    done = true;
    const b = $('#boot');
    if (b){ b.classList.add('out'); setTimeout(() => b.remove(), 480); }
    document.body.classList.remove('loading');
  }
  function next(){
    if (done || i >= lines.length){ setTimeout(finish, 260); return; }
    const d = document.createElement('div');
    d.textContent = '] ' + lines[i];
    if (i === 1 || i === 2) d.className = 'ok';
    box.appendChild(d);
    bar.style.width = Math.round((i + 1) / lines.length * 100) + '%';
    i++;
    setTimeout(next, 230);
  }
  $('#boot').addEventListener('pointerdown', finish);
  setTimeout(next, 300);
})();

/* header + tabs */
$('#h-ver').textContent = 'v' + R.version;
$('#h-input').textContent = R.meta.input;
$('#h-time').textContent = R.meta.generated;
$('#h-ida').textContent = R.meta.ida;
const vp = $('#vpill');
vp.textContent = 'SCORE ' + R.verdict.score + ' / 100 - ' + R.verdict.label.toUpperCase();
vp.style.color = R.verdict.color;
vp.style.borderColor = hexA(R.verdict.color, .55);
vp.style.background = hexA(R.verdict.color, .07);

function showTab(t){
  $$('.tabbtn').forEach(b => b.classList.toggle('active', b.dataset.t === t));
  $$('.tab').forEach(s => s.classList.toggle('on', s.id === 'tab-' + t));
  if (t === 'orbit' && typeof Halo !== 'undefined') Halo.ensure();
}
$$('.tabbtn').forEach(b => b.addEventListener('click', () => showTab(b.dataset.t)));

/* overview */
(function(){
  const v = R.verdict;
  $('#v-label').textContent = v.label;
  $('#v-label').style.color = v.color;
  $('#v-desc').textContent = v.desc;
  const C = 2 * Math.PI * 72, arc = $('#garc');
  arc.style.stroke = v.color;
  arc.style.strokeDasharray = C;
  requestAnimationFrame(() => requestAnimationFrame(() =>
    arc.style.strokeDashoffset = C * (1 - v.score / 100)));
  setTimeout(() => animNum($('#gv'), v.score, 1100), 350);

  const kpis = [
    ['Static imports', R.stats.total_imports],
    ['APIs tracked', R.stats.apis_tracked],
    ['Runtime-resolved', R.stats.dynamic_apis],
    ['All IDA functions', R.stats.total_functions],
    ['IDA expected', R.stats.functions_expected_by_ida],
    ['Functions skipped', R.stats.functions_skipped],
    ['Functions w/ API', R.stats.funcs_with_api],
    ['Behavior chains', R.stats.chains]
  ];
  $('#kpis').innerHTML = kpis.map(x =>
    '<div class="kpi"><div class="n">0</div><div class="l">' + x[0] + '</div></div>').join('');
  $$('#kpis .n').forEach((n, i) => setTimeout(() => animNum(n, kpis[i][1], 800), 250 + i * 90));
  const expectedFunctions = Number(R.stats.functions_expected_by_ida || 0);
  const indexedFunctions = Number(R.stats.total_functions || 0);
  const skippedFunctions = Number(R.stats.functions_skipped || 0);
  const coverage = $('#coverage-status');
  if (expectedFunctions === indexedFunctions && skippedFunctions === 0){
    coverage.textContent = 'IDA function inventory complete: ' + indexedFunctions + ' / ' + expectedFunctions + ' functions indexed; 0 skipped.';
    coverage.style.color = 'var(--green, #58b98c)';
  } else {
    coverage.textContent = 'Function inventory needs attention: ' + indexedFunctions + ' indexed / ' + expectedFunctions + ' expected; ' + skippedFunctions + ' skipped.';
    coverage.style.color = 'var(--danger, #e0554f)';
  }

  const rk = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  const tot = rk.reduce((s, k) => s + (R.risks[k] || 0), 0);
  const D = 2 * Math.PI * 54;
  let acc = 0, segs = '';
  rk.forEach(k => {
    const n = R.risks[k] || 0;
    if (!n || !tot) return;
    const frac = n / tot;
    const dash = Math.max(0.3, frac * D - 1.5);
    segs += '<circle cx="75" cy="75" r="54" fill="none" stroke="' + SEVC[k] + '" stroke-width="13" stroke-dasharray="' + dash + ' ' + D + '" stroke-dashoffset="' + (-acc * D) + '"></circle>';
    acc += frac;
  });
  segs += '<text x="75" y="82" text-anchor="middle" transform="rotate(90 75 75)" font-size="22" font-weight="700" fill="currentColor">' + tot + '</text>';
  $('#donut').innerHTML = segs;
  $('#donut').style.color = 'var(--tx)';
  $('#dlegend').innerHTML = rk.map(k =>
    '<span class="li"><i style="background:' + SEVC[k] + '"></i>' + k + ' &middot; ' + (R.risks[k] || 0) + '</span>').join('');

  const maxU = Math.max(1, ...R.cats.map(c => c.uses));
  $('#catbars').innerHTML = R.cats.map(c =>
    '<div class="brow"><div class="bn" style="color:' + c.color + '">' + esc(c.name) + '</div>' +
    '<div class="bar"><i style="width:0;background:' + c.color + '" data-w="' + Math.round(c.uses / maxU * 100) + '"></i></div>' +
    '<div class="bv">' + c.apis + ' api / ' + c.uses + ' ref</div></div>').join('') ||
    '<span style="color:var(--faint)">nothing tracked</span>';
  requestAnimationFrame(() => requestAnimationFrame(() =>
    $$('#catbars .bar i').forEach(i2 => i2.style.width = i2.dataset.w + '%')));

  const mods = {};
  R.apis.forEach(a => { mods[a.module] = (mods[a.module] || 0) + 1; });
  $('#subsys').innerHTML = Object.keys(mods).sort((a, b) => mods[b] - mods[a]).map(m =>
    '<span class="tag">' + esc(m) + ' <b style="color:var(--acc)">' + mods[m] + '</b></span>').join('') ||
    '<span style="color:var(--faint)">no imports</span>';

  $('#topapis').innerHTML = R.top_apis.slice(0, 24).map(a =>
    '<span class="ac" data-go-api="' + esc(a.name) + '" style="border-color:' + hexA(catColor(a.cat), .55) + '">' +
    esc(a.display) + ' <b>x' + a.uses + '</b>' +
    (a.dynamic ? ' <span class="dyn">dyn</span>' : '') + '</span>').join('') ||
    '<span style="color:var(--faint)">no API activity recorded</span>';

  $('#topchains').innerHTML = R.patterns.slice(0, 4).map(p =>
    '<div class="trow" data-chain="' + esc(p.id) + '">' +
    '<span class="sevdot" style="background:' + SEVC[p.severity] + '"></span>' +
    '<span class="tn">' + esc(p.title) + '</span>' +
    '<span class="tf">' + p.functions.length + ' fn &middot; ' + p.apis.length + ' api &middot; ' + p.severity + '</span>' +
    '<span style="color:var(--faint);font:11px var(--mono)">&rarr;</span></div>').join('') ||
    '<span style="color:var(--faint)">no chains matched - clean import surface</span>';
})();
)HTML";

static const char *P6 = R"HTML(
/* chains tab */
(function(){
  let filter = 'ALL', q = '';
  $('#sevfilters').innerHTML = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s =>
    '<button class="sfb' + (s === 'ALL' ? ' on' : '') + '" data-sev="' + s + '">' + s + '</button>').join('');
  $$('#sevfilters .sfb').forEach(b => b.addEventListener('click', () => {
    filter = b.dataset.sev;
    $$('#sevfilters .sfb').forEach(x => x.classList.toggle('on', x === b));
    render();
  }));
  function render(){
    const list = R.patterns.filter(p =>
      (filter === 'ALL' || p.severity === filter) &&
      (!q || (p.title + ' ' + p.desc + ' ' + p.apis.join(' ') + ' ' + p.functions.join(' ')).toLowerCase().includes(q)));
    $('#chainlist').innerHTML = list.map((p, ci) =>
      '<div class="chain" style="border-left-color:' + SEVC[p.severity] + '">' +
      '<h4>' + esc(p.title) + ' ' + riskTag(p.severity) +
      '<span style="font:10px var(--mono);color:var(--faint)">#' + (ci + 1) + '</span></h4>' +
      '<div class="desc">' + esc(p.desc) + '</div>' +
      '<div class="flowline">' + p.apis.map((a, ai) => {
        const au = R.apis.find(x => x.name === a) || {};
        return '<span class="step" data-go-api="' + esc(a) + '" style="border-color:' + hexA(catColor(au.cat), .5) + ';color:var(--tx);animation-delay:' + (ai * 70) + 'ms">' + esc(a) + '</span>' +
          (ai < p.apis.length - 1 ? '<span class="arr">&rarr;</span>' : '');
      }).join('') + '</div>' +
      '<div class="fn">functions (' + p.functions.length + '): ' + p.functions.map((f, fi) =>
        '<span class="tag" data-go-fn="' + esc((p.function_eas && p.function_eas[fi]) || f) + '" style="color:var(--tx);cursor:pointer">' + esc(f) + '</span>').join(' ') + '</div>' +
      '<div class="mit">mitigation: ' + esc(p.mitigation) + '</div>' +
      '<button class="cbtn" data-chain="' + esc(p.id) + '">&#10022; SHOW ATTACK MAP IN ORBIT</button></div>').join('') ||
      '<div class="card" style="color:var(--dim)">No chains match this filter. The import surface looks clean of known abuse recipes.</div>';
  }
  render();
})();

/* complete function inventory - paginated for UI responsiveness, never truncated in data */
(function(){
  let sk = 'ea', sd = 1, q = '', page = 0;
  const PAGE_SIZE = 200;
  let filtered = [];
  function update(){
    const source = R.functions || [];
    filtered = source.filter(f =>
      !q || (f.name + ' ' + f.ea + ' ' + (f.kind || '') + ' ' + f.apis.join(' ') + ' ' + (f.callees || []).join(' ')).toLowerCase().includes(q))
      .slice().sort((a, b) => {
        if (sk === 'name') {
          const va = a.name.toLowerCase(), vb = b.name.toLowerCase();
          return va < vb ? -sd : va > vb ? sd : 0;
        }
        if (sk === 'kind') {
          const va = (a.kind || '').toLowerCase(), vb = (b.kind || '').toLowerCase();
          return va < vb ? -sd : va > vb ? sd : 0;
        }
        if (sk === 'ea') return a.ea < b.ea ? -sd : a.ea > b.ea ? sd : 0;
        if (sk === 'napis') return (a.apis.length - b.apis.length) * sd;
        if (sk === 'calls') return ((a.callees || []).length - (b.callees || []).length) * sd;
        return (a.score - b.score) * sd;
      });
    const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    page = Math.max(0, Math.min(page, pages - 1));
    const visible = filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
    $('#fnote').textContent = filtered.length + ' / ' + source.length + ' IDA functions';
    $('#ftb').innerHTML = visible.map(f => {
      const col = f.score >= 60 ? SEVC.CRITICAL : f.score >= 30 ? SEVC.MEDIUM : SEVC.LOW;
      const allApis = f.apis.map(a => '<span class="tag" data-go-api="' + esc(a) + '">' + esc(a) + '</span>').join(' ');
      return '<tr data-go-fn="' + esc(f.ea) + '" style="cursor:pointer">' +
        '<td class="mono">' + esc(f.name) + '</td>' +
        '<td class="mono" style="color:var(--faint)">' + esc(f.ea) + '</td>' +
        '<td>' + esc(f.kind || 'normal') + '</td>' +
        '<td class="num"><span class="meter"><i style="width:' + Math.min(100, f.score) + '%;background:' + col + '"></i></span>' +
        '<span class="mono" style="color:' + col + '">' + f.score + '</span></td>' +
        '<td class="num">' + f.apis.length + '</td>' +
        '<td class="num">' + ((f.callees || []).length) + '</td>' +
        '<td>' + (allApis || '<span style="color:var(--faint)">no API xref</span>') + '</td></tr>';
    }).join('') || '<tr><td colspan="7" style="color:var(--faint)">no match</td></tr>';
    $('#fpage').textContent = 'Page ' + (page + 1) + ' / ' + pages + ' · ' + filtered.length + ' functions';
    $('#fprev').disabled = page === 0;
    $('#fnext').disabled = page >= pages - 1;
  }
  $$('th[data-s]').forEach(th => th.addEventListener('click', () => {
    const k = th.dataset.s;
    if (sk === k) sd = -sd; else { sk = k; sd = k === 'name' || k === 'kind' || k === 'ea' ? 1 : -1; }
    $$('th[data-s] .arw').forEach(a => a.textContent = '');
    const ar = $('#ar-' + k); if (ar) ar.textContent = sd < 0 ? '\u25bc' : '\u25b2';
    page = 0; update();
  }));
  $('#fsearch').addEventListener('input', e => { q = e.target.value.trim().toLowerCase(); page = 0; update(); });
  $('#fprev').addEventListener('click', () => { page--; update(); });
  $('#fnext').addEventListener('click', () => { page++; update(); });
  update();
})();

/* complete raw import table, including duplicate names from different DLLs */
(function(){
  let mod = '', q = '', page = 0;
  const PAGE_SIZE = 200;
  const apiByName = {};
  (R.apis || []).forEach(a => apiByName[a.name] = a);
  const rows = (R.imports || []).map(imp => {
    const a = apiByName[imp.name] || {};
    return { name: imp.name, display: imp.name, module: imp.module, ea: imp.ea,
      ordinal: imp.ordinal, ordinal_only: imp.ordinal_only, dynamic: false,
      cat: a.cat || 'Other', sub: a.sub || 'Static import', risk: a.risk || 'LOW',
      uses: (imp.callers || []).length, callers: imp.callers || [] };
  });
  const staticNames = new Set(rows.map(r => r.name));
  (R.apis || []).forEach(a => {
    if (a.dynamic && !staticNames.has(a.name))
      rows.push({ name:a.name, display:a.display || a.name, module:a.module || '(dynamic)', ea:'', ordinal:'', ordinal_only:false,
        dynamic:true, cat:a.cat, sub:a.sub, risk:a.risk, uses:a.uses, callers:a.callers || [] });
  });
  let filtered = [];
  $('#inote').textContent = rows.length + ' import rows (including dynamic API discoveries)';
  const mods = {};
  rows.forEach(a => { mods[a.module] = (mods[a.module] || 0) + 1; });
  const mlist = Object.keys(mods).sort((a, b) => mods[b] - mods[a]);
  function modrow(){
    $('#modrow').innerHTML = '<button class="sfb' + (mod === '' ? ' on' : '') + '" data-m="">ALL ' + rows.length + '</button>' +
      mlist.map(m => '<button class="sfb' + (mod === m ? ' on' : '') + '" data-m="' + esc(m) + '">' + esc(m) + ' · ' + mods[m] + '</button>').join('');
    $$('#modrow .sfb').forEach(b => b.addEventListener('click', () => { mod = b.dataset.m; page = 0; modrow(); render(); }));
  }
  function render(){
    filtered = rows.filter(a => (!mod || a.module === mod) &&
      (!q || (a.name + ' ' + a.display + ' ' + a.module + ' ' + a.ea + ' ' + a.ordinal + ' ' + a.cat + ' ' + a.sub).toLowerCase().includes(q)));
    const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    page = Math.max(0, Math.min(page, pages - 1));
    const visible = filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
    $('#itb').innerHTML = visible.map(a =>
      '<tr><td class="mono"><span class="apilink" data-go-api="' + esc(a.name) + '">' + esc(a.display) + '</span>' +
      (a.dynamic ? ' <span class="tag" style="color:var(--acc2);border-color:rgba(255,61,129,.4)">dynamic heuristic</span>' : '') +
      (a.ordinal_only ? ' <span class="tag">ordinal-only</span>' : '') + '</td>' +
      '<td class="mono" style="color:var(--dim)">' + esc(a.module) + '</td>' +
      '<td class="mono" style="color:var(--faint)">' + esc(a.ea || '—') + '</td>' +
      '<td class="mono">' + (a.ordinal === '' ? '—' : esc(a.ordinal)) + '</td>' +
      '<td>' + catTag(a.cat) + ' <span style="color:var(--faint);font-size:11px">/ ' + esc(a.sub) + '</span></td>' +
      '<td>' + riskTag(a.risk) + '</td>' +
      '<td class="num">' + a.uses + '</td>' +
      '<td class="mono" style="color:var(--faint)">' + esc(a.callers.join(', ')) + '</td></tr>').join('') ||
      '<tr><td colspan="8" style="color:var(--faint)">no match</td></tr>';
    $('#ipage').textContent = 'Page ' + (page + 1) + ' / ' + pages + ' · ' + filtered.length + ' rows';
    $('#iprev').disabled = page === 0;
    $('#inext').disabled = page >= pages - 1;
  }
  $('#isearch').addEventListener('input', e => { q = e.target.value.trim().toLowerCase(); page = 0; render(); });
  $('#iprev').addEventListener('click', () => { page--; render(); });
  $('#inext').addEventListener('click', () => { page++; render(); });
  modrow(); render();
})();

/* about tab */
(function(){
  $('#about-txt').innerHTML =
    'WinAPI Behavior Mapper maps every Windows API a binary touches onto behavior categories ' +
    '(process, memory, thread, registry, file, network...), finds the functions doing the calling ' +
    'and builds a complete inventory of IDA-defined functions plus resolved direct call edges. It also matches known abuse recipes: process hollowing, DLL / APC injection, thread hijacking, ' +
    'registry persistence, raw socket C2, keylogging, anti-debugging and more. The verdict score weighs ' +
    'matched chain severity plus the risk carried by each API.<br><br>' +
    'This build is the <b style="color:var(--acc)">native C++ edition</b>, compiled against the IDA SDK - ' +
    'no Python runtime involved. The report you are reading is one self-contained HTML file: open it anywhere, no internet needed.';
  $('#a-gh').href = R.author.github;
  $('#a-tg').href = 'https://t.me/' + R.author.telegram.replace('@', '');
  $('#a-gh-t').textContent = R.author.github.replace('https://', '');
  $('#a-tg-t').textContent = R.author.telegram;
  $('#vnotes').innerHTML =
    '<b>v1.8.3 / native</b> - Quick Orbit summary mode; IDA 9.4 x64 ABI and callback fixes; complete function/import inventory; safer report I/O; ' +
    'compact Quick Orbit overview (hard 40-node cap: up to 22 priority APIs and 18 functions), full Function/Import inventories, ' +
    'search-to-reveal local context, cached edges, and paged detail cards. Orbit is intentionally a small visual summary; ' +
    'the complete inventories and graph data remain in JSON/CSV. Search, chain focus, category filters, touch zoom, ' +
    'and PNG export remain available.<br>' +
    '<b>v1.7.0</b> - deterministic panel graph, no physics jitter, chain highlighting.<br>' +
    '<b>v1.6.0</b> - search box, PNG export, richer tooltips.<br>' +
    '<b>v1.5.0</b> - first release: import mapping, dynamic API heuristics, behavior patterns, multi-format export.';
})();
)HTML";

static const char *P7 = R"HTML(
/* ==================== halo panel graph ====================
   same deterministic panel layout as the python edition:
   all IDA functions on a left rail, one panel per behavior category,
   bezier flows caller -> pill. no physics, nodes never move,
   only the viewport animates - that is what kills the jitter.
   readability pass: bigger type, wider panels, more callers,
   stronger contrast, and a click-to-freeze attack map. */
const Halo = (function(){
  const G = R.graph;
  const canvas = document.getElementById('gc');
  const wrap = document.getElementById('gwrap');
  const tip = document.getElementById('tip');
  const CHAIN = G.chainApis || [];
  const chainSet = {};
  for (let ci = 0; ci < CHAIN.length; ci++) chainSet[String(CHAIN[ci]).toLowerCase()] = 1;
  const RISKC = { critical:'#ff4d6d', high:'#ff8a3d', medium:'#ecc94b', low:'#9fb2c4', info:'#9fb2c4' };
  const apiMeta = Object.create(null);
  (R.apis || []).forEach(a => apiMeta[a.name] = a);
  const patternsByApi = Object.create(null);
  (R.patterns || []).forEach(p => (p.apis || []).forEach(name => { (patternsByApi[name] = patternsByApi[name] || []).push(p); }));

  const N = G.nodes.map(n => ({
    id: n.id, label: String(n.label), type: n.type, cat: n.cat || '',
    color: n.color || '#8a8a8a', w: n.w || 1, risk: n.risk || 'low', name: n.name || '',
    chain: n.type === 'api' && !!chainSet[String(n.name || n.label).toLowerCase()]
  }));
  const functionNodeCount = N.filter(n => n.type === 'caller').length;
  const apiNodeCount = N.filter(n => n.type === 'api').length;
  const leftCaption = document.getElementById('gcap-l');
  const rightCaption = document.getElementById('gcap-r');
  const graphCount = document.getElementById('graph-count');
  if (leftCaption) leftCaption.textContent = 'All IDA Functions · ' + functionNodeCount;
  if (rightCaption) rightCaption.textContent = 'API Panels · ' + apiNodeCount;
  const nid = {};
  N.forEach((n, i) => nid[n.id] = i);
  const E = [], CALLS = [];
  (G.links || []).forEach(e => {
    const s = nid[e.s], t = nid[e.t];
    if (s === undefined || t === undefined) return;
    if (e.kind === 'calls') CALLS.push({ si:s, ti:t });
    else if (e.kind === 'uses_api') E.push({ si:s, ti:t, w:Math.max(1, (N[t].w || 1)) });
  });
  if (graphCount) graphCount.textContent = N.length + ' nodes · ' + (E.length + CALLS.length) + ' edges (' + E.length + ' API use, ' + CALLS.length + ' direct calls)';

  // Precomputed adjacency/index tables. The old renderer repeatedly scanned
  // the complete edge arrays from tooltip, hover and attack-map handlers; on
  // large IDBs that turned ordinary pointer movement into O(V*E) work.
  const apiCallers = Object.create(null), callerApis = Object.create(null);
  const nodeNeighbors = Object.create(null);
  const callsOut = Object.create(null), callsIn = Object.create(null);
  const apiIndexByName = Object.create(null);
  const callerIndexByEA = Object.create(null);
  const callerIndexByName = Object.create(null);
  N.forEach((n, i) => {
    if (n.type === 'api') apiIndexByName[n.name] = i;
    else {
      callerIndexByEA[n.id.slice(2).toLowerCase()] = i;
      const key = n.label.toLowerCase();
      if (callerIndexByName[key] === undefined) callerIndexByName[key] = i;
    }
  });
  function linkNeighbors(a, b){
    (nodeNeighbors[a] = nodeNeighbors[a] || Object.create(null))[b] = 1;
    (nodeNeighbors[b] = nodeNeighbors[b] || Object.create(null))[a] = 1;
  }
  E.forEach(e => {
    (apiCallers[e.ti] = apiCallers[e.ti] || []).push(e);
    (callerApis[e.si] = callerApis[e.si] || []).push(e);
    linkNeighbors(e.si, e.ti);
  });
  CALLS.forEach(e => {
    (callsOut[e.si] = callsOut[e.si] || []).push(e.ti);
    (callsIn[e.ti] = callsIn[e.ti] || []).push(e.si);
  });
  // Sort adjacency and precompute API caller weights once, not on hover/card open.
  const apiCallerWeights = Object.create(null);
  Object.keys(apiCallers).forEach(key => {
    const refs = apiCallers[key];
    refs.sort((a, b) => N[b.si].w - N[a.si].w);
    let total = 0;
    for (let i = 0; i < refs.length; i++) total += refs[i].w;
    apiCallerWeights[key] = total;
  });
  Object.keys(callerApis).forEach(key => callerApis[key].sort((a, b) => N[b.ti].w - N[a.ti].w));

  // Quick Orbit is deliberately a compact visual summary. The full N/E arrays
  // and all adjacency rows stay intact for tables, exports, search and cards.
  const MAX_OVERVIEW_APIS_PER_CATEGORY = 3;
  const MAX_OVERVIEW_FUNCTIONS = 18;
  const MAX_OVERVIEW_TOTAL_NODES = 40;
  const MAX_OVERVIEW_APIS = MAX_OVERVIEW_TOTAL_NODES - MAX_OVERVIEW_FUNCTIONS;
  let focusNode = -1;
  let focusChainApis = [];
  let focusChainFunctions = [];
  const baseOverviewApis = [];
  const baseOverviewFunctions = [];
  const apiCountByCategory = Object.create(null);
  function apiPriority(i){
    const n = N[i];
    const risk = n.risk === 'critical' ? 45 : n.risk === 'high' ? 30 : n.risk === 'medium' ? 16 : 0;
    return (n.w || 0) * 2 + risk + (n.chain ? 100 : 0) + Math.min((apiCallers[i] || []).length, 100) * 0.15;
  }
  function buildBaseOverview(){
    const groups = Object.create(null);
    N.forEach((n, i) => {
      if (n.type !== 'api') return;
      apiCountByCategory[n.cat] = (apiCountByCategory[n.cat] || 0) + 1;
      (groups[n.cat] = groups[n.cat] || []).push(i);
    });
    Object.keys(groups).sort().forEach(cat => {
      const list = groups[cat];
      list.sort((a, b) => apiPriority(b) - apiPriority(a));
      const selected = list.filter(i => N[i].chain).slice(0, 2);
      for (let j = 0; j < list.length && selected.length < MAX_OVERVIEW_APIS_PER_CATEGORY; j++){
        if (selected.indexOf(list[j]) < 0) selected.push(list[j]);
      }
      baseOverviewApis.push(...selected);
    });
    const candidates = [];
    N.forEach((n, i) => {
      if (n.type !== 'caller') return;
      const refs = callerApis[i] || [];
      const out = callsOut[i] || [], incoming = callsIn[i] || [];
      let chainRefs = 0, riskScore = 0;
      for (let j = 0; j < refs.length; j++){
        const api = N[refs[j].ti];
        if (api.chain) chainRefs++;
        riskScore += api.risk === 'critical' ? 12 : api.risk === 'high' ? 8 : api.risk === 'medium' ? 4 : 0;
      }
      const score = (n.w || 0) * 1.5 + refs.length * 18 + chainRefs * 70 + riskScore + Math.min(out.length + incoming.length, 40) * 0.35;
      if (refs.length || n.w > 0) candidates.push({ i, score });
    });
    candidates.sort((a, b) => b.score - a.score || N[a.i].id.localeCompare(N[b.i].id));
    for (let i = 0; i < Math.min(MAX_OVERVIEW_FUNCTIONS, candidates.length); i++)
      baseOverviewFunctions.push(candidates[i].i);
  }
  buildBaseOverview();
  function selectOverview(){
    const apiSet = Object.create(null), fnSet = Object.create(null);
    baseOverviewApis.forEach(i => { if (!hiddenCats[N[i].cat]) apiSet[i] = 1; });
    baseOverviewFunctions.forEach(i => { fnSet[i] = 1; });
    focusChainApis.forEach(i => { if (N[i] && N[i].type === 'api' && !hiddenCats[N[i].cat]) apiSet[i] = 1; });
    focusChainFunctions.forEach(i => { if (N[i] && N[i].type === 'caller') fnSet[i] = 1; });
    if (focusNode >= 0 && N[focusNode]){
      const n = N[focusNode];
      if (n.type === 'api'){
        if (!hiddenCats[n.cat]) apiSet[focusNode] = 1;
        const refs = apiCallers[focusNode] || [];
        for (let j = 0; j < Math.min(8, refs.length); j++) fnSet[refs[j].si] = 1;
      } else {
        fnSet[focusNode] = 1;
        const refs = callerApis[focusNode] || [];
        for (let j = 0; j < Math.min(8, refs.length); j++)
          if (!hiddenCats[N[refs[j].ti].cat]) apiSet[refs[j].ti] = 1;
        const out = callsOut[focusNode] || [], incoming = callsIn[focusNode] || [];
        for (let j = 0; j < Math.min(3, out.length); j++) fnSet[out[j]] = 1;
        for (let j = 0; j < Math.min(3, incoming.length); j++) fnSet[incoming[j]] = 1;
      }
    }

    // Keep the live canvas strictly small. Chain members and the current focus
    // win selection; the complete graph remains available to search and exports.
    const apis = Object.keys(apiSet).map(Number);
    apis.sort((a, b) => {
      const af = focusChainApis.indexOf(a) >= 0 ? 1 : 0;
      const bf = focusChainApis.indexOf(b) >= 0 ? 1 : 0;
      if (af !== bf) return bf - af;
      const ac = a === focusNode ? 1 : (N[a].chain ? 1 : 0);
      const bc = b === focusNode ? 1 : (N[b].chain ? 1 : 0);
      if (ac !== bc) return bc - ac;
      return apiPriority(b) - apiPriority(a);
    });
    const functions = Object.keys(fnSet).map(Number);
    functions.sort((a, b) => {
      const af = focusChainFunctions.indexOf(a) >= 0 ? 1 : 0;
      const bf = focusChainFunctions.indexOf(b) >= 0 ? 1 : 0;
      if (af !== bf) return bf - af;
      if ((a === focusNode) !== (b === focusNode)) return a === focusNode ? -1 : 1;
      const ai = baseOverviewFunctions.indexOf(a), bi = baseOverviewFunctions.indexOf(b);
      return (ai < 0 ? 999999 : ai) - (bi < 0 ? 999999 : bi);
    });
    return {
      apis: apis.slice(0, MAX_OVERVIEW_APIS),
      functions: functions.slice(0, MAX_OVERVIEW_FUNCTIONS)
    };
  }

  let k = 1, ox = 0, oy = 0, viewAnim = null;
  let hover = -1, hoverKind = '';
  let searchTerm = '', matches = [], mi = 0, matchSet = {};
  let chainMode = false;
  let showCallEdges = true;
  let hiddenCats = {};
  let attack = null;          // {kind:'caller'|'api'|'chain', i, set, seq, pat}
  let pending = null;

  /* geometry cache, rebuilt by layout() */
  let panels = [], callers = [], flow = [], allPills = [];
  let pillOf = {}, callerByIndex = {};
  let baseCallPath = null, baseFlowPaths = Object.create(null);
  let layoutGeneration = 0;

  let W = 0, H = 640;
  let renderPending = false;
  const CX = 214;
  function requestRender(){
    if (!ready || renderPending) return;
    renderPending = true;
    requestAnimationFrame(renderFrame);
  }

  const ctx = canvas.getContext('2d');
  const mc = document.createElement('canvas').getContext('2d');
  function tw(s, f){ mc.font = f; return mc.measureText(s).width; }
  function trunc(s, n){ return s.length > n ? s.slice(0, n - 1) + '\u2026' : s; }
  function escHtml(s){ return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
  function catColor(c){
    const d = G.cats.find(x => x.name === c);
    return d ? d.color : '#8a8a8a';
  }
  function hexA2(h, a){
    const v = parseInt(h.slice(1), 16);
    return 'rgba(' + ((v >> 16) & 255) + ',' + ((v >> 8) & 255) + ',' + (v & 255) + ',' + a + ')';
  }
  function rr(c, x, y, w2, h2, rad){
    rad = Math.min(rad, w2 / 2, h2 / 2);
    c.beginPath();
    c.moveTo(x + rad, y);
    c.arcTo(x + w2, y, x + w2, y + h2, rad);
    c.arcTo(x + w2, y + h2, x, y + h2, rad);
    c.arcTo(x, y + h2, x, y, rad);
    c.arcTo(x, y, x + w2, y, rad);
    c.closePath();
  }

  function layout(){
    layoutGeneration++;
    panels = []; callers = []; flow = []; allPills = []; pillOf = {}; callerByIndex = {};
    const selected = selectOverview();
    const visibleApiIndices = selected.apis;
    const visibleCallerIndices = selected.functions;
    const PX = Math.max(214, Math.min(262, Math.round(W * 0.33)));
    const PACKW = Math.max(W - PX - 14, 270);
    const groups = {}, order = [];
    visibleApiIndices.forEach(i => {
      const n = N[i];
      if (hiddenCats[n.cat]) return;
      if (!groups[n.cat]){ groups[n.cat] = []; order.push(n.cat); }
      groups[n.cat].push(i);
    });
    order.sort((a, b) => {
      let sa = 0, sb = 0;
      groups[a].forEach(i => sa += apiPriority(i));
      groups[b].forEach(i => sb += apiPriority(i));
      return sb - sa;
    });
    let x = PX, y = 32, rowH = 0;
    order.forEach(cat => {
      const show = groups[cat].sort((a, b) => apiPriority(b) - apiPriority(a));
      let pw = 176;
      show.forEach(i => {
        let extra = (N[i].risk === 'high' || N[i].risk === 'critical' || N[i].risk === 'medium') ? 26 : 10;
        if (N[i].chain) extra += 16;
        pw = Math.max(pw, 34 + tw(N[i].label, '12px Consolas, monospace') + extra);
      });
      pw = Math.min(pw + 18, 288);
      const ph = 32 + show.length * 24 + 11;
      if (x + pw > PX + PACKW && rowH){ x = PX; y += rowH + 18; rowH = 0; }
      const pnl = { cat: cat, color: catColor(cat), x: x, y: y, w: pw, h: ph,
        pills: [], more: Math.max(0, (apiCountByCategory[cat] || show.length) - show.length), total: apiCountByCategory[cat] || show.length };
      show.forEach((i, j) => {
        const p = { ni: i, x: x + 10, y: y + 32 + j * 24, w: pw - 20, h: 18 };
        pnl.pills.push(p); allPills.push(p); pillOf[i] = p;
      });
      panels.push(pnl);
      x += pw + 20;
      rowH = Math.max(rowH, ph);
    });
    let botY = 60;
    panels.forEach(p => { botY = Math.max(botY, p.y + p.h); });
    botY += 8;

    const cl = visibleCallerIndices.slice();
    cl.sort((a, b) => {
      const score = i => (N[i].w || 0) * 1.5 + (callerApis[i] || []).length * 18 +
        (callsOut[i] || []).length * 0.35 + (callsIn[i] || []).length * 0.35;
      return score(b) - score(a) || N[a].id.localeCompare(N[b].id);
    });
    const cy0 = 52;
    const spacing = 23;
    const cy1 = cy0 + Math.max(40, (cl.length - 1) * spacing);
    cl.forEach((fi, j) => {
      const yy = cl.length === 1 ? (cy0 + cy1) / 2 : cy0 + (cy1 - cy0) * j / (cl.length - 1);
      const lb = trunc(N[fi].label, 32);
      const caller = { ni: fi, x: CX, y: yy, label: lb, lw: tw(lb, '12px Consolas, monospace'), w: N[fi].w };
      callers.push(caller);
      callerByIndex[fi] = caller;
    });

    // Only summary edges receive canvas geometry. Full adjacency remains intact
    // and is used by detail cards and the complete function/import exports.
    cl.forEach(fi => {
      const list = callerApis[fi] || [];
      for (let li = 0; li < list.length; li++){
        const e = list[li];
        const p = pillOf[e.ti];
        if (p){
          e.tp = p; e.sx = CX + 8; e.sy = callerByIndex[fi].y; e.color = N[e.ti].color;
          e._layout = layoutGeneration;
          flow.push(e);
        }
      }
    });
    allPills.sort((a, b) => a.y - b.y || a.x - b.x);
    if (leftCaption) leftCaption.textContent = 'Priority Functions · ' + callers.length + ' / ' + functionNodeCount;
    if (rightCaption) rightCaption.textContent = 'Priority APIs · ' + allPills.length + ' / ' + apiNodeCount;
    if (graphCount) graphCount.textContent = 'Quick view: ' + (callers.length + allPills.length) + ' nodes · ' + flow.length + ' API links · full inventory: ' + N.length + ' nodes / ' + (E.length + CALLS.length) + ' links';
    rebuildEdgePathCache();
  }

  // Geometry is immutable between layout changes. Build Path2D objects once
  // rather than rebuilding/stroking thousands of individual edges per frame.
  function rebuildEdgePathCache(){
    baseCallPath = null;
    baseFlowPaths = Object.create(null);
    if (typeof Path2D === 'undefined') return;
    baseCallPath = new Path2D();
    for (let i = 0; i < callers.length; i++){
      const a = callers[i], out = callsOut[a.ni] || [];
      for (let j = 0; j < out.length; j++){
        const b = callerByIndex[out[j]];
        if (!b) continue;
        baseCallPath.moveTo(CX - 4, a.y);
        baseCallPath.bezierCurveTo(CX - 105, a.y, CX - 105, b.y, CX - 4, b.y);
      }
    }
    for (let i = 0; i < flow.length; i++){
      const f = flow[i], ey = f.tp.y + f.tp.h / 2;
      const col = f.color || '#8292a5';
      let path = baseFlowPaths[col];
      if (!path) path = baseFlowPaths[col] = new Path2D();
      path.moveTo(f.sx, f.sy);
      path.bezierCurveTo(f.sx + 46, f.sy, f.tp.x - 44, ey, f.tp.x - 6, ey);
    }
  }
)HTML";

static const char *P8 = R"HTML(
  /* ---------- dim rules: search > chain mode > attack > hover ---------- */
  function inAttack(i){ return attack && attack.set[i] === 1; }
  function connTo(a, b){
    const row = nodeNeighbors[a];
    return !!(row && row[b] === 1);
  }
  function pillDim(p){
    if (attack) return !inAttack(p.ni);
    if (searchTerm && matches.length && matchSet[p.ni] !== 1) return true;
    if (chainMode && !N[p.ni].chain) return true;
    if (hoverKind === 'pill' && hover >= 0){
      if (p.ni !== hover && !connTo(hover, p.ni)) return true;
    }
    if (hoverKind === 'caller' && hover >= 0 && !connTo(p.ni, hover)) return true;
    return false;
  }
  function callerDim(c){
    if (attack) return !inAttack(c.ni);
    if (searchTerm && matches.length && matchSet[c.ni] !== 1) return true;
    if (chainMode){
      const refs = callerApis[c.ni] || [];
      let any = false;
      for (let ri = 0; ri < refs.length; ri++)
        if (N[refs[ri].ti].chain){ any = true; break; }
      if (!any) return true;
    }
    if (hoverKind === 'caller' && hover >= 0 && c.ni !== hover) return true;
    if (hoverKind === 'pill' && hover >= 0 && !connTo(hover, c.ni)) return true;
    return false;
  }
  function edgeDim(f){
    if (attack) return !(inAttack(f.ti) && inAttack(f.si));
    const n = N[f.ti];
    if (searchTerm && matches.length)
      return !(matchSet[f.ti] === 1 || matchSet[f.si] === 1);
    if (chainMode && !n.chain) return true;
    if (hoverKind === 'pill' && hover >= 0)
      return !(f.ti === hover || f.si === hover);
    if (hoverKind === 'caller' && hover >= 0)
      return f.si !== hover;
    return false;
  }
  function panelDim(p){
    for (let j = 0; j < p.pills.length; j++)
      if (!pillDim(p.pills[j])) return false;
    return true;
  }

  /* ---------- search ---------- */
  const gs = document.getElementById('gsearch');
  function applySearch(){
    searchTerm = gs.value.trim().toLowerCase();
    matches = []; mi = 0; matchSet = {};
    if (searchTerm){
      N.forEach((n, i) => {
        if (n.type === 'api' && hiddenCats[n.cat]) return;
        if (n.label.toLowerCase().indexOf(searchTerm) !== -1 || n.id.toLowerCase().indexOf(searchTerm) !== -1){
          matches.push(i); matchSet[i] = 1;
        }
      });
    }
    if (matches.length){
      revealNode(matches[0], false);
      centerOnIdx(matches[0], true);
    } else {
      if (focusNode !== -1 || focusChainApis.length || focusChainFunctions.length){
        focusNode = -1; focusChainApis = []; focusChainFunctions = [];
        layout(); goFit(false);
      }
      requestRender();
    }
  }
  if (gs){
    gs.addEventListener('input', applySearch);
    gs.addEventListener('keydown', ev => {
      if (ev.key === 'Enter' && matches.length){
        mi = (mi + 1) % matches.length;
        revealNode(matches[mi], false);
        centerOnIdx(matches[mi], true);
        ev.preventDefault();
      }
    });
  }

  /* ---------- view ---------- */
  function bounds(){
    let x1 = 1e9, y1 = 1e9, x2 = -1e9, y2 = -1e9;
    panels.forEach(p => {
      x1 = Math.min(x1, p.x - 6); y1 = Math.min(y1, p.y - 6);
      x2 = Math.max(x2, p.x + p.w + 6); y2 = Math.max(y2, p.y + p.h + 6);
    });
    callers.forEach(c => {
      x1 = Math.min(x1, c.x - c.lw - 12); y1 = Math.min(y1, c.y - 12);
      x2 = Math.max(x2, c.x + 12); y2 = Math.max(y2, c.y + 12);
    });
    if (x1 > x2){ x1 = 0; y1 = 0; x2 = 600; y2 = 400; }
    return { x: x1, y: y1, w: x2 - x1, h: y2 - y1 };
  }
  function computeFit(){
    const b = bounds();
    let kk = Math.min((W - 28) / b.w, (H - 26) / b.h, 1.5);
    kk = Math.max(kk, 0.003);
    return { k: kk, ox: (W - b.w * kk) / 2 - b.x * kk, oy: (H - b.h * kk) / 2 - b.y * kk };
  }
  function setView(t){ k = t.k; ox = t.ox; oy = t.oy; viewAnim = null; requestRender(); }
  function animateView(t){ viewAnim = { f: { k: k, ox: ox, oy: oy }, t: t, t0: performance.now(), dur: 520 }; requestRender(); }
  function ease(p){ return 1 - Math.pow(1 - p, 3); }
  function goFit(anim){
    const t = computeFit();
    if (anim) animateView(t); else setView(t);
  }
  function revealNode(i, fitNow){
    if (!N[i]) return;
    const n = N[i];
    focusNode = i;
    focusChainApis = []; focusChainFunctions = [];
    if (n.type === 'api' && hiddenCats[n.cat]){
      hiddenCats[n.cat] = false;
      buildLegend();
    }
    layout();
    if (fitNow) centerOnIdx(i, true);
  }
  function centerOnIdx(i, anim){
    let px, py;
    const p = pillOf[i];
    if (p){ px = p.x + p.w / 2; py = p.y + p.h / 2; }
    else {
      const cb = callerByIndex[i];
      if (cb){ px = cb.x; py = cb.y; }
    }
    if (px === undefined){ goFit(anim); return; }
    const tk = Math.max(k, 1.15);
    const t = { k: tk, ox: W / 2 - px * tk, oy: H / 2 - py * tk };
    if (anim) animateView(t); else setView(t);
  }
  /* zoom the viewport onto a subgraph - used by the attack map */
  function fitToSet(set, anim){
    let x1 = 1e9, y1 = 1e9, x2 = -1e9, y2 = -1e9, any = false;
    panels.forEach(p => p.pills.forEach(pl => {
      if (set[pl.ni] === 1){
        any = true;
        x1 = Math.min(x1, pl.x - 46); y1 = Math.min(y1, pl.y - 46);
        x2 = Math.max(x2, pl.x + pl.w + 46); y2 = Math.max(y2, pl.y + pl.h + 46);
      }
    }));
    callers.forEach(c => {
      if (set[c.ni] === 1){
        any = true;
        x1 = Math.min(x1, c.x - c.lw - 70); y1 = Math.min(y1, c.y - 46);
        x2 = Math.max(x2, c.x + 46); y2 = Math.max(y2, c.y + 46);
      }
    });
    if (!any){ goFit(anim); return; }
    const b = { x: x1, y: y1, w: x2 - x1, h: y2 - y1 };
    let kk = Math.min((W - 28) / b.w, (H - 26) / b.h, 1.6);
    kk = Math.max(kk, 0.35);
    const t = { k: kk, ox: (W - b.w * kk) / 2 - b.x * kk, oy: (H - b.h * kk) / 2 - b.y * kk };
    if (anim) animateView(t); else setView(t);
  }

  /* ---------- drawing ---------- */
  function drawCallEdge(c, e){
    const a = callerByIndex[e.si], b = callerByIndex[e.ti];
    if (!a || !b) return;
    c.save();
    const active = attack && attack.set[e.si] === 1 && attack.set[e.ti] === 1;
    c.globalAlpha = active ? 0.92 : 0.11;
    c.strokeStyle = active ? '#f0b429' : '#8da2ba';
    c.lineWidth = active ? 1.35 : 0.65;
    c.beginPath();
    c.moveTo(CX - 4, a.y);
    c.bezierCurveTo(CX - 105, a.y, CX - 105, b.y, CX - 4, b.y);
    c.stroke();
    c.restore();
  }
  function drawFlowEdge(c, f){
    const ex = f.tp.x, ey = f.tp.y + f.tp.h / 2;
    const c1x = f.sx + 46, c1y = f.sy, c2x = ex - 44, c2y = ey;
    const hl = (hoverKind === 'pill' && hover === f.ti) ||
               (hoverKind === 'caller' && hover === f.si);
    const sm = matches.length && (matchSet[f.ti] === 1 || matchSet[f.si] === 1);
    const dim = edgeDim(f);
    const af = attack && attack.set[f.ti] === 1 && attack.set[f.si] === 1;
    const alpha = dim ? 0.04 : (af ? 0.95 : (hl ? 0.92 : (sm ? 0.55 : 0.2)));
    const col = af ? '#f0b429' : (hl ? '#9fc1ea' : f.color);
    c.globalAlpha = alpha;
    c.strokeStyle = col;
    c.lineWidth = af ? 1.8 : (hl ? 1.7 : (0.8 + Math.min(f.w, 6) * 0.24));
    c.beginPath();
    c.moveTo(f.sx, f.sy);
    c.bezierCurveTo(c1x, c1y, c2x, c2y, ex - 6, ey);
    if (af){ c.setLineDash([7, 5]); c.lineDashOffset = -((performance.now() / 40) % 24); }
    c.stroke();
    if (af) c.setLineDash([]);
    const dx = ex - 6 - c2x, dy = ey - c2y, dl = Math.sqrt(dx * dx + dy * dy) + 0.01;
    let ux = dx / dl, uy = dy / dl;
    const as = 4.6, px = ex - 1, py = ey;
    c.fillStyle = col;
    c.beginPath();
    c.moveTo(px, py);
    c.lineTo(px - ux * as - uy * as * 0.55, py - uy * as + ux * as * 0.55);
    c.lineTo(px - ux * as + uy * as * 0.55, py - uy * as - ux * as * 0.55);
    c.closePath(); c.fill();
    c.globalAlpha = 1;
  }

  function drawPill(c, pl){
    const n = N[pl.ni];
    const dim = pillDim(pl);
    const isH = hoverKind === 'pill' && hover === pl.ni;
    const sm = matches.length && matchSet[pl.ni] === 1;
    const inA = inAttack(pl.ni);
    c.globalAlpha = dim ? 0.15 : 1;
    if (inA){
      c.save();
      c.strokeStyle = hexA2(n.color, .85);
      c.lineWidth = 1.8;
      c.shadowColor = n.color; c.shadowBlur = 12;
      rr(c, pl.x - 3, pl.y - 3, pl.w + 6, pl.h + 6, 9);
      c.stroke();
      c.restore();
    }
    c.fillStyle = hexA2(n.color, isH ? 0.22 : 0.13);
    rr(c, pl.x, pl.y, pl.w, pl.h, 7); c.fill();
    c.strokeStyle = isH ? n.color : (sm || inA ? '#f0b429' : hexA2(n.color, 0.55));
    c.lineWidth = isH || sm || inA ? 1.5 : 1.1;
    rr(c, pl.x, pl.y, pl.w, pl.h, 7); c.stroke();
    c.fillStyle = n.color;
    rr(c, pl.x + 3, pl.y + 3, 2.8, pl.h - 6, 1.4); c.fill();
    c.fillStyle = isH ? '#ffffff' : '#dfe7ef';
    c.font = '12px Consolas, monospace';
    c.textAlign = 'left'; c.textBaseline = 'middle';
    c.fillText(trunc(n.label, Math.floor((pl.w - 26) / 6.7)), pl.x + 12, pl.y + pl.h / 2 + 0.5);
    let mx = pl.x + pl.w - 12;
    if (n.chain){
      c.save();
      c.translate(mx, pl.y + pl.h / 2);
      c.rotate(Math.PI / 4);
      c.fillStyle = '#f0b429';
      c.fillRect(-2.6, -2.6, 5.2, 5.2);
      c.restore();
      mx -= 15;
    }
    if (n.risk === 'critical' || n.risk === 'high' || n.risk === 'medium'){
      c.fillStyle = RISKC[n.risk] || '#9fb2c4';
      c.beginPath(); c.arc(mx, pl.y + pl.h / 2, 2.8, 0, 6.2832); c.fill();
    }
    c.globalAlpha = 1;
  }
)HTML";

static const char *P9a = R"HTML(
  function visibleWorld(){
    const inv = 1 / Math.max(k, 0.003);
    const padX = 36 * inv, padY = 28 * inv;
    return {
      x1: -ox * inv - padX, x2: (W - ox) * inv + padX,
      y1: -oy * inv - padY, y2: (H - oy) * inv + padY
    };
  }
  function drawBatchedEdges(c, view, detail){
    // Full graph data is retained. The complete base geometry is cached once
    // at layout time; canvas clipping handles the current viewport cheaply.
    if (!detail || k < 0.26) return;
    const focused = !!(attack || hoverKind || (searchTerm && matches.length) || chainMode);
    c.save();
    c.globalAlpha = focused ? 0.055 : 0.22;
    c.lineWidth = 0.8;
    if (showCallEdges){
      c.strokeStyle = '#8da2ba';
      if (baseCallPath) c.stroke(baseCallPath);
      else {
        c.beginPath();
        for (let i = 0; i < CALLS.length; i++){
          const e = CALLS[i], a = callerByIndex[e.si], b = callerByIndex[e.ti];
          if (!a || !b) continue;
          c.moveTo(CX - 4, a.y); c.bezierCurveTo(CX - 105, a.y, CX - 105, b.y, CX - 4, b.y);
        }
        c.stroke();
      }
    }
    const colors = Object.keys(baseFlowPaths);
    for (let i = 0; i < colors.length; i++){
      c.strokeStyle = colors[i]; c.stroke(baseFlowPaths[colors[i]]);
    }
    if (typeof Path2D === 'undefined') {
      const fallback = Object.create(null);
      for (let i = 0; i < flow.length; i++){
        const f = flow[i], ey = f.tp.y + f.tp.h / 2, col = f.color || '#8292a5';
        if (!fallback[col]) fallback[col] = [];
        fallback[col].push(f);
      }
      const fallbackColors = Object.keys(fallback);
      for (let i = 0; i < fallbackColors.length; i++){
        c.beginPath();
        const list = fallback[fallbackColors[i]];
        for (let j = 0; j < list.length; j++){
          const f = list[j], ey = f.tp.y + f.tp.h / 2;
          c.moveTo(f.sx, f.sy); c.bezierCurveTo(f.sx + 46, f.sy, f.tp.x - 44, ey, f.tp.x - 6, ey);
        }
        c.strokeStyle = fallbackColors[i]; c.stroke();
      }
    }
    c.restore();

    // Highlight only edges adjacent to the current selection/hover/search.
    // Build one path for the overlay instead of doing a save/stroke/restore
    // and arrowhead fill for every relation. Skip this whole pass while idle.
    if (!(attack || hoverKind || (searchTerm && matches.length) || chainMode)) return;
    if (typeof Path2D === 'undefined') return;
    const overlay = new Path2D();
    const seen = Object.create(null);
    let overlayCount = 0;
    function addRefs(refs, filterSet){
      if (!refs) return;
      for (let i = 0; i < refs.length; i++){
        const e = refs[i];
        if (e._layout !== layoutGeneration || !e.tp || !Number.isFinite(e.sx) || !Number.isFinite(e.sy)) continue;
        if (filterSet && !(filterSet[e.si] && filterSet[e.ti])) continue;
        const key = e.si + ':' + e.ti;
        if (seen[key]) continue;
        const ey = e.tp.y + e.tp.h / 2;
        if (Math.max(e.sy, ey) < view.y1 || Math.min(e.sy, ey) > view.y2) continue;
        seen[key] = 1;
        overlay.moveTo(e.sx, e.sy);
        overlay.bezierCurveTo(e.sx + 46, e.sy, e.tp.x - 44, ey, e.tp.x - 6, ey);
        overlayCount++;
      }
    }
    if (attack){
      const keys = Object.keys(attack.set);
      for (let i = 0; i < keys.length; i++){
        const ix = +keys[i];
        if (N[ix] && N[ix].type === 'caller') addRefs(callerApis[ix], attack.set);
        else if (N[ix] && N[ix].type === 'api') addRefs(apiCallers[ix], attack.set);
      }
    } else if (hoverKind === 'pill' && hover >= 0) addRefs(apiCallers[hover]);
    else if (hoverKind === 'caller' && hover >= 0) addRefs(callerApis[hover]);
    else if (searchTerm && matches.length){
      for (let i = 0; i < matches.length; i++){
        const ix = matches[i];
        if (N[ix] && N[ix].type === 'caller') addRefs(callerApis[ix]);
        else if (N[ix] && N[ix].type === 'api') addRefs(apiCallers[ix]);
      }
    } else if (chainMode){
      for (let i = 0; i < CHAIN.length; i++){
        const ix = apiIdxSafe(CHAIN[i]);
        if (ix >= 0) addRefs(apiCallers[ix]);
      }
    }
    if (overlayCount){
      c.save(); c.globalAlpha = 0.9;
      c.strokeStyle = attack ? '#f0b429' : '#9fc1ea';
      c.lineWidth = attack ? 1.6 : 1.25;
      c.stroke(overlay); c.restore();
    }
    if (attack && showCallEdges){
      const callOverlay = new Path2D();
      let callCount = 0;
      const keys = Object.keys(attack.set);
      for (let i = 0; i < keys.length; i++){
        const ix = +keys[i], out = callsOut[ix] || [];
        for (let j = 0; j < out.length; j++){
          const to = out[j];
          if (!attack.set[to]) continue;
          const a = callerByIndex[ix], b = callerByIndex[to];
          if (!a || !b || Math.max(a.y, b.y) < view.y1 || Math.min(a.y, b.y) > view.y2) continue;
          callOverlay.moveTo(CX - 4, a.y);
          callOverlay.bezierCurveTo(CX - 105, a.y, CX - 105, b.y, CX - 4, b.y);
          callCount++;
        }
      }
      if (callCount){
        c.save(); c.globalAlpha = 0.95; c.strokeStyle = '#f0b429'; c.lineWidth = 1.6;
        c.stroke(callOverlay); c.restore();
      }
    }
  }

  function drawBrand(c, w2, h2){
    c.save();
    c.font = '10px Segoe UI, sans-serif';
    c.textAlign = 'right'; c.textBaseline = 'bottom';
    c.fillStyle = '#3f4854';
    c.fillText(R.tool + ' v' + R.version + '  \u00b7  ' + R.author.github +
               '  \u00b7  Telegram ' + R.author.telegram, w2 - 12, h2 - 10);
    c.font = 'bold 12px Segoe UI, sans-serif';
    c.textAlign = 'left'; c.textBaseline = 'top';
    c.fillStyle = '#5b6470';
    c.fillText(R.tool + ' \u2014 Complete Function / API / Call Graph', 12, 12);
    c.restore();
  }

  function draw(c2, w2, h2, exportMode){
    const c = c2 || ctx, ww = w2 || W, hh = h2 || H;
    c.clearRect(0, 0, ww, hh);
    c.fillStyle = '#06080b'; c.fillRect(0, 0, ww, hh);
    c.fillStyle = '#151c26';
    const gs2 = 26, o_x = ((ox % gs2) + gs2) % gs2, o_y = ((oy % gs2) + gs2) % gs2;
    for (let gx = o_x; gx < ww; gx += gs2)
      for (let gy = o_y; gy < hh; gy += gs2)
        c.fillRect(gx, gy, 1.3, 1.3);
    if (exportMode) drawBrand(c, ww, hh);
    const now = performance.now();
    const view = visibleWorld();
    const detailed = k >= 0.30;
    c.save();
    c.translate(ox, oy); c.scale(k, k);

    // The full inventory stays in memory and searchable at every zoom level.
    // At overview zoom draw compact summaries instead of thousands of labels
    // and curves; details/edges appear progressively as the user zooms in.
    drawBatchedEdges(c, view, detailed);
    if (callers.length){
      const first = lowerBoundCallerY(view.y1 - 16);
      if (first < callers.length && callers[first].y <= view.y2 + 16){
        c.strokeStyle = '#232e3c'; c.lineWidth = 1;
        c.beginPath();
        c.moveTo(CX + 0.5, callers[first].y);
        c.lineTo(CX + 0.5, callers[Math.min(callers.length - 1, upperBoundCallerY(view.y2 + 16))].y);
        c.stroke();
      }
    }
    panels.forEach(p => {
      if (p.x + p.w < view.x1 || p.x > view.x2 || p.y + p.h < view.y1 || p.y > view.y2) return;
      const dim = detailed ? panelDim(p) : false;
      c.globalAlpha = dim ? 0.28 : 1;
      c.shadowColor = hexA2(p.color, 0.3); c.shadowBlur = detailed ? 10 : 0;
      c.fillStyle = hexA2(p.color, 0.07);
      rr(c, p.x, p.y, p.w, p.h, 9); c.fill();
      c.shadowBlur = 0;
      c.strokeStyle = hexA2(p.color, 0.45); c.lineWidth = 1;
      rr(c, p.x, p.y, p.w, p.h, 9); c.stroke();
      c.fillStyle = p.color;
      c.beginPath(); c.arc(p.x + 16, p.y + 16, 4.4, 0, 6.2832); c.fill();
      c.fillStyle = '#e6ecf2';
      c.font = 'bold 12.5px Segoe UI, sans-serif';
      c.textAlign = 'left'; c.textBaseline = 'middle';
      c.fillText(trunc(p.cat, Math.floor((p.w - 66) / 6.4)), p.x + 27, p.y + 16.5);
      const cnt = p.pills.length + '/' + p.total;
      c.font = '10.5px Consolas, monospace';
      c.fillStyle = '#7d8a99'; c.textAlign = 'right';
      c.fillText(cnt, p.x + p.w - 12, p.y + 16.5);
      c.textAlign = 'left';
      c.strokeStyle = hexA2(p.color, 0.2);
      c.beginPath(); c.moveTo(p.x + 10, p.y + 26.5); c.lineTo(p.x + p.w - 10, p.y + 26.5); c.stroke();
      if (detailed){
        for (let j = 0; j < p.pills.length; j++){
          const pl = p.pills[j];
          if (pl.y + pl.h < view.y1 || pl.y > view.y2) continue;
          drawPill(c, pl);
        }
      } else {
        c.fillStyle = '#778493'; c.font = '10px Segoe UI, sans-serif';
        c.textAlign = 'left'; c.textBaseline = 'top';
        c.fillText(p.pills.length + ' priority · ' + p.more + ' more in Imports', p.x + 12, p.y + 34);
      }
      c.globalAlpha = 1;
    });
    /* behavior chain constellation: numbered gold path through the pills */
    if (attack && attack.kind === 'chain' && attack.seq && attack.seq.length > 1){
      c.save();
      c.strokeStyle = '#f0b429'; c.lineWidth = 2;
      c.setLineDash([8, 6]); c.lineDashOffset = -((now / 40) % 28);
      c.shadowColor = 'rgba(240,180,41,.6)'; c.shadowBlur = 9;
      c.beginPath();
      attack.seq.forEach((pl, i2) => {
        const px2 = pl.x + pl.w / 2, py2 = pl.y + pl.h / 2;
        if (i2 === 0) c.moveTo(px2, py2); else c.lineTo(px2, py2);
      });
      c.stroke();
      c.restore();
      attack.seq.forEach((pl, i2) => {
        const px2 = pl.x + pl.w / 2, py2 = pl.y + pl.h / 2;
        c.fillStyle = '#f0b429';
        c.beginPath(); c.arc(px2, py2, 8.5, 0, 6.2832); c.fill();
        c.fillStyle = '#1a1305';
        c.font = 'bold 10px Consolas, monospace';
        c.textAlign = 'center'; c.textBaseline = 'middle';
        c.fillText(String(i2 + 1), px2, py2 + 0.5);
        c.textAlign = 'left';
      });
    }
    const callerStart = lowerBoundCallerY(view.y1 - 16);
    const callerEnd = upperBoundCallerY(view.y2 + 16);
    for (let ci = callerStart; ci <= callerEnd && ci < callers.length; ci++){
      const cb = callers[ci];
      const inA = inAttack(cb.ni);
      const isH = hoverKind === 'caller' && hover === cb.ni;
      const sm = matches.length && matchSet[cb.ni] === 1;
      if (!detailed){
        c.fillStyle = inA || sm ? '#f0b429' : '#53677d';
        c.beginPath(); c.arc(cb.x, cb.y, 3.2, 0, 6.2832); c.fill();
        continue;
      }
      const dim = callerDim(cb);
      c.globalAlpha = dim ? 0.16 : 1;
      if (inA){
        c.save(); c.strokeStyle = 'rgba(240,180,41,.7)'; c.lineWidth = 1.4;
        c.shadowColor = 'rgba(240,180,41,.5)'; c.shadowBlur = 9;
        rr(c, cb.x - 7, cb.y - 7, 14, 14, 4); c.stroke(); c.restore();
      }
)HTML";

static const char *P9b = R"HTML(      c.font = (isH ? 'bold ' : '') + '12px Consolas, monospace';
      c.textAlign = 'right'; c.textBaseline = 'middle';
      c.fillStyle = isH ? '#f0f5fa' : (sm || inA ? '#f0b429' : '#b6c2d0');
      c.fillText(cb.label, cb.x - 14, cb.y);
      c.fillStyle = isH ? '#8fb7e8' : '#5d7186';
      rr(c, cb.x - 4, cb.y - 4, 8, 8, 2); c.fill();
      if (isH){ c.strokeStyle = hexA2('#8fb7e8', 0.5); c.lineWidth = 1.2; rr(c, cb.x - 7, cb.y - 7, 14, 14, 3); c.stroke(); }
      c.font = '10px Consolas, monospace'; c.fillStyle = '#647280'; c.textAlign = 'left';
      c.fillText(String(cb.w), cb.x + 10, cb.y);
      c.globalAlpha = 1;
    }
    c.restore();
    if (matches.length){
      const activeMatch = matches[mi] === undefined ? matches[0] : matches[mi];
      const p = pillOf[activeMatch];
      if (p){
        c.save(); c.translate(ox, oy); c.scale(k, k);
        c.globalAlpha = 0.78;
        c.strokeStyle = '#f0b429'; c.lineWidth = 1.3;
        rr(c, p.x - 2.5, p.y - 2.5, p.w + 5, p.h + 5, 9);
        c.stroke(); c.restore(); c.globalAlpha = 1;
      }
    }
  }

  // Demand-driven painting: the previous implementation kept a perpetual
  // requestAnimationFrame loop and repainted every node/edge 30 times per
  // second even when the map was idle. Large IDBs therefore burned CPU just
  // sitting on the Orbit tab. Now a frame is queued only after a real change;
  // the short loop runs only while the viewport/chain animation is active.
  function renderFrame(){
    renderPending = false;
    if (!ready) return;
    let keepAnimating = false;
    if (viewAnim){
      const p = (performance.now() - viewAnim.t0) / viewAnim.dur;
      if (p >= 1){ k = viewAnim.t.k; ox = viewAnim.t.ox; oy = viewAnim.t.oy; viewAnim = null; }
      else {
        const e = ease(p);
        k = viewAnim.f.k + (viewAnim.t.k - viewAnim.f.k) * e;
        ox = viewAnim.f.ox + (viewAnim.t.ox - viewAnim.f.ox) * e;
        oy = viewAnim.f.oy + (viewAnim.t.oy - viewAnim.f.oy) * e;
        keepAnimating = true;
      }
    }
    draw();
    if (keepAnimating || (attack && attack.kind === 'chain')) requestRender();
  }

  function resize(){
    const dpr = window.devicePixelRatio || 1;
    W = wrap.clientWidth;
    H = W < 640 ? 560 : 640;
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    canvas.style.width = W + 'px';
    canvas.style.height = H + 'px';
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    requestRender();
  }

  function lowerBoundCallerY(y){
    let lo = 0, hi = callers.length;
    while (lo < hi){ const mid = (lo + hi) >>> 1; if (callers[mid].y < y) lo = mid + 1; else hi = mid; }
    return lo;
  }
  function upperBoundCallerY(y){
    let lo = 0, hi = callers.length;
    while (lo < hi){ const mid = (lo + hi) >>> 1; if (callers[mid].y <= y) lo = mid + 1; else hi = mid; }
    return lo - 1;
  }

  function toWorld(cx, cy){
    const r = canvas.getBoundingClientRect();
    return { x: (cx - r.left - ox) / k, y: (cy - r.top - oy) / k };
  }
  function lowerBoundPillY(y){
    let lo = 0, hi = allPills.length;
    while (lo < hi){ const mid = (lo + hi) >>> 1; if (allPills[mid].y < y) lo = mid + 1; else hi = mid; }
    return lo;
  }
  function pick(p){
    if (k >= 0.30){
      let pi = lowerBoundPillY(p.y - 20);
      for (; pi < allPills.length && allPills[pi].y <= p.y + 20; pi++){
        const pl = allPills[pi];
        if (p.x >= pl.x - 2 && p.x <= pl.x + pl.w + 2 &&
            p.y >= pl.y - 2 && p.y <= pl.y + pl.h + 2)
          return { kind: 'pill', i: pl.ni };
      }
    }
    let ci = lowerBoundCallerY(p.y - 11);
    for (; ci < callers.length && callers[ci].y <= p.y + 11; ci++){
      const cb = callers[ci];
      if (p.x >= cb.x - cb.lw - 16 && p.x <= cb.x + 10)
        return { kind: 'caller', i: cb.ni };
    }
    return null;
  }

  function riskChip(r){
    const col = RISKC[r] || '#9fb2c4';
    return '<span class="rchip" style="border-color:' + col + '66;color:' + col + '">' + r + '</span>';
  }
  function tipFor(hit, ev){
    const n = N[hit.i];
    let h = '<b style="font-size:13px">' + escHtml(n.label) + '</b>';
    if (hit.kind === 'pill'){
      const cl = apiCallers[hit.i] || [];
      const total = apiCallerWeights[hit.i] || 0;
      h += '<div style="margin-top:4px;font-size:11px;color:#9aa4b0">' +
           '<span style="display:inline-block;width:8px;height:8px;border-radius:2px;background:' + n.color +
           ';margin-right:5px"></span>' + escHtml(n.cat) + ' &nbsp;' + riskChip(n.risk) + '</div>';
      const meta = apiMeta[n.name] || {};
      if (meta.module) h += '<div style="margin-top:4px;font-size:10.5px;color:#7d8a99">' + escHtml(meta.module) +
        (meta.dynamic ? ' &middot; <span style="color:#ff3d81">runtime-resolved</span>' : '') + '</div>';
      h += '<div style="margin-top:5px;font-size:11px;color:#8a93a0">' +
           cl.length + ' caller function(s) &middot; ' + total + ' API-to-function relation(s)</div>';
      if (n.chain)
        h += '<div style="margin-top:4px;font-size:11px;color:#f0b429">&#9889; part of a suspicious behavior chain</div>';
      if (cl.length){
        const names = cl.slice(0, 5).map(e =>
          '<span style="color:#aab4c0">' + escHtml(N[e.si].label) + '</span> <span style="color:#5b6470">\u00d7' + e.w + '</span>'
        ).join('<span style="color:#4b5563">, </span>');
        h += '<div style="margin-top:5px;font-size:10.5px;line-height:1.6">' + names +
             (cl.length > 5 ? ' <span style="color:#5b6470">+' + (cl.length - 5) + ' more</span>' : '') + '</div>';
      }
    } else {
      const al = callerApis[hit.i] || [];
      let tot = 0; al.forEach(e => tot += e.w);
      h += '<div style="margin-top:4px;font-size:11px;color:#9aa4b0">caller function</div>';
      h += '<div style="margin-top:4px;font-size:10.5px;color:#7d8a99">address <span style="color:#aab4c0">' +
           escHtml(n.id.slice(2)) + '</span> &middot; behavior score <b style="color:#c9d4e0">' + n.w + '</b></div>';
      h += '<div style="margin-top:5px;font-size:11px;color:#8a93a0">' +
           al.length + ' distinct API(s) &middot; ' + tot + ' tracked API reference(s) &middot; ' + ((callsOut[hit.i] || []).length) + ' direct callees</div>';
      const pills = al.filter(e => pillOf[e.ti]);
      if (pills.length){
        const names = pills.slice(0, 6).map(e => {
          const nc = N[e.ti];
          return '<span style="color:' + nc.color + '">' + escHtml(nc.label) + '</span> <span style="color:#5b6470">\u00d7' + e.w + '</span>';
        }).join('<span style="color:#4b5563">, </span>');
        h += '<div style="margin-top:5px;font-size:10.5px;line-height:1.6">' + names +
             (pills.length > 6 ? ' <span style="color:#5b6470">+' + (pills.length - 6) + ' more</span>' : '') + '</div>';
      }
      h += '<div style="margin-top:5px;font-size:10px;color:#5b6470">click to freeze the attack map</div>';
    }
    tip.innerHTML = h;
    positionTip(ev);
  }
  function positionTip(ev){
    if (!tip || tip.style.display === 'none') return;
    const r = canvas.getBoundingClientRect();
    let lx2 = ev.clientX - r.left + 14, ly2 = ev.clientY - r.top + 14;
    if (lx2 > W - 280) lx2 = ev.clientX - r.left - 270;
    if (ly2 > H - 150) ly2 = ev.clientY - r.top - 150;
    tip.style.left = Math.max(lx2, 4) + 'px';
    tip.style.top = Math.max(ly2, 4) + 'px';
  }
)HTML";

static const char *P10a = R"HTML(
  /* ---------- attack map card ---------- */
  function apiRow(i){
    const n = N[i];
    return '<div class="arow" data-halo-api="' + i + '">' +
      '<span class="adot" style="background:' + n.color + '"></span>' +
      '<span class="aname" style="color:' + n.color + '">' + escHtml(n.label) + '</span>' +
      '<span class="ameta">x' + n.w + ' ' + riskChip(n.risk) + '</span></div>';
  }
  function callerRow(i){
    const n = N[i];
    return '<div class="arow" data-halo-fn="' + i + '">' +
      '<span class="aname">' + escHtml(n.label) + '</span>' +
      '<span class="ameta">score ' + n.w + '</span></div>';
  }
  function openCard(title){
    document.getElementById('ac-title').textContent = title;
    document.getElementById('acard').classList.add('open');
  }
  function closeCard(){
    document.getElementById('acard').classList.remove('open');
    document.getElementById('ac-body').innerHTML = '';
  }
  const CARD_PAGE_SIZE = 100;
  function pagedRows(title, items, page, moreKind, nodeIndex, makeRow){
    const safePage = Math.max(0, page | 0);
    const start = safePage * CARD_PAGE_SIZE;
    const end = Math.min(items.length, start + CARD_PAGE_SIZE);
    let h = '<div class="asec">' + title + ' (' + items.length + ')</div>';
    for (let i = start; i < end; i++) h += makeRow(items[i]);
    if (end < items.length){
      const remaining = items.length - end;
      h += '<button type="button" class="apage" data-halo-more="' + moreKind +
        '" data-halo-node="' + nodeIndex + '" data-halo-page="' + (safePage + 1) +
        '">LOAD NEXT ' + Math.min(CARD_PAGE_SIZE, remaining) + ' · ' + remaining + ' REMAINING</button>';
    }
    return h;
  }
  function renderCallerCard(i, pages){
    pages = pages || { apis: 0, out: 0, in: 0 };
    openCard('ATTACK MAP');
    const n = N[i];
    let h = '<div class="at1">' + escHtml(n.label) + '</div>';
    h += '<div class="at2">address <b>' + escHtml(n.id.slice(2)) + '</b> &middot; behavior score <b style="color:' +
      (n.w >= 60 ? RISKC.critical : n.w >= 30 ? RISKC.medium : '#4fd1a5') + '">' + n.w + '</b></div>';
    const refs = callerApis[i] || [];
    const tg = refs.map(e => e.ti); // full API inventory for this function, not only the current Orbit preview
    h += pagedRows('API targets · attack surface', tg, pages.apis, 'caller-apis', i, apiRow);
    const outgoing = callsOut[i] || [];
    h += pagedRows('resolved direct callees', outgoing, pages.out, 'caller-out', i, callerRow);
    const incoming = callsIn[i] || [];
    h += pagedRows('resolved direct callers', incoming, pages.in, 'caller-in', i, callerRow);
    let chained = 0;
    tg.forEach(ti => { if (N[ti].chain) chained++; });
    if (chained)
      h += '<div class="awarn">&#9889; ' + chained + ' of these apis take part in suspicious behavior chains</div>';
    document.getElementById('ac-body').innerHTML = h;
  }
  function renderApiCard(i, page){
    page = Math.max(0, page | 0);
    openCard('ATTACK MAP');
    const n = N[i], meta = apiMeta[n.name] || {};
    let h = '<div class="at1">' + escHtml(n.label) + '</div>';
    h += '<div class="at2"><span style="display:inline-block;width:8px;height:8px;border-radius:2px;background:' + n.color +
      ';margin-right:5px"></span>' + escHtml(n.cat) + ' &nbsp;' + riskChip(n.risk) +
      (meta.module ? ' &middot; <span style="color:#9aa4b0">' + escHtml(meta.module) + '</span>' : '') +
      (meta.dynamic ? ' <span style="color:#ff3d81">runtime-resolved</span>' : '') + '</div>';
    const refs = apiCallers[i] || [];
    h += '<div class="at2">referenced by <b>' + refs.length + '</b> caller function(s)</div>';
    h += pagedRows('callers in the graph', refs, page, 'api-callers', i, e => callerRow(e.si));
    if (!refs.length) h += '<div style="color:var(--faint);font-size:11px">No caller xref was resolved by IDA for this import.</div>';
    const pats = patternsByApi[n.name] || [];
    if (pats.length){
      h += '<div class="asec">behavior chains (' + pats.length + ')</div>';
      pats.forEach(p => {
        h += '<div class="arow" data-halo-chain="' + escHtml(p.id) + '">' +
          '<span class="adot" style="background:' + (SEVC[p.severity] || '#f0b429') + '"></span>' +
          '<span class="aname">' + escHtml(p.title) + '</span>' +
          '<span class="ameta">' + p.severity + '</span></div>';
      });
    }
    document.getElementById('ac-body').innerHTML = h;
  }
  const acBody = document.getElementById('ac-body');
  if (acBody) acBody.addEventListener('click', ev => {
    const btn = ev.target.closest ? ev.target.closest('[data-halo-more]') : null;
    if (!btn) return;
    const i = Number(btn.dataset.haloNode);
    const page = Number(btn.dataset.haloPage);
    if (!Number.isInteger(i) || i < 0 || !N[i] || !Number.isInteger(page) || page < 1) return;
    const kind = btn.dataset.haloMore;
    if (kind === 'api-callers' && N[i].type === 'api') renderApiCard(i, page);
    else if (N[i].type === 'caller'){
      const pages = { apis: 0, out: 0, in: 0 };
      if (kind === 'caller-apis') pages.apis = page;
      else if (kind === 'caller-out') pages.out = page;
      else if (kind === 'caller-in') pages.in = page;
      else return;
      renderCallerCard(i, pages);
    }
  });
  function renderChainCard(p){
    openCard('BEHAVIOR CHAIN');
    let h = '<div class="at1">' + escHtml(p.title) + ' <span class="rchip" style="border-color:' +
      (SEVC[p.severity] || '#f0b429') + '66;color:' + (SEVC[p.severity] || '#f0b429') + '">' + p.severity + '</span></div>';
    h += '<div class="at2">' + escHtml(p.desc) + '</div>';
    h += '<div class="asec">api sequence</div><div class="aflow">';
    p.apis.forEach((a, ai) => {
      h += '<span class="stp" data-halo-api="' + apiIdxSafe(a) + '">' + escHtml(a) + '</span>' +
        (ai < p.apis.length - 1 ? '<span class="arr">&rarr;</span>' : '');
    });
    h += '</div>';
    h += '<div class="asec">functions on record</div>';
    let any = false;
    p.functions.forEach((fn, fi) => {
      const ci = callerIdxByEA((p.function_eas || [])[fi]) >= 0 ? callerIdxByEA(p.function_eas[fi]) : callerIdxByName(fn);
      if (ci >= 0){ h += callerRow(ci); any = true; }
    });
    if (!any){
      p.functions.forEach((fn, fi) => {
        h += '<div class="arow" style="cursor:default"><span class="aname">' + escHtml(fn) + '</span>' +
          '<span class="ameta">' + escHtml((p.function_eas || [])[fi] || 'function') + '</span></div>';
      });
    }
    h += '<div class="at2" style="margin-top:10px;color:var(--faint)">mitigation: ' + escHtml(p.mitigation) + '</div>';
    document.getElementById('ac-body').innerHTML = h;
  }
  function apiIdxSafe(name){
    const ix = apiIndexByName[String(name)];
    return ix === undefined ? -1 : ix;
  }
  function callerIdxByEA(ea){
    if (!ea) return -1;
    const ix = callerIndexByEA[String(ea).toLowerCase()];
    return ix === undefined ? -1 : ix;
  }
  function callerIdxByName(name){
    const ix = callerIndexByName[String(name).toLowerCase()];
    return ix === undefined ? -1 : ix;
  }
  function inSet(set, i){ return set && set[i] === 1; }

  /* ---------- attack state ---------- */
  function applyAttack(o){
    if (o.kind === 'chain'){
      const p = R.patterns.find(x => x.id === o.pid);
      if (!p){ toast('chain not found'); return; }
      focusNode = -1; focusChainApis = []; focusChainFunctions = [];
      (p.apis || []).forEach(nm => {
        const ix = apiIdxSafe(nm);
        if (ix >= 0){ focusChainApis.push(ix); hiddenCats[N[ix].cat] = false; }
      });
      (p.function_eas || []).forEach(ea => { const ix = callerIdxByEA(ea); if (ix >= 0) focusChainFunctions.push(ix); });
      focusChainApis = focusChainApis.slice(0, 24);
      focusChainFunctions = focusChainFunctions.slice(0, 24);
      buildLegend();
      layout();
      chainMode = true; syncChainBtn();
      const set = {}, seq = [];
      p.apis.forEach(nm => {
        const ix = apiIdxSafe(nm);
        if (ix >= 0 && pillOf[ix]){ set[ix] = 1; seq.push(pillOf[ix]); }
      });
      (p.function_eas || []).forEach(ea => {
        const fi = callerIdxByEA(ea);
        if (fi >= 0) set[fi] = 1;
      });
      if (!seq.length && Object.keys(set).length === 0){
        toast('The chain APIs are not represented in this graph data. Check import resolution.');
        chainMode = false; syncChainBtn(); closeCard();
        return;
      }
      attack = { kind: 'chain', i: -1, set: set, seq: seq, pat: p };
      matches = []; mi = 0; matchSet = {}; gs.value = ''; searchTerm = '';
      renderChainCard(p);
      fitToSet(set, true);
      requestRender();
      return;
    }
    const i = o.idx;
    if (i === undefined || i < 0 || !N[i]){
      toast(o.kind === 'api' ? 'API node was not found' : 'Function node was not found');
      return;
    }
    if ((N[i].type === 'api' && !pillOf[i]) || (N[i].type === 'caller' && !callerByIndex[i]))
      revealNode(i, false);
    hover = -1; hoverKind = ''; tip.style.display = 'none';
    const set = {};
    set[i] = 1;
    if (o.kind === 'caller'){
      const refs = callerApis[i] || [];
      for (let ri = 0; ri < refs.length; ri++) if (pillOf[refs[ri].ti]) set[refs[ri].ti] = 1;
      const outgoing = callsOut[i] || [], incoming = callsIn[i] || [];
      for (let ri = 0; ri < outgoing.length; ri++) set[outgoing[ri]] = 1;
      for (let ri = 0; ri < incoming.length; ri++) set[incoming[ri]] = 1;
    } else {
      const refs = apiCallers[i] || [];
      for (let ri = 0; ri < refs.length; ri++) if (callerByIndex[refs[ri].si]) set[refs[ri].si] = 1;
    }
    attack = { kind: o.kind, i: i, set: set };
    matches = []; mi = 0; matchSet = {}; gs.value = ''; searchTerm = '';
    if (o.kind === 'caller') renderCallerCard(i); else renderApiCard(i);
    fitToSet(set, true);
    requestRender();
  }
  function clearAttack(){
    attack = null;
    focusNode = -1; focusChainApis = []; focusChainFunctions = [];
    if (ready){ layout(); goFit(true); }
    closeCard();
    if (chainMode){ chainMode = false; syncChainBtn(); }
    requestRender();
  }
  function toggleChainMode(){
    if (!CHAIN.length){ toast('no behavior chains matched for this binary'); return; }
    if (attack) clearAttack();
    chainMode = !chainMode;
    syncChainBtn();
    requestRender();
  }
  function syncChainBtn(){
    const b = document.getElementById('btn-chains');
    if (b) b.classList.toggle('on', chainMode);
  }

  /* index lookups used by the whole report */
  function attackByName(kind, name){
    if (!ready){
      pending = { lookup: true, kind: kind, name: name };
      ensure();
      return;
    }
    const i = kind === 'api' ? apiIdxSafe(String(name)) : (callerIdxByEA(String(name)) >= 0 ? callerIdxByEA(String(name)) : callerIdxByName(String(name)));
    if (i < 0){
      toast(String(name) + ' was not found in the complete graph inventory');
      return;
    }
    if ((N[i].type === 'api' && !pillOf[i]) || (N[i].type === 'caller' && !callerByIndex[i]))
      revealNode(i, false);
    applyAttack({ kind: kind, idx: i });
  }

  /* ---------- legend: click a chip to hide/show a whole category ---------- */
  function buildLegend(){
    const lg = document.getElementById('legend');
    lg.innerHTML = '';
    (G.cats || []).forEach(l => {
      const cnt = apiCountByCategory[l.name] || 0;
      if (!cnt) return;
)HTML";

static const char *P10b = R"HTML(      const el = document.createElement('span');
      el.className = 'lg';
      el.innerHTML = '<span class="sw" style="background:' + l.color + '"></span>' +
        escHtml(l.name) + ' (' + cnt + ')';
      el.addEventListener('click', () => {
        hiddenCats[l.name] = !hiddenCats[l.name];
        el.classList.toggle('off', !!hiddenCats[l.name]);
        hover = -1; hoverKind = ''; tip.style.display = 'none';
        matches = []; mi = 0; matchSet = {}; gs.value = ''; searchTerm = '';
        if (attack) clearAttack();
        layout(); goFit(true);
      });
      lg.appendChild(el);
    });
  }

  /* ---------- pointer + wheel + touch ---------- */
  let dragging = false, lx = 0, ly = 0, pinch = null, movedDist = 0;
  canvas.addEventListener('mousedown', ev => {
    dragging = true; lx = ev.clientX; ly = ev.clientY; movedDist = 0;
    canvas.classList.add('dragging');
    ev.preventDefault();
  });
  window.addEventListener('mousemove', ev => {
    if (dragging){
      movedDist = Math.max(movedDist, Math.abs(ev.clientX - lx) + Math.abs(ev.clientY - ly));
      viewAnim = null;
      ox += ev.clientX - lx; oy += ev.clientY - ly;
      lx = ev.clientX; ly = ev.clientY;
      requestRender();
    }
  });
  window.addEventListener('mouseup', ev => {
    if (!dragging) return;
    dragging = false;
    canvas.classList.remove('dragging');
    if (movedDist < 6 && ev.target === canvas){
      const hit = pick(toWorld(ev.clientX, ev.clientY));
      if (hit){
        applyAttack({ kind: hit.kind === 'pill' ? 'api' : 'caller', idx: hit.i });
      } else if (attack){
        clearAttack();
      }
    }
  });
  canvas.addEventListener('mousemove', ev => {
    if (dragging) return;
    const p = toWorld(ev.clientX, ev.clientY);
    const hit = pick(p);
    const idx = hit ? hit.i : -1, kind = hit ? hit.kind : '';
    canvas.classList.toggle('pick', !!hit);
    if (idx !== hover || kind !== hoverKind){
      hover = idx; hoverKind = kind;
      if (hit) tipFor(hit, ev);
      else tip.style.display = 'none';
      requestRender();
    } else if (hit){ positionTip(ev); }
  });
  canvas.addEventListener('mouseleave', () => {
    hover = -1; hoverKind = ''; tip.style.display = 'none';
    requestRender();
  });
  canvas.addEventListener('wheel', ev => {
    ev.preventDefault();
    const r = canvas.getBoundingClientRect();
    const cx = ev.clientX - r.left, cy = ev.clientY - r.top;
    const factor = ev.deltaY < 0 ? 1.12 : 0.89;
    const nk = Math.max(0.003, Math.min(4, k * factor));
    ox = cx - (cx - ox) * (nk / k); oy = cy - (cy - oy) * (nk / k);
    viewAnim = null; k = nk;
    requestRender();
  }, { passive: false });
  canvas.addEventListener('dblclick', () => goFit(true));
  canvas.addEventListener('touchstart', ev => {
    if (ev.touches.length === 1){
      dragging = true;
      lx = ev.touches[0].clientX; ly = ev.touches[0].clientY; movedDist = 0;
    } else if (ev.touches.length === 2){
      dragging = false;
      const dx = ev.touches[0].clientX - ev.touches[1].clientX;
      const dy = ev.touches[0].clientY - ev.touches[1].clientY;
      pinch = { d: Math.sqrt(dx * dx + dy * dy),
        cx: (ev.touches[0].clientX + ev.touches[1].clientX) / 2,
        cy: (ev.touches[0].clientY + ev.touches[1].clientY) / 2, k0: k };
    }
    ev.preventDefault();
  }, { passive: false });
  canvas.addEventListener('touchmove', ev => {
    if (ev.touches.length === 1 && dragging){
      const nx = ev.touches[0].clientX, ny = ev.touches[0].clientY;
      movedDist = Math.max(movedDist, Math.abs(nx - lx) + Math.abs(ny - ly));
      viewAnim = null;
      ox += nx - lx; oy += ny - ly; lx = nx; ly = ny;
      requestRender();
    } else if (ev.touches.length === 2 && pinch){
      const dx = ev.touches[0].clientX - ev.touches[1].clientX;
      const dy = ev.touches[0].clientY - ev.touches[1].clientY;
      const d = Math.sqrt(dx * dx + dy * dy);
      const r = canvas.getBoundingClientRect();
      const cx = pinch.cx - r.left, cy = pinch.cy - r.top;
      const nk = Math.max(0.003, Math.min(4, pinch.k0 * d / pinch.d));
      ox = cx - (cx - ox) * (nk / k); oy = cy - (cy - oy) * (nk / k); k = nk;
      requestRender();
    }
    ev.preventDefault();
  }, { passive: false });
  canvas.addEventListener('touchend', ev => {
    if (movedDist < 6 && ev.changedTouches.length === 1){
      const t = ev.changedTouches[0];
      const hit = pick(toWorld(t.clientX, t.clientY));
      if (hit) applyAttack({ kind: hit.kind === 'pill' ? 'api' : 'caller', idx: hit.i });
      else if (attack) clearAttack();
    }
    dragging = false; pinch = null;
  });

  /* ---------- toolbar ---------- */
  document.getElementById('btn-fit').addEventListener('click', () => goFit(true));
  document.getElementById('btn-chains').addEventListener('click', toggleChainMode);
  document.getElementById('btn-calls').addEventListener('click', () => {
    showCallEdges = !showCallEdges;
    const b = document.getElementById('btn-calls');
    b.textContent = showCallEdges ? 'CALLS ON' : 'CALLS OFF';
    b.classList.toggle('on', showCallEdges);
    if (showCallEdges) toast('Priority direct-call links shown; complete call data remains in JSON.');
    requestRender();
  });
  document.getElementById('ac-close').addEventListener('click', clearAttack);
  document.getElementById('btn-png').addEventListener('click', exportPng);
  function exportPng(){
    try{
      const dpr = window.devicePixelRatio || 1;
      const oc = document.createElement('canvas');
      oc.width = Math.round(W * dpr); oc.height = Math.round(H * dpr);
      const octx = oc.getContext('2d');
      octx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const sh = hover, sk = hoverKind, sa = attack;
      hover = -1; hoverKind = '';
      draw(octx, W, H, true);
      hover = sh; hoverKind = sk; attack = sa;
      const a = document.createElement('a');
      a.download = 'winapi_behavior_graph.png';
      a.href = oc.toDataURL('image/png');
      a.click();
      toast('graph exported as PNG');
    } catch (e){ toast('PNG export failed in this browser'); }
  }
)HTML";

static const char *P11 = R"HTML(
  /* ---------- boot ---------- */
  let ready = false, toldOnce = false;
  function ensure(){
    if (ready) return;
    if (!N.length){
      canvas.style.display = 'none';
      const d0 = document.createElement('div');
      d0.className = 'gempty';
      d0.textContent = 'No graph data available for this binary.';
      wrap.insertBefore(d0, wrap.firstChild);
      ready = true;
      return;
    }
    /* the canvas needs a rendered layout before the first fit, so wait a frame */
    requestAnimationFrame(() => {
      ready = true;
      resize(); layout();
      goFit(false);
      requestRender();
      buildLegend();
      if (pending){
        const p = pending; pending = null;
        if (p.lookup) attackByName(p.kind, p.name);
        else applyAttack(p);
      }
      if (!toldOnce){
        toldOnce = true;
        const nApis = N.filter(n => n.type === 'api').length;
        toast('Quick Orbit: ' + allPills.length + ' priority APIs / ' + callers.length + ' priority functions. Full inventories remain in Functions and Imports.');
      }
    });
  }
  window.addEventListener('resize', () => { resize(); layout(); goFit(false); requestRender(); });

  return {
    ready: false,
    ensure,
    attackApi: name => attackByName('api', name),
    attackCaller: name => attackByName('caller', name),
    attackChain: pid => {
      if (!ready){ pending = { kind: 'chain', pid: pid }; ensure(); return; }
      applyAttack({ kind: 'chain', pid: pid });
    },
    attackIdx: (kind, i) => {
      if (!ready){ pending = { kind: kind, idx: i }; ensure(); return; }
      applyAttack({ kind: kind, idx: i });
    },
    clear: clearAttack,
    fit: () => goFit(true),
    toggleChains: toggleChainMode,
    exportPng
  };
})();

/* global click delegation: every table / chip / chain in the report can
   fire the orbit view and freeze an attack map */
document.addEventListener('click', e => {
  const el = e.target.closest ? e.target.closest('[data-go-api],[data-go-fn],[data-chain],[data-halo-api],[data-halo-fn],[data-halo-chain]') : null;
  if (!el) return;
  if (el.dataset.goApi !== undefined){ showTab('orbit'); Halo.attackApi(el.dataset.goApi); }
  else if (el.dataset.goFn !== undefined){ showTab('orbit'); Halo.attackCaller(el.dataset.goFn); }
  else if (el.dataset.chain !== undefined){ showTab('orbit'); Halo.attackChain(el.dataset.chain); }
  else if (el.dataset.haloApi !== undefined){ Halo.attackIdx('api', +el.dataset.haloApi); }
  else if (el.dataset.haloFn !== undefined){ Halo.attackIdx('caller', +el.dataset.haloFn); }
  else if (el.dataset.haloChain !== undefined){ Halo.attackChain(el.dataset.haloChain); }
});

/* hotkeys */
document.addEventListener('keydown', e => {
  const tag = (e.target.tagName || '').toLowerCase();
  const typing = tag === 'input' || tag === 'textarea' || tag === 'select';
  if (e.key === 'Escape'){
    Halo.clear();
    return;
  }
  if (typing) return;
  const tabs = ['overview', 'orbit', 'chains', 'funcs', 'imports', 'about'];
  if (e.key >= '1' && e.key <= '6'){ showTab(tabs[e.key - 1]); return; }
  const k = e.key.toLowerCase();
  if (k === '/'){ e.preventDefault(); showTab('orbit'); Halo.ensure(); setTimeout(() => document.getElementById('gsearch').focus(), 60); }
  else if (k === 'f'){ showTab('orbit'); Halo.ensure(); setTimeout(() => Halo.fit(), 60); }
  else if (k === 'c'){ showTab('orbit'); Halo.ensure(); setTimeout(() => Halo.toggleChains(), 60); }
  else if (k === 'p'){ showTab('orbit'); Halo.ensure(); setTimeout(() => Halo.exportPng(), 60); }
  else if (k === 't'){ setTheme(document.body.dataset.theme === 'crt' ? 'void' : 'crt'); }
});
</script>
</body>
</html>
)HTML";

    std::string tpl = std::string(P1) + P2 + P3 + P4 + P5 + P6 + P7 + P8 + P9a + P9b + P10a + P10b + P11;

                                                                           
    {
        const std::string ver = std::string("v") + TOOL_VERSION;
        size_t p = tpl.find("__VER__");
        if (p != std::string::npos) tpl.replace(p, 7, ver);
    }

    std::string rep = write_json(r, true);
    size_t p = tpl.find("__REPORT_JSON__");
    if (p != std::string::npos) tpl.replace(p, 15, rep);
    return tpl;
}

}                  
