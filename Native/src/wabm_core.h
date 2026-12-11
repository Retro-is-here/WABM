                                           
                                                                                
#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <set>

namespace wabm {

extern const char *TOOL_NAME;
extern const char *TOOL_VERSION;
extern const char *AUTHOR_GITHUB;
extern const char *AUTHOR_TELEGRAM;

struct ApiUse
{
    std::string name;
    std::string display;
    std::string module;
    std::string cat, sub, risk;
    int uses = 0;
    bool dynamic = false;
    std::vector<std::string> callers;
};

                                                                           
                                                         
struct ImportUse
{
    std::string ea;
    std::string module;
    std::string name;
    uint64_t ordinal = 0;
    bool ordinal_only = false;
    std::vector<std::string> callers;
};

                                                                              
struct FuncUse
{
    std::string ea;
    std::string name;
    std::string kind;                                                           
    std::vector<std::string> apis;                                                     
    std::vector<std::string> callees;                                                  
    int call_sites = 0;                                                               
    int score = 0;
};

struct PatternHit
{
    std::string id, title, severity, desc, mitigation;
    std::vector<std::string> functions;
    std::vector<std::string> function_eas;
    std::vector<std::string> apis;
};

struct GraphNode
{
    std::string id, label, type, name, cat, color, risk, kind;
    int w = 0;
};
struct GraphLink
{
    std::string s, t, cat;
    std::string kind;                     
};

struct AnalysisInput
{
    std::string input_file, idb_path, ida_version, generated_at;
    std::vector<ImportUse> imports;                             
    std::vector<ApiUse> apis;                                                       
    std::vector<FuncUse> funcs;                                       
    size_t funcs_expected = 0;                                                
    size_t funcs_skipped = 0;                                                   
    int funcs_analyzed = 0;
    int instructions_analyzed = 0;
};

struct ReportData
{
    AnalysisInput in;
    std::vector<PatternHit> patterns;
    int total_imports = 0;
    int dynamic_count = 0;
    int score = 0;
    std::string verdict, verdict_color, verdict_desc;
    std::vector<std::string> cat_order;
    std::map<std::string, int> cat_apis;
    std::map<std::string, int> cat_uses;
    std::map<std::string, int> risk_counts;
    std::vector<GraphNode> gnodes;
    std::vector<GraphLink> glinks;
    std::vector<std::string> chain_apis;
};

void compute_score(ReportData &r);
void detect_chains(ReportData &r);
void build_graph(ReportData &r);                                                     

std::string write_json(const ReportData &r, bool for_embed = false);
std::string write_csv(const ReportData &r);               
std::string write_imports_csv(const ReportData &r);                    
std::string write_functions_csv(const ReportData &r);                                      
std::string write_md(const ReportData &r);
std::string write_dot(const ReportData &r);                               
std::string write_html(const ReportData &r);

std::string json_escape(const std::string &s);

}                  
