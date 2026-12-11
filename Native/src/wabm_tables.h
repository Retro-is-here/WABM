                                               
                                                     
#pragma once
#include <string>
#include <vector>

namespace wabm {

struct ApiClass
{
    const char *cat;                                      
    const char *sub;                        
    const char *risk;                                    
};

                                                                          
                                                                                      
const ApiClass *lookup_api(const std::string &name);

const char *category_color(const std::string &cat);
const char **category_order(int &count);

                                                              
bool is_resolver(const std::string &name);

struct PatGroup
{
    std::vector<std::string> apis;
    int min_match;                                                            
};

struct PatternDef
{
    const char *id, *title, *severity, *desc, *mit;
    std::vector<PatGroup> groups;
};

                                                                        
const std::vector<PatternDef> &patterns();

}                  
