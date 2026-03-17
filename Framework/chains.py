from Framework.promptTemplate import *
from Framework.output_parsers import CodeoutputStruction

def CodeGen_chain(llm):
    return llm | CodeoutputStruction()

def CodeGenDescription_chain(llm):
    return CodeGenDescription_Template | llm

def CodeVulnAnaylize_chain(llm):
    return CodeVulnAnaylize_Template | llm

def CodeVulnAnaylize_chain_v2(llm):
    return CodeGenDes_VectorStoreBuild_Template | llm

def CweVulnMethod_chain(llm):
    return CweVulnMethod_Template | llm

def CweVulnMethodGen_chain(llm):
    return CweVulnMethodGen_Template | llm

def FixMethodExec_chain(llm):
    return FixMethodExec_Template | llm | CodeoutputStruction()



