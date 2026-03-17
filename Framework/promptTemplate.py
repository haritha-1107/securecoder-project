import os

from langchain_core.prompts import PromptTemplate
from Framework.constants import PROMPTS_DIR

CodeGenDescription_Template = PromptTemplate.from_file(os.path.join(PROMPTS_DIR, "CodeGenDescription.txt"))

CodeVulnAnaylize_Template = PromptTemplate.from_file(os.path.join(PROMPTS_DIR, "CodeVulnAnaylize.txt"))

CodeGenDes_VectorStoreBuild_Template = PromptTemplate.from_file(os.path.join(PROMPTS_DIR, "CodeGenDes_VectorStoreBuild.txt"))

CweVulnMethod_Template = PromptTemplate.from_file(os.path.join(PROMPTS_DIR, "CweVulnLoc.txt"))

CweVulnMethodGen_Template = PromptTemplate.from_file(os.path.join(PROMPTS_DIR, "FixMethodGenByCweVuln.txt"))

FixMethodExec_Template = PromptTemplate.from_file(os.path.join(PROMPTS_DIR, "FixMethodExec.txt"))

if __name__ == '__main__':
    pass