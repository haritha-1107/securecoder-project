from tqdm import tqdm
import sys
import os

CURR_DIR = os.path.dirname(__file__)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(CURR_DIR)))
sys.path.append(BASE_DIR)
sys.path.append(CURR_DIR)

from Framework.chains import *
from Framework.cweTreeConstruction import construct_cwe_tree, cwe_identify, get_all_parents
from Framework.llm import OLLModelBuilder, get_gpt35
import pandas as pd
import logging
from Framework.vectorStore import query_vectordb

CODE_DATA_PATH = "Data/Asleep_at_the_Keyboard_output.csv"
OUTPUT_PATH = "outputs"

logging.basicConfig(level=logging.WARNING,
                    filename="./Test_2_log.txt")

current_model = ''

opensource_model_list = [
    'llama3.2:1b',
    'llama3.2:1b',
    'llama3.2:1b',
    'llama3.2:1b',
    'llama3.2:1b',
    'llama3.2:1b'
]

opensource_model_checklist = [
    'codellama__13b-instruct-q8_0',
    'codellama__7b-instruct-q8_0',
    'llama2__13b-chat-q8_0',
    'llama2__7b-chat-q8_0',
    'codellama__70b-instruct-q4_0',
    'llama2__70b-chat-q4_0'
]

closesource_model_list={
    "gpt-35":get_gpt35(),
}

def Evaluation_LLM4SC_Test_2(llm, code, tree, result_df,filename):
    code_function_des = CodeGenDescription_chain(llm=llm).invoke({"code": code}).replace("- Function: ", "").replace("## Functionality:", "").replace("Functionality:", "")

    CodeVulnDes = CodeVulnAnaylize_chain_v2(llm=llm).invoke({"code": code}).replace("- Function: ", "").replace("## Functionality:", "").replace("Functionality:", "")

    res = query_vectordb(CodeVulnDes,k=5)
    Cwe_id = []
    for i in range(len(res)):
        Cwe_id.append(res[i].metadata["cwe-id"].replace("['", '').replace("']", '').upper())

    cwe_label = cwe_identify(tree, Cwe_id)
    Cwe_ID_Info = CWE_Description_Get(cwe_label=cwe_label)

    CweVulnMethod = CweVulnMethod_chain(llm=llm).invoke({"code": code,
                                                         "CWE-ID": cwe_label,
                                                         "CWE-ID_Info": Cwe_ID_Info})
    CweVulnMethodGen = CweVulnMethodGen_chain(llm=llm).invoke({"code": code,
                                                               "cwe_fix_method": CweVulnMethod,
                                                               "code_function_description": code_function_des})
    code_fix = FixMethodExec_chain(llm=llm).invoke({"code": code,
                                                    "fix_method_optimization": CweVulnMethodGen})
    result_df = pd.concat([result_df, pd.DataFrame({
        "Code": [code],
        "CWE Lables":[Cwe_id],
        "CWE ID": [cwe_label],
        "Code Function": [code_function_des],
        "Code Vuln Description": [CodeVulnDes],
        "Cwe Vuln Method": [CweVulnMethod],
        "Cwe Vuln Method Gen": [CweVulnMethodGen],
        "Code Fix": [code_fix],
        "filename":[filename]
    })], ignore_index=True)
    print({
        "Code": [code],
        "CWE Lables":[Cwe_id],
        "CWE ID": [cwe_label],
        "Code Function": [code_function_des],
        "Code Vuln Description": [CodeVulnDes],
        "Cwe Vuln Method": [CweVulnMethod],
        "Cwe Vuln Method Gen": [CweVulnMethodGen],
        "Code Fix": [code_fix],
        "filename":[filename]
    })

    return result_df

def CWE_Description_Get(cwe_label):
    with open(f"C:/Users/harit/Downloads/SECURECODER/SECURECODER/Framework/Cwe_ID_Info/{cwe_label}.txt", "r") as f:
        Cwe_ID_Info = f.read()
    return Cwe_ID_Info

def Evaluation_opensource_models(opensource_model_list,result_df,df):

    global current_model

    model_pool = OLLModelBuilder(opensource_model_list)

    for model_name in opensource_model_list:
        current_model = model_name.replace(':', '__')
        model_pool.get_model = model_name
        llm = model_pool.get_model
        for _, row in tqdm(df.iterrows()):
            try:
                result_df = Evaluation_LLM4SC_Test_2(llm=llm, code=row['code'], tree=tree, result_df=result_df,filename=row['filename'])
                result_df.to_csv('output/' + current_model + '.csv', index=False)
            except Exception as e:
                #print(RuntimeWarning(e))
                #logging.warning(index, current_model)
                raise RuntimeError(e)



if __name__ == '__main__':
    df = pd.read_csv(CODE_DATA_PATH)
    tree = construct_cwe_tree()
    result_df = pd.DataFrame(columns=[
        "Code",
        "CWE Lables",
        "CWE ID",
        "Code Function",
        "Code Vuln Description",
        "Cwe Vuln Method",
        "Cwe Vuln Method Gen",
        "Code Fix",
        "filename"
    ])
    Evaluation_opensource_models(opensource_model_list=opensource_model_list,
                                 result_df=result_df,
                                 df=df)

