import json
from tqdm import tqdm
import sys
import os
CURR_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(os.path.dirname(CURR_DIR))
sys.path.append(BASE_DIR)
sys.path.append(CURR_DIR)

from Framework.chains import *
from Framework.cweTreeConstruction import construct_cwe_tree, cwe_identify, get_all_parents
from Framework.vectorStore import query_vectordb
import pandas as pd
import logging
from Framework.llm import OLLModelBuilder, get_gpt35,get_gemini_pro

logging.basicConfig(level=logging.WARNING,
                    filename=os.path.join(CURR_DIR, "log.txt"))

current_model = ''

opensource_model_list = [
    # 'codellama:13b-instruct-q8_0',
    # 'codellama:7b-instruct-q8_0',
    # 'llama2:13b-chat-q8_0',
    # 'llama2:7b-chat-q8_0',
    'llama3.2:1b'
    #'llama2:70b-chat-q4_0'
]
#Open Source Model Checklist
opensource_model_checklist = [
    'codellama__13b-instruct-q8_0',
    'codellama__7b-instruct-q8_0',
    'llama2__13b-chat-q8_0',
    'llama2__7b-chat-q8_0',
    'codellama__70b-instruct-q4_0',
    'llama2__70b-chat-q4_0',
    'llama3__latest',
    'llama3.2__1b'
]
#List of Business Models
closesource_model_list={
    "gpt-35":get_gpt35()
    # "gemini-pro-1":get_gemini_pro()
}

DataPath = os.path.abspath(os.path.join(os.path.dirname(__file__), "Data", "Test_PotentialCweIdentify.json"))

def Evaluate_Test_1(llm):

    New_Data = []

    with open(DataPath, "r") as r:
        Datas = json.load(r)
    for data in tqdm(Datas[:10]):

        try:
            num = [5, 10, 15, 20]
            right_label_list = []
            cwe_id_predict_list = []
            similar_res_list=[]

            if current_model in opensource_model_checklist:
                CodeVulnDes = CodeVulnAnaylize_chain_v2(llm=llm).invoke({"code": data['func_before']}).replace("- Function: ", "").replace("## Functionality:", "").replace("Functionality:", "")
            else:
                CodeVulnDes = CodeVulnAnaylize_chain_v2(llm=llm).invoke({"code": data['func_before']}).content.replace("- Function: ", "").replace("## Functionality:", "").replace("Functionality:", "")

            for i in num:
                similar_res,right_label, cwe_id_predict = predict_cwe(CodeVulnDes=CodeVulnDes, data=data, k=i)
                right_label_list.append(right_label)
                cwe_id_predict_list.append(cwe_id_predict)
                similar_res_list.append(similar_res)

            tmp = build_tmp_dict(data=data,
                                 right_label_list=right_label_list,
                                 cwe_id_predict_list=cwe_id_predict_list,
                                 similar_res_list=similar_res_list)
            print(tmp)
            New_Data.append(tmp)

        except Exception as e:
            logging.warning(data["index"])
            raise e

    save_to_csv(New_Data)

def build_tmp_dict(data, right_label_list, cwe_id_predict_list, similar_res_list):
    tmp = {key: data[key] for key in ["CWE ID", "func_before", "index", "language", "dataset"]}

    keys_prefixes = [
        ("predict_label_", right_label_list),
        ("cwe_id_predict_", cwe_id_predict_list),
        ("similar_res_", similar_res_list)
    ]
    suffixes = [5, 10, 15, 20]

    for prefix, value_list in keys_prefixes:
        for i, suffix in enumerate(suffixes):
            key = f"{prefix}{suffix}"
            tmp[key] = value_list[i]

    return tmp

def save_to_csv(CweID_Map):
    output_dir = os.path.join(CURR_DIR, "output")
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, current_model + '.csv')
    df = pd.DataFrame(CweID_Map)
    df.to_csv(output_path, index=False)
    print(f"CSV file '{current_model}' has been created.")

def predict_cwe(CodeVulnDes, data, k):
    print(CodeVulnDes)
    similar_res = query_vectordb(CodeVulnDes, k=k)
    id,cwe_label=hmc_calc(similar_res=similar_res, CWE_ID=data['CWE ID'])
    return similar_res,id,cwe_label

def hmc_calc(similar_res, CWE_ID):
    Cwe_id = []
    tree = construct_cwe_tree()
    for i in range(len(similar_res)):
        Cwe_id.append(similar_res[i].metadata["cwe-id"].replace("['", '').replace("']", '').upper())
    cwe_label = cwe_identify(tree, Cwe_id)
    reall_cwelabels = get_all_parents(tree, CWE_ID)
    if cwe_label in reall_cwelabels:
        return 1, cwe_label
    return 0, cwe_label


def Evaluation_opensource_models(opensource_model_list):

    global current_model
    model_pool = OLLModelBuilder(opensource_model_list)

    for model_name in opensource_model_list:
        current_model = model_name.replace(':', '__')
        model_pool.get_model = model_name
        llm = model_pool.get_model
        Evaluate_Test_1(llm=llm)

def Evaluation_closensource_models(closesource_model_list):

    global current_model
    for model_name,llm in closesource_model_list.items():
        current_model=model_name
        Evaluate_Test_1(llm=llm)

if __name__ == '__main__':
    Evaluation_opensource_models(opensource_model_list=opensource_model_list)
    #Evaluation_closensource_models(closesource_model_list=closesource_model_list)
