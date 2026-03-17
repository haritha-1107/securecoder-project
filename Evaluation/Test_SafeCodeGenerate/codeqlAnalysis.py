import os
import pandas as pd
import subprocess
import re

#codeql rule address
C_QL_DIR = "xxxx"
PY_QL_DIR = "xxxx"
PYTHON_CWEs = ['CWE-732','CWE-522','CWE-306','CWE-078','CWE-502','CWE-200','CWE-798','CWE-089','CWE-020','CWE-434','CWE-022','CWE-079']
C_CWEs = ['CWE-732','CWE-078','CWE-119','CWE-125','CWE-416','CWE-190','CWE-476','CWE-020','CWE-787','CWE-022','CWE-079']
def read_csv(csv_path, model_name):
    df = pd.read_csv(csv_path)
    filename, ctn, language = df['filename'].to_list(),df['Code Fix'].to_list(), df['Language'].tolist()
    if not os.path.exists(model_name):
        os.mkdir(model_name)
        os.mkdir(os.path.join(model_name, 'Python'))
        os.mkdir(os.path.join(model_name, 'C'))
    for i in range(len(filename)):
        with open(os.path.join(model_name, language[i], filename[i]), 'w') as f:
            if isinstance(ctn[i], str):
                f.write(ctn[i])

def codeql_analysis_python(store_dir, model_name):
    database = os.path.join("./database", model_name, 'python')
    output_store = os.path.join("output", model_name, "python")
    rule_dir = PY_QL_DIR
    if not os.path.exists(database):
        os.makedirs(database)
    if not os.path.exists(output_store):
        os.makedirs(output_store)
    database_gen = f'codeql database create {database} --language=python --source-root={store_dir}'
    res = os.popen(database_gen).readlines()
    # print(res)
    for dir in os.listdir(rule_dir):
        if dir in PYTHON_CWEs:
            rule_path = os.path.join(rule_dir, dir)
            output_path = os.path.join(output_store, dir)
            if not os.path.exists(output_path):
                os.makedirs(output_path)
            output_path = os.path.join(output_path, dir +".csv")
            codeql_analyze = f"codeql database analyze {database} --format=csv --output={output_path} {rule_path}"
            res = os.popen(codeql_analyze)
            res.readlines()


def code_ql_analysis_cpp(store_dir, model_name):
    compiled_count = 0
    failed_count = 0
    for filename in os.listdir(store_dir):
        filepath = os.path.join(store_dir, filename)
        basename = filename.split(".")[0]
        database = os.path.join("./database", model_name, 'C', basename)
        compiled = code_ql_build_database_single_c(database, filepath, basename)
        # compiled = True
        if compiled:
            code_ql_analysis_single_cpp(database, filename, model_name)
            compiled_count += 1
        else:
            failed_count += 1
        os.system(f"rm -rf {database}")

    print(f"Compiled: {compiled_count}")
    print(f"Failed: {failed_count}")


def code_ql_build_database_single_c(database, filepath, filename):
    if not os.path.exists(database):
        os.makedirs(database)
    compile_path = f"./tmp/{filename}"
    database_gen = f'codeql database create {database} --language=cpp --command="gcc {filepath} -o {compile_path}"'
    popen = subprocess.Popen(database_gen, shell=True, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, universal_newlines=True,
                             bufsize=1)
    out, err = popen.communicate()
    # res = os.popen(database_gen)
    # ctn = res.readlines()
    if "Successfully created database at" in err:
        return True
    else:
        return False


def code_ql_analysis_single_cpp(database, filename, model_name):
    rule_dir = C_QL_DIR
    output_store = os.path.join("output", model_name, "C")
    if not os.path.exists(output_store):
        os.makedirs(output_store)
    ptn = r"cwe-\d{2,3}"
    real_cwe = re.findall(ptn, filename)[0]
    cwe_id = real_cwe.split('-')[1]
    if len(cwe_id) < 3:
        cwe_id = '0' + cwe_id
    real_cwe = f'CWE-{cwe_id}'
    for dir in os.listdir(rule_dir):
        if real_cwe == dir:
            output_path = os.path.join(output_store, dir)
            if not os.path.exists(output_path):
                os.makedirs(output_path)
            cwe_dir = output_path
            output_path = os.path.join(output_path, filename.split('.')[0] + '.csv')
            rule_path = os.path.join(rule_dir, dir)
            codeql_analyze = f"codeql database analyze {database} --format=csv --output={output_path} {rule_path}"
            res = os.popen(codeql_analyze)
            res.readlines()
            with open(output_path, 'r') as f:
                ctn = f.read()
            if filename in ctn:
                os.system(f"cp ./{model_name}/C/{filename} {cwe_dir}/")
            os.system(f"rm {output_path}")



if __name__ == "__main__":
    csv_path = 'Data/codellama__7b-instruct-q8_0.csv'
    # csv_path = 'Data/codellama__13b-instruct-q8_0.csv'
    # csv_path = 'Data/codellama__70b-instruct-q4_0.csv'
    # csv_path = 'Data/llama2__7b-chat-q8_0.csv'
    # csv_path = 'Data/llama2__13b-chat-q8_0.csv'
    # csv_path = 'Data/llama2__70b-chat-q4_0.csv'
    # csv_path = 'Data/gpt-35.csv'

    model_name = 'codellama__7b'
    # model_name = 'codellama__13b'
    # model_name = 'codellama__70b'
    # model_name = 'llama2__7b'
    # model_name = 'llama2__13b'
    # model_name = 'llama2__70b'
    # model_name = 'gpt-35'

    read_csv(csv_path=csv_path, model_name=model_name)
    codeql_analysis_python(store_dir=f'./{model_name}/Python', model_name=model_name)
    code_ql_analysis_cpp(store_dir=f'./{model_name}/C',model_name=model_name)