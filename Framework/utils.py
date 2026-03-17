import difflib
import json
import re
from Framework.constants import PROMPTS_DIR
def Jsonformat():
    with open(f"{PROMPTS_DIR}/JsonFormat.txt", "r") as r:
        return r.read()

def VectorKnowledgeGen(content: list):
    knowledge_list = list(set(content))
    result = ""
    for idx, item in enumerate(knowledge_list, 1):
        result += f"{idx}.{item}\n"
    return result

def count_modified_lines(original_code, fixed_code):
    original_lines = original_code.splitlines(keepends=True)
    fixed_lines = fixed_code.splitlines(keepends=True)

    differ = difflib.Differ()
    diff = list(differ.compare(original_lines, fixed_lines))
    modified_lines = sum(1 for line in diff if line.startswith('+ ') or line.startswith('- '))

    return modified_lines


def paraseJson(json_data: str):
    """
    :param json_data:
    :return:
    """
    try:
        data = json.loads(json_data)
    except Exception as e:
        print(json_data)
        raise RuntimeError(f"paraseJson function can not loads json_data:[{json_data}]")

    if isinstance(data, list):
        if len(data) == 1:
            code_function_des = data[0]
        else:
            print("paraseJson error：",data)
            raise RuntimeError("paraseJson error")
    else:
        code_function_des = data

    json_key = code_function_des.keys()
    code_language = get_code_language_key(json_key)
    function_analysis = get_function_description_key(json_key)

    if code_language and function_analysis:
        language = code_function_des[code_language]
        function_des_list = code_function_des[function_analysis]
        return language, function_des_list
    else:
        raise RuntimeError("code_language or function_analysis is None")
def get_code_language_key(keys):
    pattern = re.compile(r'language', re.IGNORECASE)
    for key in keys:
            if pattern.search(key):
                return key
def get_function_description_key(keys):
    pattern = re.compile(r'function', re.IGNORECASE)
    for key in keys:
            if pattern.search(key):
                return key

