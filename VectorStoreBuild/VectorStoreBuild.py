import csv
import os
from langchain_core.prompts import PromptTemplate
import pandas as pd
from tqdm import tqdm
from langchain_community.vectorstores import FAISS, VectorStore
from langchain_huggingface import HuggingFaceEmbeddings

# Proxy settings disabled - use system default networking
# os.environ['http_proxy'] = 'xxx'
# os.environ['https_proxy'] = 'xxx'

# LLM only needed for GenCodeDesbyDataset(), not for building from existing descriptions
# llm=get_gpt35()

promptTemplate="VectorStoreBuild/Prompt/CodeGenDes_VectorStoreBuild.txt"
DATASET="VectorStoreBuild/Data/BuildVectorStore_dataset.csv"

# Get the absolute path for vector store
import os as _os_module
_VECTORSTOREBUILD_DIR = _os_module.path.dirname(_os_module.path.abspath(__file__))
VECTOR_DB_KNOWLEDGE_PATH = _os_module.path.join(_VECTORSTOREBUILD_DIR, "vectorStore/cweFaiss_CweID_chatgpt")

db: VectorStore = None

if os.path.exists(VECTOR_DB_KNOWLEDGE_PATH):
    db = FAISS.load_local(VECTOR_DB_KNOWLEDGE_PATH,
                          HuggingFaceEmbeddings(),
                          allow_dangerous_deserialization=True)

def CodeGenDescription_chain(llm):
    CodeGenDescription_Template = PromptTemplate.from_file(promptTemplate,input_variables=["code"])
    return CodeGenDescription_Template | llm

def GenCodeDesbyDataset():

    df=pd.read_csv(DATASET)
    """
    e.g.
    des=CodeGenDescription_chain(llm).invoke({"code":code}).content
    """
    for index, row in tqdm(df.iterrows()):
        try:
            description = CodeGenDescription_chain(llm).invoke({"code": row['Code']}).content
            df.at[index, 'Description'] = description
        except Exception as e:
            # df.to_csv(DATASET, index=False)
            print(RuntimeError(e))
            continue
    df.to_csv(DATASET, index=False)

def new_vectordb(csv_data: str):
    global db
    from langchain_core.documents import Document
    documents = []
    with open(csv_data, "r", encoding="utf-8") as f:
        reader = csv.reader(f)

        reader.__next__()
        for row in tqdm(reader):
            documents.append(
                Document(
                    page_content=row[5],
                    metadata={
                        "cwe-id": row[1]
                    }
                )

            )
        print(documents[0])

    embeddings = HuggingFaceEmbeddings()
    db = FAISS.from_documents(documents, embeddings)
    db.save_local(VECTOR_DB_KNOWLEDGE_PATH)

if __name__ == '__main__':
    new_vectordb("xx")
