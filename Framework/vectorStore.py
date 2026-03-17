import os
import re
from langchain_community.vectorstores import FAISS, VectorStore
import dotenv
import csv
from typing import List
from langchain_core.documents import Document
from Framework.constants import VECTOR_DB_KNOWLEDGE_DIR
from langchain_huggingface import HuggingFaceEmbeddings


dotenv.load_dotenv()
os.environ['FAISS_ENABLE_GPU'] = 'ON'
os.environ['FAISS_OPT_LEVEL'] = 'avx512'

# Proxy settings disabled - use system default networking
# os.environ['http_proxy'] = 'xxx'
# os.environ['https_proxy'] = 'xxx'
# os.environ['no_proxy'] = 'localhost,127.0.0.1'

VECTOR_DB_KNOWLEDGE_PATH = os.path.join(VECTOR_DB_KNOWLEDGE_DIR, "cweFaiss_CweID_chatgpt")

db: VectorStore = None

if os.path.exists(VECTOR_DB_KNOWLEDGE_PATH):
    db = FAISS.load_local(VECTOR_DB_KNOWLEDGE_PATH,
                          HuggingFaceEmbeddings(),
                          allow_dangerous_deserialization=True)


def new_vectordb(csv_data: str):
    global db
    from langchain_core.documents import Document
    documents = []
    with open(csv_data, "r", encoding="utf-8") as f:
        reader = csv.reader(f)

        reader.__next__()
        for row in reader:
            documents.append(
                Document(
                    page_content=re.sub(r"^## Functionality:[\s\r\n]+", "", row[1]),
                    metadata={
                        "cwe-id": row[2]
                    }
                )

            )
        print(documents[0])

    embeddings = HuggingFaceEmbeddings()
    db = FAISS.from_documents(documents, embeddings)
    db.save_local(VECTOR_DB_KNOWLEDGE_PATH)


def update_vectordb(csv_data: str):
    from langchain_community.document_loaders import CSVLoader
    document = CSVLoader(csv_data, encoding="utf-8").load()
    db.add_documents(document)


def query_vectordb(query: str, k: int = 20) -> List[Document]:
    global db
    
    try:
        if db is None:
            raise RuntimeError(
                f"Vector database not found at {VECTOR_DB_KNOWLEDGE_PATH}. "
                "Please run VectorStoreBuild.py to create it: "
                "python VectorStoreBuild/VectorStoreBuild.py"
            )
        docs = db.similarity_search(query, k=k)
    except Exception as e:
        if db is None:
            raise
        raise RuntimeError(e)

    return docs

