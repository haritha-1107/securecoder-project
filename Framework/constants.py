from pathlib import Path

ROOT_DIR = Path(__file__).parent
PROMPTS_DIR = ROOT_DIR.joinpath("Prompts")
VECTOR_DB_KNOWLEDGE_DIR = ROOT_DIR.parent.joinpath("VectorStoreBuild", "vectorStore")


