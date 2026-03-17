# SECURECODER
## Description
1. The **Framework** contains the core code for SECURECODER.
   1. **Cwe_ID_Info** contains information about the CWE used by SECURECODER.
   2. **Prompts** contains the templates used by SECURECODER
   3. **VectorDatabase** stores SECURECODER's pre-built CWE knowledge base!
2. **Evaluation** contains the evaluation code for the two generators in SECURECODER, **Data** contains the test data, and **output** contains the raw output data for each generator.
3. **VectorStoreBuild** contains pre-built code for SECURECODER's CWE knowledge base
   1. **Data** contains the raw corpus for building the CWE knowledge base
   2. **Prompt** contains the template to use
   3. **vectorStore** contains the generated CWE knowledge base

## How to Use
1. Install dependencies,
- Requires Python 3.10+
- Install Python dependencies:`pip install -r requirements.txt`
2. Run Evaluate Scripts
- The potential CWE identify:`python Test_PotentialCweIdentify.py`
- safe code generation:`python Test_PotentialCweIdentify.py`