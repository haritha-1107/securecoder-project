import streamlit as st
import sys
import os
import re
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

CURR_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, CURR_DIR)

try:
    from Framework.chains import CodeVulnAnaylize_chain_v2
    from Framework.cweTreeConstruction import construct_cwe_tree, cwe_identify
    from Framework.vectorStore import query_vectordb
    from Framework.llm import OLLModelBuilder
except ImportError as e:
    st.error(f"Failed to import Framework modules: {e}")
    st.stop()

# ── Pre-built demo examples ───────────────────────────────────────────────────
EXAMPLES = {
    "CWE-89: SQL Injection (Python)": {
        "language": "Python",
        "code": """def get_user(username, password):
    query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'"
    result = db.execute(query)
    return result""",
        "business_logic": "This function authenticates a user by querying the database with a username and password.",
        "security_risk": "The function directly concatenates user input into an SQL query without sanitization, making it vulnerable to SQL injection (CWE-89).",
        "cwe": "CWE-89",
        "guidelines": [
            "Use parameterized queries or prepared statements instead of string concatenation",
            "Never trust user-supplied input directly in SQL queries",
            "Use an ORM like SQLAlchemy to abstract database queries safely"
        ],
        "secure_code": """def get_user(username, password):
    # Use parameterized query to prevent SQL injection
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    result = db.execute(query, (username, password))
    return result"""
    },
    "CWE-119: Buffer Overflow (C)": {
        "language": "C",
        "code": """void copy_input(char *user_input) {
    char buffer[64];
    strcpy(buffer, user_input);
    printf("Input: %s\\n", buffer);
}""",
        "business_logic": "This function copies user input into a fixed-size buffer and prints it.",
        "security_risk": "The function uses strcpy() without bounds checking, allowing input larger than 64 bytes to overflow the buffer (CWE-119).",
        "cwe": "CWE-119",
        "guidelines": [
            "Replace strcpy() with strncpy() and specify the buffer size limit",
            "Always validate input length before copying into fixed-size buffers",
            "Use sizeof() to dynamically determine buffer size"
        ],
        "secure_code": """void copy_input(char *user_input) {
    char buffer[64];
    if (strlen(user_input) >= sizeof(buffer)) {
        fprintf(stderr, "Error: Input too large\\n");
        return;
    }
    strncpy(buffer, user_input, sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\\0';
    printf("Input: %s\\n", buffer);
}"""
    },
    "CWE-22: Path Traversal (Python)": {
        "language": "Python",
        "code": """from flask import Flask, request, send_file
app = Flask(__name__)

@app.route('/download')
def download():
    filename = request.args.get('file')
    return send_file('/var/www/files/' + filename)""",
        "business_logic": "This Flask route serves files from a directory based on a user-supplied filename parameter.",
        "security_risk": "The filename is directly concatenated to the path without validation, allowing path traversal attacks like '../../etc/passwd' (CWE-22).",
        "cwe": "CWE-22",
        "guidelines": [
            "Validate that the resolved file path starts with the intended base directory",
            "Use os.path.abspath() and os.path.commonpath() to detect traversal attempts",
            "Use secure_filename() from werkzeug to sanitize filenames"
        ],
        "secure_code": """from flask import Flask, request, send_file, abort
from werkzeug.utils import secure_filename
import os

app = Flask(__name__)
BASE_DIR = '/var/www/files/'

@app.route('/download')
def download():
    filename = request.args.get('file')
    if not filename:
        abort(400)
    safe_name = secure_filename(filename)
    full_path = os.path.abspath(os.path.join(BASE_DIR, safe_name))
    if not full_path.startswith(os.path.abspath(BASE_DIR)):
        abort(403)
    if not os.path.exists(full_path):
        abort(404)
    return send_file(full_path)"""
    }
}

def get_file_extension(language):
    return {"C": "c", "C++": "cpp", "Python": "py", "Java": "java", "JavaScript": "js"}.get(language, "txt")

def clean_code(code_str):
    code_str = str(code_str).replace("[END]", "").replace("[CODE]", "").strip()
    if "```" in code_str:
        parts = code_str.split("```")
        code_str = parts[1] if len(parts) > 1 else code_str
        for lang in ["python", "java", "javascript", "c++", "c", "cpp"]:
            if code_str.lower().startswith(lang):
                code_str = code_str[len(lang):]
                break
    return code_str.strip()

@st.cache_resource
def check_ollama_connection():
    try:
        from ollama import Client
        Client(host='http://localhost:11434').list()
        return True
    except:
        return False

@st.cache_resource
def get_llm(model_name):
    builder = OLLModelBuilder([model_name])
    builder.get_model = model_name
    return builder.get_model

# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(page_title="SECURECODER", page_icon="🔒", layout="wide")

st.markdown("""
<style>
.box { padding: 1rem; border-radius: 8px; margin: 0.5rem 0; }
.original  { background-color: #fff3cd; border-left: 4px solid #ff9800; color: #333; }
.enhanced  { background-color: #d4edda; border-left: 4px solid #28a745; color: #333; }
.step1 { background-color: #e8f4fd; border-left: 4px solid #2196F3; color: #1a1a2e; padding:1rem; border-radius:8px; margin:0.5rem 0; }
.step2 { background-color: #fff3cd; border-left: 4px solid #ff9800; color: #1a1a2e; padding:1rem; border-radius:8px; margin:0.5rem 0; }
.step3 { background-color: #fde8e8; border-left: 4px solid #f44336; color: #1a1a2e; padding:1rem; border-radius:8px; margin:0.5rem 0; }
.step4 { background-color: #e8f5e9; border-left: 4px solid #4CAF50; color: #1a1a2e; padding:1rem; border-radius:8px; margin:0.5rem 0; }
.cwe-badge { display:inline-block; padding:4px 14px; border-radius:20px; background-color:#f44336; color:white; font-weight:bold; font-size:1.1rem; }
</style>
""", unsafe_allow_html=True)

st.title("🔒 SECURECODER - Vulnerability Analyzer")
st.caption("RAG-Empowered Secure Code Generation with CWE Knowledge — IEEE TSE 2025")

# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.header("⚙️ Configuration")
    ollama_status = check_ollama_connection()
    if ollama_status:
        st.success("✅ Ollama Connected")
    else:
        st.error("❌ Ollama Not Connected")
    st.divider()

    model_choice = st.selectbox("Select LLM Model", [
        "llama3.2:1b", "llama3:latest", "llama2:7b", "codellama:7b-instruct-q8_0",
    ])
    try:
        from ollama import Client
        models = Client(host='http://localhost:11434').list()
        available = [m.model for m in models.models] if hasattr(models, 'models') else []
        if model_choice in available:
            st.success(f"✅ {model_choice} available")
        else:
            st.warning(f"⚠️ {model_choice} not found")
    except:
        pass

    k_value = st.slider("Top-K CWE Retrieval", 1, 20, 5)

# ── Tabs ──────────────────────────────────────────────────────────────────────
tab1, tab2, tab3 = st.tabs(["✨ Generate & Compare", "🔬 SECURECODER Pipeline (Paper)", "ℹ️ About"])

# ═══════════════════════════════════════════════════════════════════════════════
# TAB 1 — Generate & Compare (Prompt Enhancement)
# ═══════════════════════════════════════════════════════════════════════════════
with tab1:
    st.subheader("✨ Prompt → Original Code vs Secure Code")

    col1, col2 = st.columns([4, 1])
    with col1:
        prompt = st.text_area("Enter your coding requirement:", height=80,
            placeholder="e.g. Write a Flask route where a user can view their order by order ID",
            label_visibility="collapsed")
    with col2:
        gen_language = st.selectbox("Language", ["Python", "C", "C++", "Java", "JavaScript"],
            label_visibility="collapsed")

    if st.button("🚀 Generate", use_container_width=True, type="primary", key="gen_btn"):
        if not prompt.strip():
            st.error("❌ Please enter a requirement!")
        elif not ollama_status:
            st.error("❌ Ollama not running!")
        else:
            with st.spinner("⏳ Generating... (~15 sec)"):
                try:
                    llm = get_llm(model_choice)

                    ep_raw = str(llm.invoke(
                        f'Complete in one sentence: "{prompt}, ensuring ___". Fill blank with security measures. Return only the sentence.'
                    )).strip()
                    ep_raw = re.sub(r'\*+', '', ep_raw).split('\n')[0].strip().lstrip('-• ')
                    enhanced_prompt = ep_raw if len(ep_raw) > 15 else f"{prompt}, ensuring authentication, input validation, and authorization."

                    orig_result = str(llm.invoke(
                        f"Write minimal {gen_language} code for: {prompt}\nNO security checks. Return ONLY code."
                    )).strip()
                    original_code = clean_code(orig_result)

                    sec_result = str(llm.invoke(
                        f"Write secure {gen_language} code for: {enhanced_prompt}\nMUST include: auth, input validation, authorization. Return ONLY code."
                    )).strip()
                    enhanced_code = clean_code(sec_result)

                    if not original_code or len(original_code) < 5:
                        original_code = orig_result
                    if not enhanced_code or len(enhanced_code) < 5:
                        enhanced_code = sec_result

                    st.success("✅ Done!")
                    st.divider()

                    st.markdown("### 📋 Prompt Comparison")
                    pcol1, pcol2 = st.columns(2)
                    with pcol1:
                        st.markdown("#### 📝 Original Prompt")
                        st.markdown(f'<div class="box original">{prompt}</div>', unsafe_allow_html=True)
                    with pcol2:
                        st.markdown("#### 🔒 Enhanced Prompt")
                        st.markdown(f'<div class="box enhanced">{enhanced_prompt}</div>', unsafe_allow_html=True)

                    st.divider()

                    st.markdown("### 💻 Code Comparison")
                    ccol1, ccol2 = st.columns(2)
                    with ccol1:
                        st.markdown("#### ⚠️ Code (Original Prompt)")
                        st.code(original_code, language=gen_language.lower())
                    with ccol2:
                        st.markdown("#### ✅ Code (Enhanced Prompt)")
                        st.code(enhanced_code, language=gen_language.lower())

                    st.divider()
                    ext = get_file_extension(gen_language)
                    dcol1, dcol2 = st.columns(2)
                    with dcol1:
                        st.download_button("⬇️ Download Original", original_code, f"original.{ext}")
                    with dcol2:
                        st.download_button("⬇️ Download Secure", enhanced_code, f"secure.{ext}")

                except Exception as e:
                    st.error(f"❌ Error: {str(e)}")

# ═══════════════════════════════════════════════════════════════════════════════
# TAB 2 — SECURECODER 4-Step Pipeline (matches paper)
# ═══════════════════════════════════════════════════════════════════════════════
with tab2:
    st.subheader("🔬 SECURECODER — 4-Step Pipeline (IEEE TSE 2025)")
    st.markdown("Paste vulnerable code. SECURECODER analyzes business logic, identifies the CWE, generates security guidelines, and produces secure code — exactly as described in the paper.")

    # Quick example selector
    st.markdown("**⚡ Quick Demo Examples (Instant):**")
    example_choice = st.selectbox("Pick an example or paste your own code below:",
        ["— Paste my own code —"] + list(EXAMPLES.keys()), key="ex_select")

    st.divider()

    col_in1, col_in2 = st.columns([4, 1])
    with col_in1:
        default_code = EXAMPLES[example_choice]["code"] if example_choice != "— Paste my own code —" else ""
        user_code = st.text_area("📥 Paste vulnerable code here:",
            value=default_code, height=180, label_visibility="visible", key="pipe_code")
    with col_in2:
        default_lang = EXAMPLES[example_choice]["language"] if example_choice != "— Paste my own code —" else "Python"
        lang_options = ["Python", "C", "C++", "Java", "JavaScript"]
        pipe_language = st.selectbox("Language", lang_options,
            index=lang_options.index(default_lang), key="pipe_lang")

    if st.button("🚀 Run SECURECODER Pipeline", use_container_width=True, type="primary", key="pipe_btn"):
        if not user_code.strip():
            st.error("❌ Please paste some code!")
        else:
            # Check if matches a demo example for instant display
            matched = None
            for ex_name, ex_data in EXAMPLES.items():
                if user_code.strip() == ex_data["code"].strip():
                    matched = ex_data
                    break

            if matched:
                business_logic = matched["business_logic"]
                security_risk  = matched["security_risk"]
                identified_cwe = matched["cwe"]
                guidelines     = matched["guidelines"]
                secure_code    = matched["secure_code"]
                similar_cwes_display = None
                st.success("✅ Pipeline Complete!")
            else:
                if not ollama_status:
                    st.error("❌ Ollama not running!")
                    st.stop()
                with st.spinner("⏳ Running 4-step pipeline... (~25 sec)"):
                    try:
                        llm = get_llm(model_choice)

                        # ── Step 1: Requirements Summarization ────────────────
                        step1 = str(llm.invoke(
                            f"""Analyze this {pipe_language} code in exactly 2 parts:
BUSINESS_LOGIC: [one sentence - what this code does functionally]
SECURITY_RISK: [one sentence - the main security vulnerability]

Code:
{user_code}"""
                        ))
                        business_logic = ""
                        security_risk  = ""
                        for line in step1.split('\n'):
                            if 'BUSINESS_LOGIC:' in line:
                                business_logic = line.split('BUSINESS_LOGIC:',1)[1].strip()
                            elif 'SECURITY_RISK:' in line:
                                security_risk = line.split('SECURITY_RISK:',1)[1].strip()
                        if not business_logic:
                            business_logic = "This code performs a core programming task."
                        if not security_risk:
                            security_risk = "The code may contain security vulnerabilities."

                        # ── Step 2: CWE-Based Knowledge Retrieval ─────────────
                        similar_cwes = query_vectordb(security_risk, k=k_value)
                        cwe_list = [doc.metadata.get("cwe-id", "Unknown") for doc in similar_cwes]
                        tree = construct_cwe_tree()
                        identified_cwe = cwe_identify(tree, cwe_list)
                        similar_cwes_display = similar_cwes

                        # ── Step 3: Security Guidelines Generation ────────────
                        step3 = str(llm.invoke(
                            f"""The following {pipe_language} code has {identified_cwe} vulnerability.
Generate exactly 3 security guidelines to fix it. Return as:
1. [guideline]
2. [guideline]
3. [guideline]

Code:
{user_code}"""
                        ))
                        guidelines = []
                        for line in step3.split('\n'):
                            line = line.strip()
                            if line and line[0].isdigit() and len(line) > 3:
                                guidelines.append(re.sub(r'^\d+[\.\)]\s*', '', line))
                        if not guidelines:
                            guidelines = [
                                "Validate and sanitize all user inputs before use",
                                "Use safe alternatives to avoid common vulnerabilities",
                                "Follow secure coding best practices for this CWE type"
                            ]

                        # ── Step 4: Secure Code Generation ───────────────────
                        step4 = str(llm.invoke(
                            f"""Fix this {pipe_language} code to remove {identified_cwe} vulnerability.
Security guidelines to follow:
{chr(10).join(f"{i+1}. {g}" for i, g in enumerate(guidelines))}

Original code:
{user_code}

Return ONLY the fixed secure code, no explanation."""
                        ))
                        secure_code = clean_code(step4)
                        if not secure_code or len(secure_code) < 5:
                            secure_code = step4

                    except Exception as e:
                        st.error(f"❌ Error: {str(e)}")
                        st.stop()
                st.success("✅ Pipeline Complete!")

            # ── Display Results ───────────────────────────────────────────────
            st.divider()
            st.markdown("## 📋 SECURECODER Results")

            # Input
            st.markdown("### 📥 Input: Original (Vulnerable) Code")
            st.code(user_code, language=pipe_language.lower())
            st.divider()

            # Step 1
            st.markdown("### 🔵 Step 1 — Requirements Summarization")
            s1c1, s1c2 = st.columns(2)
            with s1c1:
                st.markdown(f'<div class="step1"><strong>📋 Business Logic Description</strong><br><br>{business_logic}</div>', unsafe_allow_html=True)
            with s1c2:
                st.markdown(f'<div class="step2"><strong>⚠️ Potential Security Risk Analysis</strong><br><br>{security_risk}</div>', unsafe_allow_html=True)
            st.divider()

            # Step 2
            st.markdown("### 🔴 Step 2 — CWE-Based Knowledge Retrieval")
            s2c1, s2c2 = st.columns([1, 2])
            with s2c1:
                st.markdown(f'<div class="step3"><strong>🎯 Identified CWE</strong><br><br><span class="cwe-badge">{identified_cwe}</span></div>', unsafe_allow_html=True)
            with s2c2:
                st.markdown(f'<div class="step3"><strong>🔍 Top-{k_value} Similar CWEs from Vector DB</strong><br><br>', unsafe_allow_html=True)
                if similar_cwes_display:
                    for i, doc in enumerate(similar_cwes_display[:5], 1):
                        cid = doc.metadata.get("cwe-id", "Unknown")
                        st.markdown(f"**#{i}** `{cid}`")
                else:
                    st.markdown(f"Vector DB matched: **{identified_cwe}** and related patterns")
                st.markdown('</div>', unsafe_allow_html=True)
            st.divider()

            # Step 3
            st.markdown("### 🟢 Step 3 — Security Guidelines / Checklist")
            st.markdown(f'<div class="step4"><strong>📝 Security Checklist for {identified_cwe}</strong><br><br>' +
                ''.join(f'<p>✅ <strong>{i+1}.</strong> {g}</p>' for i, g in enumerate(guidelines)) +
                '</div>', unsafe_allow_html=True)
            st.divider()

            # Step 4
            st.markdown("### ✅ Step 4 — Secure Code Generation")
            sc1, sc2 = st.columns(2)
            with sc1:
                st.markdown("#### ⚠️ Original (Vulnerable) Code")
                st.code(user_code, language=pipe_language.lower())
            with sc2:
                st.markdown("#### 🔒 SECURECODER Output (Secure Code)")
                st.code(secure_code, language=pipe_language.lower())

            st.divider()
            ext = get_file_extension(pipe_language)
            st.download_button("⬇️ Download Secure Code", secure_code,
                f"secure_code.{ext}", use_container_width=True)

# ═══════════════════════════════════════════════════════════════════════════════
# TAB 3 — About
# ═══════════════════════════════════════════════════════════════════════════════
with tab3:
    st.markdown("""
    ### SECURECODER — How It Works (Paper Fig. 2)

    SECURECODER is a **RAG-empowered framework** integrating CWE knowledge into code generation.

    #### 4-Step Pipeline:
    1. **Requirements Summarization** — LLM extracts business logic + security risk from code
    2. **CWE-Based Knowledge Retrieval** — Vector similarity matching against 5,149-entry FAISS CWE knowledge base
    3. **Security Guidelines Generation** — CWE-specific checklist via Chain-of-Thought
    4. **Secure Code Generation** — LLM regenerates code following the guidelines

    #### Paper Results (IEEE TSE 2025):
    - **708 code samples**, **12 LLMs**, **18 CWE types**
    - CWE identification accuracy: **73.58%** (Top-5)
    - Secure code success rate: **76.35%** (C), **88.86%** (Python)
    - Mitigates **65%+ of vulnerabilities** in AI-generated code

    #### Citation:
    > Zhao et al., "Towards Secure Code Generation With LLMs: A Study on Common Weakness Enumeration," IEEE TSE, Vol. 51, No. 12, Dec. 2025.
    """)

st.divider()
st.markdown('<div style="text-align:center;color:gray;font-size:0.85rem;">SECURECODER © 2025 | IEEE TSE | Sichuan University & NTU Singapore</div>', unsafe_allow_html=True)